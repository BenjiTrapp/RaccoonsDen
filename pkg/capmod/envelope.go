package capmod

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/signing"
)

// The module envelope: signed, then sealed.
//
// A capability module is an executable the agent fetches at runtime instead of
// having the capability compiled in. Two independent properties protect it and
// they must never be confused:
//
//   - AUTHORITY comes from an Ed25519 signature over the module bytes. The
//     operator signs; the agent verifies against the public key baked in at
//     build time (pkg/signing). A build with no key verifies nothing, so a
//     keyless build refuses every module.
//
//   - CONFIDENTIALITY comes from a symmetric seal keyed from the pre-shared key.
//     It keeps the module (and the marker below) unreadable in the agent's
//     cache. It is NOT the authority and is never treated as one.
//
// The separation is the whole point. The PSK is shared by every agent in a mesh,
// and pkg/bandit's package doc records the consequence for the transports that
// execute whatever decrypts under a PSK-derived key: a PSK leak is remote code
// execution on every agent sharing it. A module plane authorised by the PSK
// alone would extend that blast radius to every capability. Because the
// signature is checked after the seal opens, holding the PSK lets an attacker
// produce a blob that unseals, and nothing more — it still has to verify.
//
// Wire layout:
//
//	inner = "RDCAPMOD1\n" || payload || ed25519.Sign(priv, payload)   (64 bytes)
//	outer = nonce(12) || AES-256-GCM(inner) under keyderiv.Key32(psk, "capmod")
//
// With psk == "" the outer layer is skipped and the blob is the bare inner
// form, matching protocol.NewEnvelope's no-PSK behaviour. The signature is
// raw Ed25519 over the payload alone: no pre-hash and no domain prefix,
// matching signing.SignWithKey. The GCM seal carries no additional data.
//
// Rest-gap (documented, LOW), accepted for the same reason as pkg/bof/signed.go:
// the magic is a fixed, framework-attributing string, and it is not PSK-derived
// so the inner form stays self-describing. It is hidden by the seal whenever a
// PSK is set, so a cached module is not attributable by it. With psk == "" the
// bare form is attributable at rest; a deployment that treats on-disk artefacts
// as a threat must run with a PSK.
var moduleMagic = []byte("RDCAPMOD1\n")

const (
	// sealDomain is the keyderiv label for the module seal. It is distinct from
	// every other PSK-derived domain (staging, lots, ...), so a key leaked from
	// another channel cannot open a module cache and vice versa.
	sealDomain = "capmod"

	nonceSize = 12
	tagSize   = 16
)

var (
	// ErrNotEnveloped: the bytes are not a module envelope. Returned only for
	// input that is not in the format at all (after any seal has opened).
	ErrNotEnveloped = errors.New("capmod: not a module envelope")

	// ErrBadSignature: the module is a well-formed envelope but its signature
	// does not verify under a trusted operator key. This includes every module
	// on a build with no operator key. The payload is never returned with it.
	ErrBadSignature = errors.New("capmod: module signature does not verify")

	// ErrSealOpen: the outer seal did not open. Truncation, tampering, the wrong
	// PSK and a blob that was never sealed all land here and are not told apart.
	//
	// THIS TAXONOMY IS A PSK-CORRECTNESS ORACLE. ErrSealOpen versus
	// ErrBadSignature (or ErrNotEnveloped) tells whoever sees the error which
	// half they got right. An attacker who seals a blob under a guessed PSK with
	// a key of their own gets ErrSealOpen for a wrong guess and ErrBadSignature
	// for a right one, and can confirm a PSK guess without holding any operator
	// key. A wrong PSK reveals nothing about the signing key; the reverse is not
	// true. The values are distinct on purpose: ErrSealOpen means "not ours or
	// corrupt", ErrBadSignature means "someone who holds the PSK signed this and
	// should not have", and that second case is an alarm for burn detection.
	// Merging them here would destroy that signal.
	//
	// So this package does not hide the distinction, and every caller must.
	// Anything that sends one of these errors to a peer, or writes it somewhere
	// a peer or an observer can read it (a wire response, a log shipped off the
	// host), must first collapse all three to a single indistinguishable error.
	// Keep the distinct values for local, trusted decisions only.
	ErrSealOpen = errors.New("capmod: module seal did not open")
)

// SealModule signs payload with priv and seals the result under psk. It runs on
// the operator side only: the private key never reaches an agent.
func SealModule(payload []byte, priv ed25519.PrivateKey, psk string) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("capmod: nonce: %w", err)
	}
	return sealModuleWith(payload, priv, psk, nonce)
}

// sealModuleWith is SealModule with the nonce supplied by the caller. It is
// unexported on purpose: a nonce reused under one key breaks AES-GCM, so the
// only legitimate reason to choose one is to emit byte-comparable conformance
// vectors, and that path reaches this through export_test.go.
func sealModuleWith(payload []byte, priv ed25519.PrivateKey, psk string, nonce [nonceSize]byte) ([]byte, error) {
	// ed25519.Sign panics on a malformed key; an operator tool should get an error.
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("capmod: invalid signing key size")
	}
	in := make([]byte, 0, len(moduleMagic)+len(payload)+ed25519.SignatureSize)
	in = append(in, moduleMagic...)
	in = append(in, payload...)
	in = append(in, ed25519.Sign(priv, payload)...)

	if psk == "" {
		return in, nil
	}
	gcm, err := sealGCM(psk)
	if err != nil {
		return nil, err
	}
	// Seal appends to its first argument, so the nonce stays as the prefix.
	return gcm.Seal(append([]byte(nil), nonce[:]...), nonce[:], in, nil), nil
}

// OpenModule opens blob and returns the module payload ONLY if its signature
// verifies against a trusted operator key (signing.VerifyRaw). The order is
// fixed: unseal, then verify. There is no path that returns a payload without
// the verification having succeeded, and every error return has a nil payload.
func OpenModule(blob []byte, psk string) (payload []byte, err error) {
	return openModule(blob, psk, signing.VerifyRaw)
}

// OpenModuleBy is OpenModule pinned to ONE operator: the signature must verify
// under the trusted key whose signing.OperatorID is signerKID, and a signature
// from any other trusted key is ErrBadSignature. OpenModule alone cannot express
// this: signing.VerifyRaw accepts any trusted key, so on a host that trusts two
// operators a module signed by either passes. An empty signerKID fails closed
// (signing.VerifyBy refuses it) and never means "no pin".
func OpenModuleBy(blob []byte, psk, signerKID string) (payload []byte, err error) {
	return openModule(blob, psk, func(p, sig []byte) bool {
		return signing.VerifyBy(signerKID, p, base64.StdEncoding.EncodeToString(sig))
	})
}

// openModule is the one implementation behind both entry points, so the order
// (unseal, then verify) and the no-payload-on-error rule cannot drift apart
// between the pinned and unpinned forms. verify is the only thing that differs.
func openModule(blob []byte, psk string, verify func(payload, sig []byte) bool) (payload []byte, err error) {
	in := blob
	if psk != "" {
		gcm, err := sealGCM(psk)
		if err != nil || len(blob) < nonceSize+tagSize {
			return nil, ErrSealOpen
		}
		in, err = gcm.Open(nil, blob[:nonceSize], blob[nonceSize:], nil)
		if err != nil {
			return nil, ErrSealOpen
		}
		defer wipe(in)
	}

	if !bytes.HasPrefix(in, moduleMagic) {
		return nil, ErrNotEnveloped
	}
	body := in[len(moduleMagic):]
	if len(body) < ed25519.SignatureSize {
		// It claims to be an envelope and carries no usable signature: refuse.
		return nil, ErrBadSignature
	}
	split := len(body) - ed25519.SignatureSize
	p, sig := body[:split], body[split:]
	if !verify(p, sig) {
		return nil, ErrBadSignature
	}
	// Copy out: the unsealed buffer is wiped on return, and with psk == "" this
	// keeps the result from aliasing the caller's blob.
	return append([]byte(nil), p...), nil
}

func sealGCM(psk string) (cipher.AEAD, error) {
	key := keyderiv.Key32(psk, sealDomain)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
