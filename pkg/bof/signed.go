package bof

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// Module S.6 — signed-BOF envelope.
//
// The raw Sign/Verify primitives (verify.go) produce <payload || 64-byte sig>,
// but a bare COFF/ELF has no marker, so a rascal cannot tell a signed object
// from an unsigned one by inspection alone. The envelope adds a magic prefix so
// the wire form is self-describing:
//
//	<sigEnvMagic> <payload> <64-byte ed25519 signature over payload>
//
// A rascal built with the operator public key (pkg/signing) verifies the
// signature before loading the BOF; under strict enforcement it refuses any
// object that is not a valid signed envelope, so a mesh peer cannot be coerced
// into running an unsigned or tampered BOF.
//
// Rest-gap (documented, LOW): the magic is a fixed, framework-attributing
// string. It is NOT observable on the network — signed BOFs travel inside the
// Noise-encrypted mesh stream — but a BOF artifact captured at rest (on-disk on
// a rascal, or in a memory dump) is attributable by this prefix. It is not
// PSK-derived on purpose: the envelope must be self-describing so IsSigned can
// classify a blob before any key material or context is available. Deployments
// that treat on-disk artifacts as a threat should rely on the ephemeral/in-memory
// posture rather than on obscuring this marker.
var sigEnvMagic = []byte("RDBOFSIG1\n")

// SealSigned wraps payload in a signed envelope. Operator-side only (the private
// key never reaches the rascal).
func SealSigned(payload []byte, priv ed25519.PrivateKey) ([]byte, error) {
	signed, err := Sign(payload, priv) // payload || sig
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(sigEnvMagic)+len(signed))
	out = append(out, sigEnvMagic...)
	out = append(out, signed...)
	return out, nil
}

// IsSigned reports whether blob carries the signed-envelope magic. It does not
// verify the signature — use OpenSigned for that.
func IsSigned(blob []byte) bool {
	return bytes.HasPrefix(blob, sigEnvMagic)
}

// OpenSigned inspects a possibly-signed BOF blob and applies the signature
// check:
//
//   - No envelope magic: returned unchanged with signed=false and no error.
//     The caller's policy decides whether an unsigned BOF is acceptable.
//   - Enveloped: verify(payload, sig) must accept it. On success the bare
//     payload is returned with signed=true; a bad/short/wrong-key signature is
//     always a hard error and the BOF must not be executed.
//
// The verify callback is injected (typically signing.VerifyRaw) so this package
// stays independent of the operator-key store and remains unit-testable with an
// ad-hoc keypair.
func OpenSigned(blob []byte, verify func(payload, sig []byte) bool) (payload []byte, signed bool, err error) {
	if !IsSigned(blob) {
		return blob, false, nil
	}
	body := blob[len(sigEnvMagic):]
	if len(body) < ed25519.SignatureSize {
		return nil, false, fmt.Errorf("signed BOF envelope too short for a signature")
	}
	split := len(body) - ed25519.SignatureSize
	p, sig := body[:split], body[split:]
	if verify == nil || !verify(p, sig) {
		return nil, false, fmt.Errorf("BOF signature verification failed")
	}
	return p, true, nil
}
