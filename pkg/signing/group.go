package signing

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"strings"

	"filippo.io/edwards25519"
)

// Operator group encryption (H2): operator chat is confidential to the OPERATOR
// SET, not merely to mesh PSK holders. Rascals relay the topic but hold no
// operator private key, so they cannot decrypt.
//
// The encryption identity is derived from the SAME trust anchor as signing — the
// baked Ed25519 operator public keys — via the standard birational map between
// Ed25519 (Edwards) and X25519 (Montgomery). So every operator can compute every
// other operator's X25519 public key OFFLINE from the baked set (no key exchange
// or distribution), and an operator's own X25519 private key is derived from its
// Ed25519 private key. There is no second key to manage and no change to the
// baked-key format; the KID that already binds authorship also names the
// encryption recipient.

// Recipient is a trusted operator's KID plus the X25519 public key operator chat
// is sealed to.
type Recipient struct {
	KID       string
	X25519Pub [32]byte
}

// GroupRecipients returns the X25519 public key (with KID) for EVERY trusted
// operator key, derived from the baked Ed25519 pubkeys. This is the recipient set
// operator chat is encrypted to — including the sender's own key, so an operator
// can always decrypt messages it is a member-recipient of. Deterministic and
// offline: every node computes the identical set. Empty on a keyless build.
func GroupRecipients() []Recipient {
	out := make([]Recipient, 0, len(publicKeys))
	for _, pk := range publicKeys {
		xpub, ok := ed25519PubToX25519(pk)
		if !ok {
			continue // not a valid Edwards point — skip rather than fail the whole set
		}
		out = append(out, Recipient{KID: operatorIDBytes(pk), X25519Pub: xpub})
	}
	return out
}

// OwnX25519 derives the X25519 keypair matching a base64 Ed25519 operator private
// key — this operator's own decryption key for group-sealed chat. The public half
// is the birational map of the embedded Ed25519 public key; the private half is
// the clamped SHA-512 of the seed (the same scalar Ed25519 signing derives), so
// the two correspond. Returns an error for a malformed key.
func OwnX25519(privB64 string) (pub, priv [32]byte, err error) {
	raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if derr != nil {
		return pub, priv, errors.New("invalid private key encoding")
	}
	if len(raw) != ed25519.PrivateKeySize {
		return pub, priv, errors.New("invalid private key size")
	}
	// Private scalar: clamped low 32 bytes of SHA-512(seed). seed = raw[:32].
	h := sha512.Sum512(raw[:32])
	copy(priv[:], h[:32])
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	// Public: birational map of the embedded Ed25519 public half (raw[32:]).
	xpub, ok := ed25519PubToX25519(ed25519.PublicKey(raw[32:]))
	if !ok {
		return pub, priv, errors.New("could not derive X25519 public key")
	}
	return xpub, priv, nil
}

// ed25519PubToX25519 maps an Ed25519 public key (compressed Edwards point) to its
// X25519 (Montgomery u-coordinate) public key. Returns false if the bytes are not
// a valid Edwards point.
func ed25519PubToX25519(pub ed25519.PublicKey) ([32]byte, bool) {
	var out [32]byte
	if len(pub) != ed25519.PublicKeySize {
		return out, false
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return out, false
	}
	copy(out[:], p.BytesMontgomery())
	return out, true
}
