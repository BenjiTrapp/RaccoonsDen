package bof

import (
	"crypto/ed25519"
	"fmt"
)

// Module S.6 — BOF signing. Defense-in-depth: the operator signs a BOF with an
// Ed25519 private key (operator-side, in kitgen/armory tooling), and the rascal
// verifies the signature before execution. A rascal built with a verification
// key rejects any BOF that is not signed by the matching operator key, so a
// mesh peer cannot be coerced into running an unsigned or tampered object.
//
// Wire layout of a signed BOF: <payload || 64-byte-signature>. The signature
// covers exactly the payload bytes.

// Sign appends an Ed25519 signature over data. Operator-side only; never called
// on the rascal.
func Sign(data []byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key size %d", len(priv))
	}
	sig := ed25519.Sign(priv, data)
	out := make([]byte, 0, len(data)+len(sig))
	out = append(out, data...)
	out = append(out, sig...)
	return out, nil
}

// Verify checks the trailing Ed25519 signature and returns the payload with the
// signature stripped. A mismatch (or a payload too short to carry a signature)
// is a hard error — the caller must not execute the BOF.
func Verify(signed []byte, pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size %d", len(pub))
	}
	if len(signed) < ed25519.SignatureSize {
		return nil, fmt.Errorf("payload too short for signature")
	}
	split := len(signed) - ed25519.SignatureSize
	payload := signed[:split]
	sig := signed[split:]
	if !ed25519.Verify(pub, payload, sig) {
		return nil, fmt.Errorf("BOF signature verification failed")
	}
	return payload, nil
}
