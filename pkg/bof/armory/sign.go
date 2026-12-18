package armory

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// Ed25519 signing for the private armory (blueprint Module P.9 / S.6, operator
// side). BOFs kept in a PrivateRepo can be signed with the operator's key so a
// rascal that embeds the matching public key can verify integrity before
// execution. Signatures are detached: the .sig file holds only the 64-byte
// signature, never mixed into the BOF bytes, so unsigned consumers ignore it.
//
// Rascal-side pre-execution verification (rejecting an unsigned/forged BOF at
// load time) is Module S.6 and is not implemented here — this file provides the
// operator-side signing and a verification helper for tooling.

// SignData returns a detached Ed25519 signature over data.
func SignData(priv ed25519.PrivateKey, data []byte) []byte {
	return ed25519.Sign(priv, data)
}

// VerifyData reports whether sig is a valid Ed25519 signature over data.
func VerifyData(pub ed25519.PublicKey, data, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, data, sig)
}

// ParsePrivateKeyB64 decodes a base64 (std) Ed25519 private key.
func ParsePrivateKeyB64(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// ParsePublicKeyB64 decodes a base64 (std) Ed25519 public key.
func ParsePublicKeyB64(s string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
