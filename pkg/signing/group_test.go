package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

// TestGroupKeyDerivationCorrespondence verifies the ed25519↔x25519 binding: an
// operator's OwnX25519 public key (derived from its PRIVATE key) equals the
// GroupRecipients entry for its KID (derived independently from the baked PUBLIC
// key). If these ever diverge, operators could not decrypt chat sealed to them.
func TestGroupKeyDerivationCorrespondence(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := AddOperatorKey(pubB64); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)
	kid := OperatorID(pubB64)

	ownPub, ownPriv, err := OwnX25519(privB64)
	if err != nil {
		t.Fatalf("OwnX25519: %v", err)
	}

	// The recipient entry derived from the public key must match the public key
	// derived from the private key.
	var recipPub [32]byte
	found := false
	for _, r := range GroupRecipients() {
		if r.KID == kid {
			recipPub = r.X25519Pub
			found = true
			break
		}
	}
	if !found {
		t.Fatal("operator KID not present in GroupRecipients")
	}
	if recipPub != ownPub {
		t.Fatalf("x25519 public mismatch: recipient=%x own=%x", recipPub, ownPub)
	}

	// End-to-end: seal to the recipient pubkey, open with the derived private key.
	msg := []byte("k")
	sealed, err := box.SealAnonymous(nil, msg, &recipPub, nil)
	if err != nil {
		t.Fatalf("SealAnonymous: %v", err)
	}
	got, ok := box.OpenAnonymous(nil, sealed, &ownPub, &ownPriv)
	if !ok || string(got) != "k" {
		t.Fatalf("anonymous box roundtrip failed: ok=%v got=%q", ok, got)
	}
}
