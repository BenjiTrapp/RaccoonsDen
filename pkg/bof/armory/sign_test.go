package armory

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func mustKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func TestSignVerifyRoundtrip(t *testing.T) {
	pub, priv := mustKeypair(t)
	data := []byte("beacon object file bytes")

	sig := SignData(priv, data)
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature size = %d, want %d", len(sig), ed25519.SignatureSize)
	}
	if !VerifyData(pub, data, sig) {
		t.Fatal("valid signature rejected")
	}
}

func TestVerifyRejectsTamper(t *testing.T) {
	pub, priv := mustKeypair(t)
	data := []byte("original")
	sig := SignData(priv, data)

	if VerifyData(pub, []byte("modified"), sig) {
		t.Fatal("verify accepted tampered data")
	}

	bad := make([]byte, len(sig))
	copy(bad, sig)
	bad[0] ^= 0xFF
	if VerifyData(pub, data, bad) {
		t.Fatal("verify accepted tampered signature")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	_, priv := mustKeypair(t)
	otherPub, _ := mustKeypair(t)
	data := []byte("payload")
	sig := SignData(priv, data)

	if VerifyData(otherPub, data, sig) {
		t.Fatal("verify accepted wrong public key")
	}
}

func TestVerifyRejectsBadSizes(t *testing.T) {
	pub, priv := mustKeypair(t)
	data := []byte("x")
	sig := SignData(priv, data)

	if VerifyData(pub[:10], data, sig) {
		t.Fatal("verify accepted short public key")
	}
	if VerifyData(pub, data, sig[:10]) {
		t.Fatal("verify accepted short signature")
	}
}

func TestParseKeysB64(t *testing.T) {
	pub, priv := mustKeypair(t)

	gotPriv, err := ParsePrivateKeyB64(base64.StdEncoding.EncodeToString(priv))
	if err != nil {
		t.Fatalf("parse private: %v", err)
	}
	if !gotPriv.Equal(priv) {
		t.Fatal("parsed private key differs")
	}

	gotPub, err := ParsePublicKeyB64(base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatalf("parse public: %v", err)
	}
	if !gotPub.Equal(pub) {
		t.Fatal("parsed public key differs")
	}

	if _, err := ParsePrivateKeyB64("!!!not base64!!!"); err == nil {
		t.Fatal("expected error for invalid base64 private key")
	}
	if _, err := ParsePrivateKeyB64(base64.StdEncoding.EncodeToString([]byte("short priv"))); err == nil {
		t.Fatal("expected error for wrong-length private key")
	}
	if _, err := ParsePublicKeyB64("@@@not base64@@@"); err == nil {
		t.Fatal("expected error for invalid base64 public key")
	}
	if _, err := ParsePublicKeyB64(base64.StdEncoding.EncodeToString([]byte("too short"))); err == nil {
		t.Fatal("expected error for wrong-length public key")
	}
}
