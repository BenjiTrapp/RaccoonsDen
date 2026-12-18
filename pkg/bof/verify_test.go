package bof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignVerify_RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("beacon object file bytes")

	signed, err := Sign(payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != len(payload)+ed25519.SignatureSize {
		t.Errorf("signed length = %d, want %d", len(signed), len(payload)+ed25519.SignatureSize)
	}

	got, err := Verify(signed, pub)
	if err != nil {
		t.Fatalf("Verify rejected a valid signature: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("Verify returned a payload different from the original")
	}
}

func TestVerify_TamperedPayloadRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed, _ := Sign([]byte("original"), priv)
	signed[0] ^= 0xff // flip a payload byte

	if _, err := Verify(signed, pub); err == nil {
		t.Error("Verify accepted a tampered payload")
	}
}

func TestVerify_WrongKeyRejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	signed, _ := Sign([]byte("payload"), priv)

	if _, err := Verify(signed, otherPub); err == nil {
		t.Error("Verify accepted a signature from the wrong key")
	}
}

func TestVerify_TooShort(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify([]byte("short"), pub); err == nil {
		t.Error("Verify accepted a payload too short for a signature")
	}
}

func TestSign_BadKey(t *testing.T) {
	if _, err := Sign([]byte("x"), ed25519.PrivateKey("tooshort")); err == nil {
		t.Error("Sign accepted an invalid private key")
	}
}
