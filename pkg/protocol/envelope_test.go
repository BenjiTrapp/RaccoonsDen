package protocol

import (
	"bytes"
	"testing"
)

func TestNewEnvelope_NilForEmptyPSK(t *testing.T) {
	if e := NewEnvelope(""); e != nil {
		t.Error("expected nil envelope for empty PSK")
	}
}

func TestNewEnvelope_NonNil(t *testing.T) {
	e := NewEnvelope("secret")
	if e == nil {
		t.Fatal("expected non-nil envelope")
	}
}

func TestEnvelope_SealOpen_Roundtrip(t *testing.T) {
	e := NewEnvelope("test-psk")
	plaintext := []byte("hello, world")

	sealed, err := e.Seal(plaintext)
	if err != nil {
		t.Fatalf("Seal error: %v", err)
	}

	opened, err := e.Open(sealed)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}

	if !bytes.Equal(opened, plaintext) {
		t.Errorf("roundtrip mismatch: got %q, want %q", opened, plaintext)
	}
}

func TestEnvelope_SealOpen_EmptyPlaintext(t *testing.T) {
	e := NewEnvelope("psk")

	sealed, err := e.Seal([]byte{})
	if err != nil {
		t.Fatalf("Seal error: %v", err)
	}

	opened, err := e.Open(sealed)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}

	if len(opened) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(opened))
	}
}

func TestEnvelope_WrongKey(t *testing.T) {
	e1 := NewEnvelope("key-one")
	e2 := NewEnvelope("key-two")

	sealed, err := e1.Seal([]byte("secret data"))
	if err != nil {
		t.Fatalf("Seal error: %v", err)
	}

	_, err = e2.Open(sealed)
	if err == nil {
		t.Error("expected error when opening with wrong key")
	}
}

func TestEnvelope_TooShort(t *testing.T) {
	e := NewEnvelope("psk")
	_, err := e.Open([]byte{1, 2, 3})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestEnvelope_BadVersion(t *testing.T) {
	e := NewEnvelope("psk")
	sealed, _ := e.Seal([]byte("data"))
	sealed[0] = 99
	_, err := e.Open(sealed)
	if err == nil {
		t.Error("expected error for bad version byte")
	}
}

func TestEnvelope_UniqueNonce(t *testing.T) {
	e := NewEnvelope("psk")
	plaintext := []byte("same input")

	s1, _ := e.Seal(plaintext)
	s2, _ := e.Seal(plaintext)

	if bytes.Equal(s1, s2) {
		t.Error("two seals of same plaintext should differ (random nonce)")
	}
}

func TestEnvelope_DeterministicKey(t *testing.T) {
	e1 := NewEnvelope("same-psk")
	e2 := NewEnvelope("same-psk")

	if e1.key != e2.key {
		t.Error("same PSK should produce same key")
	}
}
