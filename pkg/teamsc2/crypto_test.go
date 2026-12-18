package teamsc2

import (
	"errors"
	"strings"
	"testing"
)

func TestSealOpenRoundtrip(t *testing.T) {
	const psk = "correct horse battery staple"
	plain := []byte("whoami && hostname")

	sealed, err := Seal(plain, psk)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if strings.Contains(sealed, "whoami") {
		t.Fatal("sealed payload leaks plaintext")
	}

	got, err := Open(sealed, psk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(got) != string(plain) {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, plain)
	}
}

func TestSealIsNondeterministic(t *testing.T) {
	// Fresh random nonce per seal => two seals of the same plaintext differ.
	a, _ := Seal([]byte("id"), "psk")
	b, _ := Seal([]byte("id"), "psk")
	if a == b {
		t.Fatal("two seals produced identical ciphertext (nonce not random?)")
	}
}

func TestOpenWrongPSK(t *testing.T) {
	sealed, err := Seal([]byte("secret"), "psk-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed, "psk-b"); !errors.Is(err, ErrNotCommand) {
		t.Fatalf("wrong PSK: got %v, want ErrNotCommand", err)
	}
}

func TestOpenGarbage(t *testing.T) {
	cases := []string{
		"",                      // empty
		"not base64 !!!",        // invalid base64
		"YWJjZGVm",              // valid base64 but too short for nonce+tag
		"aria-label accessible", // a plausible real aria-label value (has a space => not base64)
	}
	for _, c := range cases {
		if _, err := Open(c, "psk"); !errors.Is(err, ErrNotCommand) {
			t.Errorf("Open(%q): got %v, want ErrNotCommand", c, err)
		}
	}
}

func TestKeyDomainSeparation(t *testing.T) {
	// The Teams key must not equal a raw PSK-derived key under a different label;
	// commandKey is deterministic for a given PSK, though.
	k1 := commandKey("psk")
	k2 := commandKey("psk")
	if k1 != k2 {
		t.Fatal("commandKey not deterministic")
	}
	if commandKey("psk") == commandKey("other") {
		t.Fatal("distinct PSKs derive the same key")
	}
}
