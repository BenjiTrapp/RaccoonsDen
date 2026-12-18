package morph

import (
	"errors"
	"testing"
)

func TestLooksExecutable(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		want bool
	}{
		{"elf", []byte{0x7f, 'E', 'L', 'F', 0, 0}, true},
		{"pe", []byte{'M', 'Z', 0x90, 0x00}, true},
		{"macho-be-ce", []byte{0xFE, 0xED, 0xFA, 0xCE}, true},
		{"macho-le", []byte{0xCF, 0xFA, 0xED, 0xFE}, true},
		{"macho-fat", []byte{0xCA, 0xFE, 0xBA, 0xBE}, true},
		{"script", []byte("#!/bin/sh\n"), false},
		{"tiny", []byte{0x7f}, false},
		{"empty", nil, false},
		{"garbage", []byte{0x00, 0x01, 0x02, 0x03}, false},
	}
	for _, c := range cases {
		if got := looksExecutable(c.b); got != c.want {
			t.Errorf("%s: looksExecutable = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDigest_Deterministic(t *testing.T) {
	a := Digest([]byte("hello"))
	b := Digest([]byte("hello"))
	if a != b {
		t.Fatalf("digest not deterministic: %s != %s", a, b)
	}
	if len(a) != 64 {
		t.Fatalf("sha256 hex should be 64 chars, got %d", len(a))
	}
	if a == Digest([]byte("world")) {
		t.Fatalf("distinct inputs collided")
	}
}

func TestVerify_Empty(t *testing.T) {
	if err := Verify(nil, "irrelevant"); !errors.Is(err, ErrEmpty) {
		t.Fatalf("want ErrEmpty, got %v", err)
	}
}

func TestVerify_BadSignature(t *testing.T) {
	// A well-formed base64 signature that is not a valid operator signature.
	elf := []byte{0x7f, 'E', 'L', 'F', 0, 0, 0, 0}
	err := Verify(elf, "AAAA")
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestPrepare_RejectsUnsignedBeforeMagic(t *testing.T) {
	// Signature is checked first: even a valid ELF must fail on a bogus sig.
	elf := []byte{0x7f, 'E', 'L', 'F', 0, 0, 0, 0}
	if err := Prepare(elf, "not-a-real-sig"); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}
