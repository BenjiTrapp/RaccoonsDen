package bof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// verifierFor returns an OpenSigned verify callback bound to pub, mirroring how
// signing.VerifyRaw is injected on the rascal.
func verifierFor(pub ed25519.PublicKey) func(payload, sig []byte) bool {
	return func(payload, sig []byte) bool { return ed25519.Verify(pub, payload, sig) }
}

func TestSealOpenSigned_RoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	payload := []byte("beacon object file bytes")

	blob, err := SealSigned(payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSigned(blob) {
		t.Fatal("sealed blob should carry the envelope magic")
	}
	if bytes.Equal(blob, payload) {
		t.Fatal("sealed blob should differ from the bare payload")
	}

	got, signed, err := OpenSigned(blob, verifierFor(pub))
	if err != nil {
		t.Fatalf("OpenSigned rejected a valid envelope: %v", err)
	}
	if !signed {
		t.Fatal("OpenSigned should report signed=true for a valid envelope")
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q, want %q", got, payload)
	}
}

func TestOpenSigned_UnsignedPassthrough(t *testing.T) {
	// A bare COFF (no magic) is returned unchanged with signed=false and no
	// error — policy decides whether that is acceptable.
	raw := []byte("MZ...raw coff bytes without an envelope")
	got, signed, err := OpenSigned(raw, func([]byte, []byte) bool { return true })
	if err != nil {
		t.Fatalf("unexpected error for unsigned blob: %v", err)
	}
	if signed {
		t.Fatal("unsigned blob should report signed=false")
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("unsigned blob should be returned unchanged")
	}
}

func TestOpenSigned_TamperedRejected(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob, _ := SealSigned([]byte("original payload"), priv)
	// Flip a payload byte just past the magic.
	blob[len(sigEnvMagic)] ^= 0xff

	if _, _, err := OpenSigned(blob, verifierFor(pub)); err == nil {
		t.Fatal("OpenSigned accepted a tampered envelope")
	}
}

func TestOpenSigned_WrongKeyRejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	blob, _ := SealSigned([]byte("payload"), priv)

	if _, _, err := OpenSigned(blob, verifierFor(otherPub)); err == nil {
		t.Fatal("OpenSigned accepted a signature from the wrong key")
	}
}

func TestOpenSigned_NilVerifierRejects(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob, _ := SealSigned([]byte("payload"), priv)
	if _, _, err := OpenSigned(blob, nil); err == nil {
		t.Fatal("OpenSigned with a nil verifier must reject a signed envelope")
	}
}

func TestOpenSigned_ShortEnvelopeRejected(t *testing.T) {
	// Magic present but body too short to carry a 64-byte signature.
	short := append(append([]byte(nil), sigEnvMagic...), 0x01, 0x02)
	if _, _, err := OpenSigned(short, func([]byte, []byte) bool { return true }); err == nil {
		t.Fatal("OpenSigned accepted an envelope too short for a signature")
	}
}
