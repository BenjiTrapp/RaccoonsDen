package dpapi

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// buildBlob assembles a DPAPI blob that Decrypt should unwrap to plaintext under
// masterKey (round-trip KAT: the exact inverse of blob.go's Decrypt path).
func buildBlob(t *testing.T, masterKey, plaintext, entropy []byte, hashID, cryptID uint32) []byte {
	t.Helper()
	ha, err := lookupHash(hashID)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := lookupCipher(cryptID)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x44}, 32)
	hmac2 := bytes.Repeat([]byte{0x55}, 32)

	// Encrypt: sessionKey → cryptDeriveKey → CBC-zero-IV over PKCS7(plaintext).
	sessionKey := sessionKeyWin7(ha, masterKey, salt, entropy, nil)
	derived := cryptDeriveKey(ha, ca, sessionKey)
	padded := pkcs7Pad(plaintext, ca.block)
	data := cbcEncryptZeroIV(t, ca, derived, padded)

	lp := func(w *bytes.Buffer, b []byte) {
		binary.Write(w, binary.LittleEndian, uint32(len(b)))
		w.Write(b)
	}
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(1)) // Version
	b.Write(make([]byte, 16))                        // provider GUID
	binary.Write(&b, binary.LittleEndian, uint32(1)) // masterkey version
	mkg := make([]byte, 16)
	mkg[0] = 0xDE
	b.Write(mkg)                                     // masterkey GUID
	binary.Write(&b, binary.LittleEndian, uint32(0)) // flags
	lp(&b, utf16le("desc\x00"))                      // description
	binary.Write(&b, binary.LittleEndian, cryptID)
	binary.Write(&b, binary.LittleEndian, uint32(0)) // crypt algo len
	lp(&b, salt)
	lp(&b, nil) // HMacKey (empty)
	binary.Write(&b, binary.LittleEndian, hashID)
	binary.Write(&b, binary.LittleEndian, uint32(0)) // hash algo len
	lp(&b, hmac2)
	lp(&b, data)

	signed := append([]byte(nil), b.Bytes()...)
	sign := sessionKeyWin7(ha, masterKey, hmac2, entropy, signed)
	lp(&b, sign)
	return b.Bytes()
}

func TestBlobDecryptRoundTrip(t *testing.T) {
	mk := bytes.Repeat([]byte{0x9A}, 64)
	pt := []byte("the quick brown fox — DPAPI secret")
	raw := buildBlob(t, mk, pt, nil, calgSHA512, calgAES256)

	bl, err := ParseBlob(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if bl.Description != "desc" {
		t.Errorf("description = %q", bl.Description)
	}
	got, err := bl.Decrypt(mk, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Errorf("plaintext = %q, want %q", got, pt)
	}
}

func TestBlobDecryptWithEntropy(t *testing.T) {
	mk := bytes.Repeat([]byte{0x12}, 64)
	pt := []byte("entropy-bound value")
	entropy := []byte("optional-entropy")
	raw := buildBlob(t, mk, pt, entropy, calgSHA512, calgAES256)

	bl, err := ParseBlob(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Correct entropy decrypts and verifies.
	got, err := bl.Decrypt(mk, entropy)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Error("entropy round-trip mismatch")
	}
	// Wrong entropy must fail the signature check.
	bl2, _ := ParseBlob(raw)
	if _, err := bl2.Decrypt(mk, []byte("nope")); err != ErrBlobSignature {
		t.Errorf("want ErrBlobSignature, got %v", err)
	}
}

func TestBlobDecrypt3DESSHA1(t *testing.T) {
	mk := bytes.Repeat([]byte{0x0C}, 64)
	pt := []byte("legacy 3des+sha1 blob")
	raw := buildBlob(t, mk, pt, nil, calgSHA1, calg3DES)
	bl, err := ParseBlob(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := bl.Decrypt(mk, nil)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Error("3des/sha1 round-trip mismatch")
	}
}
