package harvest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// --- NT hash: absolute known-answer vectors ----------------------------------

func TestNTHash_KnownVectors(t *testing.T) {
	cases := map[string]string{
		"":         "31d6cfe0d16ae931b73c59d7e0c089c0",
		"password": "8846f7eaee8fb117ad06bdd830b7586c",
	}
	for pw, want := range cases {
		got := hex.EncodeToString(NTHash(pw))
		if got != want {
			t.Errorf("NTHash(%q) = %s, want %s", pw, got, want)
		}
	}
}

// --- bootkey descramble -------------------------------------------------------

func TestDeriveBootKey(t *testing.T) {
	// Four 4-byte class names → a 16-byte permuted key. Verify the permutation
	// against a hand-computed expectation for distinct, identifiable bytes.
	jd := "00010203"
	skew1 := "04050607"
	gbg := "08090a0b"
	data := "0c0d0e0f"
	// scrambled = 00..0f (byte i has value i); boot[i] = scrambled[perm[i]] = perm[i].
	boot, err := DeriveBootKey(jd, skew1, gbg, data)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x8, 0x5, 0x4, 0x2, 0xb, 0x9, 0xd, 0x3, 0x0, 0x6, 0x1, 0xc, 0xe, 0xa, 0xf, 0x7}
	if !bytes.Equal(boot, want) {
		t.Errorf("DeriveBootKey = %x, want %x", boot, want)
	}

	if _, err := DeriveBootKey("short", skew1, gbg, data); err == nil {
		t.Error("expected error for non-8-char class name")
	}
}

// --- DES sid-to-key: invertibility -------------------------------------------

func TestSidToKey_DESRoundTrip(t *testing.T) {
	rid := uint32(1001)
	des1, des2, err := sidToKey(rid)
	if err != nil {
		t.Fatal(err)
	}
	hash := mustHex(t, "8846f7eaee8fb117ad06bdd830b7586c")
	// Encrypt the two halves, then decrypt — must recover the original.
	e1, _ := desEncryptECB(des1, hash[:8])
	e2, _ := desEncryptECB(des2, hash[8:16])
	d1, _ := desDecryptECB(des1, e1)
	d2, _ := desDecryptECB(des2, e2)
	if !bytes.Equal(append(d1, d2...), hash) {
		t.Error("DES sid-to-key round-trip did not recover the hash")
	}
}

// --- SAM: hashed-bootkey + per-user hash, both schemes -----------------------

func TestSAMHashedBootKey_RC4RoundTrip(t *testing.T) {
	bootKey := bytesSeq(0x10, 16)
	salt := bytesSeq(0x20, 16)
	plainHBK := bytesSeq(0x30, 16) // the "Key" field
	checksum := bytesSeq(0x40, 16)

	sum := md5.Sum(concat(salt, samQWERTY, bootKey, samDIGITS))
	c, _ := rc4.NewCipher(sum[:])
	encKeyCheck := make([]byte, 32)
	c.XORKeyStream(encKeyCheck, append(append([]byte{}, plainHBK...), checksum...))

	f := buildSAMF_RC4(salt, encKeyCheck)
	got, err := SAMHashedBootKey(bootKey, f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plainHBK) {
		t.Errorf("RC4 hashed bootkey = %x, want %x", got, plainHBK)
	}
}

func TestSAMHashedBootKey_AESRoundTrip(t *testing.T) {
	bootKey := bytesSeq(0x10, 16)
	salt := bytesSeq(0x20, 16)
	plainHBK := bytesSeq(0x30, 16)

	enc := aesCBCEncrypt(t, bootKey, salt, plainHBK)
	f := buildSAMF_AES(salt, enc)
	got, err := SAMHashedBootKey(bootKey, f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plainHBK) {
		t.Errorf("AES hashed bootkey = %x, want %x", got, plainHBK)
	}
}

func TestDecryptUserHash_RC4RoundTrip(t *testing.T) {
	hbk := bytesSeq(0x30, 16)
	rid := uint32(500)
	plainHash := mustHex(t, "8846f7eaee8fb117ad06bdd830b7586c")

	des1, des2, _ := sidToKey(rid)
	k1, _ := desEncryptECB(des1, plainHash[:8])
	k2, _ := desEncryptECB(des2, plainHash[8:16])
	key := append(k1, k2...)

	rc4Key := md5.Sum(concat(hbk, leU32(rid), ntPassword))
	c, _ := rc4.NewCipher(rc4Key[:])
	enc := make([]byte, 16)
	c.XORKeyStream(enc, key)

	hs := make([]byte, 0, 20)
	hs = append(hs, 0, 0)   // PekID
	hs = append(hs, 1, 0)   // Revision = 1 (RC4)
	hs = append(hs, enc...) // Hash(16)

	got, err := DecryptUserHash(hbk, rid, hs, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plainHash) {
		t.Errorf("RC4 user hash = %x, want %x", got, plainHash)
	}
}

func TestDecryptUserHash_AESRoundTrip(t *testing.T) {
	hbk := bytesSeq(0x30, 16)
	rid := uint32(1103)
	plainHash := mustHex(t, "31d6cfe0d16ae931b73c59d7e0c089c0")
	salt := bytesSeq(0x50, 16)

	des1, des2, _ := sidToKey(rid)
	k1, _ := desEncryptECB(des1, plainHash[:8])
	k2, _ := desEncryptECB(des2, plainHash[8:16])
	key := append(k1, k2...)
	enc := aesCBCEncrypt(t, hbk, salt, key)

	hs := make([]byte, 0, 40)
	hs = append(hs, 0, 0)       // PekID
	hs = append(hs, 2, 0)       // Revision = 2 (AES)
	hs = append(hs, 0, 0, 0, 0) // DataOffset
	hs = append(hs, salt...)
	hs = append(hs, enc[:16]...)

	got, err := DecryptUserHash(hbk, rid, hs, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plainHash) {
		t.Errorf("AES user hash = %x, want %x", got, plainHash)
	}
}

func TestDecryptUserHash_NoHash(t *testing.T) {
	hbk := bytesSeq(0x30, 16)
	hs := []byte{0, 0, 1, 0} // revision 1, no Hash bytes
	if _, err := DecryptUserHash(hbk, 500, hs, true); err != errNoHash {
		t.Errorf("expected errNoHash, got %v", err)
	}
}

// --- LSA secrets (modern) -----------------------------------------------------

func TestLSA_ModernRoundTrip(t *testing.T) {
	key := bytesSeq(0x70, 32)
	secret := bytesSeq(0xA0, 40) // arbitrary recovered secret
	value := buildLSAValue(t, key, secret)

	got, err := DecryptLSASecretModern(key, value)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("LSA secret = %x, want %x", got, secret)
	}
}

func TestLSAKeyFromPolEKList(t *testing.T) {
	bootKey := bytesSeq(0x10, 32)
	lsaKey := bytesSeq(0x55, 32)
	// The LSA key lives at Secret[52:84]; build a >=84-byte secret carrying it.
	secret := make([]byte, 84)
	copy(secret[52:84], lsaKey)
	value := buildLSAValue(t, bootKey, secret)

	got, err := LSAKeyFromPolEKList(bootKey, value)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, lsaKey) {
		t.Errorf("LSA key = %x, want %x", got, lsaKey)
	}
}

// --- DCC2 ---------------------------------------------------------------------

func TestDCC2_RoundTrip(t *testing.T) {
	nlkm := bytesSeq(0x11, 16)
	iv := bytesSeq(0x22, 16)
	mscache := mustHex(t, "0102030405060708090a0b0c0d0e0f10")
	user := "jdoe"
	dom := "CORP"

	userBytes := utf16le(user)
	domBytes := utf16le(dom)

	// Decrypted record: hash(16) | filler to 72 | user(utf16) | align | domain.
	plain := make([]byte, 72)
	copy(plain[:16], mscache)
	plain = append(plain, userBytes...)
	for len(plain)%4 != 0 {
		plain = append(plain, 0)
	}
	plain = append(plain, domBytes...)

	enc := aesCBCEncrypt(t, nlkm, iv, pad16(plain))

	record := make([]byte, 96)
	binary.LittleEndian.PutUint16(record[0:2], uint16(len(userBytes)))
	binary.LittleEndian.PutUint16(record[2:4], uint16(len(domBytes)))
	copy(record[64:80], iv)
	record = append(record, enc...)

	d, err := DecryptDCC2(nlkm, record, 10240)
	if err != nil {
		t.Fatal(err)
	}
	if d.HashHex != hex.EncodeToString(mscache) {
		t.Errorf("DCC2 hash = %s, want %s", d.HashHex, hex.EncodeToString(mscache))
	}
	if d.Username != user {
		t.Errorf("DCC2 user = %q, want %q", d.Username, user)
	}
	line := FormatDCC2(d)
	if !strings.HasPrefix(line, "$DCC2$10240#"+user+"#") {
		t.Errorf("DCC2 format = %q", line)
	}
}

func TestDCC2_DefaultIterations(t *testing.T) {
	nlkm := bytesSeq(0x11, 16)
	iv := bytesSeq(0x22, 16)
	plain := make([]byte, 96)
	enc := aesCBCEncrypt(t, nlkm, iv, pad16(plain))
	record := make([]byte, 96)
	copy(record[64:80], iv)
	record = append(record, enc...)
	d, err := DecryptDCC2(nlkm, record, 0) // 0 → default
	if err != nil {
		t.Fatal(err)
	}
	if d.Iterations != 10240 {
		t.Errorf("default iterations = %d, want 10240", d.Iterations)
	}
}

// --- test helpers -------------------------------------------------------------

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func bytesSeq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		var buf [2]byte
		binary.LittleEndian.PutUint16(buf[:], uint16(r))
		out = append(out, buf[:]...)
	}
	return out
}

func aesCBCEncrypt(t *testing.T, key, iv, data []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv[:aes.BlockSize]).CryptBlocks(out, data)
	return out
}

// aesEncryptChunks is the inverse of aesDecryptChunks (per-block CBC, zero IV).
func aesEncryptChunks(t *testing.T, key, data []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var zeroIV [aes.BlockSize]byte
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		var chunk [aes.BlockSize]byte
		copy(chunk[:], data[i:])
		dst := make([]byte, aes.BlockSize)
		cipher.NewCBCEncrypter(block, zeroIV[:]).CryptBlocks(dst, chunk[:])
		out = append(out, dst...)
	}
	return out
}

// buildLSAValue wraps a recovered secret into the on-disk LSA_SECRET envelope so
// DecryptLSASecretModern/decryptLSARecord can be exercised end to end.
func buildLSAValue(t *testing.T, key, secret []byte) []byte {
	t.Helper()
	// LSA_SECRET_BLOB: Length(4) Unknown(12) Secret(Length) → zero-pad to 16.
	blob := make([]byte, 16)
	binary.LittleEndian.PutUint32(blob[0:4], uint32(len(secret)))
	blob = append(blob, secret...)
	for len(blob)%aes.BlockSize != 0 {
		blob = append(blob, 0)
	}
	salt32 := bytesSeq(0x01, 32)
	tmpKey := sha256Loop(key, salt32, 1000)
	ct := aesEncryptChunks(t, tmpKey, blob)
	encData := append(append([]byte{}, salt32...), ct...)
	// LSA_SECRET header: Version(4) EncKeyID(16) EncAlgorithm(4) Flags(4) = 28.
	return append(make([]byte, 28), encData...)
}

func buildSAMF_RC4(salt, encKeyCheck []byte) []byte {
	f := make([]byte, 0x68)
	key0 := make([]byte, 0, 56)
	key0 = append(key0, 1, 0, 0, 0)     // Revision = 1
	key0 = append(key0, 0, 0, 0, 0)     // Length
	key0 = append(key0, salt...)        // Salt(16)
	key0 = append(key0, encKeyCheck...) // Key(16)+CheckSum(16)
	return append(f, key0...)
}

func buildSAMF_AES(salt, data []byte) []byte {
	f := make([]byte, 0x68)
	key0 := make([]byte, 0, 32+len(data))
	key0 = append(key0, 2, 0, 0, 0) // Revision = 2
	key0 = append(key0, 0, 0, 0, 0) // Length
	key0 = append(key0, 0, 0, 0, 0) // CheckLen
	dl := make([]byte, 4)
	binary.LittleEndian.PutUint32(dl, uint32(len(data)))
	key0 = append(key0, dl...) // DataLen
	key0 = append(key0, salt...)
	key0 = append(key0, data...)
	return append(f, key0...)
}
