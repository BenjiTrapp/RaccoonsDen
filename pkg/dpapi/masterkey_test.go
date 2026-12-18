package dpapi

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/pbkdf2"
)

// buildMasterKeyFile assembles a valid DPAPI masterkey file that unlocks to key
// via preKey. hashID/cryptID pick the subsection algorithms. Round-trip KAT: it
// runs the exact inverse of masterkey.go's decrypt path, so a successful Unlock
// proves the parser + unwrap + integrity check are self-consistent.
func buildMasterKeyFile(t *testing.T, guid, sid string, preKey, key []byte, rounds int, hashID, cryptID uint32) []byte {
	t.Helper()
	ha, err := lookupHash(hashID)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := lookupCipher(cryptID)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x11}, 16)
	hmacSalt := bytes.Repeat([]byte{0x22}, 16)
	tag := dpapiHMAC(ha, preKey, hmacSalt, key)

	// Cleartext layout: hmacSalt(16) || tag(digestLen) || pad || key(64),
	// padded to the cipher block size.
	body := append(append([]byte{}, hmacSalt...), tag...)
	gap := (-(len(body) + len(key))) % ca.block
	if gap < 0 {
		gap += ca.block
	}
	body = append(body, make([]byte, gap)...)
	body = append(body, key...)

	// Encrypt with the same PBKDF2-derived key/iv the decrypt path recomputes.
	derived := pbkdf2.Key(preKey, salt, rounds, ca.keyLen+ca.ivLen, ha.new)
	blk, err := ca.newBlock(derived[:ca.keyLen])
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, len(body))
	cipher.NewCBCEncrypter(blk, derived[ca.keyLen:ca.keyLen+ca.ivLen]).CryptBlocks(enc, body)

	// MasterKey subsection: Version(4) Salt(16) Rounds(4) HashAlgo(4) CryptAlgo(4) Enc.
	var sub bytes.Buffer
	binary.Write(&sub, binary.LittleEndian, uint32(2))
	sub.Write(salt)
	binary.Write(&sub, binary.LittleEndian, uint32(rounds))
	binary.Write(&sub, binary.LittleEndian, hashID)
	binary.Write(&sub, binary.LittleEndian, cryptID)
	sub.Write(enc)
	mkRaw := sub.Bytes()

	return assembleMasterKeyFile(guid, mkRaw, nil)
}

// assembleMasterKeyFile wraps subsection bytes in the file header.
func assembleMasterKeyFile(guid string, mkRaw, dkRaw []byte) []byte {
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint32(2)) // Version
	out.Write(make([]byte, 8))                         // unk
	g := utf16le(guid)
	guidField := make([]byte, 72)
	copy(guidField, g)
	out.Write(guidField)
	out.Write(make([]byte, 8))                         // unk2
	binary.Write(&out, binary.LittleEndian, uint32(0)) // Flags
	binary.Write(&out, binary.LittleEndian, uint64(len(mkRaw)))
	binary.Write(&out, binary.LittleEndian, uint64(0)) // BackupKeyLen
	binary.Write(&out, binary.LittleEndian, uint64(0)) // CredHistLen
	binary.Write(&out, binary.LittleEndian, uint64(len(dkRaw)))
	out.Write(mkRaw)
	out.Write(dkRaw)
	return out.Bytes()
}

func TestMasterKeyUnlockWithPassword(t *testing.T) {
	sid := "S-1-5-21-1111111111-2222222222-3333333333-1001"
	guid := "12345678-1234-1234-1234-1234567890ab"
	password := "Sup3rSecret!"
	key := bytes.Repeat([]byte{0xAB}, 64)
	rounds := 8000

	// Local scheme: SHA-1(utf16le(password)) bound to the SID.
	preKey := deriveFromHash(sid, sha1Of(utf16le(password)))
	raw := buildMasterKeyFile(t, guid, sid, preKey, key, rounds, calgSHA512, calgAES256)

	mkf, err := ParseMasterKeyFile(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if mkf.Guid != guid {
		t.Errorf("guid = %q, want %q", mkf.Guid, guid)
	}
	got, err := mkf.UnlockWithPassword(sid, password)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Errorf("recovered key mismatch")
	}

	// Wrong password must fail closed.
	if _, err := ParseMasterKeyFile(raw); err != nil {
		t.Fatal(err)
	}
	mkf2, _ := ParseMasterKeyFile(raw)
	if _, err := mkf2.UnlockWithPassword(sid, "wrong"); err == nil {
		t.Error("expected wrong password to fail")
	}
}

func TestMasterKeyUnlockWithNTHash(t *testing.T) {
	sid := "S-1-5-21-9-9-9-1002"
	guid := "abcdef01-2345-6789-abcd-ef0123456789"
	password := "hunter2hunter2"
	key := bytes.Repeat([]byte{0x5C}, 64)

	ntHash := md4Of(utf16le(password))
	preKey := deriveFromHash(sid, ntHash)
	raw := buildMasterKeyFile(t, guid, sid, preKey, key, 4000, calgSHA512, calgAES256)

	mkf, err := ParseMasterKeyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mkf.UnlockWithNTHash(sid, ntHash)
	if err != nil {
		t.Fatalf("unlock nthash: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Error("nthash-recovered key mismatch")
	}
}

func TestMasterKeyUnlockWithSystemKey(t *testing.T) {
	guid := "0f0f0f0f-0f0f-0f0f-0f0f-0f0f0f0f0f0f"
	sysHalf := bytes.Repeat([]byte{0x77}, 20) // one DPAPI_SYSTEM half
	key := bytes.Repeat([]byte{0x33}, 64)

	// System context: the LSA-secret half is used as the pre-key directly.
	raw := buildMasterKeyFile(t, guid, "", sysHalf, key, 1, calgSHA512, calgAES256)
	mkf, err := ParseMasterKeyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mkf.UnlockWithSystemKey(sysHalf)
	if err != nil {
		t.Fatalf("unlock system: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Error("system-recovered key mismatch")
	}
}

func TestMasterKeyAES128SHA1(t *testing.T) {
	// Exercise the legacy AES-128 / SHA-1 subsection combination.
	sid := "S-1-5-21-1-2-3-1003"
	preKey := deriveFromHash(sid, sha1Of(utf16le("pw")))
	key := bytes.Repeat([]byte{0x01}, 64)
	raw := buildMasterKeyFile(t, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", sid, preKey, key, 100, calgSHA1, calgAES128)
	mkf, err := ParseMasterKeyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := mkf.UnlockWithSHA1(sid, sha1Of(utf16le("pw")))
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Error("aes128/sha1 recovered key mismatch")
	}
}
