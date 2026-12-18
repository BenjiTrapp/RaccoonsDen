package dpapi

// DPAPI masterkey files: parse + offline unlock.
//
// A masterkey file lives at %APPDATA%\Microsoft\Protect\<SID>\<GUID> (user) or
// %WINDIR%\System32\Microsoft\Protect\S-1-5-18\... (machine). It wraps the
// 64-byte "masterkey" that in turn unwraps every DPAPI blob created in that
// context. This file recovers that 64-byte key from operator-supplied secrets:
// the user's password, NT hash, local SHA-1 hash, the DPAPI_SYSTEM LSA secret
// (machine/system context), or the AD domain backup RSA key.

import (
	"encoding/binary"
	"errors"
)

var (
	// ErrMasterKeyLocked is returned when none of the supplied secrets unlock
	// the masterkey (wrong password/hash, or a key material mismatch).
	ErrMasterKeyLocked = errors.New("dpapi: masterkey did not unlock with the supplied secret")
	// ErrNoDomainKey is returned when a domain-backup unlock is attempted on a
	// masterkey file that carries no DomainKey subsection.
	ErrNoDomainKey = errors.New("dpapi: masterkey file has no DomainKey subsection")
)

// MasterKeyFile is a parsed masterkey file. Guid identifies which key it holds;
// blobs reference it by the same GUID. Only the primary MasterKey and (when
// present) DomainKey subsections are parsed — BackupKey/CredHist are located but
// not decoded (honest rest-gap, matching the reference toolkits).
type MasterKeyFile struct {
	Guid    string
	Version uint32
	Flags   uint32

	// MasterKey subsection.
	mkSalt      []byte
	mkRounds    int
	mkHashAlgo  uint32
	mkCryptAlgo uint32
	mkEncrypted []byte

	// DomainKey subsection (optional).
	dkGuid    string
	dkSecret  []byte // RSA-encrypted to the domain backup public key
	hasDomain bool

	// Key holds the recovered 64-byte masterkey after a successful Unlock*.
	Key []byte
}

// ParseMasterKeyFile decodes the on-disk DPAPI_MASTERKEY_FILE structure.
func ParseMasterKeyFile(b []byte) (*MasterKeyFile, error) {
	// Header: Version(4) unk(8) Guid(72 UTF-16LE) unk2(8) PolicyFlags(4)
	//         MasterKeyLen(8) BackupKeyLen(8) CredHistLen(8) DomainKeyLen(8)
	const hdrLen = 4 + 8 + 72 + 8 + 4 + 8*4
	if len(b) < hdrLen {
		return nil, errShort
	}
	m := &MasterKeyFile{}
	m.Version = binary.LittleEndian.Uint32(b[0:4])
	m.Guid = decodeUTF16Z(b[12 : 12+72])
	off := 12 + 72 + 8
	m.Flags = binary.LittleEndian.Uint32(b[off : off+4])
	off += 4
	mkLen := binary.LittleEndian.Uint64(b[off : off+8])
	bkLen := binary.LittleEndian.Uint64(b[off+8 : off+16])
	chLen := binary.LittleEndian.Uint64(b[off+16 : off+24])
	dkLen := binary.LittleEndian.Uint64(b[off+24 : off+32])
	off += 32

	body := b[off:]
	need := mkLen + bkLen + chLen + dkLen
	if uint64(len(body)) < need {
		return nil, errShort
	}
	mkRaw := body[:mkLen]
	body = body[mkLen:]
	body = body[bkLen:] // BackupKey — located, not decoded
	body = body[chLen:] // CredHist — located, not decoded
	dkRaw := body[:dkLen]

	if err := m.parseMasterKeySub(mkRaw); err != nil {
		return nil, err
	}
	if dkLen > 0 {
		if err := m.parseDomainKeySub(dkRaw); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// parseMasterKeySub decodes the MasterKey subsection:
// Version(4) Salt(16) Rounds(4) HashAlgo(4) CryptAlgo(4) EncryptedKey(:).
func (m *MasterKeyFile) parseMasterKeySub(b []byte) error {
	const fixed = 4 + 16 + 4 + 4 + 4
	if len(b) < fixed {
		return errShort
	}
	m.mkSalt = append([]byte(nil), b[4:20]...)
	m.mkRounds = int(binary.LittleEndian.Uint32(b[20:24]))
	m.mkHashAlgo = binary.LittleEndian.Uint32(b[24:28])
	m.mkCryptAlgo = binary.LittleEndian.Uint32(b[28:32])
	m.mkEncrypted = append([]byte(nil), b[32:]...)
	if m.mkRounds <= 0 {
		m.mkRounds = 1
	}
	return nil
}

// parseDomainKeySub decodes the DomainKey subsection:
// Version(4) SecretLen(4) AccessCheckLen(4) GuidMasterKey(16) SecretData(:) AccessCheck(:).
func (m *MasterKeyFile) parseDomainKeySub(b []byte) error {
	const fixed = 4 + 4 + 4 + 16
	if len(b) < fixed {
		return errShort
	}
	secretLen := binary.LittleEndian.Uint32(b[4:8])
	m.dkGuid = decodeGUID(b[12:28])
	if uint64(len(b)) < uint64(fixed)+uint64(secretLen) {
		return errShort
	}
	m.dkSecret = append([]byte(nil), b[28:28+secretLen]...)
	m.hasDomain = true
	return nil
}

// HasDomainKey reports whether a DomainKey subsection is present (an AD
// domain-backup unlock is possible).
func (m *MasterKeyFile) HasDomainKey() bool { return m.hasDomain }

// decryptWith feeds a derived pre-key into the MasterKey subsection unwrap and
// verifies the integrity tag. On success it stores and returns the 64-byte key.
func (m *MasterKeyFile) decryptWith(preKey []byte) ([]byte, error) {
	ha, err := lookupHash(m.mkHashAlgo)
	if err != nil {
		return nil, err
	}
	ca, err := lookupCipher(m.mkCryptAlgo)
	if err != nil {
		return nil, err
	}
	clear, err := dataDecrypt(ca, ha, m.mkEncrypted, preKey, m.mkSalt, m.mkRounds)
	if err != nil {
		return nil, err
	}
	if len(clear) < 16+ha.digestLen || len(clear) < 64 {
		return nil, ErrMasterKeyLocked
	}
	hmacSalt := clear[:16]
	tag := clear[16 : 16+ha.digestLen]
	key := clear[len(clear)-64:]
	if !hmacEqual(dpapiHMAC(ha, preKey, hmacSalt, key), tag) {
		return nil, ErrMasterKeyLocked
	}
	m.Key = append([]byte(nil), key...)
	return m.Key, nil
}

// UnlockWithPassword recovers the masterkey from the account password. It tries
// both the local scheme (SHA-1 of the UTF-16LE password) and the domain scheme
// (NT hash / MD4 of the UTF-16LE password), each bound to the SID.
func (m *MasterKeyFile) UnlockWithPassword(sid, password string) ([]byte, error) {
	for _, pwdHash := range [][]byte{sha1Of(utf16le(password)), md4Of(utf16le(password))} {
		pre := deriveFromHash(sid, pwdHash)
		if key, err := m.decryptWith(pre); err == nil {
			return key, nil
		}
	}
	return nil, ErrMasterKeyLocked
}

// UnlockWithNTHash recovers the masterkey from the account's NT hash (16 bytes),
// bound to the SID — the domain-user path when only the hash is known.
func (m *MasterKeyFile) UnlockWithNTHash(sid string, ntHash []byte) ([]byte, error) {
	return m.decryptWith(deriveFromHash(sid, ntHash))
}

// UnlockWithSHA1 recovers the masterkey from the account's local SHA-1 password
// hash (20 bytes), bound to the SID.
func (m *MasterKeyFile) UnlockWithSHA1(sid string, sha1Hash []byte) ([]byte, error) {
	return m.decryptWith(deriveFromHash(sid, sha1Hash))
}

// UnlockWithSystemKey recovers a machine/system masterkey using one 20-byte half
// of the DPAPI_SYSTEM LSA secret (the machine or user half), which is fed to the
// unwrap directly (no SID binding). The DPAPI_SYSTEM secret is recoverable via
// the LSA-secrets harvest path.
func (m *MasterKeyFile) UnlockWithSystemKey(dpapiSystemHalf []byte) ([]byte, error) {
	return m.decryptWith(dpapiSystemHalf)
}

// deriveFromHash binds a password/NT/SHA-1 hash to the account SID:
// HMAC-SHA1(pwdHash, UTF-16LE(sid + "\0")). This pre-key feeds the MasterKey
// unwrap. (The SID-binding HMAC is always SHA-1 even when the masterkey's own
// PBKDF2/HMAC use SHA-512.)
func deriveFromHash(sid string, pwdHash []byte) []byte {
	return hmacHash(sha1Hasher, pwdHash, utf16le(sid+"\x00"))
}

// hmacEqual is a constant-time-ish compare wrapper (integrity tag check).
func hmacEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
