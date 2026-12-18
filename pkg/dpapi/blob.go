package dpapi

// DPAPI blobs (CryptProtectData output): parse + offline decrypt.
//
// A blob names the masterkey GUID it needs; once that masterkey is unlocked
// (masterkey.go), the 64-byte key derives a per-blob session key that unwraps
// the payload. Implements the Win7+ scheme (SHA-1(masterkey) → HMAC session key
// → CryptDeriveKey → CBC), plus integrity-signature verification.

import (
	"encoding/binary"
	"errors"
)

// ErrBlobSignature is returned when a blob decrypts but its integrity signature
// does not verify against the masterkey (wrong key, wrong entropy, or tamper).
var ErrBlobSignature = errors.New("dpapi: blob signature did not verify")

// Blob is a parsed DPAPI blob.
type Blob struct {
	Version       uint32
	MasterKeyGUID string
	Description   string

	cryptAlgo uint32
	hashAlgo  uint32
	salt      []byte
	hmac2     []byte // HMac2Key field, the signature nonce
	data      []byte
	sign      []byte
	signed    []byte // raw bytes covered by the signature (Version..Data)
}

// ParseBlob decodes the DPAPI_BLOB structure.
func ParseBlob(b []byte) (*Blob, error) {
	r := reader{b: b}
	out := &Blob{}
	var ok bool
	out.Version, ok = r.u32()
	if !ok {
		return nil, errShort
	}
	r.skip(16) // provider GUID
	r.skip(4)  // masterkey version
	mkg, ok := r.bytes(16)
	if !ok {
		return nil, errShort
	}
	out.MasterKeyGUID = decodeGUID(mkg)
	r.skip(4) // flags
	if desc, ok := r.lenPrefixed(); ok {
		out.Description = decodeUTF16Z(desc)
	} else {
		return nil, errShort
	}
	if out.cryptAlgo, ok = r.u32(); !ok {
		return nil, errShort
	}
	r.skip(4) // crypt algo len
	if out.salt, ok = r.lenPrefixed(); !ok {
		return nil, errShort
	}
	if _, ok = r.lenPrefixed(); !ok { // HMacKey (usually empty)
		return nil, errShort
	}
	if out.hashAlgo, ok = r.u32(); !ok {
		return nil, errShort
	}
	r.skip(4) // hash algo len
	if out.hmac2, ok = r.lenPrefixed(); !ok {
		return nil, errShort
	}
	dataStart := r.off
	if out.data, ok = r.lenPrefixed(); !ok {
		return nil, errShort
	}
	// The signature covers everything from Version through the end of Data.
	out.signed = append([]byte(nil), b[:r.off]...)
	_ = dataStart
	if out.sign, ok = r.lenPrefixed(); !ok {
		return nil, errShort
	}
	return out, nil
}

// Decrypt unwraps the blob with an unlocked masterkey (64 bytes). entropy is the
// optional secondary secret passed to CryptProtectData (nil if none). It returns
// the cleartext and verifies the integrity signature.
func (bl *Blob) Decrypt(masterKey, entropy []byte) ([]byte, error) {
	ha, err := lookupHash(bl.hashAlgo)
	if err != nil {
		return nil, err
	}
	ca, err := lookupCipher(bl.cryptAlgo)
	if err != nil {
		return nil, err
	}
	sessionKey := sessionKeyWin7(ha, masterKey, bl.salt, entropy, nil)
	derived := cryptDeriveKey(ha, ca, sessionKey)
	clear, err := cbcDecryptZeroIV(ca, derived, bl.data)
	if err != nil {
		return nil, err
	}
	clear = pkcs7Unpad(clear, ca.block)

	// Verify the integrity signature: HMAC over hmac2 nonce (+entropy) + signed
	// region, keyed by SHA-1(masterkey).
	if len(bl.sign) > 0 {
		computed := sessionKeyWin7(ha, masterKey, bl.hmac2, entropy, bl.signed)
		if !hmacEqual(computed, bl.sign) {
			return clear, ErrBlobSignature
		}
	}
	return clear, nil
}

// sessionKeyWin7 reproduces CryptSessionKeyWin7: key the HMAC (under the blob's
// hash algo) with SHA-1(masterkey) when the masterkey exceeds 20 bytes, then
// absorb the nonce, optional entropy, and optional verification blob.
func sessionKeyWin7(ha hashAlgo, masterKey, nonce, entropy, verifBlob []byte) []byte {
	mk := masterKey
	if len(mk) > 20 {
		mk = sha1Of(mk)
	}
	m := hmacNew(ha, mk)
	m.Write(nonce)
	if len(entropy) > 0 {
		m.Write(entropy)
	}
	if len(verifBlob) > 0 {
		m.Write(verifBlob)
	}
	return m.Sum(nil)
}

// --- tiny sequential reader ---------------------------------------------------

type reader struct {
	b   []byte
	off int
}

func (r *reader) u32() (uint32, bool) {
	if r.off+4 > len(r.b) {
		return 0, false
	}
	v := binary.LittleEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v, true
}

func (r *reader) skip(n int) {
	r.off += n
	if r.off > len(r.b) {
		r.off = len(r.b)
	}
}

func (r *reader) bytes(n int) ([]byte, bool) {
	if n < 0 || r.off+n > len(r.b) {
		return nil, false
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, true
}

// lenPrefixed reads a u32 length followed by that many bytes.
func (r *reader) lenPrefixed() ([]byte, bool) {
	n, ok := r.u32()
	if !ok {
		return nil, false
	}
	return r.bytes(int(n))
}
