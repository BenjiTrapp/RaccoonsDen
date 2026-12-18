package dpapi

// Windows Credential Manager: parse the credential file wrapper and the
// cleartext CREDENTIAL_BLOB that a DPAPI blob decrypts to.
//
// Files live at %APPDATA%\Microsoft\Credentials\<hex> and
// %LOCALAPPDATA%\Microsoft\Credentials\<hex>. Each is a 12-byte wrapper header
// (Version/Size/Unknown) followed by a DPAPI blob sealed to a user masterkey.
// Once ParseBlob+Decrypt yields the cleartext, ParseCredentialBlob decodes the
// CREDENTIAL_BLOB: a fixed header, five length-prefixed UTF-16LE strings
// (Target/Alias/Comment/TargetAlias/Username), then the trailing secret.

import "encoding/binary"

// Credential is a decoded Windows Credential Manager entry.
type Credential struct {
	Type        uint32
	Persist     uint32
	LastWritten uint64 // Windows FILETIME (100ns ticks since 1601)
	Target      string
	Alias       string
	Comment     string
	TargetAlias string
	Username    string
	// Secret is the trailing credential blob (typically a UTF-16LE password,
	// but may be arbitrary bytes for certificate/other credential types).
	Secret []byte
}

// SecretString renders Secret as UTF-16LE text (the common password case).
func (c *Credential) SecretString() string { return decodeUTF16Z(c.Secret) }

// CredentialFileBlob strips the 12-byte credential-file wrapper header and
// returns the inner DPAPI blob bytes, ready for ParseBlob.
// Wrapper: Version(4) Size(4) Unknown(4) then Size bytes of DPAPI blob.
func CredentialFileBlob(b []byte) ([]byte, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	size := binary.LittleEndian.Uint32(b[4:8])
	body := b[12:]
	if size == 0 || uint64(size) > uint64(len(body)) {
		// Tolerate a missing/foreign size field: treat the remainder as the blob.
		return body, nil
	}
	return body[:size], nil
}

// ParseCredentialBlob decodes the cleartext CREDENTIAL_BLOB produced by
// decrypting a credential file's DPAPI blob.
func ParseCredentialBlob(b []byte) (*Credential, error) {
	// Fixed header (48 bytes): Version(4) Size(4) Unknown0(4) Type(4) Flags(4)
	//   LastWritten(8) Unknown1(4) Persist(4) AttributeCount(4) Unknown2(4)
	//   Unknown3(4).
	if len(b) < 48 {
		return nil, errShort
	}
	c := &Credential{}
	c.Type = binary.LittleEndian.Uint32(b[12:16])
	c.LastWritten = binary.LittleEndian.Uint64(b[20:28])
	c.Persist = binary.LittleEndian.Uint32(b[32:36])
	r := reader{b: b, off: 48}
	fields := []*string{&c.Target, &c.Alias, &c.Comment, &c.TargetAlias, &c.Username}
	for _, dst := range fields {
		s, ok := r.wideString()
		if !ok {
			return nil, errShort
		}
		*dst = s
	}
	c.Secret = append([]byte(nil), b[r.off:]...)
	return c, nil
}

// wideString reads a u32 byte-length followed by that many bytes of UTF-16LE.
func (r *reader) wideString() (string, bool) {
	raw, ok := r.lenPrefixed()
	if !ok {
		return "", false
	}
	return decodeUTF16Z(raw), true
}
