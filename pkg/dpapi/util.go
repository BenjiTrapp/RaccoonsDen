package dpapi

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash"
	"unicode/utf16"
)

// sha1Hasher is the SHA-1 constructor used for the SID-binding HMAC.
var sha1Hasher = func() hash.Hash { return sha1.New() }

// decodeUTF16Z decodes a UTF-16LE string that may be NUL-terminated (used for
// the GUID text field in the masterkey header).
func decodeUTF16Z(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// decodeGUID renders a 16-byte little-endian-mixed Windows GUID as the standard
// 8-4-4-4-12 hex string (Data1/2/3 little-endian, Data4 big-endian).
func decodeGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
