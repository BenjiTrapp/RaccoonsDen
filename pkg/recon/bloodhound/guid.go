package bloodhound

// Binary objectGUID decoding (MS-DTYP 2.3.4.2 GUID wire format: first three
// fields little-endian, last two big-endian).

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// decodeGUID parses a 16-byte binary GUID into the canonical
// "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" string. BloodHound uppercases GUIDs
// used as ObjectIdentifiers; callers uppercase where required. Returns "" on a
// short/invalid buffer.
func decodeGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// normalizeGUID lowercases a GUID string for map lookups (the extended-right /
// property-set tables are keyed lowercase).
func normalizeGUID(g string) string { return strings.ToLower(strings.TrimSpace(g)) }
