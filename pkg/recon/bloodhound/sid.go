package bloodhound

// Binary objectSid decoding (MS-DTYP 2.4.2.2).
//
// We control the go-ldap collector, so SIDs arrive as raw bytes and are decoded
// to the canonical string form here on the peer; the BloodHound emitter and the
// ACL parser then work with string SIDs throughout (matching how bofhound/
// SharpHound treat them).

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// wellKnownSIDs are the built-in/universal SIDs that BloodHound disambiguates
// per-domain by prefixing the collected domain FQDN (see props.go). The exact
// set is not needed for decoding, only for prefixing; kept here for locality.
//
// A SID is considered "well-known" (domain-prefixed) when it is short — i.e. it
// is NOT a domain-relative SID of the form S-1-5-21-<domain>-<rid>. See
// isDomainSpecificSID.

// decodeSID parses a binary SID into its canonical "S-1-5-21-..." string form.
// Returns "" for input that is too short or malformed rather than erroring, so a
// single bad attribute never aborts a whole collection.
func decodeSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	revision := b[0]
	subCount := int(b[1])
	// Identifier authority is a 6-byte big-endian value.
	var authority uint64
	for i := 0; i < 6; i++ {
		authority = authority<<8 | uint64(b[2+i])
	}
	if len(b) < 8+subCount*4 {
		return ""
	}
	var sb strings.Builder
	if authority >= 1<<32 {
		fmt.Fprintf(&sb, "S-%d-0x%012x", revision, authority)
	} else {
		fmt.Fprintf(&sb, "S-%d-%d", revision, authority)
	}
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(b[8+i*4:])
		fmt.Fprintf(&sb, "-%d", sub)
	}
	return sb.String()
}

// isDomainSpecificSID reports whether sid is a domain-relative principal SID
// (S-1-5-21-<3 subauths>-<rid>), i.e. one that already carries its domain and
// must NOT be domain-prefixed. Everything else (S-1-5-32-544, S-1-1-0, S-1-5-11,
// S-1-5-9, ...) is a well-known SID that BloodHound scopes per-domain.
func isDomainSpecificSID(sid string) bool {
	return strings.HasPrefix(sid, "S-1-5-21-")
}

// domainRIDSuffix returns true when the SID ends in the given decimal RID (used
// for the AllExtendedRights computer exclusion of Domain Admins, RID 512).
func hasRIDSuffix(sid string, rid int) bool {
	return strings.HasSuffix(sid, fmt.Sprintf("-%d", rid))
}
