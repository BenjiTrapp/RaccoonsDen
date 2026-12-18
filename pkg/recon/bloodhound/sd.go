package bloodhound

// Binary SECURITY_DESCRIPTOR / ACL / ACE parser (MS-DTYP 2.4).
//
// This is the Go port of the struct-parsing half of BloodHound.py's
// bloodhound/enumeration/acls.py. It decodes only what the edge logic (acl.go)
// consumes: the owner SID, the SE_DACL_PROTECTED control bit, and the DACL's
// ACCESS_ALLOWED (0x00) / ACCESS_ALLOWED_OBJECT (0x05) ACEs. Deny ACEs, audit
// (SACL) ACEs and callback/other ACE types are intentionally ignored — matching
// bofhound, and honest about it: only *allow* attack-path edges are derived.

import "encoding/binary"

// SECURITY_DESCRIPTOR control flags (only the ones we use).
const (
	seDACLPresent   = 0x0004
	seDACLProtected = 0x1000 // SE_DACL_PROTECTED (PD) -> BloodHound IsACLProtected
)

// ACE types we process (MS-DTYP 2.4.4). All others are skipped.
const (
	aceAccessAllowed       = 0x00 // ACCESS_ALLOWED_ACE
	aceAccessAllowedObject = 0x05 // ACCESS_ALLOWED_OBJECT_ACE
)

// ACE header flags.
const (
	aceInheritOnly = 0x08 // INHERIT_ONLY_ACE
	aceInherited   = 0x10 // INHERITED_ACE
)

// ACCESS_ALLOWED_OBJECT_ACE object-flags.
const (
	aceObjectTypePresent          = 0x01
	aceInheritedObjectTypePresent = 0x02
)

// ACE is one parsed access-allowed entry.
type ACE struct {
	Type          byte
	Flags         byte
	Mask          uint32
	SID           string // trustee (string form)
	ObjectType    string // lowercased GUID, "" if absent
	InheritedType string // lowercased GUID, "" if absent
}

// isInheritOnly reports an ACE that only applies to child objects and is not
// itself inherited — BloodHound skips these.
func (a ACE) isInheritOnly() bool {
	return a.Flags&aceInheritOnly != 0 && a.Flags&aceInherited == 0
}

// IsInherited reports whether this ACE was inherited (surfaced in the CE output).
func (a ACE) IsInherited() bool { return a.Flags&aceInherited != 0 }

// SecurityDescriptor is the subset of a parsed SD the edge logic needs.
type SecurityDescriptor struct {
	Control  uint16
	OwnerSID string
	DACL     []ACE
	HasDACL  bool
}

// IsACLProtected reports the SE_DACL_PROTECTED (blocks-inheritance) bit.
func (sd SecurityDescriptor) IsACLProtected() bool { return sd.Control&seDACLProtected != 0 }

// parseSecurityDescriptor parses a self-relative SECURITY_DESCRIPTOR. It is
// defensive: any short/inconsistent offset yields a partial result rather than
// an error, so one malformed object never aborts a collection.
func parseSecurityDescriptor(b []byte) SecurityDescriptor {
	var sd SecurityDescriptor
	if len(b) < 20 {
		return sd
	}
	sd.Control = binary.LittleEndian.Uint16(b[2:4])
	ownerOff := binary.LittleEndian.Uint32(b[4:8])
	daclOff := binary.LittleEndian.Uint32(b[16:20])

	if ownerOff != 0 && int(ownerOff) < len(b) {
		sd.OwnerSID = decodeSID(b[ownerOff:])
	}
	if sd.Control&seDACLPresent != 0 && daclOff != 0 && int(daclOff)+8 <= len(b) {
		sd.HasDACL = true
		sd.DACL = parseACL(b[daclOff:])
	}
	return sd
}

// parseACL parses an ACL structure (header + ACEs) starting at buf[0].
func parseACL(buf []byte) []ACE {
	if len(buf) < 8 {
		return nil
	}
	aceCount := int(binary.LittleEndian.Uint16(buf[4:6]))
	out := make([]ACE, 0, aceCount)
	off := 8 // sizeof(ACL header)
	for i := 0; i < aceCount; i++ {
		if off+4 > len(buf) {
			break
		}
		aceType := buf[off]
		aceFlags := buf[off+1]
		aceSize := int(binary.LittleEndian.Uint16(buf[off+2 : off+4]))
		if aceSize < 4 || off+aceSize > len(buf) {
			break
		}
		body := buf[off+4 : off+aceSize]
		if ace, ok := parseACE(aceType, aceFlags, body); ok {
			out = append(out, ace)
		}
		off += aceSize
	}
	return out
}

// parseACE parses a single ACE body (the bytes after the 4-byte ACE header) for
// the two access-allowed types we care about. ok=false for skipped types.
func parseACE(aceType, aceFlags byte, body []byte) (ACE, bool) {
	switch aceType {
	case aceAccessAllowed:
		if len(body) < 4 {
			return ACE{}, false
		}
		return ACE{
			Type:  aceType,
			Flags: aceFlags,
			Mask:  binary.LittleEndian.Uint32(body[0:4]),
			SID:   decodeSID(body[4:]),
		}, true
	case aceAccessAllowedObject:
		if len(body) < 8 {
			return ACE{}, false
		}
		mask := binary.LittleEndian.Uint32(body[0:4])
		objFlags := binary.LittleEndian.Uint32(body[4:8])
		pos := 8
		var objType, inhType string
		if objFlags&aceObjectTypePresent != 0 {
			if pos+16 > len(body) {
				return ACE{}, false
			}
			objType = normalizeGUID(decodeGUID(body[pos : pos+16]))
			pos += 16
		}
		if objFlags&aceInheritedObjectTypePresent != 0 {
			if pos+16 > len(body) {
				return ACE{}, false
			}
			inhType = normalizeGUID(decodeGUID(body[pos : pos+16]))
			pos += 16
		}
		return ACE{
			Type:          aceType,
			Flags:         aceFlags,
			Mask:          mask,
			ObjectType:    objType,
			InheritedType: inhType,
			SID:           decodeSID(body[pos:]),
		}, true
	default:
		return ACE{}, false
	}
}
