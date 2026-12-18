package bloodhound

// ACL → BloodHound edge logic. Port of bofhound's bofhound/ad/adds.py::parse_acl
// (which in turn follows BloodHound.py). Given a parsed SECURITY_DESCRIPTOR and
// the target object's type, it produces the set of inbound ACE edges
// (PrincipalSID + RightName) that BloodHound ingests.
//
// HONESTY: this derives the well-known, high-signal edges (the GUID map below).
// Non-default schema extended-right/property-set GUIDs are NOT resolved to
// specific edges (we ship no schema map) — such object ACEs fall through to the
// generic edges only. DCSync is represented, as in BloodHound, by the
// GetChanges + GetChangesAll pair on the domain (BHCE composes the DCSync edge
// post-ingest); we also emit AllExtendedRights, from which BHCE derives it too.

import "strings"

// Access-mask bits (MS-ADTS 5.1.3.2 / ADS_RIGHTS_ENUM). has(mask,p) requires all
// bits of p to be set, matching BloodHound.py's has_priv.
const (
	rightGenericAll      = 0x000F01FF
	rightGenericWrite    = 0x00020028
	rightGenericRead     = 0x00020094
	rightWriteOwner      = 0x00080000
	rightWriteDACL       = 0x00040000
	rightDSControlAccess = 0x00000100 // extended right (DS_CONTROL_ACCESS)
	rightDSWriteProp     = 0x00000020 // DS_WRITE_PROP
	rightDSSelf          = 0x00000008 // DS_SELF (validated write)
)

func has(mask, priv uint32) bool { return mask&priv == priv }

// ignoreSIDs are trustees BloodHound never emits edges for (Creator Owner,
// Local System, Principal Self).
var ignoreSIDs = map[string]bool{
	"S-1-3-0":  true, // Creator Owner
	"S-1-5-18": true, // Local System
	"S-1-5-10": true, // Principal Self
}

// Well-known object-type GUIDs (lowercased) → the right they grant. Split by the
// mask bit that must accompany them: extended rights (DS_CONTROL_ACCESS),
// property writes (DS_WRITE_PROP) and validated writes (DS_SELF).
var (
	extendedRights = map[string]string{
		"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "GetChanges",
		"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "GetChangesAll",
		"89e95b76-444d-4c62-991a-0facbeda640c": "GetChangesInFilteredSet",
		"00299570-246d-11d0-a768-00aa006e0529": "ForceChangePassword", // User-Force-Change-Password
		"0e10c968-78fb-11d2-90d4-00c04f79dc55": "Enroll",              // Certificate-Enrollment
		"a05b8cc2-17bc-4802-a710-e7c15ab866a2": "Enroll",              // Certificate-AutoEnrollment
	}
	writeProperties = map[string]string{
		"bf9679c0-0de6-11d0-a285-00aa003049e2": "AddMember",                // Member
		"bc0ac240-79a9-11d0-9020-00c04fc2d4cf": "AddMember",                // Membership property set
		"f3a64788-5306-11d1-a9c5-0000f80367c1": "WriteSPN",                 // Service-Principal-Name
		"3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "AddAllowedToAct",          // msDS-AllowedToActOnBehalfOfOtherIdentity
		"5b47d60f-6090-40b2-9f37-2a4de88f3063": "AddKeyCredentialLink",     // msDS-KeyCredentialLink
		"4c164200-20c0-11d0-a768-00aa006e0529": "WriteAccountRestrictions", // User-Account-Restrictions property set
		"f30e3bbe-9ff0-11d1-b603-0000f80367c1": "WriteGPLink",              // GP-Link
		"ea1dddc4-60ff-416e-8cc0-17cee534bce7": "WritePKINameFlag",
		"d15ef7d8-f226-46db-ae79-b34e560bd12c": "WritePKIEnrollmentFlag",
	}
	validatedWrites = map[string]string{
		"bf9679c0-0de6-11d0-a285-00aa003049e2": "AddSelf", // Self-Membership
	}
	// LAPS password attribute GUIDs (property read) → ReadLAPSPassword. These vary
	// by schema (legacy ms-Mcs-AdmPwd vs Windows LAPS); the well-known ones:
	lapsReadGUIDs = map[string]bool{
		"a9b119dc-0f37-4e37-9707-2c1c2e40a1f5": true, // ms-LAPS-Password (common)
	}
)

const allZeroGUID = "00000000-0000-0000-0000-000000000000"

// edgeOut is one inbound ACE edge on a node.
type edgeOut struct {
	PrincipalSID string
	RightName    string
	IsInherited  bool
}

// deriveEdges applies parse_acl to a parsed SD for a node of the given
// targetType ("user","computer","group","domain","gpo","ou","certtemplate",
// "enterpriseca","container"). It returns the inbound edges plus the
// IsACLProtected flag.
func deriveEdges(sd SecurityDescriptor, targetType string) ([]edgeOut, bool) {
	var out []edgeOut
	add := func(sid, right string, inherited bool) {
		if sid == "" || ignoreSIDs[sid] {
			return
		}
		out = append(out, edgeOut{PrincipalSID: sid, RightName: right, IsInherited: inherited})
	}

	// Owner edge (Owns). Owner is not "inherited" in BloodHound's sense.
	if sd.OwnerSID != "" && !ignoreSIDs[sd.OwnerSID] {
		add(sd.OwnerSID, "Owns", false)
	}

	for _, ace := range sd.DACL {
		if ace.isInheritOnly() {
			continue
		}
		if ace.SID == "" || ignoreSIDs[ace.SID] {
			continue
		}
		mask := ace.Mask
		inherited := ace.IsInherited()

		// GENERIC_ALL subsumes everything else on this ACE.
		if has(mask, rightGenericAll) {
			add(ace.SID, "GenericAll", inherited)
			continue
		}

		// Standard rights (independent; a single ACE can grant several).
		if has(mask, rightWriteDACL) {
			add(ace.SID, "WriteDacl", inherited)
		}
		if has(mask, rightWriteOwner) {
			add(ace.SID, "WriteOwner", inherited)
		}
		if has(mask, rightGenericWrite) {
			add(ace.SID, "GenericWrite", inherited)
		}

		objType := ace.ObjectType
		generic := objType == "" || objType == allZeroGUID

		// Extended rights (DS_CONTROL_ACCESS).
		if has(mask, rightDSControlAccess) {
			if generic {
				// All extended rights. For computers, BloodHound excludes the
				// built-in Administrators (S-1-5-32-544) and Domain Admins (RID
				// 512), which legitimately hold this.
				if targetType == "computer" &&
					(strings.HasSuffix(ace.SID, "S-1-5-32-544") || hasRIDSuffix(ace.SID, 512)) {
					// skip
				} else {
					add(ace.SID, "AllExtendedRights", inherited)
				}
			} else if right, ok := extendedRights[objType]; ok {
				add(ace.SID, right, inherited)
			} else if lapsReadGUIDs[objType] {
				add(ace.SID, "ReadLAPSPassword", inherited)
			}
		}

		// Property writes (DS_WRITE_PROP).
		if has(mask, rightDSWriteProp) {
			if generic {
				// Write-all-properties. Emit GenericWrite if not already covered;
				// BHCE derives the object-specific consequences (AddMember on a
				// group, AddKeyCredentialLink/AddAllowedToAct on a computer).
				if !has(mask, rightGenericWrite) {
					add(ace.SID, "GenericWrite", inherited)
				}
			} else if right, ok := writeProperties[objType]; ok {
				add(ace.SID, right, inherited)
			}
		}

		// Validated writes (DS_SELF).
		if has(mask, rightDSSelf) && !generic {
			if right, ok := validatedWrites[objType]; ok {
				add(ace.SID, right, inherited)
			}
		}
	}

	return out, sd.IsACLProtected()
}
