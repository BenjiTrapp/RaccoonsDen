package adgraph

// ACL ANALYSIS — who may do what to a directory object.
//
// This is the capability ADeleg (and its wrapper ADeleginator) exists for, and
// it is the half of Active Directory that a filter-and-attribute browser cannot
// see at all: the interesting rights are not attributes, they are ACEs inside
// the nTSecurityDescriptor, a binary blob.
//
// WHY A PARSER AND NOT A WRAPPER. ADeleg is a Windows binary that binds to the
// directory itself; the vantage point here is an implant that already holds an
// LDAP connection, and the descriptor is just another attribute it can read.
// Parsing it in Go means no second credential, no second connection, no .exe on
// disk — and the analysis becomes a pure function over bytes, which is the only
// form in which "this trustee can take over this object" can be tested instead
// of demonstrated.
//
// EVERY OFFSET IN HERE IS ATTACKER-CONTROLLED in the sense that matters: the
// bytes come from a remote server over a network. A parser that trusts a length
// field panics, and a panic in the controller takes the console down. So every
// read is bounds-checked and a malformed descriptor returns an error — never a
// partial answer that looks complete.

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- access mask

// Active Directory access rights. These are the ADS_RIGHT_* values; the ones
// without a name here are deliberately absent because they are not what an
// operator is hunting.
const (
	rightCreateChild   = 0x00000001
	rightDeleteChild   = 0x00000002
	rightSelf          = 0x00000008
	rightReadProp      = 0x00000010
	rightWriteProp     = 0x00000020
	rightDeleteTree    = 0x00000040
	rightControlAccess = 0x00000100 // an EXTENDED right; which one is the object GUID
	rightDelete        = 0x00010000
	rightWriteDACL     = 0x00040000
	rightWriteOwner    = 0x00080000
	rightGenericAll    = 0x10000000
	rightGenericWrite  = 0x40000000
)

// ACE types. Only four of the many matter here: allow/deny, with and without
// an object GUID.
const (
	aceAccessAllowed       = 0x00
	aceAccessDenied        = 0x01
	aceAccessAllowedObject = 0x05
	aceAccessDeniedObject  = 0x06
)

const (
	aceObjectTypePresent          = 0x01
	aceInheritedObjectTypePresent = 0x02
)

// Extended rights and property-set GUIDs worth naming. An unnamed GUID is
// still reported — as its GUID — because "an extended right I do not have a
// name for" is information and hiding it would be a lie of omission.
var guidNames = map[string]string{
	"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes (DCSync)",
	"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All (DCSync)",
	"89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
	"1131f6ab-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Synchronize",
	"9923a32a-3607-11d2-b9be-0000f87a36b2": "DS-Install-Replica",
	"00299570-246d-11d0-a768-00aa006e0529": "User-Force-Change-Password",
	"ab721a53-1e2f-11d0-9819-00aa0040529b": "User-Change-Password",
	"bf9679c0-0de6-11d0-a285-00aa003049e2": "member",
	"f3a64788-5306-11d1-a9c5-0000f80367c1": "servicePrincipalName",
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "msDS-KeyCredentialLink",
	"3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "msDS-AllowedToActOnBehalfOfOtherIdentity",
	"72e39547-7b18-11d1-adef-00c04fd8d5cd": "Validated-DNS-Host-Name",
	"e2a36dc9-ae17-47c3-b58b-be34c55ba633": "Create-Inbound-Forest-Trust",
	"0e10c968-78fb-11d2-90d4-00c04f79dc55": "Certificate-Enrollment",
	"a05b8cc2-17bc-4802-a710-e7c15ab866a2": "Certificate-AutoEnrollment",
	"4c164200-20c0-11d0-a768-00aa006e0529": "User-Account-Restrictions (property set)",
	"bf9679c0-0de6-11d0-a285-00aa003049e3": "Membership (property set)",
	"ffa6f046-ca4b-4feb-b40d-04dfee722543": "msDS-GroupMSAMembership",
	// Named after reading a real domain object's DACL, where they turned up as
	// bare GUIDs. An unnamed right is still shown — but a named one can be
	// classified, and these five are part of every domain's DEFAULT DACL.
	"05c74c5e-4deb-43b4-bd9f-86664c2a7fd5": "Enable-Per-User-Reversibly-Encrypted-Password",
	"ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501": "Unexpire-Password",
	"280f369c-67c7-438e-ae98-1d46f3c6f541": "Allowed-To-Authenticate",
	"3e0f7e18-2c7a-4c10-ba82-4d926db99a3e": "DS-Clone-Domain-Controller",
	"91d67418-0135-4acc-8d79-c08e857cfbec": "SAM-Enumerate-Entire-Domain",
	"b7b1b3dd-ab09-4242-9e30-9980e5d322f7": "Generate-RSoP-Planning",
	"b7b1b3de-ab09-4242-9e30-9980e5d322f7": "Generate-RSoP-Logging",
	"9b026da6-0d3c-465c-8bee-5199d7165cba": "DS-Validated-Write-Computer",
}

// benignDefaultRights are extended rights that every domain grants, to broad
// groups, out of the box — and that are not an attack on their own.
//
// WHY THIS LIST HAD TO EXIST. Read against a live domain controller, the domain
// object's own DACL produced three CRITICAL findings against Authenticated
// Users: Enable-Per-User-Reversibly-Encrypted-Password, Unexpire-Password and
// Allowed-To-Authenticate. All three are Microsoft's defaults. A tool that
// opens with three criticals that are present in every Active Directory ever
// installed has taught the operator to ignore its criticals, and the one that
// matters is three rows further down.
//
// They are still SHOWN, as notes, with the fact that they are defaults stated —
// because a right that is normally a default can also have been granted
// somewhere it is not, and hiding it entirely would make that invisible.
var benignDefaultRights = map[string]bool{
	"05c74c5e-4deb-43b4-bd9f-86664c2a7fd5": true, // Enable-Per-User-Reversibly-Encrypted-Password
	"ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501": true, // Unexpire-Password
	"280f369c-67c7-438e-ae98-1d46f3c6f541": true, // Allowed-To-Authenticate
	"3e0f7e18-2c7a-4c10-ba82-4d926db99a3e": true, // DS-Clone-Domain-Controller
	"ab721a53-1e2f-11d0-9819-00aa0040529b": true, // User-Change-Password
	"b7b1b3dd-ab09-4242-9e30-9980e5d322f7": true, // Generate-RSoP-Planning
	"b7b1b3de-ab09-4242-9e30-9980e5d322f7": true, // Generate-RSoP-Logging
	"e2a36dc9-ae17-47c3-b58b-be34c55ba633": true, // Create-Inbound-Forest-Trust
	"9b026da6-0d3c-465c-8bee-5199d7165cba": true, // DS-Validated-Write-Computer
}

// ---------------------------------------------------------------- SID

// wellKnownSIDs are the complete SIDs whose meaning does not depend on a
// domain.
var wellKnownSIDs = map[string]string{
	"S-1-0-0":            "NULL",
	"S-1-1-0":            "Everyone",
	"S-1-3-0":            "CREATOR OWNER",
	"S-1-5-7":            "ANONYMOUS LOGON",
	"S-1-5-9":            "ENTERPRISE DOMAIN CONTROLLERS",
	"S-1-5-10":           "SELF",
	"S-1-5-11":           "Authenticated Users",
	"S-1-5-18":           "SYSTEM",
	"S-1-5-19":           "LOCAL SERVICE",
	"S-1-5-20":           "NETWORK SERVICE",
	"S-1-5-32-544":       "BUILTIN\\Administrators",
	"S-1-5-32-545":       "BUILTIN\\Users",
	"S-1-5-32-546":       "BUILTIN\\Guests",
	"S-1-5-32-548":       "BUILTIN\\Account Operators",
	"S-1-5-32-549":       "BUILTIN\\Server Operators",
	"S-1-5-32-550":       "BUILTIN\\Print Operators",
	"S-1-5-32-551":       "BUILTIN\\Backup Operators",
	"S-1-5-32-554":       "BUILTIN\\Pre-Windows 2000 Compatible Access",
	"S-1-5-32-560":       "BUILTIN\\Windows Authorization Access Group",
	"S-1-5-32-562":       "BUILTIN\\Distributed COM Users",
	"S-1-5-32-580":       "BUILTIN\\Remote Management Users",
	"S-1-18-1":           "Authentication authority asserted identity",
	"S-1-5-64-10":        "NTLM Authentication",
	"S-1-5-1000-0":       "Other Organization",
	"S-1-5-21-0-0-0-496": "Compounded Authentication",
}

// domainRIDs name the SIDs that are "S-1-5-21-<domain>-<rid>". The domain part
// differs per environment, so only the trailing RID can be recognised.
var domainRIDs = map[uint32]string{
	498: "Enterprise Read-only Domain Controllers",
	500: "Administrator",
	501: "Guest",
	512: "Domain Admins",
	513: "Domain Users",
	514: "Domain Guests",
	515: "Domain Computers",
	516: "Domain Controllers",
	517: "Cert Publishers",
	518: "Schema Admins",
	519: "Enterprise Admins",
	520: "Group Policy Creator Owners",
	521: "Read-only Domain Controllers",
	522: "Cloneable Domain Controllers",
	525: "Protected Users",
	526: "Key Admins",
	527: "Enterprise Key Admins",
	553: "RAS and IAS Servers",
	571: "Allowed RODC Password Replication Group",
	572: "Denied RODC Password Replication Group",
}

// expectedPrivileged are the trustees whose wide rights over directory objects
// are the DESIGN of Active Directory, not a finding. Reporting them would bury
// the real ones: every object in a domain grants SYSTEM and Domain Admins full
// control, and a tool that calls that a vulnerability is noise.
//
// Account Operators, Backup Operators and Pre-Windows 2000 Compatible Access
// are deliberately NOT in here. They are built in, they are frequently
// populated by accident, and they are a real path — "built in" is not the same
// as "intended".
var expectedPrivileged = map[string]bool{
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-10":     true, // SELF — an object over itself
	"S-1-5-32-544": true, // BUILTIN\Administrators
	"S-1-5-9":      true, // ENTERPRISE DOMAIN CONTROLLERS
	// CREATOR OWNER appears on essentially every object in a directory, by
	// design: "whoever made this may manage it". Added after it turned up as
	// noise on a real domain object.
	"S-1-3-0": true,
}

var expectedPrivilegedRIDs = map[uint32]bool{
	512: true, // Domain Admins
	516: true, // Domain Controllers
	518: true, // Schema Admins
	519: true, // Enterprise Admins
	521: true, // Read-only Domain Controllers
	498: true, // Enterprise Read-only Domain Controllers
	// Key Admins and Enterprise Key Admins are protected by AdminSDHolder,
	// exactly like Domain Admins: membership in them IS privilege, so their
	// rights over key credentials are the design rather than a finding. Both
	// showed up against a real domain holding WriteProperty on
	// msDS-KeyCredentialLink — which is precisely what they exist for.
	526: true, // Key Admins
	527: true, // Enterprise Key Admins
}

// broadTrusteeRIDs are groups that effectively mean "anyone who is joined or
// logged in". A dangerous right held by one of these is the highest-severity
// finding an ACL can carry.
var broadTrusteeRIDs = map[uint32]bool{
	513: true, // Domain Users
	514: true, // Domain Guests
	515: true, // Domain Computers
}

var broadTrusteeSIDs = map[string]bool{
	"S-1-1-0":      true, // Everyone
	"S-1-5-7":      true, // ANONYMOUS LOGON
	"S-1-5-11":     true, // Authenticated Users
	"S-1-5-32-545": true, // BUILTIN\Users
	"S-1-5-32-546": true, // BUILTIN\Guests
	"S-1-5-32-554": true, // Pre-Windows 2000 Compatible Access
}

// parseSID renders a binary SID in the S-R-IA-SA-SA… form. It returns the
// number of bytes consumed so the caller can keep walking the ACE.
func parseSID(b []byte) (string, int, error) {
	if len(b) < 8 {
		return "", 0, fmt.Errorf("a SID needs at least 8 bytes, got %d", len(b))
	}
	rev := b[0]
	subCount := int(b[1])
	// 15 is the protocol's own maximum; a larger count is a malformed or
	// hostile descriptor, and computing a length from it would be the bug.
	if subCount > 15 {
		return "", 0, fmt.Errorf("a SID claims %d sub-authorities; 15 is the maximum",
			subCount)
	}
	size := 8 + 4*subCount
	if len(b) < size {
		return "", 0, fmt.Errorf("a SID claims %d sub-authorities (%d bytes) but only "+
			"%d bytes remain", subCount, size, len(b))
	}
	// The identifier authority is SIX bytes BIG-endian, unlike everything else
	// in a security descriptor. Reading it little-endian yields a plausible
	// number and a completely wrong SID.
	var ia uint64
	for i := 2; i < 8; i++ {
		ia = ia<<8 | uint64(b[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, ia)
	for i := 0; i < subCount; i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String(), size, nil
}

// ParseSID is parseSID, exported: the controller needs it to read the objectSid
// that comes back from the trustee lookup.
func ParseSID(b []byte) (string, int, error) { return parseSID(b) }

// SIDName gives a readable name where one exists, and "" where it does not.
// An unnamed SID is shown as its SID rather than guessed at.
func SIDName(sid string) string {
	if n, ok := wellKnownSIDs[sid]; ok {
		return n
	}
	if rid, ok := domainRID(sid); ok {
		if n, ok := domainRIDs[rid]; ok {
			return n
		}
	}
	return ""
}

// domainRID extracts the trailing RID of an S-1-5-21-… domain SID.
func domainRID(sid string) (uint32, bool) {
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return 0, false
	}
	parts := strings.Split(sid, "-")
	// S-1-5-21-a-b-c-RID is 8 parts; anything shorter is the domain itself.
	if len(parts) < 8 {
		return 0, false
	}
	var rid uint32
	last := parts[len(parts)-1]
	for _, c := range last {
		if c < '0' || c > '9' {
			return 0, false
		}
		rid = rid*10 + uint32(c-'0')
	}
	return rid, true
}

// parseGUID renders a Microsoft in-memory GUID.
//
// The first three fields are LITTLE-endian and the last eight bytes are not.
// Reading all sixteen one way produces a well-formed GUID that matches nothing,
// which is the quiet failure this function exists to avoid.
func parseGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// ---------------------------------------------------------------- descriptor

// ACE is one entry of a discretionary access control list.
type ACE struct {
	Type       byte   `json:"type"`
	Allow      bool   `json:"allow"`
	Inherited  bool   `json:"inherited,omitempty"`
	Mask       uint32 `json:"mask"`
	Trustee    string `json:"trustee"`
	Name       string `json:"trustee_name,omitempty"`
	ObjectType string `json:"object_type,omitempty"` // the GUID, when present
	ObjectName string `json:"object_name,omitempty"` // its name, when known
}

// SecurityDescriptor is as much of the structure as this tool reads: the owner
// and the DACL. The SACL is deliberately skipped — it describes auditing, not
// access, and reading it would invite confusing the two.
type SecurityDescriptor struct {
	Owner      string `json:"owner,omitempty"`
	OwnerName  string `json:"owner_name,omitempty"`
	Group      string `json:"group,omitempty"`
	DACLAbsent bool   `json:"dacl_absent,omitempty"`
	ACEs       []ACE  `json:"aces,omitempty"`
	// Skipped counts ACEs whose type this parser does not decode. It is
	// reported rather than ignored, because "I read 4 of 30 ACEs" and "this
	// object has 4 ACEs" must not look alike.
	Skipped int `json:"skipped,omitempty"`
}

const aceInheritedFlag = 0x10 // INHERITED_ACE

// ParseSecurityDescriptor decodes a self-relative SECURITY_DESCRIPTOR.
func ParseSecurityDescriptor(b []byte) (SecurityDescriptor, error) {
	var sd SecurityDescriptor
	if len(b) < 20 {
		return sd, fmt.Errorf("a security descriptor header is 20 bytes, got %d", len(b))
	}
	if b[0] != 1 {
		return sd, fmt.Errorf("security descriptor revision %d is not 1", b[0])
	}
	control := binary.LittleEndian.Uint16(b[2:4])
	const seDACLPresent = 0x0004
	offOwner := binary.LittleEndian.Uint32(b[4:8])
	offGroup := binary.LittleEndian.Uint32(b[8:12])
	offDACL := binary.LittleEndian.Uint32(b[16:20])

	if offOwner > 0 && int(offOwner) < len(b) {
		if s, _, err := parseSID(b[offOwner:]); err == nil {
			sd.Owner = s
			sd.OwnerName = SIDName(s)
		}
	}
	if offGroup > 0 && int(offGroup) < len(b) {
		if s, _, err := parseSID(b[offGroup:]); err == nil {
			sd.Group = s
		}
	}

	// A DACL that is ABSENT and a DACL that is EMPTY are opposites: absent
	// means "everyone has full control", empty means "nobody has any access".
	// Collapsing them into "no ACEs" would invert the finding.
	if control&seDACLPresent == 0 || offDACL == 0 {
		sd.DACLAbsent = true
		return sd, nil
	}
	if int(offDACL)+8 > len(b) {
		return sd, fmt.Errorf("the DACL offset %d is past the end of a %d-byte "+
			"descriptor", offDACL, len(b))
	}
	acl := b[offDACL:]
	aceCount := int(binary.LittleEndian.Uint16(acl[4:6]))
	pos := 8
	for i := 0; i < aceCount; i++ {
		if pos+4 > len(acl) {
			return sd, fmt.Errorf("the DACL claims %d ACEs but ran out of bytes after "+
				"%d", aceCount, i)
		}
		aceType := acl[pos]
		aceFlags := acl[pos+1]
		aceSize := int(binary.LittleEndian.Uint16(acl[pos+2 : pos+4]))
		// A zero size would loop forever; a size past the end is malformed.
		// Both are the kind of thing a parser must refuse rather than survive.
		if aceSize < 4 || pos+aceSize > len(acl) {
			return sd, fmt.Errorf("ACE %d declares a size of %d bytes, which does not "+
				"fit the remaining %d", i, aceSize, len(acl)-pos)
		}
		body := acl[pos+4 : pos+aceSize]
		pos += aceSize

		switch aceType {
		case aceAccessAllowed, aceAccessDenied,
			aceAccessAllowedObject, aceAccessDeniedObject:
		default:
			sd.Skipped++
			continue
		}
		if len(body) < 4 {
			sd.Skipped++
			continue
		}
		ace := ACE{
			Type:      aceType,
			Allow:     aceType == aceAccessAllowed || aceType == aceAccessAllowedObject,
			Inherited: aceFlags&aceInheritedFlag != 0,
			Mask:      binary.LittleEndian.Uint32(body[0:4]),
		}
		rest := body[4:]
		if aceType == aceAccessAllowedObject || aceType == aceAccessDeniedObject {
			if len(rest) < 4 {
				sd.Skipped++
				continue
			}
			flags := binary.LittleEndian.Uint32(rest[0:4])
			rest = rest[4:]
			if flags&aceObjectTypePresent != 0 {
				if len(rest) < 16 {
					sd.Skipped++
					continue
				}
				ace.ObjectType = parseGUID(rest[:16])
				ace.ObjectName = guidNames[ace.ObjectType]
				rest = rest[16:]
			}
			if flags&aceInheritedObjectTypePresent != 0 {
				if len(rest) < 16 {
					sd.Skipped++
					continue
				}
				rest = rest[16:]
			}
		}
		sid, _, err := parseSID(rest)
		if err != nil {
			sd.Skipped++
			continue
		}
		ace.Trustee = sid
		ace.Name = SIDName(sid)
		sd.ACEs = append(sd.ACEs, ace)
	}
	return sd, nil
}

// ParseSecurityDescriptorB64 decodes the base64 that LDAPEntry.Binary carries.
func ParseSecurityDescriptorB64(s string) (SecurityDescriptor, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return SecurityDescriptor{}, fmt.Errorf("not base64: %w", err)
	}
	return ParseSecurityDescriptor(raw)
}

// ---------------------------------------------------------------- findings

// Delegation is one trustee holding one dangerous right over one object: the
// unit ADeleg calls a delegation, and the unit an operator acts on.
type Delegation struct {
	DN       string `json:"dn"`
	Trustee  string `json:"trustee"`
	Name     string `json:"trustee_name,omitempty"`
	Right    string `json:"right"`
	Why      string `json:"why"`
	Severity string `json:"severity"` // critical | high | note
	// Inherited rights come from a parent container. They are reported with
	// the fact stated rather than filtered out, because an inherited GenericAll
	// for Domain Users is exactly as exploitable as a direct one — it is just
	// fixed in a different place.
	Inherited bool `json:"inherited,omitempty"`
}

// dangerousRight describes one bit worth reporting.
type dangerousRight struct {
	mask uint32
	name string
	why  string
	// crit marks the rights that are a direct takeover of the object rather
	// than a step towards one.
	crit bool
}

var dangerousRights = []dangerousRight{
	{rightGenericAll, "GenericAll",
		"full control: the object can be taken over outright — reset its password, " +
			"rewrite its SPNs, add key credentials", true},
	{rightWriteDACL, "WriteDacl",
		"can rewrite this object's own permissions, and therefore grant itself " +
			"everything else", true},
	{rightWriteOwner, "WriteOwner",
		"can make itself the owner, and an owner can rewrite the DACL", true},
	{rightGenericWrite, "GenericWrite",
		"can write the object's attributes: SPNs for a Kerberoast, " +
			"msDS-KeyCredentialLink for a shadow credential, member for a group", true},
	{rightWriteProp, "WriteProperty", "can write attributes of this object", false},
	{rightSelf, "Self",
		"can add itself where a self-membership write is allowed", false},
	{rightDeleteTree, "DeleteTree", "can delete this object and everything under it", false},
	{rightDelete, "Delete", "can delete this object", false},
	{rightCreateChild, "CreateChild",
		"can create objects inside this container — a machine account, a GPO link, " +
			"a certificate template", false},
	{rightDeleteChild, "DeleteChild", "can delete objects inside this container", false},
}

// writePropertyTargets are the specific attributes whose write is a known
// attack in its own right. A WriteProperty ACE scoped to one of these is far
// more serious than a generic one.
var writePropertyTargets = map[string]string{
	"bf9679c0-0de6-11d0-a285-00aa003049e2": "can add members to this group",
	"f3a64788-5306-11d1-a9c5-0000f80367c1": "can set an SPN on this account and then " +
		"Kerberoast it",
	"5b47d60f-6090-40b2-9f37-2a4de88f3063": "can write msDS-KeyCredentialLink: a shadow " +
		"credential, which yields this account's Kerberos keys without changing its " +
		"password",
	"3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "can configure resource-based constrained " +
		"delegation onto this object and then impersonate anyone to it",
	"ffa6f046-ca4b-4feb-b40d-04dfee722543": "can read this group-managed service " +
		"account's password",
}

// extendedRightFindings are the CONTROL_ACCESS rights that are themselves the
// attack.
var extendedRightFindings = map[string]struct {
	right string
	why   string
	crit  bool
}{
	"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": {"DCSync (Get-Changes)",
		"replication rights on the domain: every password hash in it can be read " +
			"without touching a domain controller's disk", true},
	"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": {"DCSync (Get-Changes-All)",
		"replication of secret attributes: this is the half of DCSync that carries " +
			"the hashes", true},
	"89e95b76-444d-4c62-991a-0facbeda640c": {"Get-Changes-In-Filtered-Set",
		"replication of the filtered attribute set, which has carried secrets in " +
			"its own right", false},
	"00299570-246d-11d0-a768-00aa006e0529": {"ForceChangePassword",
		"can set this account's password without knowing the current one", true},
	"0e10c968-78fb-11d2-90d4-00c04f79dc55": {"Certificate-Enrollment",
		"can enrol against this template", false},
	"a05b8cc2-17bc-4802-a710-e7c15ab866a2": {"Certificate-AutoEnrollment",
		"can auto-enrol against this template", false},
}

// AnalyseDACL turns one object's descriptor into delegations worth acting on.
//
// WHAT IT DELIBERATELY DOES NOT REPORT: the rights that are Active Directory's
// own design. Every object in every domain grants SYSTEM and Domain Admins full
// control, and a tool that calls that a finding buries the one ACE that matters
// under thirty that do not. Account Operators, Backup Operators and
// Pre-Windows 2000 Compatible Access are NOT treated as expected — they are
// built in, frequently populated by accident, and a real path. Built in is not
// the same as intended.
func AnalyseDACL(dn string, sd SecurityDescriptor) []Delegation {
	var out []Delegation

	// AN ABSENT DACL IS THE WORST CASE AND LOOKS LIKE THE QUIETEST. No ACEs at
	// all means no restrictions at all.
	if sd.DACLAbsent {
		out = append(out, Delegation{
			DN: dn, Trustee: "S-1-1-0", Name: "Everyone",
			Right:    "no DACL present",
			Why:      "this object has no discretionary ACL: access is unrestricted. An empty DACL denies everyone; an ABSENT one allows everyone, and the two are a single bit apart in the header.",
			Severity: "critical",
		})
		return out
	}

	for _, ace := range sd.ACEs {
		// A deny ACE restricts; it is not a delegation. It is also not
		// evaluated here at all, which is a limitation stated in Honesty()
		// rather than hidden: an allow ACE shadowed by an earlier deny is
		// reported as a finding it may not be.
		if !ace.Allow {
			continue
		}
		if isExpectedPrivileged(ace.Trustee) {
			continue
		}
		broad := isBroadTrustee(ace.Trustee)
		name := ace.Name
		// SEVERITY IS DRIVEN BY THE RIGHT AND ESCALATED BY THE TRUSTEE — not
		// the other way round. The first version took the trustee first, so
		// ANY right held by Authenticated Users came out critical. Read against
		// a live domain controller that produced three criticals on the domain
		// object for Microsoft's own defaults, which teaches an operator to
		// ignore the word.
		//
		//   takeover right + broad trustee  -> critical
		//   takeover right + one account    -> high
		//   step right     + broad trustee  -> high
		//   step right     + one account    -> note
		add := func(right, why string, crit bool) {
			var s string
			switch {
			case crit && broad:
				s = "critical"
			case crit || broad:
				s = "high"
			default:
				s = "note"
			}
			out = append(out, Delegation{
				DN: dn, Trustee: ace.Trustee, Name: name, Right: right,
				Why: why, Severity: s, Inherited: ace.Inherited,
			})
		}
		// addDefault is for a right that every domain grants out of the box. It
		// is SHOWN — a normally-default right can also have been granted
		// somewhere it is not, and hiding it would make that invisible — but it
		// is always a note and it says so.
		addDefault := func(right, why string) {
			out = append(out, Delegation{
				DN: dn, Trustee: ace.Trustee, Name: name, Right: right,
				Why: "part of the DEFAULT domain DACL, not a misconfiguration on its " +
					"own: " + why,
				Severity: "note", Inherited: ace.Inherited,
			})
		}

		// An extended right is identified by its GUID, not by the mask.
		if ace.Mask&rightControlAccess != 0 {
			if benignDefaultRights[ace.ObjectType] {
				n := guidNames[ace.ObjectType]
				if n == "" {
					n = ace.ObjectType
				}
				addDefault("extended right "+n,
					"every Active Directory grants it, usually to a broad group")
			} else if f, ok := extendedRightFindings[ace.ObjectType]; ok {
				add(f.right, f.why, f.crit)
			} else if ace.ObjectType == "" {
				add("all extended rights",
					"every extended right on this object at once, which includes "+
						"forcing its password and — on a domain object — DCSync", true)
			} else if n := guidNames[ace.ObjectType]; n != "" {
				add("extended right "+n, "an extended right on this object", false)
			} else {
				add("extended right "+ace.ObjectType,
					"an extended right this tool has no name for. It is shown as its "+
						"GUID rather than omitted.", false)
			}
		}

		// A WriteProperty scoped to a specific attribute is a different finding
		// from a blanket one.
		if ace.Mask&rightWriteProp != 0 && ace.ObjectType != "" {
			if why, ok := writePropertyTargets[ace.ObjectType]; ok {
				n := guidNames[ace.ObjectType]
				if n == "" {
					n = ace.ObjectType
				}
				add("WriteProperty "+n, why, true)
				continue
			}
		}

		for _, dr := range dangerousRights {
			if ace.Mask&dr.mask == 0 {
				continue
			}
			// A blanket WriteProperty has already been reported above when it
			// was scoped to a known attribute.
			if dr.mask == rightWriteProp && ace.ObjectType != "" {
				if _, known := writePropertyTargets[ace.ObjectType]; known {
					continue
				}
			}
			why := dr.why
			if dr.mask == rightWriteProp && ace.ObjectType != "" {
				n := guidNames[ace.ObjectType]
				if n == "" {
					n = ace.ObjectType
				}
				why = "can write " + n + " on this object"
			}
			add(dr.name, why, dr.crit)
		}
	}

	// Critical first, then high, then the rest — and stable within each, so the
	// order of a DACL is preserved where severity does not separate.
	rank := map[string]int{"critical": 0, "high": 1, "note": 2}
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Severity] < rank[out[j].Severity]
	})
	return out
}

func isExpectedPrivileged(sid string) bool {
	if expectedPrivileged[sid] {
		return true
	}
	if rid, ok := domainRID(sid); ok {
		return expectedPrivilegedRIDs[rid]
	}
	return false
}

func isBroadTrustee(sid string) bool {
	if broadTrusteeSIDs[sid] {
		return true
	}
	if rid, ok := domainRID(sid); ok {
		return broadTrusteeRIDs[rid]
	}
	return false
}

// ACLHonesty states what this analysis cannot see. It travels with the result
// for the same reason the segment map's caveats do: a reader who does not know
// the limits will over-read the findings.
func ACLHonesty() []string {
	return []string{
		"DENY ACEs ARE NOT EVALUATED. Windows walks a DACL in order and an earlier " +
			"deny overrides a later allow; this analysis reports allow ACEs on their own. " +
			"A finding here can therefore be shadowed by a deny and not be exploitable.",
		"Group membership is not resolved. A trustee that is a group grants its rights " +
			"to everyone in it, directly or nested, and that membership is a separate " +
			"query — a finding against an empty group is harmless and looks identical.",
		"SYSTEM, BUILTIN\\Administrators, Domain Admins, Enterprise Admins, Schema Admins, " +
			"Domain Controllers and SELF are omitted on purpose: their wide rights are how " +
			"Active Directory works, and reporting them would bury the ACE that matters. " +
			"Account Operators, Backup Operators and Pre-Windows 2000 Compatible Access are " +
			"NOT omitted — built in is not the same as intended.",
		"Only the DACL is read. The SACL describes auditing, not access.",
	}
}

// ---------------------------------------------------------------- SID lookup

// SIDBytes is the inverse of parseSID: the binary form of an S-R-IA-SA… string.
//
// WHY IT EXISTS. An ACE names its trustee by SID, and a SID is not a finding.
// "ForceChangePassword held by S-1-5-21-1751337665-400663218-…-1114" tells an
// operator nothing they can act on; "held by tywin.lannister" is the finding.
// Resolving it means searching for (objectSid=<binary>), and an LDAP filter
// carries binary as backslash-escaped hex — so the string has to go back to
// bytes first.
//
// THE ROUND TRIP IS THE TEST. The identifier authority is six bytes big-endian
// and every sub-authority is four bytes little-endian; getting either backwards
// produces a well-formed SID that matches no object, and the lookup would come
// back empty — which looks exactly like "that account does not exist" rather
// than "this code is wrong".
func SIDBytes(sid string) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(sid), "-")
	if len(parts) < 3 || parts[0] != "S" {
		return nil, fmt.Errorf("%q is not a SID", sid)
	}
	rev, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return nil, fmt.Errorf("%q has no revision: %w", sid, err)
	}
	ia, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%q has no identifier authority: %w", sid, err)
	}
	if ia >= 1<<48 {
		return nil, fmt.Errorf("%q: the identifier authority does not fit in six bytes", sid)
	}
	subs := parts[3:]
	if len(subs) > 15 {
		return nil, fmt.Errorf("%q has %d sub-authorities; 15 is the maximum",
			sid, len(subs))
	}
	out := []byte{byte(rev), byte(len(subs))}
	for i := 5; i >= 0; i-- { // six bytes, BIG-endian
		out = append(out, byte(ia>>(8*uint(i))))
	}
	for _, s := range subs {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q: sub-authority %q is not a number: %w", sid, s, err)
		}
		var f [4]byte
		binary.LittleEndian.PutUint32(f[:], uint32(v))
		out = append(out, f[:]...)
	}
	return out, nil
}

// SIDFilter builds one LDAP filter that matches all of the given SIDs.
//
// ONE QUERY, NOT ONE PER SID. A DACL on a busy object names a dozen trustees,
// and a dozen round trips through whatever tunnel the implant is behind is both
// slow and a dozen more lines in the directory's own log. The filter is capped
// because a filter is not unbounded either: a server will refuse one that is
// too long, and refusing to build it here is better than a server error that
// looks like "no such accounts".
func SIDFilter(sids []string) (string, []string, error) {
	const maxPerFilter = 40
	var (
		parts   []string
		used    []string
		skipped int
	)
	seen := map[string]bool{}
	for _, s := range sids {
		if seen[s] || s == "" {
			continue
		}
		seen[s] = true
		if len(used) >= maxPerFilter {
			skipped++
			continue
		}
		b, err := SIDBytes(s)
		if err != nil {
			skipped++
			continue
		}
		var esc strings.Builder
		for _, c := range b {
			fmt.Fprintf(&esc, "\\%02x", c)
		}
		parts = append(parts, "(objectSid="+esc.String()+")")
		used = append(used, s)
	}
	if len(parts) == 0 {
		return "", nil, fmt.Errorf("no resolvable SIDs")
	}
	if len(parts) == 1 {
		return parts[0], used, nil
	}
	return "(|" + strings.Join(parts, "") + ")", used, nil
}
