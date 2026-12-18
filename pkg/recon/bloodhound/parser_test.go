package bloodhound

// Offline parser tests: SID/GUID decoders, and the binary SECURITY_DESCRIPTOR ->
// ACE -> BloodHound edge pipeline. All vectors are hand-built binary blobs so the
// whole ACL attack-path logic is verifiable on the dev host with no live LDAP.

import (
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// --- binary builders (inverse of the parsers) --------------------------------

func mkSID(authority uint64, subs ...uint32) []byte {
	b := make([]byte, 8+len(subs)*4)
	b[0] = 1 // revision
	b[1] = byte(len(subs))
	for i := 0; i < 6; i++ { // 6-byte big-endian authority
		b[2+i] = byte(authority >> (8 * (5 - i)))
	}
	for i, s := range subs {
		binary.LittleEndian.PutUint32(b[8+i*4:], s)
	}
	return b
}

func mkGUID(s string) []byte {
	parts := strings.Split(s, "-") // 8-4-4-4-12
	b := make([]byte, 16)
	d1, _ := strconv.ParseUint(parts[0], 16, 32)
	d2, _ := strconv.ParseUint(parts[1], 16, 16)
	d3, _ := strconv.ParseUint(parts[2], 16, 16)
	binary.LittleEndian.PutUint32(b[0:], uint32(d1))
	binary.LittleEndian.PutUint16(b[4:], uint16(d2))
	binary.LittleEndian.PutUint16(b[6:], uint16(d3))
	rest, _ := hex.DecodeString(parts[3] + parts[4])
	copy(b[8:], rest)
	return b
}

// mkAllowedACE builds an ACCESS_ALLOWED_ACE (type 0x00).
func mkAllowedACE(flags byte, mask uint32, sid []byte) []byte {
	size := 8 + len(sid) // header(4) + mask(4) + sid
	b := make([]byte, size)
	b[0] = 0x00
	b[1] = flags
	binary.LittleEndian.PutUint16(b[2:], uint16(size))
	binary.LittleEndian.PutUint32(b[4:], mask)
	copy(b[8:], sid)
	return b
}

// mkObjectACE builds an ACCESS_ALLOWED_OBJECT_ACE (type 0x05) with an ObjectType
// GUID present (objFlags 0x01). objType "" omits the GUID (=> generic).
func mkObjectACE(flags byte, mask uint32, objType string, sid []byte) []byte {
	var guid []byte
	objFlags := uint32(0)
	if objType != "" {
		objFlags |= aceObjectTypePresent
		guid = mkGUID(objType)
	}
	size := 4 + 4 + 4 + len(guid) + len(sid) // header + mask + objFlags + guid + sid
	b := make([]byte, size)
	b[0] = 0x05
	b[1] = flags
	binary.LittleEndian.PutUint16(b[2:], uint16(size))
	binary.LittleEndian.PutUint32(b[4:], mask)
	binary.LittleEndian.PutUint32(b[8:], objFlags)
	pos := 12
	if len(guid) > 0 {
		copy(b[pos:], guid)
		pos += 16
	}
	copy(b[pos:], sid)
	return b
}

func mkACL(aces ...[]byte) []byte {
	var body []byte
	for _, a := range aces {
		body = append(body, a...)
	}
	b := make([]byte, 8)
	b[0] = 2 // ACL_REVISION
	binary.LittleEndian.PutUint16(b[2:], uint16(8+len(body)))
	binary.LittleEndian.PutUint16(b[4:], uint16(len(aces)))
	return append(b, body...)
}

func mkSD(control uint16, ownerSID, dacl []byte) []byte {
	b := make([]byte, 20)
	b[0] = 1 // revision
	var tail []byte
	ownerOff, daclOff := 0, 0
	if len(ownerSID) > 0 {
		ownerOff = 20
		tail = append(tail, ownerSID...)
	}
	if len(dacl) > 0 {
		control |= seDACLPresent
		daclOff = 20 + len(tail)
		tail = append(tail, dacl...)
	}
	binary.LittleEndian.PutUint16(b[2:], control)
	binary.LittleEndian.PutUint32(b[4:], uint32(ownerOff))
	binary.LittleEndian.PutUint32(b[16:], uint32(daclOff))
	return append(b, tail...)
}

// edgeSet renders edges as "SID:Right" strings for order-independent comparison.
func edgeSet(edges []edgeOut) []string {
	out := make([]string, 0, len(edges))
	for _, e := range edges {
		out = append(out, e.PrincipalSID+":"+e.RightName)
	}
	sort.Strings(out)
	return out
}

func wantEdges(t *testing.T, got []edgeOut, want ...string) {
	t.Helper()
	sort.Strings(want)
	gs := edgeSet(got)
	if strings.Join(gs, ",") != strings.Join(want, ",") {
		t.Fatalf("edges mismatch\n got: %v\nwant: %v", gs, want)
	}
}

// --- decoder vectors ---------------------------------------------------------

func TestDecodeSID(t *testing.T) {
	cases := []struct {
		auth uint64
		subs []uint32
		want string
	}{
		{5, []uint32{21, 1, 2, 3, 1104}, "S-1-5-21-1-2-3-1104"},
		{5, []uint32{32, 544}, "S-1-5-32-544"},
		{1, []uint32{0}, "S-1-1-0"},
		{5, []uint32{18}, "S-1-5-18"},
	}
	for _, c := range cases {
		if got := decodeSID(mkSID(c.auth, c.subs...)); got != c.want {
			t.Errorf("decodeSID(%d,%v) = %q, want %q", c.auth, c.subs, got, c.want)
		}
	}
	if got := decodeSID([]byte{1, 2, 3}); got != "" {
		t.Errorf("short SID should decode to \"\", got %q", got)
	}
}

func TestDecodeGUID(t *testing.T) {
	// Round-trip: mkGUID is the inverse of decodeGUID.
	for _, g := range []string{
		"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
		"00299570-246d-11d0-a768-00aa006e0529",
		"5b47d60f-6090-40b2-9f37-2a4de88f3063",
	} {
		if got := decodeGUID(mkGUID(g)); got != g {
			t.Errorf("decodeGUID round-trip = %q, want %q", got, g)
		}
	}
	if got := decodeGUID([]byte{1, 2, 3}); got != "" {
		t.Errorf("short GUID should decode to \"\", got %q", got)
	}
}

// --- SD / ACE / edge pipeline ------------------------------------------------

const (
	guidGetChanges          = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	guidGetChangesAll       = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	guidForceChangePassword = "00299570-246d-11d0-a768-00aa006e0529"
	guidKeyCredentialLink   = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
)

func TestOwnerYieldsOwns(t *testing.T) {
	owner := mkSID(5, 21, 1, 2, 3, 1104)
	sd := parseSecurityDescriptor(mkSD(0, owner, nil))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges, "S-1-5-21-1-2-3-1104:Owns")
}

func TestIgnoredOwnerNoEdge(t *testing.T) {
	sd := parseSecurityDescriptor(mkSD(0, mkSID(5, 18) /* S-1-5-18 */, nil))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges) // no edges — Local System is ignored
}

func TestGenericAllSubsumes(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1200)
	dacl := mkACL(mkAllowedACE(0, rightGenericAll, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges, "S-1-5-21-1-2-3-1200:GenericAll")
}

func TestWriteDaclWriteOwner(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1201)
	dacl := mkACL(mkAllowedACE(0, rightWriteDACL|rightWriteOwner, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges,
		"S-1-5-21-1-2-3-1201:WriteDacl",
		"S-1-5-21-1-2-3-1201:WriteOwner")
}

func TestDCSyncPairOnDomain(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1300)
	dacl := mkACL(
		mkObjectACE(0, rightDSControlAccess, guidGetChanges, sid),
		mkObjectACE(0, rightDSControlAccess, guidGetChangesAll, sid),
	)
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "domain")
	wantEdges(t, edges,
		"S-1-5-21-1-2-3-1300:GetChanges",
		"S-1-5-21-1-2-3-1300:GetChangesAll")
}

func TestForceChangePasswordObjectACE(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1400)
	dacl := mkACL(mkObjectACE(0, rightDSControlAccess, guidForceChangePassword, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges, "S-1-5-21-1-2-3-1400:ForceChangePassword")
}

func TestAddKeyCredentialLinkWriteProp(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1500)
	dacl := mkACL(mkObjectACE(0, rightDSWriteProp, guidKeyCredentialLink, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "computer")
	wantEdges(t, edges, "S-1-5-21-1-2-3-1500:AddKeyCredentialLink")
}

func TestAllExtendedRightsComputerExclusion(t *testing.T) {
	// Generic DS_CONTROL_ACCESS (no ObjectType) => AllExtendedRights, EXCEPT for a
	// computer target held by Domain Admins (RID 512) or Administrators (544).
	da := mkSID(5, 21, 1, 2, 3, 512)
	normal := mkSID(5, 21, 1, 2, 3, 1600)
	dacl := mkACL(
		mkAllowedACE(0, rightDSControlAccess, da),
		mkAllowedACE(0, rightDSControlAccess, normal),
	)
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))

	edges, _ := deriveEdges(sd, "computer")
	wantEdges(t, edges, "S-1-5-21-1-2-3-1600:AllExtendedRights") // 512 excluded

	edges2, _ := deriveEdges(sd, "user")
	wantEdges(t, edges2, // no exclusion for non-computer targets
		"S-1-5-21-1-2-3-512:AllExtendedRights",
		"S-1-5-21-1-2-3-1600:AllExtendedRights")
}

func TestInheritOnlyACESkipped(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1700)
	// INHERIT_ONLY (0x08) without INHERITED (0x10) => skipped.
	dacl := mkACL(mkAllowedACE(aceInheritOnly, rightGenericAll, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges)
}

func TestInheritedFlagSurfaced(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1800)
	dacl := mkACL(mkAllowedACE(aceInherited, rightGenericAll, sid))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	if len(edges) != 1 || !edges[0].IsInherited {
		t.Fatalf("expected 1 inherited edge, got %+v", edges)
	}
}

func TestIgnoredTrusteeACE(t *testing.T) {
	dacl := mkACL(mkAllowedACE(0, rightGenericAll, mkSID(5, 10) /* S-1-5-10 Self */))
	sd := parseSecurityDescriptor(mkSD(0, nil, dacl))
	edges, _ := deriveEdges(sd, "user")
	wantEdges(t, edges)
}

func TestIsACLProtected(t *testing.T) {
	sid := mkSID(5, 21, 1, 2, 3, 1900)
	dacl := mkACL(mkAllowedACE(0, rightWriteDACL, sid))
	sd := parseSecurityDescriptor(mkSD(seDACLProtected, nil, dacl))
	_, protected := deriveEdges(sd, "user")
	if !protected {
		t.Fatal("expected IsACLProtected=true when SE_DACL_PROTECTED set")
	}
	sd2 := parseSecurityDescriptor(mkSD(0, nil, dacl))
	if _, p := deriveEdges(sd2, "user"); p {
		t.Fatal("expected IsACLProtected=false without the PD bit")
	}
}

func TestParseSDDefensiveShortBuffer(t *testing.T) {
	if sd := parseSecurityDescriptor([]byte{1, 2, 3}); sd.OwnerSID != "" || len(sd.DACL) != 0 {
		t.Fatal("short SD buffer should yield an empty descriptor, not panic")
	}
}
