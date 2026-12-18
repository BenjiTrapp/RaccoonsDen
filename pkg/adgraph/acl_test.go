package adgraph

// SECURITY DESCRIPTORS, BUILT BYTE BY BYTE.
//
// There is no honest way to test a binary parser against a fixture someone else
// produced: if the fixture and the parser share a misunderstanding, the test
// passes and the answer is wrong. So every descriptor here is assembled from
// the field layout in the protocol — revision, control flags, four offsets, an
// ACL header, ACEs — and the test asserts what the parser makes of bytes whose
// meaning is written down right next to them.
//
// The failure mode this guards against is not a crash. It is a descriptor that
// parses into ACEs with plausible rights and plausible trustees that are simply
// not the ones in the bytes — a report that sends an operator to take over an
// object that nobody can take over, or worse, that stays silent about one that
// anybody can.

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- builders

// sidBytes assembles a binary SID. The identifier authority is six bytes
// BIG-endian while every sub-authority is four bytes LITTLE-endian — the single
// most likely place for a parser to be confidently wrong.
func sidBytes(rev byte, ia uint64, subs ...uint32) []byte {
	b := []byte{rev, byte(len(subs))}
	for i := 5; i >= 0; i-- {
		b = append(b, byte(ia>>(8*uint(i))))
	}
	for _, s := range subs {
		var four [4]byte
		binary.LittleEndian.PutUint32(four[:], s)
		b = append(b, four[:]...)
	}
	return b
}

// domainSID is S-1-5-21-1111111111-2222222222-3333333333-<rid>.
func domainSID(rid uint32) []byte {
	return sidBytes(1, 5, 21, 1111111111, 2222222222, 3333333333, rid)
}

// guidBytes writes a GUID the way Windows holds it in memory: the first three
// fields little-endian, the final eight bytes verbatim.
func guidBytes(s string) []byte {
	var d1 uint32
	var d2, d3 uint16
	var tail [8]byte
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		panic("not a GUID: " + s)
	}
	hx := func(str string) uint64 {
		var v uint64
		for _, c := range str {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= uint64(c - '0')
			case c >= 'a' && c <= 'f':
				v |= uint64(c-'a') + 10
			default:
				panic("not hex: " + str)
			}
		}
		return v
	}
	d1 = uint32(hx(parts[0]))
	d2 = uint16(hx(parts[1]))
	d3 = uint16(hx(parts[2]))
	rest := parts[3] + parts[4]
	for i := 0; i < 8; i++ {
		tail[i] = byte(hx(rest[2*i : 2*i+2]))
	}
	out := make([]byte, 0, 16)
	var four [4]byte
	binary.LittleEndian.PutUint32(four[:], d1)
	out = append(out, four[:]...)
	var two [2]byte
	binary.LittleEndian.PutUint16(two[:], d2)
	out = append(out, two[:]...)
	binary.LittleEndian.PutUint16(two[:], d3)
	out = append(out, two[:]...)
	return append(out, tail[:]...)
}

// ace builds a plain ACCESS_ALLOWED / ACCESS_DENIED ACE.
func ace(aceType, flags byte, mask uint32, sid []byte) []byte {
	size := 8 + len(sid)
	b := []byte{aceType, flags, byte(size), byte(size >> 8)}
	var four [4]byte
	binary.LittleEndian.PutUint32(four[:], mask)
	b = append(b, four[:]...)
	return append(b, sid...)
}

// objectACE builds an ACCESS_ALLOWED_OBJECT_ACE with an object-type GUID.
func objectACE(aceType, flags byte, mask uint32, guid string, sid []byte) []byte {
	g := guidBytes(guid)
	size := 12 + 16 + len(sid)
	b := []byte{aceType, flags, byte(size), byte(size >> 8)}
	var four [4]byte
	binary.LittleEndian.PutUint32(four[:], mask)
	b = append(b, four[:]...)
	binary.LittleEndian.PutUint32(four[:], 0x01) // ACE_OBJECT_TYPE_PRESENT
	b = append(b, four[:]...)
	b = append(b, g...)
	return append(b, sid...)
}

// descriptor assembles a self-relative SECURITY_DESCRIPTOR with an owner and a
// DACL holding the given ACEs.
func descriptor(owner []byte, aces ...[]byte) []byte {
	var acl []byte
	for _, a := range aces {
		acl = append(acl, a...)
	}
	aclSize := 8 + len(acl)
	hdr := []byte{4, 0, byte(aclSize), byte(aclSize >> 8),
		byte(len(aces)), byte(len(aces) >> 8), 0, 0}
	aclBlock := append(hdr, acl...)

	const seDACLPresent = 0x0004
	const seSelfRelative = 0x8000
	sd := make([]byte, 20)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], seDACLPresent|seSelfRelative)
	offOwner := uint32(20)
	binary.LittleEndian.PutUint32(sd[4:8], offOwner)
	binary.LittleEndian.PutUint32(sd[8:12], 0)
	binary.LittleEndian.PutUint32(sd[12:16], 0)
	binary.LittleEndian.PutUint32(sd[16:20], offOwner+uint32(len(owner)))
	sd = append(sd, owner...)
	return append(sd, aclBlock...)
}

// ---------------------------------------------------------------- SID & GUID

func TestTheIdentifierAuthorityIsReadBigEndian(t *testing.T) {
	// S-1-5-21-…-512. Read little-endian the authority becomes 21990232555520
	// and the SID matches nothing — a wrong answer that looks like a SID.
	got, n, err := parseSID(domainSID(512))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := "S-1-5-21-1111111111-2222222222-3333333333-512"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if n != 8+4*5 {
		t.Errorf("consumed %d bytes, want %d", n, 8+4*5)
	}
	if name := SIDName(got); name != "Domain Admins" {
		t.Errorf("the RID 512 resolved to %q", name)
	}
	// The well-known short ones.
	for raw, want := range map[string]string{
		"S-1-1-0":      "Everyone",
		"S-1-5-11":     "Authenticated Users",
		"S-1-5-18":     "SYSTEM",
		"S-1-5-32-544": "BUILTIN\\Administrators",
	} {
		if SIDName(raw) != want {
			t.Errorf("%s resolved to %q, want %q", raw, SIDName(raw), want)
		}
	}
	// An unknown SID is NOT guessed at.
	if n := SIDName("S-1-5-21-1-2-3-4096"); n != "" {
		t.Errorf("an unknown RID was named %q; it must be shown as its SID", n)
	}
}

func TestAMalformedSIDIsRefusedRatherThanInvented(t *testing.T) {
	if _, _, err := parseSID([]byte{1, 2, 3}); err == nil {
		t.Error("a 3-byte SID was accepted")
	}
	// A sub-authority count larger than the protocol allows, WITH THE BYTES TO
	// BACK IT UP. This is the case the length check cannot catch: 99
	// sub-authorities and 404 bytes present is internally consistent and still
	// not a SID. Accepting it yields a trustee string that matches nothing and
	// swallows 404 bytes of the ACE it came from, so every later offset is
	// wrong.
	//
	// The first version of this test used a 99-count with only 8 bytes, which
	// the length check refused on its own — the falsification of the 15-bound
	// did not bite, which is how the gap was found.
	padded := sidBytes(1, 5, make([]uint32, 99)...)
	if len(padded) != 8+4*99 {
		t.Fatalf("the padded SID is %d bytes", len(padded))
	}
	if _, _, err := parseSID(padded); err == nil {
		t.Error("a SID claiming 99 sub-authorities, with all 404 bytes present, was " +
			"accepted; 15 is the protocol's maximum")
	}
	// And the legal maximum still works, so the bound is not simply "refuse
	// anything long".
	if _, _, err := parseSID(sidBytes(1, 5, make([]uint32, 15)...)); err != nil {
		t.Errorf("a legal 15-sub-authority SID was refused: %v", err)
	}
	// A count that is legal but longer than the bytes present.
	short := []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0}
	if _, _, err := parseSID(short); err == nil {
		t.Error("a SID claiming 5 sub-authorities with only 1 present was accepted")
	}
}

func TestAGUIDIsReadWithItsMixedEndianness(t *testing.T) {
	// The DCSync extended right. Reading all sixteen bytes one way yields a
	// well-formed GUID that matches no known right, so the finding silently
	// disappears.
	const dcsync = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	if got := parseGUID(guidBytes(dcsync)); got != dcsync {
		t.Errorf("got  %s\nwant %s", got, dcsync)
	}
	if parseGUID([]byte{1, 2, 3}) != "" {
		t.Error("a short buffer produced a GUID")
	}
}

// ---------------------------------------------------------------- descriptor

func TestADescriptorIsWalkedAndItsACEsDecoded(t *testing.T) {
	sd, err := ParseSecurityDescriptor(descriptor(
		domainSID(512),
		ace(0x00, 0x00, rightGenericAll, domainSID(512)),    // Domain Admins
		ace(0x00, 0x10, rightWriteDACL, domainSID(513)),     // Domain Users, inherited
		ace(0x01, 0x00, rightGenericAll, sidBytes(1, 1, 0)), // DENY Everyone
		objectACE(0x05, 0x00, rightControlAccess,
			"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", domainSID(513)), // DCSync
	))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if sd.Owner != "S-1-5-21-1111111111-2222222222-3333333333-512" {
		t.Errorf("owner is %q", sd.Owner)
	}
	if sd.OwnerName != "Domain Admins" {
		t.Errorf("the owner's name is %q", sd.OwnerName)
	}
	if sd.DACLAbsent {
		t.Error("a descriptor with SE_DACL_PRESENT was read as having no DACL")
	}
	if len(sd.ACEs) != 4 {
		t.Fatalf("%d ACEs decoded, want 4: %+v", len(sd.ACEs), sd.ACEs)
	}
	if sd.Skipped != 0 {
		t.Errorf("%d ACEs were skipped", sd.Skipped)
	}
	if !sd.ACEs[1].Inherited {
		t.Error("the INHERITED_ACE flag was lost; where a right is fixed depends on it")
	}
	if sd.ACEs[2].Allow {
		t.Error("a DENY ACE was decoded as an allow — that inverts its meaning")
	}
	if sd.ACEs[3].ObjectType != "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" {
		t.Errorf("the object GUID is %q", sd.ACEs[3].ObjectType)
	}
	if !strings.Contains(sd.ACEs[3].ObjectName, "DCSync") {
		t.Errorf("the DCSync right was not named: %q", sd.ACEs[3].ObjectName)
	}
}

// AN ABSENT DACL AND AN EMPTY ONE ARE OPPOSITES. Absent means access is
// unrestricted; empty means nobody has any access at all. They are one bit
// apart in the header and both produce zero ACEs, so a parser that does not
// distinguish them inverts the most serious finding there is.
func TestAnAbsentDACLIsNotAnEmptyOne(t *testing.T) {
	// Empty: the flag is set, the list has no entries.
	empty := descriptor(domainSID(512))
	sdEmpty, err := ParseSecurityDescriptor(empty)
	if err != nil {
		t.Fatalf("empty: %v", err)
	}
	if sdEmpty.DACLAbsent {
		t.Error("an EMPTY DACL was reported as absent; empty denies everyone, absent " +
			"allows everyone")
	}
	if len(AnalyseDACL("CN=x", sdEmpty)) != 0 {
		t.Error("an empty DACL produced findings")
	}

	// Absent: clear SE_DACL_PRESENT.
	absent := append([]byte(nil), empty...)
	ctrl := binary.LittleEndian.Uint16(absent[2:4])
	binary.LittleEndian.PutUint16(absent[2:4], ctrl&^0x0004)
	sdAbsent, err := ParseSecurityDescriptor(absent)
	if err != nil {
		t.Fatalf("absent: %v", err)
	}
	if !sdAbsent.DACLAbsent {
		t.Fatal("a descriptor without SE_DACL_PRESENT was read as having a DACL")
	}
	f := AnalyseDACL("CN=x", sdAbsent)
	if len(f) != 1 || f[0].Severity != "critical" {
		t.Fatalf("an absent DACL produced %+v; it is the worst case and looks like "+
			"the quietest", f)
	}
	if !strings.Contains(f[0].Why, "ABSENT") && !strings.Contains(f[0].Why, "absent") {
		t.Errorf("the finding does not explain the distinction: %q", f[0].Why)
	}
}

// A PARSER FED HOSTILE BYTES MUST ERROR, NOT PANIC. These bytes arrived from a
// remote server; a panic in the controller takes the console down with it.
func TestEveryTruncationOfADescriptorIsRefusedWithoutPanicking(t *testing.T) {
	full := descriptor(
		domainSID(512),
		ace(0x00, 0x00, rightGenericAll, domainSID(512)),
		objectACE(0x05, 0x00, rightControlAccess,
			"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", domainSID(513)),
	)
	for n := 0; n < len(full); n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("a %d-byte prefix of a descriptor panicked: %v", n, r)
				}
			}()
			sd, err := ParseSecurityDescriptor(full[:n])
			if err == nil {
				// A short prefix may legitimately parse as "header only, no
				// DACL". What it must never do is claim ACEs it cannot have.
				for _, a := range sd.ACEs {
					if a.Trustee == "" {
						t.Errorf("a %d-byte prefix produced an ACE with no trustee", n)
					}
				}
			}
		}()
	}
	// The whole thing still parses, so the loop above was not vacuous.
	if _, err := ParseSecurityDescriptor(full); err != nil {
		t.Fatalf("the complete descriptor does not parse: %v", err)
	}
}

// A ZERO-SIZED ACE WOULD LOOP FOREVER. The count says how many to read and the
// size says how far to advance; a size of zero advances nowhere.
func TestAZeroSizedACEIsRefusedRatherThanLoopingForever(t *testing.T) {
	sd := descriptor(domainSID(512), ace(0x00, 0x00, rightGenericAll, domainSID(512)))
	// The ACL starts right after the 20-byte header and the owner SID.
	aclAt := 20 + len(domainSID(512))
	aceAt := aclAt + 8
	sd[aceAt+2] = 0
	sd[aceAt+3] = 0

	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := ParseSecurityDescriptor(sd); err == nil {
			t.Error("an ACE declaring a size of 0 was accepted")
		}
	}()
	<-done
}

func TestAnACECountLargerThanTheBytesIsRefused(t *testing.T) {
	sd := descriptor(domainSID(512), ace(0x00, 0x00, rightGenericAll, domainSID(512)))
	aclAt := 20 + len(domainSID(512))
	binary.LittleEndian.PutUint16(sd[aclAt+4:aclAt+6], 50)
	if _, err := ParseSecurityDescriptor(sd); err == nil {
		t.Error("a DACL claiming 50 ACEs with one present was accepted")
	}
}

// ---------------------------------------------------------------- findings

// THE RIGHTS THAT ARE ACTIVE DIRECTORY'S OWN DESIGN MUST NOT BE REPORTED.
// Every object in every domain grants SYSTEM and Domain Admins full control; a
// tool that calls that a finding buries the one ACE that matters under thirty
// that do not.
func TestTheDesignOfActiveDirectoryIsNotReportedAsAFinding(t *testing.T) {
	for _, sid := range [][]byte{
		sidBytes(1, 5, 18),      // SYSTEM
		sidBytes(1, 5, 32, 544), // BUILTIN\Administrators
		sidBytes(1, 5, 10),      // SELF
		domainSID(512),          // Domain Admins
		domainSID(519),          // Enterprise Admins
		domainSID(516),          // Domain Controllers
	} {
		sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
			ace(0x00, 0x00, rightGenericAll|rightWriteDACL|rightWriteOwner, sid)))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if f := AnalyseDACL("CN=x", sd); len(f) != 0 {
			t.Errorf("%s full control was reported as a finding: %+v",
				f[0].Trustee, f)
		}
	}

	// BUILT IN IS NOT THE SAME AS INTENDED. These three are built-in groups
	// that are frequently populated by accident and are a real path.
	for _, sid := range [][]byte{
		sidBytes(1, 5, 32, 548), // Account Operators
		sidBytes(1, 5, 32, 551), // Backup Operators
		sidBytes(1, 5, 32, 554), // Pre-Windows 2000 Compatible Access
	} {
		sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
			ace(0x00, 0x00, rightGenericAll, sid)))
		if f := AnalyseDACL("CN=x", sd); len(f) == 0 {
			s, _, _ := parseSID(sid)
			t.Errorf("%s (%s) holding GenericAll was omitted as expected", s, SIDName(s))
		}
	}
}

func TestABroadTrusteeRaisesTheSeverityToCritical(t *testing.T) {
	cases := []struct {
		name string
		sid  []byte
	}{
		{"Everyone", sidBytes(1, 1, 0)},
		{"Authenticated Users", sidBytes(1, 5, 11)},
		{"ANONYMOUS LOGON", sidBytes(1, 5, 7)},
		{"Domain Users", domainSID(513)},
		{"Domain Computers", domainSID(515)},
	}
	for _, c := range cases {
		sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
			ace(0x00, 0x00, rightGenericAll, c.sid)))
		f := AnalyseDACL("CN=target", sd)
		if len(f) == 0 {
			t.Errorf("%s holding GenericAll produced no finding", c.name)
			continue
		}
		if f[0].Severity != "critical" {
			t.Errorf("%s holding GenericAll is severity %q; a right held by "+
				"effectively everyone is the highest-severity thing an ACL carries",
				c.name, f[0].Severity)
		}
	}
	// A named individual account is a finding, but not a critical one.
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightGenericAll, domainSID(1337))))
	f := AnalyseDACL("CN=target", sd)
	if len(f) == 0 || f[0].Severity != "high" {
		t.Errorf("a single account holding GenericAll came back as %+v", f)
	}
}

// THE EXTENDED RIGHTS THAT ARE THEMSELVES THE ATTACK.
func TestDCSyncAndForceChangePasswordAreNamedAndCritical(t *testing.T) {
	cases := []struct {
		guid string
		want string
	}{
		{"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "DCSync"},
		{"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "DCSync"},
		{"00299570-246d-11d0-a768-00aa006e0529", "ForceChangePassword"},
	}
	for _, c := range cases {
		sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
			objectACE(0x05, 0x00, rightControlAccess, c.guid, domainSID(1337))))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		f := AnalyseDACL("DC=corp,DC=test", sd)
		if len(f) == 0 {
			t.Errorf("%s produced no finding", c.want)
			continue
		}
		if !strings.Contains(f[0].Right, c.want) {
			t.Errorf("the right is named %q, want it to contain %q", f[0].Right, c.want)
		}
		if f[0].Severity == "note" {
			t.Errorf("%s is severity note", c.want)
		}
	}

	// CONTROL_ACCESS with NO object GUID is every extended right at once —
	// which on a domain object includes DCSync. Treating it as a mere note
	// would hide the broadest grant there is.
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightControlAccess, domainSID(1337))))
	f := AnalyseDACL("DC=corp,DC=test", sd)
	if len(f) == 0 || !strings.Contains(f[0].Right, "all extended") {
		t.Errorf("a blanket CONTROL_ACCESS came back as %+v", f)
	}

	// An extended right with no name is still shown, as its GUID.
	sd, _ = ParseSecurityDescriptor(descriptor(domainSID(512),
		objectACE(0x05, 0x00, rightControlAccess,
			"deadbeef-0000-0000-0000-000000000000", domainSID(1337))))
	f = AnalyseDACL("CN=x", sd)
	if len(f) == 0 || !strings.Contains(f[0].Right, "deadbeef") {
		t.Errorf("an unnamed extended right was dropped instead of shown: %+v", f)
	}
}

// A WRITEPROPERTY SCOPED TO ONE ATTRIBUTE IS A DIFFERENT FINDING FROM A
// BLANKET ONE: writing `member` is a group takeover, writing
// `msDS-KeyCredentialLink` is a shadow credential, and writing an unremarkable
// attribute is neither.
func TestAScopedWritePropertyNamesTheActualAttack(t *testing.T) {
	cases := []struct {
		guid    string
		wantSub string
	}{
		{"bf9679c0-0de6-11d0-a285-00aa003049e2", "add members"},
		{"f3a64788-5306-11d1-a9c5-0000f80367c1", "Kerberoast"},
		{"5b47d60f-6090-40b2-9f37-2a4de88f3063", "shadow credential"},
		{"3f78c3e5-f79a-46bd-a0b8-9d18116ddc79", "impersonate"},
	}
	for _, c := range cases {
		sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
			objectACE(0x05, 0x00, rightWriteProp, c.guid, domainSID(1337))))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		f := AnalyseDACL("CN=target", sd)
		if len(f) == 0 {
			t.Errorf("a WriteProperty on %s produced no finding", c.guid)
			continue
		}
		var found bool
		for _, d := range f {
			if strings.Contains(d.Why, c.wantSub) {
				found = true
			}
		}
		if !found {
			t.Errorf("a WriteProperty on %s does not explain the attack (%q); got %+v",
				c.guid, c.wantSub, f)
		}
		// And it must not ALSO appear as a bare "WriteProperty" row, which
		// would double-count one ACE as two findings.
		var bare int
		for _, d := range f {
			if d.Right == "WriteProperty" {
				bare++
			}
		}
		if bare > 0 {
			t.Errorf("a scoped WriteProperty on %s also produced %d bare rows",
				c.guid, bare)
		}
	}
}

// A DENY ACE IS NOT A DELEGATION.
func TestADenyACEIsNotReportedAsAGrant(t *testing.T) {
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x01, 0x00, rightGenericAll|rightWriteDACL, sidBytes(1, 1, 0))))
	if f := AnalyseDACL("CN=x", sd); len(f) != 0 {
		t.Errorf("a DENY of GenericAll to Everyone was reported as a grant: %+v", f)
	}
}

// THE LIMITS TRAVEL WITH THE ANSWER. Deny-ACE ordering and unresolved group
// membership are the two ways a finding here can be wrong, and a reader who
// does not know that will over-read every row.
func TestTheAnalysisStatesWhatItCannotSee(t *testing.T) {
	h := strings.ToLower(strings.Join(ACLHonesty(), " "))
	for _, want := range []string{"deny", "membership", "sacl"} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not mention %q: %v", want, ACLHonesty())
		}
	}
	if !strings.Contains(h, "shadowed") && !strings.Contains(h, "overrides") {
		t.Error("the honesty block does not say that an earlier deny overrides a " +
			"later allow, which is the way a finding here is most likely to be wrong")
	}
}

// Critical first. A list that buries DCSync under a DeleteChild is a list
// nobody reads to the bottom of.
func TestTheWorstFindingsComeFirst(t *testing.T) {
	sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightDeleteChild, domainSID(1337)),
		objectACE(0x05, 0x00, rightControlAccess,
			"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", domainSID(513)),
	))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f := AnalyseDACL("DC=corp,DC=test", sd)
	if len(f) < 2 {
		t.Fatalf("expected both findings, got %+v", f)
	}
	if f[0].Severity != "critical" || !strings.Contains(f[0].Right, "DCSync") {
		t.Errorf("the first finding is %q (%s); DCSync by Domain Users must lead",
			f[0].Right, f[0].Severity)
	}
}

func TestBase64DescriptorsAreAccepted(t *testing.T) {
	raw := descriptor(domainSID(512), ace(0x00, 0x00, rightGenericAll, domainSID(513)))
	b64 := "AQAEn" // deliberately not the real thing
	if _, err := ParseSecurityDescriptorB64(b64 + "!!!"); err == nil {
		t.Error("a non-base64 string was accepted")
	}
	enc := encodeB64(raw)
	sd, err := ParseSecurityDescriptorB64(enc)
	if err != nil {
		t.Fatalf("base64 descriptor: %v", err)
	}
	if len(sd.ACEs) != 1 {
		t.Errorf("%d ACEs via base64, want 1", len(sd.ACEs))
	}
	// Whitespace happens when a value travels through a form field.
	if _, err := ParseSecurityDescriptorB64("  " + enc + "\n"); err != nil {
		t.Errorf("surrounding whitespace broke the decode: %v", err)
	}
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// SEVERITY IS DRIVEN BY THE RIGHT AND ESCALATED BY THE TRUSTEE.
//
// The first version took the trustee first, so ANY right held by Authenticated
// Users came out critical. Read against a live domain controller that produced
// three CRITICAL findings on the domain object for Microsoft's own defaults —
// which teaches an operator to ignore the word, and the finding that matters is
// three rows further down.
func TestSeverityIsTheRightEscalatedByTheTrustee(t *testing.T) {
	broad := sidBytes(1, 5, 11) // Authenticated Users
	one := domainSID(1337)      // a single account

	cases := []struct {
		name string
		mask uint32
		sid  []byte
		want string
	}{
		{"takeover right, everyone", rightGenericAll, broad, "critical"},
		{"takeover right, one account", rightGenericAll, one, "high"},
		{"step right, everyone", rightDeleteChild, broad, "high"},
		{"step right, one account", rightDeleteChild, one, "note"},
		{"WriteDacl, everyone", rightWriteDACL, broad, "critical"},
		{"WriteOwner, one account", rightWriteOwner, one, "high"},
		{"Delete, one account", rightDelete, one, "note"},
		{"CreateChild, everyone", rightCreateChild, broad, "high"},
	}
	for _, c := range cases {
		sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
			ace(0x00, 0x00, c.mask, c.sid)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		f := AnalyseDACL("CN=target", sd)
		if len(f) == 0 {
			t.Errorf("%s produced no finding", c.name)
			continue
		}
		if f[0].Severity != c.want {
			t.Errorf("%s is %q, want %q — a right that is only a STEP must not reach "+
				"critical just because the trustee is broad, or the word stops meaning "+
				"anything", c.name, f[0].Severity, c.want)
		}
	}
}

// THE DEFAULTS EVERY DOMAIN SHIPS ARE SHOWN AS DEFAULTS.
//
// Measured on a real domain object: Authenticated Users holds
// Enable-Per-User-Reversibly-Encrypted-Password, Unexpire-Password and
// Allowed-To-Authenticate. All three are Microsoft's. They are still reported —
// a normally-default right can also have been granted somewhere it is not, and
// hiding it would make that invisible — but as notes that say so.
func TestMicrosoftsOwnDefaultsAreNotesThatSayTheyAreDefaults(t *testing.T) {
	defaults := []string{
		"05c74c5e-4deb-43b4-bd9f-86664c2a7fd5", // Enable-Per-User-Reversibly-Encrypted-Password
		"ccc2dc7d-a6ad-4a7a-8846-c04e3cc53501", // Unexpire-Password
		"280f369c-67c7-438e-ae98-1d46f3c6f541", // Allowed-To-Authenticate
		"3e0f7e18-2c7a-4c10-ba82-4d926db99a3e", // DS-Clone-Domain-Controller
		"e2a36dc9-ae17-47c3-b58b-be34c55ba633", // Create-Inbound-Forest-Trust
	}
	for _, g := range defaults {
		sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
			objectACE(0x05, 0x00, rightControlAccess, g, sidBytes(1, 5, 11))))
		if err != nil {
			t.Fatalf("%s: %v", g, err)
		}
		f := AnalyseDACL("DC=corp,DC=test", sd)
		if len(f) == 0 {
			t.Errorf("%s was dropped entirely; a normally-default right granted "+
				"somewhere unexpected has to stay visible", g)
			continue
		}
		if f[0].Severity != "note" {
			t.Errorf("%s held by Authenticated Users is %q; it is in every Active "+
				"Directory ever installed", g, f[0].Severity)
		}
		if !strings.Contains(f[0].Why, "DEFAULT") {
			t.Errorf("%s does not say it is a default: %q", g, f[0].Why)
		}
		// And it must be NAMED, not shown as a bare GUID — a GUID cannot be
		// recognised as a default by a reader.
		if strings.Contains(f[0].Right, g) {
			t.Errorf("%s is reported as its raw GUID rather than its name: %q",
				g, f[0].Right)
		}
	}

	// DCSync is NOT a benign default, whatever the trustee.
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		objectACE(0x05, 0x00, rightControlAccess,
			"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", sidBytes(1, 5, 11))))
	f := AnalyseDACL("DC=corp,DC=test", sd)
	if len(f) == 0 || f[0].Severity != "critical" {
		t.Errorf("DCSync for Authenticated Users came back as %+v", f)
	}
}

// Two more by-design holders, both found as noise against a real domain.
func TestCreatorOwnerAndTheKeyAdminsAreTheDesign(t *testing.T) {
	// CREATOR OWNER appears on essentially every object: "whoever made this may
	// manage it".
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightSelf|rightGenericAll, sidBytes(1, 3, 0))))
	if f := AnalyseDACL("CN=x", sd); len(f) != 0 {
		t.Errorf("CREATOR OWNER was reported as a finding: %+v", f)
	}
	// Key Admins and Enterprise Key Admins are AdminSDHolder-protected, exactly
	// like Domain Admins, and writing key credentials is what they exist for.
	for _, rid := range []uint32{526, 527} {
		sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
			objectACE(0x05, 0x00, rightWriteProp,
				"5b47d60f-6090-40b2-9f37-2a4de88f3063", domainSID(rid))))
		if f := AnalyseDACL("DC=corp,DC=test", sd); len(f) != 0 {
			t.Errorf("RID %d (%s) writing msDS-KeyCredentialLink was reported: %+v",
				rid, domainRIDs[rid], f)
		}
	}
	// But an ORDINARY account writing the same attribute is still the finding
	// it always was — the omission must be about the trustee, not the right.
	sd, _ = ParseSecurityDescriptor(descriptor(domainSID(512),
		objectACE(0x05, 0x00, rightWriteProp,
			"5b47d60f-6090-40b2-9f37-2a4de88f3063", domainSID(1337))))
	if f := AnalyseDACL("CN=host", sd); len(f) == 0 {
		t.Error("an ordinary account writing msDS-KeyCredentialLink was omitted too")
	}
}

// ---------------------------------------------------------------- SID lookup

// THE ROUND TRIP IS THE TEST. The identifier authority is six bytes big-endian
// and every sub-authority is four bytes little-endian. Getting either backwards
// produces a well-formed SID that matches no object — so the lookup comes back
// empty, which looks exactly like "that account does not exist" rather than
// "this code is wrong". A round trip cannot be fooled that way: the parser and
// the writer would have to be wrong in opposite directions by the same amount.
func TestSIDBytesRoundTripsThroughTheParser(t *testing.T) {
	cases := []string{
		"S-1-1-0",
		"S-1-5-11",
		"S-1-5-32-544",
		"S-1-5-21-1111111111-2222222222-3333333333-512",
		"S-1-5-21-1751337665-400663218-1234567890-1114",
		"S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420", // a service SID
		"S-1-5-21-0-0-0-500",
	}
	for _, want := range cases {
		b, err := SIDBytes(want)
		if err != nil {
			t.Errorf("%s: %v", want, err)
			continue
		}
		got, n, err := parseSID(b)
		if err != nil {
			t.Errorf("%s: the bytes it produced do not parse: %v", want, err)
			continue
		}
		if got != want {
			t.Errorf("round trip changed the SID:\n in  %s\n out %s\n bytes % x",
				want, got, b)
		}
		if n != len(b) {
			t.Errorf("%s: parse consumed %d of %d bytes", want, n, len(b))
		}
	}

	// And an explicit byte check, so the round trip cannot be satisfied by two
	// matching mistakes. S-1-5-21-1-2-3-512:
	//   01        revision
	//   05        five sub-authorities
	//   00 00 00 00 00 05   identifier authority 5, SIX bytes BIG-endian
	//   15 00 00 00         21, little-endian
	//   01 00 00 00 | 02 00 00 00 | 03 00 00 00
	//   00 02 00 00         512, little-endian
	b, err := SIDBytes("S-1-5-21-1-2-3-512")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
		0x15, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x02, 0x00, 0x00, 0x00,
		0x03, 0x00, 0x00, 0x00,
		0x00, 0x02, 0x00, 0x00,
	}
	if string(b) != string(want) {
		t.Errorf("S-1-5-21-1-2-3-512 encoded as\n % x\nwant\n % x", b, want)
	}
}

func TestSIDBytesRefusesWhatIsNotASID(t *testing.T) {
	for _, bad := range []string{
		"", "S-1", "X-1-5-11", "S-a-5-11", "S-1-x-11",
		"S-1-5-21-notanumber-1-2-3",
		"S-1-5-21-99999999999-1-2-3",                   // a sub-authority past 2^32
		"S-1-281474976710656-11",                       // an authority past six bytes
		"S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", // 16 sub-authorities
	} {
		if b, err := SIDBytes(bad); err == nil {
			t.Errorf("%q was accepted and encoded as % x", bad, b)
		}
	}
}

// ONE QUERY, NOT ONE PER SID. A DACL on a busy object names a dozen trustees,
// and a dozen round trips through whatever tunnel the implant is behind is both
// slow and a dozen more lines in the directory's own audit log.
func TestTheSIDLookupIsOneBoundedFilter(t *testing.T) {
	f, used, err := SIDFilter([]string{
		"S-1-5-21-1-2-3-1114",
		"S-1-5-21-1-2-3-1115",
		"S-1-5-21-1-2-3-1114", // a duplicate must not appear twice
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 2 {
		t.Errorf("the filter covers %d SID(s), want 2 (the duplicate folded)", len(used))
	}
	if !strings.HasPrefix(f, "(|") {
		t.Errorf("two SIDs did not produce an OR: %q", f)
	}
	// Binary in an LDAP filter is backslash-escaped hex, two digits per byte,
	// lower case. 0x01 must be "\01" and not "\1".
	if !strings.Contains(f, "\\01\\05\\00\\00\\00\\00\\00\\05") {
		t.Errorf("the SID is not escaped as two-digit hex: %q", f)
	}
	if strings.Contains(f, "\\0\\") {
		t.Errorf("a byte was escaped with one digit: %q", f)
	}

	// A single SID needs no OR wrapper — a filter that is correct but noisier
	// than necessary is still a filter someone has to read in a log.
	one, _, err := SIDFilter([]string{"S-1-5-11"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(one, "(|") {
		t.Errorf("a single SID was wrapped in an OR: %q", one)
	}

	// BOUNDED. A filter is not unbounded either: a server will refuse one that
	// is too long, and that refusal would surface as "no such accounts".
	many := make([]string, 0, 120)
	for i := 0; i < 120; i++ {
		many = append(many, fmt.Sprintf("S-1-5-21-1-2-3-%d", 2000+i))
	}
	_, used, err = SIDFilter(many)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) > 40 {
		t.Errorf("the filter covers %d SIDs; it must be capped so the server does "+
			"not refuse it", len(used))
	}

	// Nothing resolvable is an error, not an empty filter that would match
	// every object in the directory.
	if f, _, err := SIDFilter([]string{"not-a-sid", ""}); err == nil {
		t.Errorf("unresolvable input produced the filter %q", f)
	}
}
