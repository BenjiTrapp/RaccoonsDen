package recon

// Tests for the LSARPC opnum chain and its NDR marshaling.
//
// HONESTY NOTE (mirrors lsarpc.go): these establish INTERNAL CONSISTENCY only.
// Request stubs are asserted against hand-written literal bytes; response
// decoding is asserted against buffers produced by this package's own NDR
// encoder. Green here proves encoder, decoders and the documented wire layouts
// agree with each other — NOT conformance with a live LSA service.

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// --- response stub builders (mirror the decoders in lsarpc.go) -----------

// handleStatusStub is the shape of LsarOpenPolicy2's response: a 20-byte
// context handle followed by the NTSTATUS.
func handleStatusStub(h [20]byte, status uint32) []byte {
	e := newNDREnc()
	e.raw(h[:])
	e.u32(status)
	return e.buf
}

// accountDomainStub marshals a LsarQueryInformationPolicy response for
// PolicyAccountDomainInformation: LSAPR_POLICY_ACCOUNT_DOM_INFO { DomainName,
// DomainSid } behind a unique union pointer.
func accountDomainStub(name string, sid rpcSID, status uint32) []byte {
	e := newNDREnc()
	e.u32(0x20000)                        // union buffer referent
	e.u16(policyAccountDomainInformation) // discriminant
	nm := utf16le(name)
	e.u16(uint16(len(nm))) // DomainName.Length
	e.u16(uint16(len(nm))) // DomainName.MaximumLength
	e.u32(0x30000)         // DomainName.Buffer referent
	e.u32(0x30004)         // DomainSid referent
	// Deferred: DomainName buffer, then the SID.
	nchars := uint32(len(nm) / 2)
	e.u32(nchars) // MaximumCount
	e.u32(0)      // Offset
	e.u32(nchars) // ActualCount
	e.raw(nm)
	e.sid(sid)
	e.u32(status)
	return e.buf
}

// accountEnumStub marshals a LsarEnumerateAccounts response:
// EnumerationContext, then LSAPR_ACCOUNT_ENUM_BUFFER (array of PLSAPR_SID),
// then NTSTATUS.
func accountEnumStub(enumCtx uint32, sids []rpcSID, status uint32) []byte {
	e := newNDREnc()
	e.u32(enumCtx)
	e.u32(uint32(len(sids))) // EntriesRead
	e.u32(0x40000)           // Information array referent
	e.u32(uint32(len(sids))) // conformant MaximumCount
	for i := range sids {
		e.u32(0x50000 + uint32(i)) // per-entry Sid referent (nonzero)
	}
	for _, s := range sids {
		e.sid(s)
	}
	e.u32(status)
	return e.buf
}

// --- request-layout tests ------------------------------------------------

func TestLsarOpenPolicy2_RequestLayout(t *testing.T) {
	pipe := scriptPipe(handleStatusStub(testHandle(0x10), ntStatusSuccess))
	l := NewLSARPCClient(pipe)
	if _, err := l.openPolicy("", accessMaximumAllowed); err != nil {
		t.Fatalf("openPolicy: %v", err)
	}
	opnum, stub := requestStub(t, pipe.written.Bytes())
	if opnum != opLsarOpenPolicy2 {
		t.Errorf("opnum = %d, want %d (LsarOpenPolicy2)", opnum, opLsarOpenPolicy2)
	}
	// SystemName NULL, ObjectAttributes {Length=24, 5×NULL/0}, DesiredAccess.
	want := []byte{
		0, 0, 0, 0, // SystemName = NULL
		24, 0, 0, 0, // Length
		0, 0, 0, 0, // RootDirectory
		0, 0, 0, 0, // ObjectName
		0, 0, 0, 0, // Attributes
		0, 0, 0, 0, // SecurityDescriptor
		0, 0, 0, 0, // SecurityQualityOfService
		0x00, 0x00, 0x00, 0x02, // DesiredAccess = MAXIMUM_ALLOWED
	}
	if !bytes.Equal(stub, want) {
		t.Errorf("openPolicy stub = % x, want % x", stub, want)
	}
}

func TestLsarEnumerateAccounts_RequestLayout(t *testing.T) {
	pipe := scriptPipe(
		handleStatusStub(testHandle(0x10), ntStatusSuccess),
		accountEnumStub(0, []rpcSID{testSID()}, ntStatusSuccess),
	)
	l := NewLSARPCClient(pipe)
	if _, err := l.EnumerateAccounts(""); err != nil {
		t.Fatalf("EnumerateAccounts: %v", err)
	}
	// The SECOND request is LsarEnumerateAccounts (the first is OpenPolicy2).
	sent := pipe.written.Bytes()
	// Skip the first REQUEST PDU.
	firstLen := int(binary.LittleEndian.Uint16(sent[8:10]))
	opnum, stub := requestStub(t, sent[firstLen:])
	if opnum != opLsarEnumerateAccounts {
		t.Errorf("opnum = %d, want %d (LsarEnumerateAccounts)", opnum, opLsarEnumerateAccounts)
	}
	// 20-byte handle, EnumerationContext=0, PreferedMaximumLength=0x8000.
	h := testHandle(0x10)
	if !bytes.HasPrefix(stub, h[:]) {
		t.Fatalf("stub does not start with the policy handle: % x", stub)
	}
	if ctx := binary.LittleEndian.Uint32(stub[20:24]); ctx != 0 {
		t.Errorf("EnumerationContext = %d, want 0", ctx)
	}
	if pref := binary.LittleEndian.Uint32(stub[24:28]); pref != 0x8000 {
		t.Errorf("PreferedMaximumLength = 0x%x, want 0x8000", pref)
	}
}

// --- full round-trip tests -----------------------------------------------

func TestLsarQueryAccountDomain_RoundTrip(t *testing.T) {
	pipe := scriptPipe(
		handleStatusStub(testHandle(0x10), ntStatusSuccess),
		accountDomainStub("CORP", testSID(), ntStatusSuccess),
	)
	l := NewLSARPCClient(pipe)
	info, err := l.QueryAccountDomain("")
	if err != nil {
		t.Fatalf("QueryAccountDomain: %v", err)
	}
	if info.Name != "CORP" {
		t.Errorf("Name = %q, want CORP", info.Name)
	}
	if info.SID != "S-1-5-21-111-222-333" {
		t.Errorf("SID = %q, want S-1-5-21-111-222-333", info.SID)
	}
}

func TestLsarEnumerateAccounts_RoundTrip(t *testing.T) {
	sids := []rpcSID{
		{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{18}},             // S-1-5-18 (LOCAL SYSTEM)
		{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{32, 544}},        // BUILTIN\Administrators
		{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{21, 7, 8, 1105}}, // a domain account
	}
	pipe := scriptPipe(
		handleStatusStub(testHandle(0x10), ntStatusSuccess),
		accountEnumStub(0, sids, ntStatusSuccess),
	)
	l := NewLSARPCClient(pipe)
	got, err := l.EnumerateAccounts("")
	if err != nil {
		t.Fatalf("EnumerateAccounts: %v", err)
	}
	want := []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-21-7-8-1105"}
	if len(got) != len(want) {
		t.Fatalf("got %d SIDs, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sid[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestLsarEnumerateAccounts_MoreEntriesLoop(t *testing.T) {
	first := []rpcSID{{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{18}}}
	second := []rpcSID{{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{19}}}
	pipe := scriptPipe(
		handleStatusStub(testHandle(0x10), ntStatusSuccess),
		accountEnumStub(1, first, ntStatusMoreEntries), // pending → loop continues
		accountEnumStub(0, second, ntStatusSuccess),
	)
	l := NewLSARPCClient(pipe)
	got, err := l.EnumerateAccounts("")
	if err != nil {
		t.Fatalf("EnumerateAccounts: %v", err)
	}
	if len(got) != 2 || got[0] != "S-1-5-18" || got[1] != "S-1-5-19" {
		t.Errorf("paged enumeration = %v, want [S-1-5-18 S-1-5-19]", got)
	}
}

// --- error-path tests ----------------------------------------------------

func TestLsarOpenPolicy2_NonSuccessStatus(t *testing.T) {
	pipe := scriptPipe(handleStatusStub(testHandle(0x10), 0xC0000022)) // ACCESS_DENIED
	l := NewLSARPCClient(pipe)
	if _, err := l.QueryAccountDomain(""); err == nil {
		t.Error("QueryAccountDomain with ACCESS_DENIED open: expected an error")
	}
}

func TestLsarQuery_WrongDiscriminant(t *testing.T) {
	// A response tagged with a different POLICY_INFORMATION_CLASS must be
	// rejected, not silently mis-parsed.
	e := newNDREnc()
	e.u32(0x20000)
	e.u16(policyAccountDomainInformation + 1) // wrong tag
	e.u16(0)                                  // DomainName.Length = 0
	e.u16(0)                                  // MaximumLength
	e.u32(0)                                  // Buffer referent NULL
	e.u32(0)                                  // DomainSid referent NULL
	e.u32(ntStatusSuccess)
	pipe := scriptPipe(
		handleStatusStub(testHandle(0x10), ntStatusSuccess),
		e.buf,
	)
	l := NewLSARPCClient(pipe)
	if _, err := l.QueryAccountDomain(""); err == nil {
		t.Error("QueryAccountDomain with wrong discriminant: expected an error")
	}
}

func TestLsarBind_Framing(t *testing.T) {
	ack := []byte{5, 0, pduTypeBindAck, 0x03, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0}
	pipe := newFakePipe(ack)
	l := NewLSARPCClient(pipe)
	if err := l.Bind(); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	sent := pipe.written.Bytes()
	if len(sent) < 16 || sent[2] != pduTypeBind {
		t.Fatalf("did not send a BIND PDU: % x", sent)
	}
	lsa, _ := encodeUUID(LSARPCInterfaceUUID)
	if !bytes.Contains(sent, lsa) {
		t.Error("sent bind PDU lacks the LSARPC abstract-syntax UUID")
	}
}
