package recon

// Tests for the SRVSVC opnum chain and its NDR marshaling.
//
// HONESTY NOTE (mirrors srvsvc.go): INTERNAL CONSISTENCY only — request stubs
// vs. literal bytes, response decoders vs. this package's own encoder. Not
// conformance with a live Server service.

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// emitWideZ writes a NUL-terminated conformant-varying WCHAR array exactly as
// deferredWideStringZ reads it.
func emitWideZ(e *ndrEnc, s string) {
	u := append(utf16le(s), 0, 0) // append the NUL terminator
	nchars := uint32(len(u) / 2)
	e.u32(nchars) // MaximumCount
	e.u32(0)      // Offset
	e.u32(nchars) // ActualCount
	e.raw(u)
}

// shareEnumStub marshals a NetrShareEnum(level 1) response.
func shareEnumStub(shares []ShareInfo, resume, status uint32) []byte {
	e := newNDREnc()
	e.u32(shareInfoLevel1) // Level
	e.u32(shareInfoLevel1) // union discriminant
	e.u32(0x60000)         // container referent
	e.u32(uint32(len(shares)))
	e.u32(0x60004) // Buffer referent
	e.u32(uint32(len(shares)))
	for i, s := range shares {
		e.u32(0x70000 + uint32(2*i)) // netname referent (nonzero)
		e.u32(s.Type)
		if s.Remark != "" {
			e.u32(0x70001 + uint32(2*i)) // remark referent (nonzero)
		} else {
			e.u32(0) // no remark
		}
	}
	for _, s := range shares {
		emitWideZ(e, s.Name)
		if s.Remark != "" {
			emitWideZ(e, s.Remark)
		}
	}
	e.u32(uint32(len(shares))) // TotalEntries
	e.u32(0x80000)             // ResumeHandle referent
	e.u32(resume)
	e.u32(status)
	return e.buf
}

// sessionEnumStub marshals a NetrSessionEnum(level 10) response.
func sessionEnumStub(sessions []SessionInfo, resume, status uint32) []byte {
	e := newNDREnc()
	e.u32(sessionInfoLevel10) // Level
	e.u32(sessionInfoLevel10) // union discriminant
	e.u32(0x60000)            // container referent
	e.u32(uint32(len(sessions)))
	e.u32(0x60004) // Buffer referent
	e.u32(uint32(len(sessions)))
	for i, s := range sessions {
		e.u32(0x70000 + uint32(2*i)) // Cname referent
		e.u32(0x70001 + uint32(2*i)) // Uname referent
		e.u32(s.ActiveSecs)
		e.u32(s.IdleSecs)
	}
	for _, s := range sessions {
		emitWideZ(e, s.Client)
		emitWideZ(e, s.User)
	}
	e.u32(uint32(len(sessions))) // TotalEntries
	e.u32(0x80000)               // ResumeHandle referent
	e.u32(resume)
	e.u32(status)
	return e.buf
}

// --- request-layout tests ------------------------------------------------

func TestNetrShareEnum_RequestLayout(t *testing.T) {
	pipe := scriptPipe(shareEnumStub(nil, 0, nerrSuccess))
	s := NewSRVSVCClient(pipe)
	if _, err := s.EnumerateShares(""); err != nil {
		t.Fatalf("EnumerateShares: %v", err)
	}
	opnum, stub := requestStub(t, pipe.written.Bytes())
	if opnum != opNetrShareEnum {
		t.Errorf("opnum = %d, want %d (NetrShareEnum)", opnum, opNetrShareEnum)
	}
	u := func(off int) uint32 { return binary.LittleEndian.Uint32(stub[off : off+4]) }
	if u(0) != 0 {
		t.Errorf("ServerName ptr = %#x, want NULL", u(0))
	}
	if u(4) != shareInfoLevel1 || u(8) != shareInfoLevel1 {
		t.Errorf("Level/discriminant = %d/%d, want 1/1", u(4), u(8))
	}
	if u(12) == 0 {
		t.Error("SHARE_INFO_1_CONTAINER referent is NULL, want non-null")
	}
	if u(16) != maxPreferredLength {
		t.Errorf("PreferedMaximumLength = %#x, want 0xffffffff", u(16))
	}
	if u(20) == 0 {
		t.Error("ResumeHandle referent is NULL, want non-null")
	}
	// Deferred: container {EntriesRead=0, Buffer=0}, then ResumeHandle value 0.
	if u(24) != 0 || u(28) != 0 || u(32) != 0 {
		t.Errorf("deferred tail = %d/%d/%d, want 0/0/0", u(24), u(28), u(32))
	}
}

func TestNetrSessionEnum_RequestLayout(t *testing.T) {
	pipe := scriptPipe(sessionEnumStub(nil, 0, nerrSuccess))
	s := NewSRVSVCClient(pipe)
	if _, err := s.EnumerateSessions(""); err != nil {
		t.Fatalf("EnumerateSessions: %v", err)
	}
	opnum, stub := requestStub(t, pipe.written.Bytes())
	if opnum != opNetrSessionEnum {
		t.Errorf("opnum = %d, want %d (NetrSessionEnum)", opnum, opNetrSessionEnum)
	}
	u := func(off int) uint32 { return binary.LittleEndian.Uint32(stub[off : off+4]) }
	// ServerName, ClientName, UserName all NULL.
	if u(0) != 0 || u(4) != 0 || u(8) != 0 {
		t.Errorf("Server/Client/User ptrs = %d/%d/%d, want all NULL", u(0), u(4), u(8))
	}
	if u(12) != sessionInfoLevel10 || u(16) != sessionInfoLevel10 {
		t.Errorf("Level/discriminant = %d/%d, want 10/10", u(12), u(16))
	}
	if u(20) == 0 {
		t.Error("SESSION_INFO_10_CONTAINER referent is NULL, want non-null")
	}
	if u(24) != maxPreferredLength {
		t.Errorf("PreferedMaximumLength = %#x, want 0xffffffff", u(24))
	}
}

// --- full round-trip tests -----------------------------------------------

func TestEnumerateShares_RoundTrip(t *testing.T) {
	want := []ShareInfo{
		{Name: "ADMIN$", Type: 0x80000000, Remark: "Remote Admin"},
		{Name: "C$", Type: 0x80000000, Remark: "Default share"},
		{Name: "Public", Type: 0, Remark: ""}, // disk share, no remark
	}
	pipe := scriptPipe(shareEnumStub(want, 0, nerrSuccess))
	s := NewSRVSVCClient(pipe)
	got, err := s.EnumerateShares("")
	if err != nil {
		t.Fatalf("EnumerateShares: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d shares, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("share[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestEnumerateSessions_RoundTrip(t *testing.T) {
	want := []SessionInfo{
		{Client: "\\\\10.0.0.5", User: "administrator", ActiveSecs: 3600, IdleSecs: 12},
		{Client: "\\\\WK01", User: "j.müller", ActiveSecs: 42, IdleSecs: 0}, // non-ASCII
	}
	pipe := scriptPipe(sessionEnumStub(want, 0, nerrSuccess))
	s := NewSRVSVCClient(pipe)
	got, err := s.EnumerateSessions("")
	if err != nil {
		t.Fatalf("EnumerateSessions: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d sessions, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("session[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestEnumerateShares_MoreDataLoop(t *testing.T) {
	first := []ShareInfo{{Name: "ADMIN$", Type: 0x80000000, Remark: "Remote Admin"}}
	second := []ShareInfo{{Name: "NETLOGON", Type: 0, Remark: "Logon server share"}}
	pipe := scriptPipe(
		shareEnumStub(first, 0x99, errorMoreData), // more pending → loop continues, resume 0x99
		shareEnumStub(second, 0, nerrSuccess),
	)
	s := NewSRVSVCClient(pipe)
	got, err := s.EnumerateShares("")
	if err != nil {
		t.Fatalf("EnumerateShares: %v", err)
	}
	if len(got) != 2 || got[0].Name != "ADMIN$" || got[1].Name != "NETLOGON" {
		t.Errorf("paged shares = %+v, want the two shares in order", got)
	}
	// The second request must have carried the resume handle 0x99.
	sent := pipe.written.Bytes()
	firstLen := int(binary.LittleEndian.Uint16(sent[8:10]))
	_, stub := requestStub(t, sent[firstLen:])
	if resume := binary.LittleEndian.Uint32(stub[len(stub)-4:]); resume != 0x99 {
		t.Errorf("second request resume handle = %#x, want 0x99", resume)
	}
}

// --- error-path tests ----------------------------------------------------

func TestNetrShareEnum_NonSuccessStatus(t *testing.T) {
	pipe := scriptPipe(shareEnumStub(nil, 0, 5)) // ERROR_ACCESS_DENIED
	s := NewSRVSVCClient(pipe)
	if _, err := s.EnumerateShares(""); err == nil {
		t.Error("EnumerateShares with ACCESS_DENIED: expected an error")
	}
}

func TestSrvsvcBind_Framing(t *testing.T) {
	ack := []byte{5, 0, pduTypeBindAck, 0x03, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0}
	pipe := newFakePipe(ack)
	s := NewSRVSVCClient(pipe)
	if err := s.Bind(); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	sent := pipe.written.Bytes()
	if len(sent) < 16 || sent[2] != pduTypeBind {
		t.Fatalf("did not send a BIND PDU: % x", sent)
	}
	srvsvc, _ := encodeUUID(SRVSVCInterfaceUUID)
	if !bytes.Contains(sent, srvsvc) {
		t.Error("sent bind PDU lacks the SRVSVC abstract-syntax UUID")
	}
}
