package recon

// Tests for the SAMR opnum chain and its NDR marshaling.
//
// HONESTY NOTE (mirrors samr.go): these tests establish INTERNAL CONSISTENCY
// only. Request stubs are asserted against hand-written literal bytes; response
// decoding is asserted against buffers produced by this package's own NDR
// encoder. Green tests here prove the encoder, the decoders and the documented
// wire layouts agree with each other — they do NOT prove conformance with a
// live Windows domain controller (none is reachable here).

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// --- response-PDU scripting helpers --------------------------------------

// responsePDU wraps an NDR stub in a single, last-fragment RESPONSE PDU.
func responsePDU(stub []byte) []byte {
	body := make([]byte, 0, 8+len(stub))
	body = le32(body, uint32(len(stub))) // alloc_hint
	body = le16(body, 0)                 // p_cont_id
	body = append(body, 0, 0)            // cancel_count + reserved
	body = append(body, stub...)
	return frame(pduTypeResponse, 0, body)
}

// scriptPipe concatenates several response PDUs so sequential reads serve one
// PDU per call() in order.
func scriptPipe(stubs ...[]byte) *fakePipe {
	var all []byte
	for _, s := range stubs {
		all = append(all, responsePDU(s)...)
	}
	return newFakePipe(all)
}

// --- response stub builders (mirror the decoders in samr.go) -------------

func connectStub(h samrHandle, status uint32) []byte {
	e := newNDREnc()
	e.raw(h[:])
	e.u32(status)
	return e.buf
}

func lookupStub(sid rpcSID, status uint32) []byte {
	e := newNDREnc()
	e.u32(0x20000) // inner unique pointer referent
	e.sid(sid)
	e.u32(status)
	return e.buf
}

func openDomainStub(h samrHandle, status uint32) []byte {
	e := newNDREnc()
	e.raw(h[:])
	e.u32(status)
	return e.buf
}

func passwordInfoStub(minLen, histLen uint16, props uint32, maxAge, minAge int64, status uint32) []byte {
	e := newNDREnc()
	e.u32(0x20000)            // buffer referent
	e.u16(domainInfoPassword) // union discriminant
	e.u16(minLen)
	e.u16(histLen)
	e.u32(props)
	e.u32(uint32(maxAge))               // OLD_LARGE_INTEGER LowPart
	e.u32(uint32(uint64(maxAge) >> 32)) // HighPart
	e.u32(uint32(minAge))
	e.u32(uint32(uint64(minAge) >> 32))
	e.u32(status)
	return e.buf
}

func lockoutInfoStub(dur, obs int64, thr uint16, status uint32) []byte {
	e := newNDREnc()
	e.u32(0x20000)           // buffer referent
	e.u16(domainInfoLockout) // union discriminant
	e.i64(dur)
	e.i64(obs)
	e.u16(thr)
	e.u32(status)
	return e.buf
}

// encEnumBuffer marshals a SAMPR_ENUMERATION_BUFFER exactly as decEnumBuffer
// reads it (inline RID+string headers, then deferred string buffers).
func encEnumBuffer(e *ndrEnc, entries []SAMRUser) {
	e.u32(0x30000)              // buffer referent
	e.u32(uint32(len(entries))) // EntriesRead
	e.u32(0x30004)              // array referent
	e.u32(uint32(len(entries))) // conformant MaximumCount
	for _, en := range entries {
		e.u32(en.RID)
		nm := utf16le(en.Name)
		e.u16(uint16(len(nm))) // Length (bytes)
		e.u16(uint16(len(nm))) // MaximumLength
		e.u32(0x40000)         // Buffer referent (nonzero)
	}
	for _, en := range entries {
		nm := utf16le(en.Name)
		nchars := uint32(len(nm) / 2)
		e.u32(nchars) // MaximumCount
		e.u32(0)      // Offset
		e.u32(nchars) // ActualCount
		e.raw(nm)
	}
}

func enumStub(enumCtx uint32, entries []SAMRUser, status uint32) []byte {
	e := newNDREnc()
	e.u32(enumCtx)
	encEnumBuffer(e, entries)
	e.u32(uint32(len(entries))) // CountReturned
	e.u32(status)
	return e.buf
}

func testHandle(seed byte) samrHandle {
	var h samrHandle
	for i := range h {
		h[i] = seed + byte(i)
	}
	return h
}

func testSID() rpcSID {
	return rpcSID{revision: 1, idAuth: [6]byte{0, 0, 0, 0, 0, 5}, subAuth: []uint32{21, 111, 222, 333}}
}

// requestStub extracts opnum + NDR stub from the first REQUEST PDU written.
func requestStub(t *testing.T, sent []byte) (uint16, []byte) {
	t.Helper()
	if len(sent) < 24 {
		t.Fatalf("request too short: % x", sent)
	}
	if sent[2] != pduTypeRequest {
		t.Fatalf("not a REQUEST PDU: type 0x%02x", sent[2])
	}
	fragLen := binary.LittleEndian.Uint16(sent[8:10])
	opnum := binary.LittleEndian.Uint16(sent[22:24])
	return opnum, sent[24:fragLen]
}

// --- request-layout tests ------------------------------------------------

func TestSamrConnect_RequestLayout(t *testing.T) {
	pipe := scriptPipe(connectStub(testHandle(0x10), ntStatusSuccess))
	c := NewSAMRClient(pipe)
	h, err := c.connect()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if h != testHandle(0x10) {
		t.Errorf("server handle = % x, want % x", h, testHandle(0x10))
	}
	opnum, stub := requestStub(t, pipe.written.Bytes())
	if opnum != opSamrConnect {
		t.Errorf("opnum = %d, want %d", opnum, opSamrConnect)
	}
	// ServerName = NULL pointer (0), DesiredAccess = MAXIMUM_ALLOWED.
	want := []byte{0, 0, 0, 0, 0x00, 0x00, 0x00, 0x02}
	if !bytes.Equal(stub, want) {
		t.Errorf("connect stub = % x, want % x", stub, want)
	}
}

func TestSamrLookupDomain_RequestLayout(t *testing.T) {
	pipe := scriptPipe(lookupStub(testSID(), ntStatusSuccess))
	c := NewSAMRClient(pipe)
	if _, err := c.lookupDomain(testHandle(0x10), "CORP"); err != nil {
		t.Fatalf("lookupDomain: %v", err)
	}
	opnum, stub := requestStub(t, pipe.written.Bytes())
	if opnum != opSamrLookupDomainInSamServer {
		t.Errorf("opnum = %d, want %d", opnum, opSamrLookupDomainInSamServer)
	}
	// 20-byte handle, then RPC_UNICODE_STRING for "CORP".
	sh := testHandle(0x10)
	if !bytes.HasPrefix(stub, sh[:]) {
		t.Fatalf("stub does not start with the server handle: % x", stub)
	}
	rest := stub[20:]
	corp := utf16le("CORP")
	byteLen := uint16(len(corp)) // 8
	if got := binary.LittleEndian.Uint16(rest[0:2]); got != byteLen {
		t.Errorf("Length = %d, want %d", got, byteLen)
	}
	if got := binary.LittleEndian.Uint16(rest[2:4]); got != byteLen {
		t.Errorf("MaximumLength = %d, want %d", got, byteLen)
	}
	if ref := binary.LittleEndian.Uint32(rest[4:8]); ref == 0 {
		t.Error("Buffer referent id is zero, want non-null")
	}
	// Deferred conformant-varying header: MaxCount=4, Offset=0, ActualCount=4.
	if mc := binary.LittleEndian.Uint32(rest[8:12]); mc != 4 {
		t.Errorf("MaximumCount = %d, want 4", mc)
	}
	if off := binary.LittleEndian.Uint32(rest[12:16]); off != 0 {
		t.Errorf("Offset = %d, want 0", off)
	}
	if ac := binary.LittleEndian.Uint32(rest[16:20]); ac != 4 {
		t.Errorf("ActualCount = %d, want 4", ac)
	}
	if !bytes.Equal(rest[20:20+len(corp)], corp) {
		t.Errorf("name bytes = % x, want % x", rest[20:20+len(corp)], corp)
	}
}

// --- full round-trip tests -----------------------------------------------

func TestQueryPasswordPolicy_RoundTrip(t *testing.T) {
	const days42 = int64(42) * hundredNsPerDay
	pipe := scriptPipe(
		connectStub(testHandle(0x10), ntStatusSuccess),
		lookupStub(testSID(), ntStatusSuccess),
		openDomainStub(testHandle(0x40), ntStatusSuccess),
		passwordInfoStub(12, 24, passwordComplex, -days42, 0, ntStatusSuccess),
		lockoutInfoStub(-1, -1, 5, ntStatusSuccess),
	)
	c := NewSAMRClient(pipe)
	pol, err := c.QueryPasswordPolicy("CORP")
	if err != nil {
		t.Fatalf("QueryPasswordPolicy: %v", err)
	}
	if pol.MinLength != 12 {
		t.Errorf("MinLength = %d, want 12", pol.MinLength)
	}
	if pol.HistoryLength != 24 {
		t.Errorf("HistoryLength = %d, want 24", pol.HistoryLength)
	}
	if !pol.Complexity {
		t.Error("Complexity = false, want true")
	}
	if pol.MaxAgeDays != 42 {
		t.Errorf("MaxAgeDays = %d, want 42", pol.MaxAgeDays)
	}
	if pol.MinAgeDays != 0 {
		t.Errorf("MinAgeDays = %d, want 0", pol.MinAgeDays)
	}
	if pol.LockoutThresh != 5 {
		t.Errorf("LockoutThresh = %d, want 5", pol.LockoutThresh)
	}
}

func TestEnumerateUsers_RoundTrip(t *testing.T) {
	want := []SAMRUser{
		{RID: 500, Name: "Administrator"},
		{RID: 1103, Name: "svc_backup"},
		{RID: 1104, Name: "j.müller"}, // non-ASCII → UTF-16 round-trip
	}
	pipe := scriptPipe(
		connectStub(testHandle(0x10), ntStatusSuccess),
		lookupStub(testSID(), ntStatusSuccess),
		openDomainStub(testHandle(0x40), ntStatusSuccess),
		enumStub(0, want, ntStatusSuccess),
	)
	c := NewSAMRClient(pipe)
	got, err := c.EnumerateUsers("CORP")
	if err != nil {
		t.Fatalf("EnumerateUsers: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d users, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("user[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestEnumerateUsers_MoreEntriesLoop(t *testing.T) {
	first := []SAMRUser{{RID: 500, Name: "Administrator"}}
	second := []SAMRUser{{RID: 1103, Name: "svc_backup"}}
	pipe := scriptPipe(
		connectStub(testHandle(0x10), ntStatusSuccess),
		lookupStub(testSID(), ntStatusSuccess),
		openDomainStub(testHandle(0x40), ntStatusSuccess),
		enumStub(1, first, ntStatusMoreEntries), // more pending → loop continues
		enumStub(0, second, ntStatusSuccess),
	)
	c := NewSAMRClient(pipe)
	got, err := c.EnumerateUsers("CORP")
	if err != nil {
		t.Fatalf("EnumerateUsers: %v", err)
	}
	if len(got) != 2 || got[0].Name != "Administrator" || got[1].Name != "svc_backup" {
		t.Errorf("paged enumeration = %+v, want the two accounts in order", got)
	}
}

func TestEnumerateDomains_RoundTrip(t *testing.T) {
	pipe := scriptPipe(
		connectStub(testHandle(0x10), ntStatusSuccess),
		enumStub(0, []SAMRUser{{Name: "CORP"}, {Name: "Builtin"}}, ntStatusSuccess),
	)
	c := NewSAMRClient(pipe)
	names, err := c.EnumerateDomains()
	if err != nil {
		t.Fatalf("EnumerateDomains: %v", err)
	}
	if len(names) != 2 || names[0] != "CORP" || names[1] != "Builtin" {
		t.Errorf("domains = %v, want [CORP Builtin]", names)
	}
}

// --- error-path tests ----------------------------------------------------

func TestSamrCall_PropagatesFault(t *testing.T) {
	// A FAULT PDU must surface as an error, never as a zero-valued success.
	body := make([]byte, 0, 24)
	body = le32(body, 0)          // alloc_hint
	body = le16(body, 0)          // p_cont_id
	body = append(body, 0, 0)     // cancel_count + reserved
	body = le32(body, 0x00000005) // status = ACCESS_DENIED-ish
	body = le32(body, 0)          // reserved
	faultPDU := frame(pduTypeFault, 0, body)

	c := NewSAMRClient(newFakePipe(faultPDU))
	if _, err := c.connect(); err == nil {
		t.Error("connect against a FAULT PDU: expected an error")
	}
}

func TestSamrConnect_NonSuccessStatus(t *testing.T) {
	pipe := scriptPipe(connectStub(testHandle(0x10), 0xC0000022)) // STATUS_ACCESS_DENIED
	c := NewSAMRClient(pipe)
	if _, err := c.connect(); err == nil {
		t.Error("connect with ACCESS_DENIED status: expected an error")
	}
}

func TestReadResponseStub_Reassembles(t *testing.T) {
	// Two RESPONSE PDUs, only the second carrying pfcLastFrag, must reassemble
	// into one contiguous stub.
	mk := func(stub []byte, flags byte) []byte {
		body := make([]byte, 0, 8+len(stub))
		body = le32(body, uint32(len(stub)))
		body = le16(body, 0)
		body = append(body, 0, 0)
		body = append(body, stub...)
		total := 16 + len(body)
		hdr := []byte{5, 0, pduTypeResponse, flags, 0x10, 0, 0, 0}
		hdr = le16(hdr, uint16(total))
		hdr = le16(hdr, 0)
		hdr = le32(hdr, 0)
		return append(hdr, body...)
	}
	pipe := newFakePipe(append(
		mk([]byte{0xaa, 0xbb}, pfcFirstFrag),
		mk([]byte{0xcc, 0xdd}, pfcLastFrag)...,
	))
	c := NewSAMRClient(pipe)
	stub, err := c.readResponseStub()
	if err != nil {
		t.Fatalf("readResponseStub: %v", err)
	}
	if !bytes.Equal(stub, []byte{0xaa, 0xbb, 0xcc, 0xdd}) {
		t.Errorf("reassembled stub = % x, want aa bb cc dd", stub)
	}
}
