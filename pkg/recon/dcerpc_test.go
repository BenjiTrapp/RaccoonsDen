package recon

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestEncodeUUID_NDRTransferSyntax(t *testing.T) {
	// The NDR transfer syntax in DCE wire form is a well-known constant; the
	// first three fields are byte-swapped, the last two preserved.
	got, err := encodeUUID(ndrTransferSyntax)
	if err != nil {
		t.Fatalf("encodeUUID: %v", err)
	}
	want := []byte{
		0x04, 0x5d, 0x88, 0x8a, // time_low  (8a885d04 LE)
		0xeb, 0x1c, // time_mid  (1ceb LE)
		0xc9, 0x11, // time_hi   (11c9 LE)
		0x9f, 0xe8, // clock_seq (preserved)
		0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, // node (preserved)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("encodeUUID(NDR) = % x, want % x", got, want)
	}
}

func TestEncodeUUID_Errors(t *testing.T) {
	for _, bad := range []string{"", "not-a-uuid", "12345778-1234-abcd-ef00", "zzz-1-2-3-4"} {
		if _, err := encodeUUID(bad); err == nil {
			t.Errorf("encodeUUID(%q): expected error", bad)
		}
	}
}

func TestBuildBindPDU_Layout(t *testing.T) {
	pdu, err := buildBindPDU(1, rpcSyntax{uuid: SAMRInterfaceUUID, major: 1, minor: 0})
	if err != nil {
		t.Fatalf("buildBindPDU: %v", err)
	}
	// Common header.
	if pdu[0] != 5 || pdu[1] != 0 {
		t.Errorf("rpc version = %d.%d, want 5.0", pdu[0], pdu[1])
	}
	if pdu[2] != pduTypeBind {
		t.Errorf("PDU type = 0x%02x, want BIND 0x%02x", pdu[2], pduTypeBind)
	}
	if pdu[3] != (pfcFirstFrag | pfcLastFrag) {
		t.Errorf("pfc_flags = 0x%02x, want 0x%02x", pdu[3], pfcFirstFrag|pfcLastFrag)
	}
	if !bytes.Equal(pdu[4:8], []byte{0x10, 0x00, 0x00, 0x00}) {
		t.Errorf("packed_drep = % x, want 10 00 00 00", pdu[4:8])
	}
	fragLen := binary.LittleEndian.Uint16(pdu[8:10])
	if int(fragLen) != len(pdu) {
		t.Errorf("frag_length = %d, want %d", fragLen, len(pdu))
	}
	if callID := binary.LittleEndian.Uint32(pdu[12:16]); callID != 1 {
		t.Errorf("call_id = %d, want 1", callID)
	}
	// n_context_elem must be exactly 1.
	if pdu[24] != 1 {
		t.Errorf("n_context_elem = %d, want 1", pdu[24])
	}
	// The SAMR abstract-syntax UUID must appear in DCE wire form.
	samr, _ := encodeUUID(SAMRInterfaceUUID)
	if !bytes.Contains(pdu, samr) {
		t.Error("SAMR abstract-syntax UUID not found in bind PDU")
	}
	// The NDR transfer-syntax UUID + version 2 must appear.
	ndr, _ := encodeUUID(ndrTransferSyntax)
	if !bytes.Contains(pdu, ndr) {
		t.Error("NDR transfer-syntax UUID not found in bind PDU")
	}
}

func TestBuildRequestPDU_Layout(t *testing.T) {
	stub := []byte{0xde, 0xad, 0xbe, 0xef}
	pdu := buildRequestPDU(7, opSamrEnumerateUsersInDomain, stub)
	if pdu[2] != pduTypeRequest {
		t.Errorf("PDU type = 0x%02x, want REQUEST 0x00", pdu[2])
	}
	if callID := binary.LittleEndian.Uint32(pdu[12:16]); callID != 7 {
		t.Errorf("call_id = %d, want 7", callID)
	}
	if allocHint := binary.LittleEndian.Uint32(pdu[16:20]); allocHint != uint32(len(stub)) {
		t.Errorf("alloc_hint = %d, want %d", allocHint, len(stub))
	}
	if opnum := binary.LittleEndian.Uint16(pdu[22:24]); opnum != opSamrEnumerateUsersInDomain {
		t.Errorf("opnum = %d, want %d", opnum, opSamrEnumerateUsersInDomain)
	}
	if !bytes.HasSuffix(pdu, stub) {
		t.Error("stub not appended at end of request PDU")
	}
}

func TestBindAccepted(t *testing.T) {
	ack := []byte{5, 0, pduTypeBindAck, 0x03, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	if ok, err := bindAccepted(ack); err != nil || !ok {
		t.Errorf("BIND_ACK: ok=%v err=%v, want true/nil", ok, err)
	}
	nak := []byte{5, 0, pduTypeBindNak, 0x03, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	if ok, err := bindAccepted(nak); err == nil || ok {
		t.Errorf("BIND_NAK: ok=%v err=%v, want false/err", ok, err)
	}
	if _, err := bindAccepted([]byte{1, 2}); err == nil {
		t.Error("short PDU: expected error")
	}
}

// fakePipe is an in-memory io.ReadWriteCloser: it captures everything written
// and serves a preset response to reads.
type fakePipe struct {
	written  bytes.Buffer
	response *bytes.Reader
	closed   bool
}

func newFakePipe(response []byte) *fakePipe {
	return &fakePipe{response: bytes.NewReader(response)}
}
func (p *fakePipe) Write(b []byte) (int, error) { return p.written.Write(b) }
func (p *fakePipe) Read(b []byte) (int, error) {
	n, err := p.response.Read(b)
	if err == io.EOF && n > 0 {
		return n, nil
	}
	return n, err
}
func (p *fakePipe) Close() error { p.closed = true; return nil }

func TestSAMRClient_Bind_FramingAccept(t *testing.T) {
	ack := []byte{5, 0, pduTypeBindAck, 0x03, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0}
	pipe := newFakePipe(ack)
	c := NewSAMRClient(pipe)
	if err := c.Bind(); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// It must have written a well-formed SAMR BIND PDU.
	sent := pipe.written.Bytes()
	if len(sent) < 16 || sent[2] != pduTypeBind {
		t.Fatalf("did not send a BIND PDU: % x", sent)
	}
	samr, _ := encodeUUID(SAMRInterfaceUUID)
	if !bytes.Contains(sent, samr) {
		t.Error("sent bind PDU lacks the SAMR abstract-syntax UUID")
	}
}

func TestSAMRClient_Bind_FramingReject(t *testing.T) {
	nak := []byte{5, 0, pduTypeBindNak, 0x03, 0x10, 0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0}
	c := NewSAMRClient(newFakePipe(nak))
	if err := c.Bind(); err == nil {
		t.Error("Bind against BIND_NAK: expected error")
	}
}

// The SAMR opnums are no longer a blanket rest-gap: they are spec-implemented
// and exercised (request layout + response round-trip) in samr_ndr_test.go.
// ErrNotImplemented is retained for the still-unimplemented opnums (close
// handle, LSARPC/SRVSVC), so a bare assertion that it still exists is enough.
func TestErrNotImplemented_Retained(t *testing.T) {
	if ErrNotImplemented == nil {
		t.Fatal("ErrNotImplemented sentinel was removed")
	}
}
