package relay

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// buildClientSMB2Header builds a 64-byte SMB2 REQUEST header (no response flag).
func buildClientSMB2Header(cmd uint16, msgID, sessionID uint64) []byte {
	h := make([]byte, smb2HeaderLen)
	copy(h[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(h[4:6], smb2HeaderLen)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	binary.LittleEndian.PutUint64(h[40:48], sessionID)
	return h
}

// buildClientSessionSetup frames a SESSION_SETUP request carrying secbuf.
func buildClientSessionSetup(msgID, sessionID uint64, secbuf []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25) // StructureSize
	secOff := smb2HeaderLen + 24
	binary.LittleEndian.PutUint16(body[12:14], uint16(secOff))
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(secbuf)))
	msg := append(buildClientSMB2Header(smb2CmdSessionSetup, msgID, sessionID), body...)
	return append(msg, secbuf...)
}

// respSecBuffer extracts the security buffer from a SESSION_SETUP response.
func respSecBuffer(t *testing.T, msg []byte) []byte {
	t.Helper()
	if len(msg) < smb2HeaderLen+8 {
		t.Fatalf("session setup response too short: %d", len(msg))
	}
	body := msg[smb2HeaderLen:]
	off := int(binary.LittleEndian.Uint16(body[4:6]))
	l := int(binary.LittleEndian.Uint16(body[6:8]))
	if off+l > len(msg) {
		t.Fatalf("response secbuffer out of range")
	}
	return msg[off : off+l]
}

func respStatus(msg []byte) uint32 { return binary.LittleEndian.Uint32(msg[8:12]) }

func TestSMB2CaptureEndToEnd(t *testing.T) {
	challenge := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	ft := &fakeTarget{challenge: challenge}
	mgr := NewManager()
	srv := NewSMB2CaptureServer(func() (Target, error) { return ft, nil }, mgr, nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// 1. NEGOTIATE (header-only is sufficient — the server ignores the body).
	if err := writeNetBIOS(conn, buildClientSMB2Header(smb2CmdNegotiate, 1, 0)); err != nil {
		t.Fatal(err)
	}
	negResp, err := readNetBIOS(conn)
	if err != nil {
		t.Fatalf("read negotiate response: %v", err)
	}
	if respStatus(negResp) != statusSuccess {
		t.Fatalf("negotiate status = %#x", respStatus(negResp))
	}

	// 2. SESSION_SETUP with SPNEGO-wrapped Type-1.
	type1 := buildNTLM(MsgNegotiate, nil)
	if err := writeNetBIOS(conn, buildClientSessionSetup(2, 0, clientNegTokenInit(type1))); err != nil {
		t.Fatal(err)
	}
	ssResp, err := readNetBIOS(conn)
	if err != nil {
		t.Fatalf("read session setup #1 response: %v", err)
	}
	if respStatus(ssResp) != statusMoreProcessing {
		t.Fatalf("session setup #1 status = %#x, want MORE_PROCESSING", respStatus(ssResp))
	}
	// The server must have relayed the target's Type-2 challenge back to us.
	type2, err := spnegoExtractNTLM(respSecBuffer(t, ssResp))
	if err != nil {
		t.Fatalf("extract Type-2: %v", err)
	}
	c, err := ServerChallenge(type2)
	if err != nil {
		t.Fatalf("server challenge: %v", err)
	}
	if c != [8]byte(challenge) {
		t.Fatalf("relayed challenge mismatch: got %x want %x", c, challenge)
	}
	if !bytesEqual(ft.gotType1, type1) {
		t.Fatal("target did not receive the victim's Type-1")
	}

	// Echo back the SessionId the server assigned.
	sessionID := binary.LittleEndian.Uint64(ssResp[40:48])
	if sessionID == 0 {
		t.Fatal("server assigned a zero SessionId")
	}

	// 3. SESSION_SETUP with SPNEGO-wrapped Type-3.
	type3 := buildNTLM(MsgAuthenticate, nil)
	setup3 := buildClientSessionSetup(3, sessionID, spnegoNegTokenResp(spnegoAcceptIncomplete, false, type3))
	if err := writeNetBIOS(conn, setup3); err != nil {
		t.Fatal(err)
	}
	finalResp, err := readNetBIOS(conn)
	if err != nil {
		t.Fatalf("read session setup #2 response: %v", err)
	}
	if respStatus(finalResp) != statusSuccess {
		t.Fatalf("session setup #2 status = %#x, want SUCCESS", respStatus(finalResp))
	}

	// The relay must now be a registered, authenticated session.
	if !bytesEqual(ft.gotType3, type3) {
		t.Fatal("target did not receive the victim's Type-3")
	}
	sessions := mgr.List()
	if len(sessions) != 1 {
		t.Fatalf("manager has %d sessions, want 1", len(sessions))
	}
	if sessions[0].Challenge != "1122334455667788" {
		t.Fatalf("registered session challenge = %s", sessions[0].Challenge)
	}
}

func TestSMB2CaptureRejectsAuthBeforeNegotiate(t *testing.T) {
	mgr := NewManager()
	srv := NewSMB2CaptureServer(
		func() (Target, error) { return &fakeTarget{challenge: make([]byte, 8)}, nil }, mgr, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// A Type-3 with no prior Type-1 must be refused, and nothing registered.
	type3 := buildNTLM(MsgAuthenticate, nil)
	if err := writeNetBIOS(conn, buildClientSessionSetup(1, 0, spnegoNegTokenResp(spnegoAcceptIncomplete, false, type3))); err != nil {
		t.Fatal(err)
	}
	resp, err := readNetBIOS(conn)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if respStatus(resp) == statusSuccess {
		t.Fatal("server accepted auth without a prior negotiate")
	}
	if len(mgr.List()) != 0 {
		t.Fatal("no session should be registered")
	}
}
