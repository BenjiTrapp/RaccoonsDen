package relayscan

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// fakeSMB2Server answers a single NEGOTIATE per connection with the given
// SecurityMode signing posture.
func fakeSMB2Server(t *testing.T, securityMode uint16) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Read the request frame so the client's Write completes.
				var thdr [4]byte
				if _, err := io.ReadFull(c, thdr[:]); err != nil {
					return
				}
				n := int(thdr[1])<<16 | int(thdr[2])<<8 | int(thdr[3])
				io.CopyN(io.Discard, c, int64(n))
				c.Write(buildFakeNegotiateResponse(securityMode))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func buildFakeNegotiateResponse(securityMode uint16) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(hdr[4:6], 64)
	binary.LittleEndian.PutUint16(hdr[12:14], smb2CmdNegotiate)
	binary.LittleEndian.PutUint32(hdr[16:20], smb2FlagResponse)

	body := make([]byte, 64)
	binary.LittleEndian.PutUint16(body[0:2], 65)
	binary.LittleEndian.PutUint16(body[2:4], securityMode)
	binary.LittleEndian.PutUint16(body[4:6], 0x0210) // DialectRevision

	smb := append(hdr, body...)
	frame := make([]byte, 4+len(smb))
	frame[1] = byte(len(smb) >> 16)
	frame[2] = byte(len(smb) >> 8)
	frame[3] = byte(len(smb))
	copy(frame[4:], smb)
	return frame
}

func TestProbeSMB2SigningNotRequired(t *testing.T) {
	addr := fakeSMB2Server(t, smb2SigningEnabled) // enabled but NOT required
	res, err := ProbeSMB2Signing(addr, 3*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.SigningRequired {
		t.Fatal("signing reported required when only enabled")
	}
	if !res.Relayable() {
		t.Fatal("host with signing-not-required must be relayable")
	}
	if res.DialectRevision != 0x0210 {
		t.Fatalf("dialect = 0x%04x, want 0x0210", res.DialectRevision)
	}
}

func TestProbeSMB2SigningRequired(t *testing.T) {
	addr := fakeSMB2Server(t, smb2SigningEnabled|smb2SigningRequired)
	res, err := ProbeSMB2Signing(addr, 3*time.Second)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if !res.SigningRequired {
		t.Fatal("signing-required flag not detected")
	}
	if res.Relayable() {
		t.Fatal("host enforcing signing must NOT be relayable")
	}
}

func TestParseSMB2RejectsNonSMB2(t *testing.T) {
	junk := make([]byte, 128)
	copy(junk, []byte("HTTP/1.1 200 OK"))
	if _, err := parseSMB2NegotiateResponse(junk); err == nil {
		t.Fatal("parser accepted non-SMB2 bytes")
	}
}

func TestBuildNegotiateRoundTrips(t *testing.T) {
	// A request we build should be parseable as an SMB2 message frame length.
	frame := buildSMB2Negotiate()
	n := int(frame[1])<<16 | int(frame[2])<<8 | int(frame[3])
	if n != len(frame)-4 {
		t.Fatalf("frame length field %d, want %d", n, len(frame)-4)
	}
	if string(frame[4:8]) != string(smb2ProtocolID) {
		t.Fatal("request missing SMB2 protocol id")
	}
}
