package relayscan

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// SMB2 constants (MS-SMB2). Only what the NEGOTIATE probe needs.
const (
	smb2SigningEnabled  = 0x0001 // SMB2_NEGOTIATE_SIGNING_ENABLED
	smb2SigningRequired = 0x0002 // SMB2_NEGOTIATE_SIGNING_REQUIRED
	smb2CmdNegotiate    = 0x0000
	smb2FlagResponse    = 0x00000001 // SMB2_FLAGS_SERVER_TO_REDIR
)

// smb2ProtocolID is the 4-byte SMB2 marker (0xFE 'S' 'M' 'B').
var smb2ProtocolID = []byte{0xFE, 'S', 'M', 'B'}

// SMB2Result is the outcome of an SMB2 signing probe.
type SMB2Result struct {
	DialectRevision uint16
	SigningEnabled  bool // server supports signing
	SigningRequired bool // server ENFORCES signing → NOT a relay target
}

// Relayable reports whether the host is an SMB relay target: reachable, speaks
// SMB2, and does NOT require signing.
func (r *SMB2Result) Relayable() bool { return r != nil && !r.SigningRequired }

// ProbeSMB2Signing connects to host:445 (or host as-is if it carries a port),
// performs an SMB2 NEGOTIATE, and reports the server's signing posture. This is
// the highest-value relay signal: SMB signing not required == the host can be
// used as an SMB relay target.
func ProbeSMB2Signing(host string, timeout time.Duration) (*SMB2Result, error) {
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "445")
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if timeout > 0 {
		conn.SetDeadline(time.Now().Add(timeout))
	}
	return negotiateSMB2(conn)
}

// ProbeSMB2SigningConn runs the SMB2 signing probe over a caller-supplied
// connection (e.g. a `--via` mesh tunnel) instead of dialing directly. The
// caller owns conn and must close it. timeout, when >0, sets a read/write
// deadline for the single NEGOTIATE exchange.
func ProbeSMB2SigningConn(conn net.Conn, timeout time.Duration) (*SMB2Result, error) {
	if timeout > 0 {
		conn.SetDeadline(time.Now().Add(timeout))
	}
	return negotiateSMB2(conn)
}

// negotiateSMB2 drives one SMB2 NEGOTIATE exchange over conn and parses the
// server's SecurityMode. Split out so tests can drive it over any net.Conn.
func negotiateSMB2(conn net.Conn) (*SMB2Result, error) {
	if _, err := conn.Write(buildSMB2Negotiate()); err != nil {
		return nil, fmt.Errorf("relayscan: smb2 write: %w", err)
	}
	msg, err := readSMB2Message(conn)
	if err != nil {
		return nil, err
	}
	return parseSMB2NegotiateResponse(msg)
}

// buildSMB2Negotiate builds a Direct-TCP-framed SMB2 NEGOTIATE request offering
// dialects 2.0.2 … 3.0.2 with client signing enabled.
func buildSMB2Negotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}

	hdr := make([]byte, 64)
	copy(hdr[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(hdr[4:6], 64) // StructureSize
	binary.LittleEndian.PutUint16(hdr[12:14], smb2CmdNegotiate)
	binary.LittleEndian.PutUint16(hdr[14:16], 1) // CreditRequest
	binary.LittleEndian.PutUint64(hdr[24:32], 0) // MessageId = 0

	body := make([]byte, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(body[0:2], 36) // StructureSize
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:6], smb2SigningEnabled) // client SecurityMode
	// Capabilities (8), ClientGuid (16), ClientStartTime (32) left zero.
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(body[36+2*i:], d)
	}

	smb := append(hdr, body...)
	// Direct TCP transport header: 1 zero byte + 24-bit big-endian length.
	frame := make([]byte, 4+len(smb))
	frame[0] = 0
	frame[1] = byte(len(smb) >> 16)
	frame[2] = byte(len(smb) >> 8)
	frame[3] = byte(len(smb))
	copy(frame[4:], smb)
	return frame
}

// readSMB2Message reads one Direct-TCP-framed SMB2 message and returns the SMB2
// bytes (without the 4-byte transport header).
func readSMB2Message(conn net.Conn) ([]byte, error) {
	var thdr [4]byte
	if _, err := io.ReadFull(conn, thdr[:]); err != nil {
		return nil, fmt.Errorf("relayscan: smb2 read frame header: %w", err)
	}
	n := int(thdr[1])<<16 | int(thdr[2])<<8 | int(thdr[3])
	if n < 64 || n > 1<<20 {
		return nil, fmt.Errorf("relayscan: implausible smb2 frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("relayscan: smb2 read body: %w", err)
	}
	return buf, nil
}

// parseSMB2NegotiateResponse validates an SMB2 NEGOTIATE response and extracts
// the server's SecurityMode signing flags.
func parseSMB2NegotiateResponse(msg []byte) (*SMB2Result, error) {
	if len(msg) < 64+4 {
		return nil, fmt.Errorf("relayscan: smb2 response too short (%d)", len(msg))
	}
	if string(msg[0:4]) != string(smb2ProtocolID) {
		return nil, fmt.Errorf("relayscan: not an SMB2 response")
	}
	if cmd := binary.LittleEndian.Uint16(msg[12:14]); cmd != smb2CmdNegotiate {
		return nil, fmt.Errorf("relayscan: unexpected SMB2 command 0x%04x", cmd)
	}
	flags := binary.LittleEndian.Uint32(msg[16:20])
	if flags&smb2FlagResponse == 0 {
		return nil, fmt.Errorf("relayscan: SMB2 message is not a server response")
	}

	body := msg[64:]
	if sz := binary.LittleEndian.Uint16(body[0:2]); sz != 65 {
		return nil, fmt.Errorf("relayscan: unexpected NEGOTIATE response StructureSize %d", sz)
	}
	securityMode := binary.LittleEndian.Uint16(body[2:4])
	dialect := binary.LittleEndian.Uint16(body[4:6])
	return &SMB2Result{
		DialectRevision: dialect,
		SigningEnabled:  securityMode&smb2SigningEnabled != 0,
		SigningRequired: securityMode&smb2SigningRequired != 0,
	}, nil
}
