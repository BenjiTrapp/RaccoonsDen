// Package rdp is a from-scratch RDP client: the protocol, not a screenshot
// stream.
//
// WHY FROM SCRATCH. The console shipped an "RDP Viewer" that spoke no RDP — it
// streamed screenshots and injected synthetic input (see pkg/rdpview; that path
// is a BOF now, but it is still not RDP and never claimed to be). Test
// 116 gave the operator's own client reach through the mesh (`forward`), which is
// the right answer when the operator has mstsc or xfreerdp. It is not an answer
// when the viewer is supposed to be IN the console.
//
// Importing an RDP library was weighed and rejected on the same ground this
// project rejected katana: the dependency cost. Everything here is written from
// the specifications (MS-RDPBCGR, MS-RDPELE, MS-CSSP, MS-NLMP) with the
// section numbers quoted at the code that implements them.
//
// SCOPE, STATED UP FRONT. This is a client that connects, authenticates with
// NLA, negotiates capabilities and decodes bitmap updates. It is not a
// full-featured RDP implementation: no audio, no device redirection, no
// RemoteFX/H.264, no dynamic channels beyond what a bitmap session needs. Those
// are named as rest-gaps rather than stubbed, because a stub that silently
// produces nothing is what this package exists to replace.
package rdp

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ---------------------------------------------------------------------------
// TPKT (RFC 1006) — the 4-byte frame every slow-path RDP PDU travels in
// ---------------------------------------------------------------------------

const (
	tpktVersion   = 3
	tpktHeaderLen = 4

	// A TPKT length is 16 bits, so 65535 is the protocol's own ceiling. It is
	// stated as a constant because the read path must bound its allocation: a
	// length field is attacker-controlled the moment the far end is not trusted,
	// and pkg/vncview had three unbounded allocations of exactly this shape
	// (Test 112).
	tpktMaxLen = 65535
)

// writeTPKT frames payload as a TPKT packet.
func writeTPKT(w io.Writer, payload []byte) error {
	total := tpktHeaderLen + len(payload)
	if total > tpktMaxLen {
		return fmt.Errorf("rdp: PDU of %d bytes exceeds the TPKT limit of %d", total, tpktMaxLen)
	}
	hdr := [tpktHeaderLen]byte{tpktVersion, 0, byte(total >> 8), byte(total)}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// readTPKT reads one TPKT packet and returns its payload.
//
// The version byte is checked because it is the cheapest way to notice that the
// far end is not RDP at all: a plain HTTP server answers "HTTP/1.1 …", whose
// first byte is 'H', and saying so beats failing later on a nonsense length.
func readTPKT(r io.Reader) ([]byte, error) {
	var hdr [tpktHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tpktVersion {
		return nil, fmt.Errorf("rdp: first byte %#x is not TPKT version 3 — the far end "+
			"is not speaking RDP", hdr[0])
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < tpktHeaderLen {
		return nil, fmt.Errorf("rdp: TPKT length %d is shorter than its own header", total)
	}
	payload := make([]byte, total-tpktHeaderLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("rdp: truncated TPKT body (%d bytes expected): %w", len(payload), err)
	}
	return payload, nil
}

// ---------------------------------------------------------------------------
// X.224 connection negotiation (MS-RDPBCGR 2.2.1.1 / 2.2.1.2)
// ---------------------------------------------------------------------------

const (
	x224TypeConnectionRequest = 0xE0
	x224TypeConnectionConfirm = 0xD0
	x224TypeData              = 0xF0

	// Requested/selected protocols (MS-RDPBCGR 2.2.1.1.1).
	protocolRDP    uint32 = 0x00000000 // legacy standard RDP security
	protocolSSL    uint32 = 0x00000001 // TLS 1.x, server cert only
	protocolHybrid uint32 = 0x00000002 // CredSSP (NLA) over TLS

	rdpNegReq     = 0x01
	rdpNegRsp     = 0x02
	rdpNegFailure = 0x03
)

// negotiationFailure maps the server's failure code to a sentence that says what
// to do about it. MS-RDPBCGR 2.2.1.2.2.
//
// These are written out because the codes are the single most common way an RDP
// connection ends, and a bare number sends the operator to a search engine. Code
// 5 in particular is not an error at all — it is a hardened host saying "use
// NLA", which is the answer to "why did my connection fail" nine times in ten.
func negotiationFailure(code uint32) error {
	switch code {
	case 1:
		return fmt.Errorf("rdp: server requires SSL (code 1, SSL_REQUIRED_BY_SERVER) — " +
			"ask for protocolSSL or protocolHybrid")
	case 2:
		return fmt.Errorf("rdp: server has TLS disabled (code 2, SSL_NOT_ALLOWED_BY_SERVER) — " +
			"only legacy standard RDP security is available, which this client does not implement")
	case 3:
		return fmt.Errorf("rdp: server has no valid certificate (code 3, SSL_CERT_NOT_ON_SERVER)")
	case 4:
		return fmt.Errorf("rdp: server rejected the requested protocol (code 4, " +
			"INCONSISTENT_FLAGS)")
	case 5:
		return fmt.Errorf("rdp: server enforces NLA (code 5, " +
			"SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER) — connect with protocolHybrid and credentials")
	case 6:
		return fmt.Errorf("rdp: server requires Restricted Admin mode (code 6)")
	default:
		return fmt.Errorf("rdp: connection refused with negotiation failure code %d "+
			"(see MS-RDPBCGR 2.2.1.2.2)", code)
	}
}

// x224ConnectionRequest builds the first bytes any RDP client sends.
//
// The cookie is deliberately absent. A real client sends
// "Cookie: mstshash=<user>\r\n", which puts the username in the clear on the
// wire before any encryption exists, and Windows does not need it unless a
// connection broker is in play. Sending it would be an avoidable disclosure.
func x224ConnectionRequest(requested uint32) []byte {
	// X.224 CR (7 bytes) + RDP Negotiation Request (8 bytes).
	b := make([]byte, 0, 15)
	b = append(b,
		14,                        // LI: length indicator, excludes itself
		x224TypeConnectionRequest, //
		0, 0,                      // dst-ref
		0, 0, // src-ref
		0, // class 0
	)
	b = append(b, rdpNegReq, 0, 8, 0)
	b = binary.LittleEndian.AppendUint32(b, requested)
	return b
}

// parseConnectionConfirm returns the protocol the server selected.
func parseConnectionConfirm(payload []byte) (uint32, error) {
	if len(payload) < 2 {
		return 0, fmt.Errorf("rdp: X.224 response is %d bytes, too short to carry a code", len(payload))
	}
	if payload[1] != x224TypeConnectionConfirm {
		return 0, fmt.Errorf("rdp: X.224 code %#x, want %#x (Connection Confirm); %#x would "+
			"be a Disconnect Request", payload[1], x224TypeConnectionConfirm, payload[1])
	}
	// The negotiation response is optional: a server that answers a bare
	// Connection Confirm has selected standard RDP security.
	if len(payload) < 7+8 {
		return protocolRDP, nil
	}
	neg := payload[7:]
	switch neg[0] {
	case rdpNegRsp:
		return binary.LittleEndian.Uint32(neg[4:8]), nil
	case rdpNegFailure:
		return 0, negotiationFailure(binary.LittleEndian.Uint32(neg[4:8]))
	default:
		return 0, fmt.Errorf("rdp: negotiation response type %#x is neither a response nor a "+
			"failure", neg[0])
	}
}

// x224DataHeader is the 3-byte prelude on every slow-path PDU after the
// connection is up (X.224 DT TPDU, MS-RDPBCGR 2.2.8.1.1.2).
var x224DataHeader = [3]byte{2, x224TypeData, 0x80}

func writeX224Data(w io.Writer, payload []byte) error {
	buf := make([]byte, 0, len(x224DataHeader)+len(payload))
	buf = append(buf, x224DataHeader[:]...)
	buf = append(buf, payload...)
	return writeTPKT(w, buf)
}

func readX224Data(r io.Reader) ([]byte, error) {
	payload, err := readTPKT(r)
	if err != nil {
		return nil, err
	}
	if len(payload) < 3 {
		return nil, fmt.Errorf("rdp: X.224 data PDU is %d bytes, too short", len(payload))
	}
	if payload[1] != x224TypeData {
		return nil, fmt.Errorf("rdp: expected an X.224 data PDU, got code %#x", payload[1])
	}
	return payload[3:], nil
}
