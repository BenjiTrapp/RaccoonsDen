package recon

// Minimal DCE/RPC (MS-RPCE) connection-oriented PDU (scaffold)
// codec, the substrate SAMR/LSARPC/SRVSVC enumeration would ride on, spoken
// over an SMB named pipe (\samr, \lsarpc, \srvsvc on IPC$).
//
// SCOPE / HONESTY CONTRACT: only the pieces that are verifiable WITHOUT a live
// Active Directory target live here — the bind and request PDU *marshaling*,
// whose byte layout is fixed by DCE 1.1 / MS-RPCE and is unit-tested against
// the spec constants. The transport (opening the pipe over go-smb2), the NDR
// marshaling of each opnum's stub, and the live bind/response handshake are
// NOT implemented and NOT verified here — they are a documented rest-gap
// (see samr.go). Nothing in this file is wired to a controller command, so it
// cannot present capability it does not have.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DCE/RPC connection-oriented PDU types (MS-RPCE 2.2.2.3).
const (
	pduTypeRequest  = 0x00
	pduTypeResponse = 0x02
	pduTypeFault    = 0x03
	pduTypeBind     = 0x0b
	pduTypeBindAck  = 0x0c
	pduTypeBindNak  = 0x0d
)

// PFC flags (MS-RPCE 2.2.2.3). We always send a single, un-fragmented PDU.
const (
	pfcFirstFrag = 0x01
	pfcLastFrag  = 0x02
)

// ndrTransferSyntax is the NDR (v2.0) transfer syntax UUID every context
// element offers (MS-RPCE 2.2.4.1).
const ndrTransferSyntax = "8a885d04-1ceb-11c9-9fe8-08002b104860"

// Well-known interface UUIDs (abstract syntaxes) and their versions.
const (
	SAMRInterfaceUUID   = "12345778-1234-abcd-ef00-0123456789ac" // MS-SAMR, v1.0
	LSARPCInterfaceUUID = "12345778-1234-abcd-ef00-0123456789ab" // MS-LSAD, v0.0
	SRVSVCInterfaceUUID = "4b324fc8-1670-01d3-1278-5a47bf6ee188" // MS-SRVS, v3.0
)

// rpcSyntax identifies an interface + version for a bind context element.
type rpcSyntax struct {
	uuid  string
	major uint16
	minor uint16
}

// buildBindPDU marshals a connection-oriented BIND PDU offering a single
// presentation context: the given abstract syntax bound to NDR v2.0.
func buildBindPDU(callID uint32, abstract rpcSyntax) ([]byte, error) {
	absUUID, err := encodeUUID(abstract.uuid)
	if err != nil {
		return nil, fmt.Errorf("abstract syntax uuid: %w", err)
	}
	ndrUUID, err := encodeUUID(ndrTransferSyntax)
	if err != nil {
		return nil, fmt.Errorf("ndr syntax uuid: %w", err)
	}

	body := make([]byte, 0, 72)
	body = le16(body, 4280) // max_xmit_frag
	body = le16(body, 4280) // max_recv_frag
	body = le32(body, 0)    // assoc_group_id (0 => new association)

	// p_cont_list: one context element.
	body = append(body, 0x01, 0x00, 0x00, 0x00) // n_context_elem=1 + 3 pad/reserved
	body = le16(body, 0)                        // p_cont_id = 0
	body = append(body, 0x01, 0x00)             // n_transfer_syn=1 + reserved

	// abstract_syntax: uuid + version (major LE, minor LE).
	body = append(body, absUUID...)
	body = le16(body, abstract.major)
	body = le16(body, abstract.minor)

	// transfer_syntax: NDR uuid + version 2.0 (as a single u32).
	body = append(body, ndrUUID...)
	body = le32(body, 2)

	return frame(pduTypeBind, callID, body), nil
}

// buildRequestPDU marshals a connection-oriented REQUEST PDU carrying an
// already-NDR-encoded stub for the given opnum on presentation context 0.
func buildRequestPDU(callID uint32, opnum uint16, stub []byte) []byte {
	body := make([]byte, 0, 8+len(stub))
	body = le32(body, uint32(len(stub))) // alloc_hint
	body = le16(body, 0)                 // p_cont_id = 0
	body = le16(body, opnum)             // opnum
	body = append(body, stub...)
	return frame(pduTypeRequest, callID, body)
}

// frame prepends the 16-byte common PDU header and fills in frag_length.
func frame(pduType byte, callID uint32, body []byte) []byte {
	total := 16 + len(body)
	hdr := make([]byte, 0, total)
	hdr = append(hdr,
		5, 0, // rpc_vers, rpc_vers_minor
		pduType,
		pfcFirstFrag|pfcLastFrag,
		0x10, 0x00, 0x00, 0x00, // packed_drep: little-endian, ASCII, IEEE
	)
	hdr = le16(hdr, uint16(total)) // frag_length
	hdr = le16(hdr, 0)             // auth_length
	hdr = le32(hdr, callID)        // call_id
	return append(hdr, body...)
}

// bindAccepted reports whether a BIND_ACK PDU accepted context 0. It is a
// minimal reader used to fail fast on rejected binds; full result-list parsing
// is part of the rest-gap.
func bindAccepted(pdu []byte) (bool, error) {
	if len(pdu) < 16 {
		return false, errors.New("short PDU")
	}
	if pdu[0] != 5 {
		return false, fmt.Errorf("unexpected RPC version %d", pdu[0])
	}
	switch pdu[2] {
	case pduTypeBindNak:
		return false, errors.New("bind rejected (BIND_NAK)")
	case pduTypeBindAck:
		// A rigorous result read requires walking the variable-length
		// secondary address + result list; that is deferred (rest-gap).
		return true, nil
	default:
		return false, fmt.Errorf("expected BIND_ACK, got PDU type 0x%02x", pdu[2])
	}
}

func le16(b []byte, v uint16) []byte { return binary.LittleEndian.AppendUint16(b, v) }
func le32(b []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(b, v) }

// encodeUUID converts a canonical UUID string to its 16-byte DCE wire form:
// time_low (u32) / time_mid (u16) / time_hi_and_version (u16) are little-
// endian; clock_seq (2 bytes) and node (6 bytes) are stored in reading order.
func encodeUUID(s string) ([]byte, error) {
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return nil, fmt.Errorf("malformed uuid %q", s)
	}
	raw, err := hexJoin(parts)
	if err != nil {
		return nil, err
	}
	if len(raw) != 16 {
		return nil, fmt.Errorf("uuid %q decoded to %d bytes", s, len(raw))
	}
	out := make([]byte, 16)
	// time_low (bytes 0-3) little-endian.
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	// time_mid (bytes 4-5) little-endian.
	out[4], out[5] = raw[5], raw[4]
	// time_hi_and_version (bytes 6-7) little-endian.
	out[6], out[7] = raw[7], raw[6]
	// clock_seq + node preserved.
	copy(out[8:], raw[8:])
	return out, nil
}

func hexJoin(parts []string) ([]byte, error) {
	var b []byte
	for _, p := range parts {
		if len(p)%2 != 0 {
			return nil, fmt.Errorf("odd-length uuid segment %q", p)
		}
		for i := 0; i < len(p); i += 2 {
			v, err := strconv.ParseUint(p[i:i+2], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("bad hex in uuid segment %q: %w", p, err)
			}
			b = append(b, byte(v))
		}
	}
	return b, nil
}
