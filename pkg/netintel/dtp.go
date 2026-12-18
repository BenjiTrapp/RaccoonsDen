package netintel

// Dynamic Trunking Protocol (DTP) — a RECEIVE-ONLY parser.
//
// WHY DTP IS WORTH PARSING PASSIVELY. A Cisco switch port only emits DTP while
// trunk negotiation is enabled on it. So the mere arrival of a DTP frame answers,
// with zero packets sent, the question an operator on an access port actually has
// — "could this port be talked into becoming a trunk?" — and the Trunk-Status TLV
// answers it precisely: administrative status Desirable or Auto will negotiate,
// Off (`switchport nonegotiate`) will not, and no DTP at all means the question is
// moot.
//
// That is a FEASIBILITY READING, not an attack. Nothing in this package
// transmits: it does not send a DTP-Desirable frame, it does not negotiate a
// trunk, and `Negotiable()` is a statement about the switch's own advertisement,
// not a claim that an attack would succeed. Acting on the reading is out of scope
// here by design (see the package doc).
//
// WHERE THE FIELD SEMANTICS COME FROM. gopacket has no DTP layer, so the TLVs are
// parsed here by hand. The wire format is undocumented by Cisco; the bit layout
// and value names below follow Wireshark's packet-dtp.c, which derives them from
// US Patent #6,445,715 plus consultation with Cisco. Treat the decoded labels as
// well-founded but reverse-engineered — which is exactly why the raw status/type
// bytes are kept in the report next to them, so a reader can disagree with our
// interpretation without losing the measurement.

import (
	"encoding/binary"
	"net"
	"strings"
)

const (
	// snapTypeDTP is the Cisco PID carried in the LLC/SNAP header (OUI 00:00:0c)
	// for DTP. gopacket reads a SNAP PID into SNAP.Type as if it were an
	// EthernetType, and 0x2004 is not a registered ethertype, so the SNAP layer
	// decodes but its payload does not — we match the PID and parse it ourselves.
	snapTypeDTP = 0x2004

	// cdpDTPSNAPOUI is the Cisco organizationally-unique identifier that both CDP
	// and DTP ride on inside SNAP.
	snapOUICisco0 = 0x00
	snapOUICisco1 = 0x00
	snapOUICisco2 = 0x0c
)

// DTP TLV types (Wireshark packet-dtp.c).
const (
	dtpTLVDomain   = 0x0001 // VTP domain name, NUL-terminated
	dtpTLVTrStatus = 0x0002 // trunk status, 1 byte
	dtpTLVTrType   = 0x0003 // trunk type, 1 byte
	dtpTLVSenderID = 0x0004 // sender MAC, 6 bytes
)

// Trunk-status byte: operating status is the top bit, administrative status the
// low three bits.
const (
	dtpTOSMask  = 0x80
	dtpTOSShift = 7
	dtpTASMask  = 0x07

	dtpTOSAccess = 0x0
	dtpTOSTrunk  = 0x1

	dtpTASOn        = 0x1
	dtpTASOff       = 0x2
	dtpTASDesirable = 0x3
	dtpTASAuto      = 0x4
)

// Trunk-type byte: operating type is bits 5-7, administrative type the low three.
const (
	dtpTOTMask  = 0xE0
	dtpTOTShift = 5
	dtpTATMask  = 0x07

	dtpTOTNative = 0x1
	dtpTOTISL    = 0x2
	dtpTOTDot1Q  = 0x5

	dtpTATNegotiated = 0x0
	dtpTATNative     = 0x1
	dtpTATISL        = 0x2
	dtpTATDot1Q      = 0x5
)

// parseDTP decodes a DTP message body — the bytes following the LLC/SNAP header.
// It reports false when the buffer is not a parseable DTP message, so a stray
// frame on PID 0x2004 cannot invent a neighbour.
func parseDTP(b []byte) (DTPNeighbor, bool) {
	// One version byte plus at least one complete TLV header.
	if len(b) < 1+4 {
		return DTPNeighbor{}, false
	}
	n := DTPNeighbor{Version: b[0]}

	var sawTLV bool
	for off := 1; off+4 <= len(b); {
		typ := binary.BigEndian.Uint16(b[off : off+2])
		length := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		// The length field COVERS its own 4-byte header, so a TLV claiming <= 4
		// carries no value and is malformed; stop rather than loop forever on it.
		if length <= 4 || off+length > len(b) {
			break
		}
		val := b[off+4 : off+length]

		switch typ {
		case dtpTLVDomain:
			n.Domain = cleanASCII(val)
		case dtpTLVTrStatus:
			if len(val) == 1 {
				n.StatusByte, n.HasStatus = val[0], true
			}
		case dtpTLVTrType:
			if len(val) == 1 {
				n.TypeByte, n.HasType = val[0], true
			}
		case dtpTLVSenderID:
			if len(val) == 6 {
				n.SenderID = net.HardwareAddr(val).String()
			}
		}
		sawTLV = true
		off += length
	}
	if !sawTLV {
		return DTPNeighbor{}, false
	}
	return n, true
}

// OperStatus renders the advertised trunk OPERATING status — what the port is
// doing right now. "" when the TLV was absent or carried a value we do not know.
func (d DTPNeighbor) OperStatus() string {
	if !d.HasStatus {
		return ""
	}
	switch (d.StatusByte & dtpTOSMask) >> dtpTOSShift {
	case dtpTOSAccess:
		return "Access"
	case dtpTOSTrunk:
		return "Trunk"
	}
	return ""
}

// AdminStatus renders the advertised trunk ADMINISTRATIVE status — how the port
// is configured, which is the field that decides whether negotiation is possible.
func (d DTPNeighbor) AdminStatus() string {
	if !d.HasStatus {
		return ""
	}
	switch d.StatusByte & dtpTASMask {
	case dtpTASOn:
		return "On"
	case dtpTASOff:
		return "Off"
	case dtpTASDesirable:
		return "Desirable"
	case dtpTASAuto:
		return "Auto"
	}
	return ""
}

// OperType renders the trunk encapsulation in use.
func (d DTPNeighbor) OperType() string {
	if !d.HasType {
		return ""
	}
	switch (d.TypeByte & dtpTOTMask) >> dtpTOTShift {
	case dtpTOTNative:
		return "Native"
	case dtpTOTISL:
		return "ISL"
	case dtpTOTDot1Q:
		return "802.1Q"
	}
	return ""
}

// AdminType renders the configured trunk encapsulation.
func (d DTPNeighbor) AdminType() string {
	if !d.HasType {
		return ""
	}
	switch d.TypeByte & dtpTATMask {
	case dtpTATNegotiated:
		return "Negotiated"
	case dtpTATNative:
		return "Native"
	case dtpTATISL:
		return "ISL"
	case dtpTATDot1Q:
		return "802.1Q"
	}
	return ""
}

// Negotiable reports whether the ADMINISTRATIVE status the switch advertises is
// one that would negotiate a trunk with a peer that asked for one (Desirable or
// Auto).
//
// Read it narrowly. It is a statement about one switch's advertisement on one
// port during one listen window, and nothing more:
//   - it is NOT a claim that a trunk attack would succeed — 802.1X/NAC, port
//     security, a non-matching VTP domain, or the switch simply being patched out
//     of the behaviour all sit outside what a DTP frame can tell you;
//   - it is NOT acted on anywhere in this package, which never transmits;
//   - "false" is not "safe": a port with no DTP at all returns false, and so does
//     one whose status TLV we failed to parse.
func (d DTPNeighbor) Negotiable() bool {
	if !d.HasStatus {
		return false
	}
	switch d.StatusByte & dtpTASMask {
	case dtpTASDesirable, dtpTASAuto:
		return true
	}
	return false
}

// cleanASCII renders a NUL-padded on-wire string as readable text: it stops at
// the first NUL and drops anything non-printable, so a malformed or deliberately
// hostile TLV cannot inject control characters into the operator's terminal.
func cleanASCII(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}
