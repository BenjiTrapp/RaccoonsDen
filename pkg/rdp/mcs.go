package rdp

// MCS (T.125) and the GCC conference-create exchange — MS-RDPBCGR 2.2.1.3–2.2.1.8.
//
// This is the stage where an RDP client stops looking like a network protocol
// and starts looking like a 1990s conferencing standard, because that is what it
// is: RDP carries its channels inside T.125 Multipoint Communication Service,
// whose connect request carries a T.124 GCC conference-create request, inside
// which sit the RDP-specific "user data" blocks. Three encodings in one packet —
// BER for MCS, PER for GCC, little-endian structs for RDP.
//
// The byte sequences that never vary are written as constants with the field
// each byte belongs to named, rather than built by an encoder that would only
// ever produce one output.

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// ---------------------------------------------------------------------------
// BER / PER primitives
// ---------------------------------------------------------------------------

// berLength writes a definite length in the shortest form, which is what every
// implementation expects even though BER permits longer ones.
func berLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xFF:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

func berTLV(tag []byte, content []byte) []byte {
	out := append([]byte{}, tag...)
	out = append(out, berLength(len(content))...)
	return append(out, content...)
}

// berInteger encodes an INTEGER the way MCS DomainParameters use it.
func berInteger(v uint32) []byte {
	var body []byte
	switch {
	case v <= 0xFF:
		body = []byte{byte(v)}
	case v <= 0xFFFF:
		body = []byte{byte(v >> 8), byte(v)}
	default:
		body = []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
	// A leading bit set would read as negative, so a zero byte is prepended —
	// MCS parameters like 0xFFFF are routinely in that range.
	if body[0]&0x80 != 0 {
		body = append([]byte{0}, body...)
	}
	return berTLV([]byte{0x02}, body)
}

// perLength is the PER length determinant: one byte below 128, otherwise two
// with the top bit set.
func perLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	return []byte{byte(0x80 | (n >> 8)), byte(n)}
}

// ---------------------------------------------------------------------------
// Client user-data blocks (MS-RDPBCGR 2.2.1.3.2 ff.)
// ---------------------------------------------------------------------------

const (
	udCSCore     = 0xC001
	udCSSecurity = 0xC002
	udCSNet      = 0xC003
	udSCCore     = 0x0C01
	udSCSecurity = 0x0C02
	udSCNet      = 0x0C03
)

// clientCoreData is the block that tells the server what kind of client this is
// and what desktop it wants.
func (c *Client) clientCoreData() []byte {
	b := make([]byte, 0, 216)
	put16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	put32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }

	put32(0x00080004) // version: RDP 5.0 and later
	put16(c.cfg.Width)
	put16(c.cfg.Height)
	put16(0xCA03) // colorDepth: 16bpp RGB565
	put16(0xAA03) // SASSequence: the fixed "secure attention" value
	put32(0x409)  // keyboardLayout: en-US. See the rest-gap note in the package doc.
	put32(2600)   // clientBuild

	// clientName: 32 bytes, UTF-16LE, NUL-padded. THIS NAME LANDS IN THE
	// SERVER'S EVENT LOG (4624's "workstation name") and in the Terminal Services
	// session list, so it is the client's loudest artefact. It is taken from the
	// config rather than hardcoded, and a Windows-plausible default is used when
	// the operator says nothing.
	name := c.cfg.Workstation
	if name == "" {
		name = "WORKSTATION"
	}
	nameBuf := make([]byte, 32)
	for i, r := range utf16.Encode([]rune(name)) {
		if i*2+1 >= len(nameBuf) {
			break
		}
		binary.LittleEndian.PutUint16(nameBuf[i*2:], r)
	}
	b = append(b, nameBuf...)

	put32(4)                           // keyboardType: IBM enhanced
	put32(0)                           // keyboardSubType
	put32(12)                          // keyboardFunctionKey
	b = append(b, make([]byte, 64)...) // imeFileName

	put16(0xCA03) // postBeta2ColorDepth: 16bpp RGB565
	put16(1)      // clientProductId
	put32(0)      // serialNumber

	// SIXTEEN BITS, EVERYWHERE, AND NOT BY ACCIDENT. The three fields below, the
	// Bitmap capability set's preferredBitsPerPixel and the decoder all have to
	// agree, and the server honours the HIGHEST depth the client says it can
	// take. Asking for 32bpp here while the decoder handles 16 produced
	// "bitmap rectangle 1 is 32 bits per pixel" on the first real update.
	//
	// 16bpp RGB565 is chosen over 32: it halves the bytes on the wire, and the
	// interleaved-RLE decoder has one pixel width to get right instead of two.
	// The cost is colour banding on photographic content, which is named as a
	// rest-gap rather than hidden.
	put16(16)     // highColorDepth
	put16(0x0002) // supportedColorDepths: RNS_UD_16BPP_SUPPORT only
	put16(0x0001) // earlyCapabilityFlags: SUPPORT_ERRINFO_PDU (no WANT_32BPP)

	b = append(b, make([]byte, 64)...) // clientDigProductId
	b = append(b, 0x07)                // connectionType: LAN
	b = append(b, 0x00)                // pad1octet

	// serverSelectedProtocol must echo what the server chose in the X.224
	// negotiation. A mismatch here is treated as a downgrade attempt and the
	// connection is dropped — which is the point of repeating it.
	put32(c.selectedProtocol)

	return append(blockHeader(udCSCore, len(b)+4), b...)
}

// clientSecurityData declares no encryption, because TLS already provides it.
//
// Standard RDP security would negotiate RC4 here. With TLS or CredIt is zero and
// must be zero: a non-zero method would commit the client to deriving legacy
// session keys it does not have.
func clientSecurityData() []byte {
	b := make([]byte, 8) // encryptionMethods = 0, extEncryptionMethods = 0
	return append(blockHeader(udCSSecurity, len(b)+4), b...)
}

// clientNetworkData with no virtual channels.
//
// It is sent EMPTY rather than omitted: the server's matching response carries
// the I/O channel ID, and asking for the response by sending the request is more
// honest than defaulting to the conventional 1003 and hoping.
func clientNetworkData() []byte {
	b := make([]byte, 4) // channelCount = 0
	return append(blockHeader(udCSNet, len(b)+4), b...)
}

func blockHeader(typ uint16, length int) []byte {
	h := make([]byte, 4)
	binary.LittleEndian.PutUint16(h, typ)
	binary.LittleEndian.PutUint16(h[2:], uint16(length))
	return h
}

// ---------------------------------------------------------------------------
// MCS Connect Initial
// ---------------------------------------------------------------------------

// gccConferenceCreateRequest wraps the user-data blocks in a T.124 PER
// conference-create request.
//
// Every byte below the two lengths is invariant across every RDP client in
// existence, so it is a constant with the fields named instead of a PER encoder
// that has one possible output.
func gccConferenceCreateRequest(userData []byte) []byte {
	// connectPDU is everything after the object identifier and its length.
	connectPDU := []byte{
		0x00,       // ConnectGCCPDU: choice 0 = conferenceCreateRequest
		0x08,       // ConferenceCreateRequest: optional-field bitmap
		0x00, 0x10, // conferenceName: numeric string "1"
		0x00,                   // padding
		0x01,                   // userData: SET OF, one element
		0xC0,                   // choice: h221NonStandard
		0x00,                   // octet-string length prefix for the key below
		0x44, 0x75, 0x63, 0x61, // "Duca" — the H.221 key every RDP client sends
	}
	connectPDU = append(connectPDU, perLength(len(userData))...)
	connectPDU = append(connectPDU, userData...)

	out := []byte{
		0x00,                               // choice: object identifier
		0x05, 0x00, 0x14, 0x7C, 0x00, 0x01, // the T.124 OID
	}
	out = append(out, perLength(len(connectPDU))...)
	return append(out, connectPDU...)
}

// domainParameters is the MCS DomainParameters SEQUENCE.
func domainParameters(maxChannelIDs, maxUserIDs, maxTokenIDs, maxPDUSize uint32) []byte {
	var p []byte
	p = append(p, berInteger(maxChannelIDs)...)
	p = append(p, berInteger(maxUserIDs)...)
	p = append(p, berInteger(maxTokenIDs)...)
	p = append(p, berInteger(1)...) // numPriorities
	p = append(p, berInteger(0)...) // minThroughput
	p = append(p, berInteger(1)...) // maxHeight
	p = append(p, berInteger(maxPDUSize)...)
	p = append(p, berInteger(2)...) // protocolVersion
	return berTLV([]byte{0x30}, p)
}

func (c *Client) mcsConnectInitial() []byte {
	userData := append([]byte{}, c.clientCoreData()...)
	userData = append(userData, clientSecurityData()...)
	userData = append(userData, clientNetworkData()...)
	gcc := gccConferenceCreateRequest(userData)

	var body []byte
	body = append(body, 0x04, 0x01, 0xFF) // callingDomainSelector
	body = append(body, 0x04, 0x01, 0xFF) // calledDomainSelector
	body = append(body, 0x01, 0x01, 0xFF) // upwardFlag: TRUE
	body = append(body, domainParameters(34, 2, 0, 0xFFFF)...)
	body = append(body, domainParameters(1, 1, 1, 0x0420)...)
	body = append(body, domainParameters(0xFFFF, 0xFC17, 0xFFFF, 0xFFFF)...)
	body = append(body, berTLV([]byte{0x04}, gcc)...) // userData OCTET STRING

	return berTLV([]byte{0x7F, 0x65}, body) // Connect-Initial [APPLICATION 101]
}

// parseConnectResponse extracts the server's user data and, from it, the I/O
// channel. A failure here names the stage, because "unexpected byte" fifteen
// layers down is not actionable.
func (c *Client) parseConnectResponse(payload []byte) error {
	if len(payload) < 2 || payload[0] != 0x7F || payload[1] != 0x66 {
		return fmt.Errorf("rdp: expected an MCS Connect-Response ([APPLICATION 102], 7f 66), "+
			"got % x", payload[:min(len(payload), 4)])
	}
	// Walk to the userData OCTET STRING: result(ENUMERATED), calledConnectId
	// (INTEGER), domainParameters(SEQUENCE), userData(OCTET STRING).
	i := 2
	// Skip the Connect-Response length.
	n, adv, err := readBERLength(payload[i:])
	if err != nil {
		return fmt.Errorf("rdp: Connect-Response length: %w", err)
	}
	i += adv
	end := i + n
	if end > len(payload) {
		end = len(payload)
	}
	for i < end {
		tag := payload[i]
		if tag == 0x7F {
			i += 2
		} else {
			i++
		}
		ln, adv, err := readBERLength(payload[i:])
		if err != nil {
			return fmt.Errorf("rdp: Connect-Response element length: %w", err)
		}
		i += adv
		if i+ln > len(payload) {
			return fmt.Errorf("rdp: Connect-Response element claims %d bytes, %d remain",
				ln, len(payload)-i)
		}
		if tag == 0x04 { // userData
			return c.parseServerUserData(payload[i : i+ln])
		}
		i += ln
	}
	return fmt.Errorf("rdp: the MCS Connect-Response carried no user data, so the server " +
		"announced no channels")
}

func readBERLength(b []byte) (length, advance int, err error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("no length byte")
	}
	if b[0] < 0x80 {
		return int(b[0]), 1, nil
	}
	cnt := int(b[0] & 0x7F)
	if cnt == 0 || cnt > 3 || len(b) < 1+cnt {
		return 0, 0, fmt.Errorf("%d-byte length is not supported here", cnt)
	}
	v := 0
	for _, c := range b[1 : 1+cnt] {
		v = v<<8 | int(c)
	}
	return v, 1 + cnt, nil
}

// parseServerUserData reads the SC_* blocks. Only the network block matters for
// a bitmap session: it carries the channel to send input on and receive output
// from.
func (c *Client) parseServerUserData(ud []byte) error {
	// Skip the GCC conference-create RESPONSE header to the blocks. The header is
	// variable-length, so the blocks are found by scanning for the first valid
	// block type rather than by assuming an offset.
	start := -1
	for i := 0; i+4 <= len(ud); i++ {
		t := binary.LittleEndian.Uint16(ud[i:])
		l := int(binary.LittleEndian.Uint16(ud[i+2:]))
		if (t == udSCCore || t == udSCSecurity || t == udSCNet) && l >= 4 && i+l <= len(ud) {
			start = i
			break
		}
	}
	if start < 0 {
		return fmt.Errorf("rdp: no server user-data block found in %d bytes", len(ud))
	}
	for i := start; i+4 <= len(ud); {
		t := binary.LittleEndian.Uint16(ud[i:])
		l := int(binary.LittleEndian.Uint16(ud[i+2:]))
		if l < 4 || i+l > len(ud) {
			break
		}
		body := ud[i+4 : i+l]
		if t == udSCNet && len(body) >= 4 {
			c.ioChannelID = binary.LittleEndian.Uint16(body)
			count := int(binary.LittleEndian.Uint16(body[2:]))
			for j := 0; j < count && 4+j*2+2 <= len(body); j++ {
				c.channelIDs = append(c.channelIDs, binary.LittleEndian.Uint16(body[4+j*2:]))
			}
		}
		i += l
	}
	if c.ioChannelID == 0 {
		return fmt.Errorf("rdp: the server announced no I/O channel, so there is nowhere to " +
			"send input or receive output")
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
