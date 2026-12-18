package rdp

// The activation sequence and the update stream (MS-RDPBCGR 1.3.1.1, 2.2.1.13,
// 2.2.9).
//
// Order matters and every step is observable, so each one is its own method and
// each failure says which step it was. The sequence is:
//
//	client → Client Info PDU (credentials, auto-logon)
//	server → License Error PDU ("valid client")
//	server → Demand Active PDU (its capabilities, the share id)
//	client → Confirm Active PDU (our capabilities)
//	client → Synchronize, Control(Cooperate), Control(Request), Font List
//	server → Synchronize, Control(Granted), Font Map
//	server → bitmap updates, from here on
//
// A client that sends these out of order gets an MCS
// Disconnect-Provider-Ultimatum with no reason attached.

import (
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
)

const (
	pduTypeDemandActive  = 1
	pduTypeConfirmActive = 3
	pduTypeDeactivateAll = 6
	pduTypeData          = 7

	pduType2Update       = 2
	pduType2Control      = 20
	pduType2Pointer      = 27
	pduType2Input        = 28
	pduType2Synchronize  = 31
	pduType2RefreshRect  = 33
	pduType2SuppressOut  = 35
	pduType2FontList     = 39
	pduType2FontMap      = 40
	pduType2SetErrorInfo = 47

	secInfoPkt    = 0x0040
	secLicensePkt = 0x0080

	ctrlActionRequestControl = 1
	ctrlActionCooperate      = 4

	updateTypeOrders      = 0
	updateTypeBitmap      = 1
	updateTypePalette     = 2
	updateTypeSynchronize = 3

	serverChannelID = 1002
)

// infoFlags for the Client Info PDU. AUTOLOGON is what makes the credentials
// take effect without a logon screen; without it the server shows one and the
// session sits at the desktop-lock wallpaper, which is exactly the
// "silent wrong output" this package exists to avoid.
const infoFlags = 0x00000001 | // INFO_MOUSE
	0x00000002 | // INFO_DISABLECTRLALTDEL
	0x00000008 | // INFO_AUTOLOGON
	0x00000010 | // INFO_UNICODE
	0x00000020 | // INFO_MAXIMIZESHELL
	0x00000040 | // INFO_LOGONNOTIFY
	0x00000100 | // INFO_ENABLEWINDOWSKEY
	0x40000000 // INFO_FORCE_ENCRYPTED_CS_PDU

func utf16z(s string) []byte {
	out := make([]byte, 0, len(s)*2+2)
	for _, r := range utf16.Encode([]rune(s)) {
		out = append(out, byte(r), byte(r>>8))
	}
	return append(out, 0, 0)
}

// clientInfoPDU carries the credentials for the automatic logon.
func (c *Client) clientInfoPDU() []byte {
	domain := utf16z(c.cfg.Domain)
	user := utf16z(c.cfg.Username)
	pass := utf16z(c.cfg.Password)
	shell := utf16z("")
	dir := utf16z("")

	var b []byte
	put16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	put32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }

	// Security header: the Client Info PDU carries one even under TLS, because
	// the flag is what tells the server which PDU this is.
	put16(secInfoPkt)
	put16(0)

	put32(0) // CodePage
	put32(infoFlags)
	// The cb* lengths EXCLUDE the terminating NUL, while the fields that follow
	// include it. Getting that backwards shifts every later field by two bytes
	// and the server rejects the logon without saying why.
	put16(uint16(len(domain) - 2))
	put16(uint16(len(user) - 2))
	put16(uint16(len(pass) - 2))
	put16(uint16(len(shell) - 2))
	put16(uint16(len(dir) - 2))
	b = append(b, domain...)
	b = append(b, user...)
	b = append(b, pass...)
	b = append(b, shell...)
	b = append(b, dir...)

	// TS_EXTENDED_INFO_PACKET
	put16(2) // clientAddressFamily: AF_INET
	addr := utf16z("")
	put16(uint16(len(addr)))
	b = append(b, addr...)
	cdir := utf16z("")
	put16(uint16(len(cdir)))
	b = append(b, cdir...)
	b = append(b, make([]byte, 172)...) // clientTimeZone
	put32(0)                            // clientSessionId
	put32(0)                            // performanceFlags
	put16(0)                            // cbAutoReconnectCookie
	return b
}

// shareControl wraps payload in a Share Control Header.
func (c *Client) shareControl(pduType uint16, payload []byte) []byte {
	out := make([]byte, 6, 6+len(payload))
	binary.LittleEndian.PutUint16(out, uint16(6+len(payload)))
	binary.LittleEndian.PutUint16(out[2:], pduType|0x10) // |0x10 = TS_PROTOCOL_VERSION
	binary.LittleEndian.PutUint16(out[4:], c.userID)
	return append(out, payload...)
}

// shareData wraps payload in a Share Control + Share Data Header.
func (c *Client) shareData(pduType2 uint8, payload []byte) []byte {
	d := make([]byte, 12, 12+len(payload))
	binary.LittleEndian.PutUint32(d, c.shareID)
	d[4] = 0 // pad
	d[5] = 1 // streamId: STREAM_LOW
	// uncompressedLength COUNTS BOTH HEADERS. Measured rather than guessed: the
	// server's own error-info PDU arrives with totalLength=22 and
	// uncompressedLength=22 for a 4-byte payload, i.e. 6 (share control) + 12
	// (share data) + 4. Writing only 12+payload here produced a server-side
	// error-info PDU and a dropped session.
	binary.LittleEndian.PutUint16(d[6:], uint16(18+len(payload)))
	d[8] = pduType2
	d[9] = 0 // compressedType
	binary.LittleEndian.PutUint16(d[10:], 0)
	d = append(d, payload...)
	return c.shareControl(pduTypeData, d)
}

// Activate runs the licensing, capability and synchronisation exchange. After it
// returns the server is sending updates.
func (c *Client) Activate() error {
	if err := c.sendOnIOChannel(c.clientInfoPDU()); err != nil {
		return fmt.Errorf("rdp: send Client Info PDU: %w", err)
	}

	// ── licensing, then Demand Active ──
	//
	// The licensing exchange is skipped rather than implemented: a Windows host
	// in per-device mode answers with a "valid client" error PDU and nothing is
	// required of the client. A host that actually wanted a license would need
	// MS-RDPELE, which is named as a rest-gap.
	deadline := time.Now().Add(c.cfg.Timeout)
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("rdp: no Demand Active PDU within %s of the logon — the server "+
				"accepted the credentials and then sent no capabilities", c.cfg.Timeout)
		}
		pdu, err := c.recvOnIOChannel()
		if err != nil {
			return err
		}
		if len(pdu) < 4 {
			continue
		}
		// A security header is present only on the licensing PDU here, because
		// the negotiated encryption method is NONE.
		if binary.LittleEndian.Uint16(pdu)&secLicensePkt != 0 && binary.LittleEndian.Uint16(pdu[2:]) == 0 {
			if debugNLA {
				fmt.Printf("  [pdu] Lizenz-PDU (%d B) übersprungen\n", len(pdu))
			}
			continue
		}
		typ := binary.LittleEndian.Uint16(pdu[2:]) & 0x0F
		switch typ {
		case pduTypeDemandActive:
			if err := c.parseDemandActive(pdu); err != nil {
				return err
			}
		case pduTypeData:
			if e := c.checkErrorInfo(pdu); e != nil {
				return e
			}
			continue
		default:
			continue
		}
		break
	}

	if err := c.sendConfirmActive(); err != nil {
		return err
	}
	if err := c.finaliseSync(); err != nil {
		return err
	}
	c.fb = newFramebuffer(int(c.desktopWidth), int(c.desktopHeight))
	c.active = true
	return nil
}

// parseDemandActive reads the share id and the server's desktop size.
func (c *Client) parseDemandActive(pdu []byte) error {
	if len(pdu) < 14 {
		return fmt.Errorf("rdp: Demand Active PDU is %d bytes, too short", len(pdu))
	}
	p := pdu[6:] // past the share control header
	c.shareID = binary.LittleEndian.Uint32(p)
	lenSrc := int(binary.LittleEndian.Uint16(p[4:]))
	lenCaps := int(binary.LittleEndian.Uint16(p[6:]))
	off := 8 + lenSrc
	if off+4 > len(p) || off+lenCaps > len(p) {
		return fmt.Errorf("rdp: Demand Active capability block claims %d bytes at offset %d of %d",
			lenCaps, off, len(p))
	}
	count := int(binary.LittleEndian.Uint16(p[off:]))
	caps := p[off+4:]

	// The server's Bitmap capability set is authoritative for the desktop size:
	// it may grant something other than what was asked for, and drawing into a
	// canvas of the wrong size is the classic way to produce a picture that is
	// subtly, silently wrong.
	for i, o := 0, 0; i < count && o+4 <= len(caps); i++ {
		t := binary.LittleEndian.Uint16(caps[o:])
		l := int(binary.LittleEndian.Uint16(caps[o+2:]))
		if l < 4 || o+l > len(caps) {
			break
		}
		if t == capBitmap && l >= 18 {
			// preferredBitsPerPixel is at +4; the three receiveNBitsPerPixel flags
			// occupy +6, +8 and +10, so the desktop size is at +12 and +14. Reading
			// it at +8/+10 returns the two "yes I can receive that" flags and
			// reports a 1x1 desktop — which is how this was found.
			c.serverBPP = binary.LittleEndian.Uint16(caps[o+4:])
			c.desktopWidth = binary.LittleEndian.Uint16(caps[o+12:])
			c.desktopHeight = binary.LittleEndian.Uint16(caps[o+14:])
		}
		o += l
	}
	if c.desktopWidth == 0 || c.desktopHeight == 0 {
		return fmt.Errorf("rdp: the server's Demand Active carried no desktop size")
	}
	if debugNLA {
		fmt.Printf("  [pdu] Demand Active: shareID=%#x, %dx%d bei %d bpp, %d Fähigkeitsblöcke\n",
			c.shareID, c.desktopWidth, c.desktopHeight, c.serverBPP, count)
	}
	return nil
}

func (c *Client) sendConfirmActive() error {
	caps, n := c.capabilitySets()
	src := []byte("MSTSC\x00")

	var b []byte
	b = binary.LittleEndian.AppendUint32(b, c.shareID)
	b = binary.LittleEndian.AppendUint16(b, serverChannelID) // originatorId, fixed
	b = binary.LittleEndian.AppendUint16(b, uint16(len(src)))
	b = binary.LittleEndian.AppendUint16(b, uint16(len(caps)+4))
	b = append(b, src...)
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	b = binary.LittleEndian.AppendUint16(b, 0) // pad
	b = append(b, caps...)

	if err := c.sendOnIOChannel(c.shareControl(pduTypeConfirmActive, b)); err != nil {
		return fmt.Errorf("rdp: send Confirm Active PDU: %w", err)
	}
	if debugNLA {
		fmt.Printf("  [pdu] Confirm Active gesendet: %d Fähigkeitsblöcke, %d B\n", n, len(caps))
	}
	return nil
}

// finaliseSync sends the four PDUs that complete the activation and waits for
// the server's Font Map, which is the signal that updates are coming.
func (c *Client) finaliseSync() error {
	sync := make([]byte, 4)
	binary.LittleEndian.PutUint16(sync, 1) // messageType: SYNCMSGTYPE_SYNC
	binary.LittleEndian.PutUint16(sync[2:], serverChannelID)
	if err := c.sendOnIOChannel(c.shareData(pduType2Synchronize, sync)); err != nil {
		return fmt.Errorf("rdp: send Synchronize: %w", err)
	}

	ctrl := func(action uint16) []byte {
		p := make([]byte, 8)
		binary.LittleEndian.PutUint16(p, action)
		return p
	}
	if err := c.sendOnIOChannel(c.shareData(pduType2Control, ctrl(ctrlActionCooperate))); err != nil {
		return fmt.Errorf("rdp: send Control(Cooperate): %w", err)
	}
	if err := c.sendOnIOChannel(c.shareData(pduType2Control, ctrl(ctrlActionRequestControl))); err != nil {
		return fmt.Errorf("rdp: send Control(Request Control): %w", err)
	}

	fonts := make([]byte, 8)
	binary.LittleEndian.PutUint16(fonts[4:], 0x0003) // listFlags: FIRST|LAST
	binary.LittleEndian.PutUint16(fonts[6:], 0x0032) // entrySize
	if err := c.sendOnIOChannel(c.shareData(pduType2FontList, fonts)); err != nil {
		return fmt.Errorf("rdp: send Font List: %w", err)
	}

	// Wait for the Font Map. Everything before it is noise this client does not
	// need, but an error-info PDU in the middle is the server explaining why it
	// is about to hang up and must not be swallowed.
	deadline := time.Now().Add(c.cfg.Timeout)
	for time.Now().Before(deadline) {
		pdu, err := c.recvOnIOChannel()
		if err != nil {
			return err
		}
		if len(pdu) < 18 {
			continue
		}
		if binary.LittleEndian.Uint16(pdu[2:])&0x0F != pduTypeData {
			continue
		}
		if e := c.checkErrorInfo(pdu); e != nil {
			return e
		}
		if pdu[14] == pduType2FontMap {
			if debugNLA {
				fmt.Println("  [pdu] Font Map empfangen — die Sitzung ist aktiv")
			}
			return nil
		}
	}
	return fmt.Errorf("rdp: no Font Map within %s; the activation did not complete", c.cfg.Timeout)
}

// checkErrorInfo turns a Set Error Info PDU into an error. These codes are the
// server explaining itself and are the difference between a diagnosis and a
// shrug.
func (c *Client) checkErrorInfo(pdu []byte) error {
	if debugNLA && len(pdu) >= 18 {
		fmt.Printf("  [pdu] <- Daten-PDU: totalLength=%d uncompressedLength=%d pduType2=%d (len=%d)\n",
			binary.LittleEndian.Uint16(pdu), binary.LittleEndian.Uint16(pdu[12:]), pdu[14], len(pdu))
	}
	if len(pdu) < 22 || pdu[14] != pduType2SetErrorInfo {
		return nil
	}
	code := binary.LittleEndian.Uint32(pdu[18:])
	if code == 0 {
		return nil
	}
	switch code {
	case 0x00000001:
		return fmt.Errorf("rdp: ERRINFO_RPC_INITIATED_DISCONNECT — an administrator ended the session")
	case 0x00000002:
		return fmt.Errorf("rdp: ERRINFO_RPC_INITIATED_LOGOFF")
	case 0x00000003:
		return fmt.Errorf("rdp: ERRINFO_IDLE_TIMEOUT")
	case 0x00000005:
		return fmt.Errorf("rdp: ERRINFO_DISCONNECTED_BY_OTHERCONNECTION — another session took over")
	case 0x0000000B:
		return fmt.Errorf("rdp: ERRINFO_OUT_OF_MEMORY on the server")
	case 0x00000009:
		return fmt.Errorf("rdp: ERRINFO_SERVER_DENIED_CONNECTION")
	case 0x00000104:
		return fmt.Errorf("rdp: ERRINFO_LOGOFF_BY_USER")
	case 0x000010C9:
		return fmt.Errorf("rdp: ERRINFO_INVALIDCHANNELID — the client used a channel it had not joined")
	case 0x000010CA:
		return fmt.Errorf("rdp: ERRINFO_INVALIDMCSCHANNELCOUNT")
	case 0x000010DF:
		return fmt.Errorf("rdp: ERRINFO_CONFIRMACTIVEHASINVALIDCAPABILITY — one of the " +
			"capability sets this client sent is malformed or missing")
	default:
		return fmt.Errorf("rdp: the server reported error info %#08x (see MS-RDPBCGR 2.2.5.1.1)", code)
	}
}
