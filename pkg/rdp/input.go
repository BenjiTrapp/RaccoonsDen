package rdp

// Input (MS-RDPBCGR 2.2.8.1.1.3) — what turns a picture into a session.
//
// Slow-path input is used rather than fast-path. Fast-path input saves six bytes
// per event and needs its own header and its own error path; at human typing and
// pointing rates the saving is irrelevant, and one send path is one place for a
// bug to live.

import (
	"encoding/binary"
	"fmt"
	"time"
)

const (
	inputEventScancode = 0x0004
	inputEventUnicode  = 0x0005
	inputEventMouse    = 0x8001
	inputEventMouseX   = 0x8002
	inputEventSync     = 0x0000

	// Pointer flags (TS_POINTER_EVENT).
	PtrMove          = 0x0800
	PtrDown          = 0x8000
	PtrButton1       = 0x1000 // left
	PtrButton2       = 0x2000 // right
	PtrButton3       = 0x4000 // middle
	PtrWheel         = 0x0200
	PtrWheelNegative = 0x0100

	// Keyboard flags (TS_KEYBOARD_EVENT).
	KbdExtended = 0x0100
	KbdDown     = 0x4000
	KbdRelease  = 0x8000
)

// sendInput wraps one or more input events in a TS_INPUT_PDU.
func (c *Client) sendInput(events ...[]byte) error {
	if !c.active {
		return fmt.Errorf("rdp: input before the session is active")
	}
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b, uint16(len(events)))
	// pad2Octets stays zero.
	for _, e := range events {
		b = append(b, e...)
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.sendOnIOChannel(c.shareData(pduType2Input, b))
}

// eventTime is the 32-bit timestamp every input event carries.
//
// IT MAY BE ZERO AND USUALLY SHOULD BE. The field is documented as "the time the
// event occurred", and Windows ignores it; feeding it a real clock only leaks
// the client's uptime pattern into the session. Zero is what mstsc sends.
func inputEvent(messageType uint16, payload []byte) []byte {
	e := make([]byte, 6, 6+len(payload))
	binary.LittleEndian.PutUint32(e, 0) // eventTime
	binary.LittleEndian.PutUint16(e[4:], messageType)
	return append(e, payload...)
}

// Pointer sends a mouse event. flags combines the Ptr* constants.
func (c *Client) Pointer(flags uint16, x, y uint16) error {
	p := make([]byte, 6)
	binary.LittleEndian.PutUint16(p, flags)
	binary.LittleEndian.PutUint16(p[2:], x)
	binary.LittleEndian.PutUint16(p[4:], y)
	return c.sendInput(inputEvent(inputEventMouse, p))
}

// Key sends a scancode event. The scancode is the PS/2 set-1 code, which is what
// RDP carries — not an ASCII character and not a browser key code.
func (c *Client) Key(scancode uint16, down bool, extended bool) error {
	var flags uint16
	if down {
		flags |= KbdDown
	} else {
		flags |= KbdRelease
	}
	if extended {
		flags |= KbdExtended
	}
	p := make([]byte, 6)
	binary.LittleEndian.PutUint16(p, flags)
	binary.LittleEndian.PutUint16(p[2:], scancode)
	return c.sendInput(inputEvent(inputEventScancode, p))
}

// Unicode sends a character by code point instead of by scancode.
//
// WHY BOTH EXIST. A scancode is a physical key position, so sending "z" as a
// scancode types "y" on a German keyboard — the server applies ITS layout. A
// Unicode event says what character was meant and the server does not translate
// it. Characters go through here; keys that have no character (arrows, F-keys,
// modifiers) have to go through Key.
func (c *Client) Unicode(r rune, down bool) error {
	if r > 0xFFFF {
		return fmt.Errorf("rdp: %q is outside the BMP; a Unicode input event carries one "+
			"UTF-16 code unit and this client does not split surrogate pairs", r)
	}
	var flags uint16
	if down {
		flags |= KbdDown
	} else {
		flags |= KbdRelease
	}
	p := make([]byte, 6)
	binary.LittleEndian.PutUint16(p, flags)
	binary.LittleEndian.PutUint16(p[2:], uint16(r))
	return c.sendInput(inputEvent(inputEventUnicode, p))
}

// SyncModifiers tells the server the state of the lock keys, so a session does
// not start with Caps Lock inverted relative to the operator's keyboard.
func (c *Client) SyncModifiers(scroll, num, caps, kana bool) error {
	var state uint32
	if scroll {
		state |= 0x01
	}
	if num {
		state |= 0x02
	}
	if caps {
		state |= 0x04
	}
	if kana {
		state |= 0x08
	}
	p := make([]byte, 6)
	binary.LittleEndian.PutUint32(p[2:], state)
	return c.sendInput(inputEvent(inputEventSync, p))
}

// Type sends a string as Unicode events, with a small gap between characters.
//
// The gap is not cosmetic: a burst of input events arrives faster than a Windows
// application's message loop drains it, and the usual result is dropped or
// reordered characters in a login form. 12ms is slower than any human and still
// imperceptible.
func (c *Client) Type(s string, gap time.Duration) error {
	if gap == 0 {
		gap = 12 * time.Millisecond
	}
	for _, r := range s {
		if err := c.Unicode(r, true); err != nil {
			return err
		}
		if err := c.Unicode(r, false); err != nil {
			return err
		}
		time.Sleep(gap)
	}
	return nil
}
