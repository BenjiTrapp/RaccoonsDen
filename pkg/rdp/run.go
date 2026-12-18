package rdp

// The update loop: what runs once the session is active.

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// Framebuffer returns the decoded desktop, or nil before Activate.
func (c *Client) Framebuffer() *Framebuffer { return c.fb }

// Active reports whether the capability exchange completed.
func (c *Client) Active() bool { return c.active }

// Run pumps updates until the connection ends or stop is closed.
//
// It is the caller's goroutine on purpose: a remote desktop has no natural
// timeout, and a library that owns the loop would have to invent a policy for
// when to give up.
func (c *Client) Run(stop <-chan struct{}) error {
	if !c.active {
		return fmt.Errorf("rdp: Run before Activate; there are no updates yet")
	}
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		if err := c.pumpOne(); err != nil {
			return err
		}
	}
}

// PumpOnce reads and dispatches a single PDU. Exported so a caller can drive the
// loop itself — a screenshot tool wants to stop, a viewer wants to continue.
func (c *Client) PumpOnce() error { return c.pumpOne() }

// readFull is io.ReadFull against the buffered reader.
func readFull(r io.Reader, b []byte) (int, error) { return io.ReadFull(r, b) }

// pumpOne reads and dispatches a single PDU, on whichever path it arrives.
func (c *Client) pumpOne() error {
	c.touchSession()
	first, err := c.r.ReadByte()
	if err != nil {
		return err
	}
	if first&0x03 != fpActionX224 {
		return c.readFastPath(first)
	}
	if err := c.r.UnreadByte(); err != nil {
		return err
	}
	pdu, err := c.recvOnIOChannel()
	if err != nil {
		return err
	}
	if len(pdu) < 6 {
		return nil
	}
	switch binary.LittleEndian.Uint16(pdu[2:]) & 0x0F {
	case pduTypeData:
		return c.handleDataPDU(pdu)
	case pduTypeDeactivateAll:
		// The server deactivates the share before a resize or a logoff. Treated
		// as the end of the session rather than silently ignored, because
		// continuing to read would block until the connection dropped and the
		// operator would see a frozen desktop with no message.
		return fmt.Errorf("rdp: the server sent a Deactivate All PDU — the session ended " +
			"(a desktop resize, a logoff, or the session being taken over)")
	case pduTypeDemandActive:
		// A fresh Demand Active means the server wants to renegotiate.
		return fmt.Errorf("rdp: the server re-sent a Demand Active PDU; reactivation is not " +
			"implemented, so the session is ended rather than left half-negotiated")
	default:
		return nil
	}
}

func (c *Client) handleDataPDU(pdu []byte) error {
	if len(pdu) < 18 {
		return nil
	}
	if err := c.checkErrorInfo(pdu); err != nil {
		return err
	}
	body := pdu[18:]
	switch pdu[14] {
	case pduType2Update:
		if len(body) < 2 {
			return nil
		}
		switch binary.LittleEndian.Uint16(body) {
		case updateTypeBitmap:
			return c.handleBitmapUpdate(body[2:])
		case updateTypeOrders:
			ignoredOrders.Add(1)
			return nil
		case updateTypePalette, updateTypeSynchronize:
			// Orders are not decoded: the Order capability set advertises none, so
			// a server should not send them. If one arrives it is ignored rather
			// than mis-drawn — a wrong rectangle is worse than a missing one.
			return nil
		}
	case pduType2Pointer:
		// The pointer shape is not drawn. The operator's own cursor is over the
		// canvas, and a second, wrong cursor is a distraction rather than
		// information. Named as a rest-gap.
		return nil
	}
	return nil
}

// RefreshRect asks the server to resend a region.
//
// WITHOUT THIS THERE IS NOTHING TO SEE. A freshly activated session paints only
// what changes, and an idle desktop changes nothing — so a viewer that merely
// waits shows black and cannot tell that from a broken decoder. This is the
// difference between "a connection" and "a picture".
func (c *Client) RefreshRect(left, top, right, bottom uint16) error {
	return c.sendOnIOChannel(c.shareData(pduType2RefreshRect,
		refreshRectBody(left, top, right, bottom)))
}

// refreshRectBody is split out from RefreshRect so the layout can be asserted
// without a connection. The alternative was a send hook on the client, which is
// a test seam in production code for no other purpose.
func refreshRectBody(left, top, right, bottom uint16) []byte {
	b := make([]byte, 0, 12)
	// numberOfAreas is ONE byte followed by THREE pad bytes — four in total.
	// Writing only two pad bytes shifts the rectangle by one and the server
	// answers ERRINFO_INVALIDREFRESHRECTPDU (0x10D1) and paints nothing.
	b = append(b, 1, 0, 0, 0)
	b = binary.LittleEndian.AppendUint16(b, left)
	b = binary.LittleEndian.AppendUint16(b, top)
	// The rectangle is INCLUSIVE at both ends, so a full-desktop refresh asks for
	// width-1 and height-1. Asking for width/height makes the server reject the
	// PDU (ERRINFO_INVALIDREFRESHRECTPDU) and send nothing at all.
	b = binary.LittleEndian.AppendUint16(b, right)
	b = binary.LittleEndian.AppendUint16(b, bottom)
	return b
}

// RefreshAll asks for the whole desktop.
func (c *Client) RefreshAll() error {
	w, h := c.fb.Size()
	if w == 0 || h == 0 {
		return fmt.Errorf("rdp: no desktop size yet")
	}
	return c.RefreshRect(0, 0, uint16(w-1), uint16(h-1))
}

// WaitForPixels pumps updates until the framebuffer has been written at least
// once, or the deadline passes.
//
// It exists so a caller can say "I have a picture" instead of "I have a
// connection". A screenshot taken before the first update is black, and a black
// screenshot is indistinguishable from a locked screen.
func (c *Client) WaitForPixels(timeout time.Duration) error {
	if err := c.RefreshAll(); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := c.pumpOne(); err != nil {
			return err
		}
		if gen, _, _ := c.fb.Stats(); gen > 0 {
			return nil
		}
	}
	gen, rects, bytesIn := c.fb.Stats()
	return fmt.Errorf("rdp: no pixels within %s (updates=%d rectangles=%d compressed bytes=%d) — "+
		"the session is active but the server painted nothing", timeout, gen, rects, bytesIn)
}
