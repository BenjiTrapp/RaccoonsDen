package rdp

// Fast-path output (MS-RDPBCGR 2.2.9.1.2).
//
// WHY THIS EXISTS, AND HOW IT WAS FOUND. The first working session negotiated
// successfully, logged on and then received nothing at all — no PDU, for twenty
// seconds, while the host's own log said
// "Die Sitzungsanmeldung war erfolgreich" and
// "Es wurde eine Shellstartbenachrichtigung empfangen". The desktop existed; the
// server simply was not using the slow path. Modern Windows sends screen output
// as fast-path updates, which carry no TPKT or MCS framing at all.
//
// THE TWO PATHS ARE DISTINGUISHABLE BY DESIGN, not by guesswork: the first
// byte's low two bits are the "action", and the value 3
// (FASTPATH_INPUT_ACTION_X224) is exactly the TPKT version byte 0x03. So
// (b & 0x03) == 3 means slow path and 0 means fast path, with no ambiguity.

import (
	"encoding/binary"
	"fmt"
)

const (
	fpActionX224 = 0x03

	fpUpdateOrders      = 0
	fpUpdateBitmap      = 1
	fpUpdatePalette     = 2
	fpUpdateSynchronize = 3
	fpUpdateSurfCmds    = 4
	fpUpdatePtrNull     = 5
	fpUpdatePtrDefault  = 6
	fpUpdatePtrPosition = 8
	fpUpdateColorPtr    = 9
	fpUpdateCachedPtr   = 10
	fpUpdatePointer     = 11

	fpFragmentSingle = 0
	fpFragmentLast   = 1
	fpFragmentFirst  = 2
	fpFragmentNext   = 3

	fpCompressionUsed = 0x02
)

// readFastPath reads one fast-path output PDU and dispatches its updates.
func (c *Client) readFastPath(header byte) error {
	lenByte, err := c.r.ReadByte()
	if err != nil {
		return err
	}
	total := int(lenByte)
	if lenByte&0x80 != 0 {
		second, err := c.r.ReadByte()
		if err != nil {
			return err
		}
		total = int(lenByte&0x7F)<<8 | int(second)
	}
	// total counts the whole PDU including the header bytes already read.
	consumed := 2
	if lenByte&0x80 != 0 {
		consumed = 3
	}
	if total < consumed {
		return fmt.Errorf("rdp: fast-path PDU declares %d bytes, fewer than its own header", total)
	}
	body := make([]byte, total-consumed)
	if _, err := readFull(c.r, body); err != nil {
		return fmt.Errorf("rdp: truncated fast-path PDU: %w", err)
	}
	// The encryption flags in the header must be zero: with TLS there is no
	// per-PDU security layer, and a set flag would mean the body is not what it
	// looks like.
	if flags := (header >> 6) & 0x03; flags != 0 {
		return fmt.Errorf("rdp: fast-path PDU carries security flags %#x, but the session "+
			"negotiated no per-PDU encryption", flags)
	}
	return c.dispatchFastPathUpdates(body)
}

func (c *Client) dispatchFastPathUpdates(body []byte) error {
	for len(body) >= 3 {
		hdr := body[0]
		code := hdr & 0x0F
		frag := (hdr >> 4) & 0x03
		comp := (hdr >> 6) & 0x03
		p := body[1:]

		if comp&fpCompressionUsed != 0 {
			// compressionFlags byte follows. MPPC bulk compression is NOT
			// implemented, and the General capability set advertises
			// compressionTypes = 0 so a server should never use it. Erroring is
			// deliberate: silently skipping the update would freeze the picture
			// with no explanation.
			return fmt.Errorf("rdp: the server used MPPC bulk compression for an update, " +
				"which this client advertised no support for and cannot decode")
		}
		if len(p) < 2 {
			return fmt.Errorf("rdp: fast-path update header is truncated")
		}
		size := int(binary.LittleEndian.Uint16(p))
		p = p[2:]
		if size > len(p) {
			return fmt.Errorf("rdp: fast-path update claims %d bytes, %d remain", size, len(p))
		}
		data := p[:size]
		body = p[size:]

		// FRAGMENTS MUST BE REASSEMBLED. A full-desktop refresh at 1280x800 does
		// not fit one PDU, so the first real picture arrives in pieces. A decoder
		// that treats each fragment as a whole update reads a rectangle header
		// out of the middle of pixel data and paints noise.
		switch frag {
		case fpFragmentFirst:
			c.fragBuf = append(c.fragBuf[:0], data...)
			continue
		case fpFragmentNext:
			c.fragBuf = append(c.fragBuf, data...)
			continue
		case fpFragmentLast:
			c.fragBuf = append(c.fragBuf, data...)
			data = c.fragBuf
		}

		if err := c.handleFastPathUpdate(code, data); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) handleFastPathUpdate(code byte, data []byte) error {
	switch code {
	case fpUpdateBitmap:
		// TS_UPDATE_BITMAP_DATA begins with its own updateType field even on the
		// fast path, where the type is already in the header. It is VERIFIED
		// rather than skipped blindly: numberRectangles is frequently 1, so a
		// wrong assumption here would be invisible in the common case and corrupt
		// in the rest.
		if len(data) < 2 {
			return nil
		}
		if binary.LittleEndian.Uint16(data) == updateTypeBitmap {
			data = data[2:]
		} else if debugNLA {
			fmt.Printf("  [fp] Bitmap-Update ohne updateType-Feld (erste 2 Bytes = %d)\n",
				binary.LittleEndian.Uint16(data))
		}
		return c.handleBitmapUpdate(data)

	case fpUpdateSurfCmds:
		// Surface commands carry RemoteFX/NSCodec/uncompressed surface bits. Not
		// implemented, and not advertised — named as a rest-gap.
		return fmt.Errorf("rdp: the server sent a Surface Commands update; this client " +
			"negotiated bitmap updates only and has no surface-bits decoder")

	case fpUpdateOrders:
		// Counted, not silently dropped — see IgnoredOrderUpdates. Measured as
		// zero against Windows 11 for every session, because the Order
		// capability set advertises no orders.
		ignoredOrders.Add(1)
		return nil

	case fpUpdatePalette, fpUpdateSynchronize,
		fpUpdatePtrNull, fpUpdatePtrDefault, fpUpdatePtrPosition,
		fpUpdateColorPtr, fpUpdateCachedPtr, fpUpdatePointer:
		// Ignored on purpose. Orders are not negotiated; pointer shapes are a
		// rest-gap (the operator's own cursor is over the canvas, and a second,
		// wrong cursor is a distraction rather than information).
		return nil

	default:
		return nil
	}
}
