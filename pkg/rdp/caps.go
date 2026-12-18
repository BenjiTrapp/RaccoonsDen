package rdp

// Capability sets (MS-RDPBCGR 2.2.7).
//
// TWO CHOICES HERE DO ALL THE WORK, and both are deliberate:
//
//   - bitmapCompressionFlag = 0 in the Bitmap capability set. The server then
//     MUST send uncompressed bitmaps, so this client needs no interleaved-RLE
//     decoder. It costs bandwidth and buys a decoder that cannot be subtly
//     wrong — an RLE bug produces a plausible-looking but corrupt desktop,
//     which is the kind of silent wrongness worth paying to avoid.
//   - orderSupport = all zeroes in the Order capability set. The server then
//     has no drawing orders to use and falls back to sending bitmaps for
//     everything. Implementing the order set is a project of its own (there are
//     over twenty primary orders, each with its own field-encoding rules).
//
// Both are stated as rest-gaps in the package doc rather than hidden.
//
// The sets a Windows host REQUIRES are present even where this client ignores
// their content: a missing set ends the session with an MCS
// Disconnect-Provider-Ultimatum and no explanation.

import "encoding/binary"

const (
	capGeneral          = 1
	capBitmap           = 2
	capOrder            = 3
	capPointer          = 8
	capShare            = 9
	capColorCache       = 10
	capSound            = 12
	capInput            = 13
	capFont             = 14
	capBrush            = 15
	capGlyphCache       = 16
	capOffscreenCache   = 17
	capBitmapCacheRev2  = 19
	capVirtualChannel   = 20
	capMultiFragmentUpd = 26
)

// capBuilder lays out one capability set: the 4-byte header is written once the
// body is known, so a hand-counted length can never disagree with the bytes.
type capBuilder struct {
	typ  uint16
	body []byte
}

func newCap(typ uint16) *capBuilder { return &capBuilder{typ: typ} }

func (c *capBuilder) u8(v uint8)   { c.body = append(c.body, v) }
func (c *capBuilder) u16(v uint16) { c.body = binary.LittleEndian.AppendUint16(c.body, v) }
func (c *capBuilder) u32(v uint32) { c.body = binary.LittleEndian.AppendUint32(c.body, v) }
func (c *capBuilder) zero(n int)   { c.body = append(c.body, make([]byte, n)...) }

func (c *capBuilder) bytes() []byte {
	out := make([]byte, 4, 4+len(c.body))
	binary.LittleEndian.PutUint16(out, c.typ)
	binary.LittleEndian.PutUint16(out[2:], uint16(4+len(c.body)))
	return append(out, c.body...)
}

func (c *Client) capabilitySets() ([]byte, int) {
	var sets [][]byte

	// General (2.2.7.1.1)
	g := newCap(capGeneral)
	g.u16(1)      // osMajorType: Windows
	g.u16(3)      // osMinorType: Windows NT
	g.u16(0x0200) // protocolVersion, fixed
	g.u16(0)      // pad
	g.u16(0)      // compressionTypes: none
	// extraFlags: FASTPATH_OUTPUT_SUPPORTED | NO_BITMAP_COMPRESSION_HDR.
	//
	// Fast-path output is advertised because modern Windows USES IT REGARDLESS:
	// a session that advertised only the slow path logged on, started its shell
	// and then sent nothing at all for twenty seconds. Both paths are handled.
	g.u16(0x0001 | 0x0400)
	g.u16(0) // updateCapabilityFlag
	g.u16(0) // remoteUnshareFlag
	g.u16(0) // compressionLevel
	g.u8(1)  // refreshRectSupport
	g.u8(1)  // suppressOutputSupport
	sets = append(sets, g.bytes())

	// Bitmap (2.2.7.1.2)
	b := newCap(capBitmap)
	b.u16(16) // preferredBitsPerPixel: 16bpp (RGB565)
	b.u16(1)  // receive1BitPerPixel
	b.u16(1)  // receive4BitsPerPixel
	b.u16(1)  // receive8BitsPerPixel
	b.u16(c.cfg.Width)
	b.u16(c.cfg.Height)
	b.u16(0) // pad
	b.u16(1) // desktopResizeFlag
	b.u16(1) // bitmapCompressionFlag
	b.u8(0)  // highColorFlags
	b.u8(0)  // drawingFlags
	b.u16(1) // multipleRectangleSupport
	b.u16(0) // pad
	sets = append(sets, b.bytes())

	// Order (2.2.7.1.3)
	o := newCap(capOrder)
	o.zero(16) // terminalDescriptor
	o.u32(0)   // pad
	o.u16(1)   // desktopSaveXGranularity
	o.u16(20)  // desktopSaveYGranularity
	o.u16(0)   // pad
	o.u16(1)   // maximumOrderLevel
	o.u16(0)   // numberFonts
	o.u16(0x002A)
	o.zero(32) // orderSupport: NOTHING — see the file comment
	o.u16(0)   // textFlags
	o.u16(0)   // orderSupportExFlags
	o.u32(0)   // pad
	o.u32(230400)
	o.u16(0) // pad
	o.u16(0) // pad
	o.u16(0) // textANSICodePage
	o.u16(0) // pad
	sets = append(sets, o.bytes())

	// Bitmap Cache Rev2 (2.2.7.1.4.2) with no cells: caching is not implemented,
	// and a cache the client does not keep would make the server send cache
	// references for bitmaps that were never stored.
	bc := newCap(capBitmapCacheRev2)
	bc.u16(0) // cacheFlags
	bc.u8(0)  // pad
	bc.u8(0)  // numCellCaches
	bc.zero(20)
	bc.zero(12)
	sets = append(sets, bc.bytes())

	// Pointer (2.2.7.1.5)
	p := newCap(capPointer)
	p.u16(1)  // colorPointerFlag
	p.u16(20) // colorPointerCacheSize
	p.u16(20) // pointerCacheSize
	sets = append(sets, p.bytes())

	// Input (2.2.7.1.6)
	in := newCap(capInput)
	in.u16(0x0001 | 0x0004 | 0x0010) // SCANCODES | MOUSEX | UNICODE
	in.u16(0)                        // pad
	in.u32(0x409)                    // keyboardLayout
	in.u32(4)                        // keyboardType
	in.u32(0)                        // keyboardSubType
	in.u32(12)                       // keyboardFunctionKey
	in.zero(64)                      // imeFileName
	sets = append(sets, in.bytes())

	// The remaining sets exist because Windows expects them. Their values are
	// the "support nothing" ones.
	br := newCap(capBrush)
	br.u32(0)
	sets = append(sets, br.bytes())

	gc := newCap(capGlyphCache)
	gc.zero(40) // GlyphCache: ten cell entries
	gc.u32(0)   // FragCache
	gc.u16(0)   // GlyphSupportLevel: none
	gc.u16(0)   // pad
	sets = append(sets, gc.bytes())

	oc := newCap(capOffscreenCache)
	oc.u32(0) // offscreenSupportLevel
	oc.u16(0) // offscreenCacheSize
	oc.u16(0) // offscreenCacheEntries
	sets = append(sets, oc.bytes())

	vc := newCap(capVirtualChannel)
	vc.u32(0)    // flags
	vc.u32(1600) // VCChunkSize
	sets = append(sets, vc.bytes())

	sd := newCap(capSound)
	sd.u16(0) // soundFlags: no beeps
	sd.u16(0)
	sets = append(sets, sd.bytes())

	cc := newCap(capColorCache)
	cc.u16(6)
	cc.u16(0)
	sets = append(sets, cc.bytes())

	sh := newCap(capShare)
	sh.u16(0)
	sh.u16(0)
	sets = append(sets, sh.bytes())

	ft := newCap(capFont)
	ft.u16(1) // FONTSUPPORT_FONTLIST
	ft.u16(0)
	sets = append(sets, ft.bytes())

	mf := newCap(capMultiFragmentUpd)
	mf.u32(0x10000) // MaxRequestSize: 64 KiB of reassembled update
	sets = append(sets, mf.bytes())

	var out []byte
	for _, s := range sets {
		out = append(out, s...)
	}
	return out, len(sets)
}
