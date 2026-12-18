package rdp

// Interleaved RLE decompression (MS-RDPEGDI 3.1.9) and bitmap updates
// (MS-RDPBCGR 2.2.9.1.1.3.1.2).
//
// WHY THIS DECODER HAD TO BE WRITTEN. The first attempt advertised
// bitmapCompressionFlag = 0 in the Bitmap capability set, reasoning that a
// server then has to send raw pixels and no decoder is needed. The server
// answered the Confirm Active PDU with error info 0x10EA
// (ERRINFO_BADCAPABILITIES) and dropped the session: the specification says that
// field "MUST be set to TRUE, because support for compressed bitmaps is required
// for a connection to proceed". There is no raw-only shortcut.
//
// RUNS CROSS SCANLINE BOUNDARIES — that is what "interleaved" means — so the
// decoder indexes pixels linearly and reads the pixel "above" as index-width,
// rather than walking row pointers.
//
// THE BOTTOM-UP CONVENTION IS THE OTHER TRAP. Scanlines arrive in reverse screen
// order, and ignoring it yields a vertically mirrored picture: recognisably a
// desktop, obviously wrong once noticed, and easy to stare past. The flip
// happens once, in ToRGBA, with the reason written there.

import (
	"encoding/binary"
	"fmt"
)

// RLE order codes (MS-RDPEGDI 2.2.2.5.1). The regular forms carry their run
// length in the low bits of the code byte; the MEGA_MEGA forms carry a 16-bit
// length after it.
const (
	opBGRun        = iota // background run: copy the row above
	opFGRun               // foreground run: row above XOR fgPel
	opFGBGImage           // bitmask-driven mix of the two
	opColorRun            // one colour, repeated
	opColorImage          // raw pixels
	opDitherRun           // two colours, alternating
	opSetFGRun            // read a new fgPel, then a foreground run
	opSetFGBGImage        // read a new fgPel, then a bitmask image
	opWhite
	opBlack
)

type rleDecoder struct {
	src   []byte
	i     int
	out   []uint16
	idx   int
	width int

	fgPel       uint16
	insertFgPel bool
}

func (d *rleDecoder) nextByte() (byte, bool) {
	if d.i >= len(d.src) {
		return 0, false
	}
	b := d.src[d.i]
	d.i++
	return b, true
}

func (d *rleDecoder) nextPixel() (uint16, bool) {
	if d.i+2 > len(d.src) {
		return 0, false
	}
	v := binary.LittleEndian.Uint16(d.src[d.i:])
	d.i += 2
	return v, true
}

func (d *rleDecoder) nextLength() (int, bool) {
	if d.i+2 > len(d.src) {
		return 0, false
	}
	v := int(binary.LittleEndian.Uint16(d.src[d.i:]))
	d.i += 2
	return v, true
}

// above is the pixel at the same column in the previously decoded scanline. The
// first scanline has nothing above it and uses black, which is what the
// specification's "the row above the first is all zero" rule amounts to.
func (d *rleDecoder) above() uint16 {
	if d.idx < d.width {
		return 0
	}
	return d.out[d.idx-d.width]
}

func (d *rleDecoder) put(v uint16) bool {
	if d.idx >= len(d.out) {
		return false
	}
	d.out[d.idx] = v
	d.idx++
	return true
}

func (d *rleDecoder) done() bool { return d.idx >= len(d.out) }

// codeID classifies an order byte the way the specification's decode tree does:
// three bits for the regular orders, eight for the MEGA/SPECIAL ones, four for
// the LITE ones. The order of the tests is what makes it unambiguous — the
// ranges overlap, and a single mask expression gets one group wrong.
func codeID(b byte) int {
	if b&0xC0 != 0xC0 {
		return int(b >> 5) // 0..5; 5 is unassigned
	}
	if b&0xF0 == 0xF0 {
		return int(b) // MEGA_MEGA and the specials
	}
	return int(b >> 4) // 0xC, 0xD, 0xE
}

const (
	cidBGRun       = 0
	cidFGRun       = 1
	cidFGBGImage   = 2
	cidColorRun    = 3
	cidColorImage  = 4
	cidLiteSetFG   = 0xC
	cidLiteSetFGBG = 0xD
	cidLiteDither  = 0xE
)

// runLengthOf extracts an order's run length.
//
// THIS IS WHERE THE FIRST WORKING DECODER WAS WRONG, and the symptom was a
// 64x64 tile of noise instead of the desktop. A five-bit length of ZERO does not
// mean "zero pixels": it means the length is in the FOLLOWING byte, biased by a
// value that differs per order class — 32 for the regular runs, 16 for the lite
// runs, 1 for the bitmask images (whose non-zero lengths are multiplied by 8
// instead).
//
// It was found by decoding one tile's 23 bytes by hand: with the bias applied
// the stream yields exactly 4096 pixels and consumes exactly 23 bytes, and
// without it 4065 pixels and a stream that ends mid-order. "Exactly the tile, to
// the byte" is the kind of agreement that settles the question.
func (d *rleDecoder) runLengthOf(code byte, cid int) (int, bool) {
	switch cid {
	case cidBGRun, cidFGRun, cidColorRun, cidColorImage:
		n := int(code & 0x1F)
		if n != 0 {
			return n, true
		}
		ext, ok := d.nextByte()
		return int(ext) + 32, ok

	case cidFGBGImage:
		n := int(code & 0x1F)
		if n != 0 {
			return n * 8, true
		}
		ext, ok := d.nextByte()
		return int(ext) + 1, ok

	case cidLiteSetFG, cidLiteDither:
		n := int(code & 0x0F)
		if n != 0 {
			return n, true
		}
		ext, ok := d.nextByte()
		return int(ext) + 16, ok

	case cidLiteSetFGBG:
		n := int(code & 0x0F)
		if n != 0 {
			return n * 8, true
		}
		ext, ok := d.nextByte()
		return int(ext) + 1, ok

	case 0xF9, 0xFA: // SPECIAL_FGBG_1/2: a fixed eight-pixel mask
		return 8, true
	case 0xFD, 0xFE: // WHITE / BLACK: one pixel
		return 1, true

	default:
		// MEGA_MEGA forms carry a 16-bit length, AND IT IS ALREADY IN PIXELS —
		// including the two bitmask-image forms. The times-eight rule belongs to
		// the regular and lite encodings only, where the 5- or 4-bit field counts
		// GROUPS of eight.
		//
		// Applying it here consumed 320 mask bytes instead of 40 for one order,
		// landed mid-stream and reported "unknown RLE order 0xbf". Confirmed by
		// replaying one 4206-byte tile both ways: without the multiply it decodes
		// to exactly 4096 pixels and consumes exactly 4206 bytes; with it, 3584
		// pixels and an invalid order at byte 339.
		return d.nextLength()
	}
}

// decode reads one order and returns the operation and its run length.
func (d *rleDecoder) decode(code byte) (op int, runLength int, ok bool) {
	cid := codeID(code)
	n, got := d.runLengthOf(code, cid)
	if !got {
		return 0, 0, false
	}
	switch cid {
	case cidBGRun, 0xF0:
		return opBGRun, n, true
	case cidFGRun, 0xF1:
		return opFGRun, n, true
	case cidFGBGImage, 0xF2:
		return opFGBGImage, n, true
	case cidColorRun, 0xF3:
		return opColorRun, n, true
	case cidColorImage, 0xF4:
		return opColorImage, n, true
	case cidLiteSetFG, 0xF6:
		return opSetFGRun, n, true
	case cidLiteSetFGBG, 0xF7:
		return opSetFGBGImage, n, true
	case cidLiteDither, 0xF8:
		return opDitherRun, n, true
	case 0xF9:
		return opFGBGImage, -1, true // fixed mask 0x03
	case 0xFA:
		return opFGBGImage, -2, true // fixed mask 0x05
	case 0xFD:
		return opWhite, 1, true
	case 0xFE:
		return opBlack, 1, true
	default:
		// 0xA0..0xBF is code id 5, which the specification does not assign. A
		// stream that reaches here is misaligned, and saying so beats painting
		// whatever the misalignment produces.
		return 0, 0, false
	}
}

// fgbgRun writes n pixels driven by bitmask bytes read from the stream: a set
// bit is fgPel XOR the pixel above, a clear bit is the pixel above unchanged.
func (d *rleDecoder) fgbgRun(n int) bool {
	for n > 0 && !d.done() {
		mask, ok := d.nextByte()
		if !ok {
			return false
		}
		bits := 8
		if n < 8 {
			bits = n
		}
		if !d.fgbgMask(mask, bits) {
			return false
		}
		n -= bits
	}
	return true
}

func (d *rleDecoder) fgbgMask(mask byte, bits int) bool {
	for i := 0; i < bits; i++ {
		v := d.above()
		if mask&(1<<uint(i)) != 0 {
			v ^= d.fgPel
		}
		if !d.put(v) {
			return false
		}
	}
	return true
}

// decompressInterleaved16 expands a 16-bits-per-pixel interleaved-RLE stream
// into width*height RGB565 pixels, in the wire's bottom-up scanline order.
//
// A truncated stream is NOT an error: the pixels that arrived are returned and
// the remainder stays zero. Refusing the whole rectangle would discard a correct
// partial update, and the caller can see the shortfall in the returned count.
func decompressInterleaved16(src []byte, width, height int) ([]uint16, int, error) {
	if width <= 0 || height <= 0 {
		return nil, 0, fmt.Errorf("rdp: a bitmap of %dx%d has no pixels", width, height)
	}
	d := &rleDecoder{
		src:   src,
		out:   make([]uint16, width*height),
		width: width,
		fgPel: 0xFFFF,
	}

	for !d.done() {
		code, ok := d.nextByte()
		if !ok {
			break
		}
		op, runLength, ok := d.decode(code)
		if !ok {
			return d.out, d.idx, fmt.Errorf("rdp: unknown RLE order %#02x at byte %d of %d",
				code, d.i-1, len(src))
		}

		switch op {
		case opBGRun:
			// A zero-length background run means one pixel, and the NEXT
			// foreground run begins with a foreground pixel. Dropping that rule
			// shifts long alternating patterns by one pixel — a subtle corruption
			// rather than an obvious one.
			if runLength == 0 {
				runLength = 1
			}
			for n := 0; n < runLength && !d.done(); n++ {
				v := d.above()
				if n == 0 && d.insertFgPel {
					v ^= d.fgPel
				}
				d.put(v)
			}
			d.insertFgPel = false

		case opFGRun, opSetFGRun:
			if op == opSetFGRun {
				p, got := d.nextPixel()
				if !got {
					break
				}
				d.fgPel = p
			}
			for n := 0; n < runLength && !d.done(); n++ {
				d.put(d.above() ^ d.fgPel)
			}
			d.insertFgPel = true

		case opDitherRun:
			a, ok1 := d.nextPixel()
			b, ok2 := d.nextPixel()
			if !ok1 || !ok2 {
				break
			}
			for n := 0; n < runLength && !d.done(); n++ {
				d.put(a)
				d.put(b)
			}
			d.insertFgPel = false

		case opColorRun:
			p, got := d.nextPixel()
			if !got {
				break
			}
			for n := 0; n < runLength && !d.done(); n++ {
				d.put(p)
			}
			d.insertFgPel = false

		case opColorImage:
			for n := 0; n < runLength && !d.done(); n++ {
				p, got := d.nextPixel()
				if !got {
					break
				}
				d.put(p)
			}
			d.insertFgPel = false

		case opFGBGImage, opSetFGBGImage:
			if op == opSetFGBGImage {
				p, got := d.nextPixel()
				if !got {
					break
				}
				d.fgPel = p
			}
			switch runLength {
			case -1:
				d.fgbgMask(0x03, 8)
			case -2:
				d.fgbgMask(0x05, 8)
			default:
				d.fgbgRun(runLength)
			}
			d.insertFgPel = false

		case opWhite:
			d.put(0xFFFF)
			d.insertFgPel = false
		case opBlack:
			d.put(0x0000)
			d.insertFgPel = false
		}
	}
	return d.out, d.idx, nil
}
