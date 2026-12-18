package rdp

// Bitmap updates and the framebuffer they paint into.

import (
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"sync"
	"sync/atomic"
)

// shortfalls counts tiles whose RLE stream produced fewer pixels than the
// rectangle needs. See the comment at the increment.
var (
	shortfalls  atomic.Int64
	shortPixels atomic.Int64
)

// DecodeShortfalls reports how many tiles decoded incompletely and how many
// pixels went unpainted. Zero is the only acceptable answer for a desktop that
// should be pixel-exact, and it has been zero on every measured session since
// the two RLE length rules were fixed.
func DecodeShortfalls() (tiles, pixels int64) {
	return shortfalls.Load(), shortPixels.Load()
}

// ignoredOrders counts drawing-order updates that arrived and were dropped.
//
// WHY IT IS COUNTED RATHER THAN SILENTLY IGNORED. The Order capability set
// advertises no orders, so a conforming server sends none — measured against
// Windows 11, which sent exactly zero across every session. But "we advertised
// none" is an argument, not an observation, and a server that sends them anyway
// would leave regions unpainted with nothing to show why. This turns that into
// a number the caller can print.
var ignoredOrders atomic.Int64

// IgnoredOrderUpdates reports how many drawing-order updates were dropped.
// A non-zero value means the server is drawing with primitives this client
// does not implement, and the picture is missing whatever they covered.
func IgnoredOrderUpdates() int64 { return ignoredOrders.Load() }

const (
	bitmapCompression      = 0x0001
	noBitmapCompressionHdr = 0x0400
)

// Framebuffer is the decoded desktop. It is written by the receive loop and read
// by whatever is showing it, so it carries its own lock.
type Framebuffer struct {
	mu     sync.RWMutex
	width  int
	height int
	pix    []uint16 // RGB565, top-down, row-major

	// generation increases on every applied update, so a viewer can tell
	// "nothing changed" from "I have not looked yet" without comparing pixels.
	generation uint64
	rects      uint64
	bytesIn    uint64

	// dirty accumulates the regions written since the last TakeDirty. A viewer
	// that sent the whole desktop on every update would move 2 MB per frame;
	// sending only what changed is the difference between a viewer and a
	// slideshow.
	dirty []Rect
}

// Rect is a region of the framebuffer.
type Rect struct{ X, Y, W, H int }

func newFramebuffer(w, h int) *Framebuffer {
	return &Framebuffer{width: w, height: h, pix: make([]uint16, w*h)}
}

// Size reports the desktop dimensions.
func (f *Framebuffer) Size() (int, int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.width, f.height
}

// Stats reports what has been applied: updates, rectangles and compressed bytes
// received. A viewer that shows a blank desktop can then say whether it received
// nothing or decoded nothing.
func (f *Framebuffer) Stats() (generation, rects, bytesIn uint64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.generation, f.rects, f.bytesIn
}

// ToRGBA copies the framebuffer into an image.
//
// RGB565 is expanded by REPLICATING the high bits into the low ones
// (r<<3 | r>>2), not by shifting alone. Plain shifting makes white 0xF8F8F8
// instead of 0xFFFFFF, so every screenshot comes out very slightly grey — a
// wrongness small enough to survive review and visible the moment it is compared
// with the real desktop.
func (f *Framebuffer) ToRGBA() *image.RGBA {
	f.mu.RLock()
	defer f.mu.RUnlock()
	img := image.NewRGBA(image.Rect(0, 0, f.width, f.height))
	for y := 0; y < f.height; y++ {
		for x := 0; x < f.width; x++ {
			p := f.pix[y*f.width+x]
			r := uint8((p >> 11) & 0x1F)
			g := uint8((p >> 5) & 0x3F)
			b := uint8(p & 0x1F)
			img.Set(x, y, color.RGBA{
				R: r<<3 | r>>2,
				G: g<<2 | g>>4,
				B: b<<3 | b>>2,
				A: 0xFF,
			})
		}
	}
	return img
}

// applyRect writes one decoded rectangle. src is in the wire's bottom-up order,
// so it is read from the last row backwards — the single place the convention is
// handled.
func (f *Framebuffer) applyRect(left, top, w, h int, src []uint16) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for row := 0; row < h; row++ {
		dstY := top + row
		if dstY < 0 || dstY >= f.height {
			continue
		}
		// Bottom-up: the first scanline decoded is the LAST row of the rectangle.
		srcRow := h - 1 - row
		for col := 0; col < w; col++ {
			dstX := left + col
			if dstX < 0 || dstX >= f.width {
				continue
			}
			si := srcRow*w + col
			if si >= len(src) {
				continue
			}
			f.pix[dstY*f.width+dstX] = src[si]
		}
	}
	f.generation++
	f.dirty = append(f.dirty, Rect{X: left, Y: top, W: w, H: h})
}

// TakeDirty returns the regions written since the last call and clears them.
//
// COALESCING IS DELIBERATELY ABSENT. The server already sends 64x64 tiles, so
// merging them into bounding boxes would send MORE pixels, not fewer: a change
// in two opposite corners would become the whole desktop.
func (f *Framebuffer) TakeDirty() []Rect {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.dirty) == 0 {
		return nil
	}
	out := f.dirty
	f.dirty = nil
	return out
}

// SubRGBA copies one region as an image.
func (f *Framebuffer) SubRGBA(r Rect) *image.RGBA {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if r.W <= 0 || r.H <= 0 {
		return nil
	}
	img := image.NewRGBA(image.Rect(0, 0, r.W, r.H))
	for y := 0; y < r.H; y++ {
		sy := r.Y + y
		if sy < 0 || sy >= f.height {
			continue
		}
		for x := 0; x < r.W; x++ {
			sx := r.X + x
			if sx < 0 || sx >= f.width {
				continue
			}
			p := f.pix[sy*f.width+sx]
			rr := uint8((p >> 11) & 0x1F)
			gg := uint8((p >> 5) & 0x3F)
			bb := uint8(p & 0x1F)
			i := img.PixOffset(x, y)
			img.Pix[i] = rr<<3 | rr>>2
			img.Pix[i+1] = gg<<2 | gg>>4
			img.Pix[i+2] = bb<<3 | bb>>2
			img.Pix[i+3] = 0xFF
		}
	}
	return img
}

// handleBitmapUpdate decodes a TS_UPDATE_BITMAP and paints its rectangles.
func (c *Client) handleBitmapUpdate(data []byte) error {
	if len(data) < 2 {
		return fmt.Errorf("rdp: bitmap update is %d bytes, too short for a rectangle count", len(data))
	}
	count := int(binary.LittleEndian.Uint16(data))
	p := data[2:]

	for i := 0; i < count; i++ {
		if len(p) < 18 {
			return fmt.Errorf("rdp: bitmap rectangle %d of %d is truncated (%d bytes left)",
				i+1, count, len(p))
		}
		left := int(binary.LittleEndian.Uint16(p[0:]))
		top := int(binary.LittleEndian.Uint16(p[2:]))
		right := int(binary.LittleEndian.Uint16(p[4:]))
		bottom := int(binary.LittleEndian.Uint16(p[6:]))
		w := int(binary.LittleEndian.Uint16(p[8:]))
		h := int(binary.LittleEndian.Uint16(p[10:]))
		bpp := int(binary.LittleEndian.Uint16(p[12:]))
		flags := binary.LittleEndian.Uint16(p[14:])
		bitmapLength := int(binary.LittleEndian.Uint16(p[16:]))
		p = p[18:]

		// A COMPRESSION HEADER IS PRESENT UNLESS NO_BITMAP_COMPRESSION_HDR WAS
		// ADVERTISED. This client advertises it, so the header should be absent —
		// but the flag is checked rather than assumed, because a server that
		// sends it anyway would otherwise have eight bytes of header decoded as
		// pixels, and the result looks like noise in the top-left corner.
		if flags&bitmapCompression != 0 && flags&noBitmapCompressionHdr == 0 {
			if len(p) < 8 {
				return fmt.Errorf("rdp: compression header truncated")
			}
			p = p[8:]
			bitmapLength -= 8
		}
		if bitmapLength < 0 || bitmapLength > len(p) {
			return fmt.Errorf("rdp: bitmap rectangle %d claims %d bytes, %d remain",
				i+1, bitmapLength, len(p))
		}
		body := p[:bitmapLength]
		p = p[bitmapLength:]

		// The rectangle must fit the desktop. A server would not send otherwise,
		// but the sizes are 16-bit fields from the far side and they size an
		// allocation.
		fw, fh := c.fb.Size()
		if w <= 0 || h <= 0 || w > fw*2 || h > fh*2 {
			return fmt.Errorf("rdp: bitmap rectangle %d is %dx%d against a %dx%d desktop",
				i+1, w, h, fw, fh)
		}
		if bpp != 16 {
			return fmt.Errorf("rdp: bitmap rectangle %d is %d bits per pixel; this client "+
				"negotiated 16 and has no decoder for the rest", i+1, bpp)
		}

		if debugNLA && i < 2 {
			fmt.Printf("  [bmp] roh: %x\n", body)
		}
		if debugNLA && i < 4 {
			fmt.Printf("  [bmp] R%d: %d,%d..%d,%d  %dx%d  %dbpp  flags=%#04x  len=%d\n",
				i+1, left, top, right, bottom, w, h, bpp, flags, bitmapLength)
		}

		var pixels []uint16
		if flags&bitmapCompression != 0 {
			decoded, got, err := decompressInterleaved16(body, w, h)
			if err != nil {
				return fmt.Errorf("rdp: rectangle %d (%dx%d at %d,%d): %w", i+1, w, h, left, top, err)
			}
			// A SHORTFALL LEAVES THE TAIL OF A TILE UNPAINTED, which on a white
			// background looks exactly like missing content — the viewer's most
			// visible flaw. Counted rather than merely logged, so "none" can be
			// distinguished from "nobody looked".
			if got < w*h {
				shortfalls.Add(1)
				shortPixels.Add(int64(w*h - got))
				if debugNLA {
					fmt.Printf("  [bmp] Rechteck %d (%dx%d bei %d,%d): %d von %d Pixeln, %d B\n",
						i+1, w, h, left, top, got, w*h, len(body))
				}
			}
			pixels = decoded
		} else {
			if len(body) < w*h*2 {
				return fmt.Errorf("rdp: uncompressed rectangle %d carries %d bytes, needs %d",
					i+1, len(body), w*h*2)
			}
			pixels = make([]uint16, w*h)
			for j := range pixels {
				pixels[j] = binary.LittleEndian.Uint16(body[j*2:])
			}
		}

		c.fb.applyRect(left, top, w, h, pixels)
		c.fb.mu.Lock()
		c.fb.rects++
		c.fb.bytesIn += uint64(bitmapLength)
		c.fb.mu.Unlock()
		_ = right
		_ = bottom
	}
	return nil
}
