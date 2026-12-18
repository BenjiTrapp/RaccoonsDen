package vncbof

// THE WIRE FORMAT, DECODED INDEPENDENTLY.
//
// The BOF's end-to-end test needs cgo, Linux and a live X display, so on a
// developer machine it always skips — honestly, but it means the bytes the
// encoder produces were never checked anywhere. An encoder is the kind of code
// that fails silently: a wrong subrectangle offset does not crash, it puts the
// wrong pixels on the operator's screen and looks like a rendering quirk.
//
// bof-src/vncserver/rfb_probe.c drives rfb.h on the host with a synthetic
// desktop, a canned client and a counting socket. It writes the exact bytes the
// server would send, plus every frame it captured as raw BGRA. This file decodes
// those bytes — in Go, deliberately not in the same language and file as the
// encoder, because an encoder and a decoder written together share their
// misreadings of the spec and cancel out.
//
// What is asserted: the decoded canvas equals the captured frame, pixel for
// pixel, for the full frame AND for the incremental one.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type probeResult struct {
	Frames   int   `json:"frames"`
	Sent     int64 `json:"sent"`
	Width    int   `json:"width"`
	Height   int   `json:"height"`
	Hextile  int   `json:"hextile"`
	Bpp      int   `json:"bpp"`
	CopyRect int   `json:"copyrect"`

	// The format the harness negotiated, reported rather than re-derived here:
	// a second copy of these numbers in the test would be a second thing to
	// keep in step, and the pixels would be wrong when it drifted.
	RMax   int `json:"rmax"`
	GMax   int `json:"gmax"`
	BMax   int `json:"bmax"`
	RShift int `json:"rshift"`
	GShift int `json:"gshift"`
	BShift int `json:"bshift"`
}

// clientFormat is what the harness told the server to use.
func (r probeResult) clientFormat() pixfmt {
	return pixfmt{
		bpp: r.Bpp, trueColor: true,
		rMax: r.RMax, gMax: r.GMax, bMax: r.BMax,
		rShift: r.RShift, gShift: r.GShift, bShift: r.BShift,
	}
}

// buildProbe compiles the host harness. It skips rather than fails when there is
// no C compiler: a machine without one cannot say anything about this encoder,
// and a green tick there would be a lie.
func buildProbe(t *testing.T) string {
	t.Helper()
	src, err := filepath.Abs(filepath.Join("..", "..", "..", "bof-src", "vncserver"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(src, "rfb_probe.c")); err != nil {
		t.Skipf("the host harness is not in this tree: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "rfb_probe")

	var tried []string
	for _, cc := range [][]string{{"cc"}, {"gcc"}, {"clang"}, {"zig", "cc"}} {
		exe, lerr := exec.LookPath(cc[0])
		if lerr != nil {
			tried = append(tried, cc[0])
			continue
		}
		args := append(append([]string{}, cc[1:]...),
			"-O1", "-I", src, "-o", bin, filepath.Join(src, "rfb_probe.c"))
		out, cerr := exec.Command(exe, args...).CombinedOutput()
		if cerr != nil {
			t.Fatalf("%s could not compile the RFB harness: %v\n%s", cc[0], cerr, out)
		}
		return bin
	}
	t.Skipf("no C compiler (tried %v); the RFB encoder cannot be measured here", tried)
	return ""
}

// runProbe runs the harness and returns its report plus the files it wrote.
func runProbe(t *testing.T, bin string, hextile bool, frames int) (probeResult, string) {
	return runProbeBpp(t, bin, hextile, frames, 32)
}

func runProbeBpp(t *testing.T, bin string, hextile bool, frames, bpp int) (probeResult, string) {
	return runProbeSize(t, bin, hextile, frames, bpp, 800, 600)
}

func runProbeSize(t *testing.T, bin string, hextile bool, frames, bpp, w, h int) (probeResult, string) {
	return runProbeFull(t, bin, hextile, false, frames, bpp, w, h)
}

func runProbeFull(t *testing.T, bin string, hextile, copyrect bool, frames, bpp, w, h int) (probeResult, string) {
	t.Helper()
	prefix := filepath.Join(t.TempDir(), "p")
	hx, cr := "0", "0"
	if hextile {
		hx = "1"
	}
	if copyrect {
		cr = "1"
	}
	out, err := exec.Command(bin, prefix, hx, fmt.Sprint(frames), fmt.Sprint(bpp),
		fmt.Sprint(w), fmt.Sprint(h), cr).Output()
	if err != nil {
		t.Fatalf("the harness failed: %v\n%s", err, out)
	}
	var res probeResult
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		t.Fatalf("harness output is not JSON: %v\n%s", jerr, out)
	}
	if res.Bpp != bpp {
		t.Fatalf("the harness reports %d bpp, asked for %d", res.Bpp, bpp)
	}
	if res.Frames != frames {
		t.Fatalf("the server served %d frame(s), want %d — the canned client script "+
			"and the serve loop disagree", res.Frames, frames)
	}
	return res, prefix
}

// ---- the decoder --------------------------------------------------------

type wireReader struct {
	b   []byte
	pos int
	t   *testing.T

	// The worst a single Hextile tile overshot its Raw cost. Negative means
	// every tile came out smaller than its raw pixels, which is the point of
	// the encoding.
	worstOver            int
	worstX, worstY       int
	worstSpent, worstRaw int

	// How many CopyRects were applied, so a test can tell "the encoding was
	// used" from "the encoding was offered and ignored".
	copies int
}

func (r *wireReader) take(n int) []byte {
	r.t.Helper()
	if r.pos+n > len(r.b) {
		r.t.Fatalf("the stream ends mid-message: wanted %d byte(s) at offset %d of %d",
			n, r.pos, len(r.b))
	}
	p := r.b[r.pos : r.pos+n]
	r.pos += n
	return p
}

func (r *wireReader) u8() int  { return int(r.take(1)[0]) }
func (r *wireReader) u16() int { return int(binary.BigEndian.Uint16(r.take(2))) }
func (r *wireReader) u32() int { return int(binary.BigEndian.Uint32(r.take(4))) }

// pixfmt is only what this decoder supports, and it is READ off the wire rather
// than assumed: a server that quietly changed its advertised format would
// otherwise be decoded with the old one and "pass".
type pixfmt struct {
	bpp, depth             int
	bigEndian, trueColor   bool
	rMax, gMax, bMax       int
	rShift, gShift, bShift int
}

// canvas holds decoded pixels as BGRA, the same layout the harness dumps.
type canvas struct {
	w, h int
	px   []byte
}

func newCanvas(w, h int) *canvas { return &canvas{w: w, h: h, px: make([]byte, w*h*4)} }

func (c *canvas) set(x, y int, v uint32, f pixfmt) {
	if x < 0 || y < 0 || x >= c.w || y >= c.h {
		return
	}
	r := (int(v) >> f.rShift) & f.rMax
	g := (int(v) >> f.gShift) & f.gMax
	b := (int(v) >> f.bShift) & f.bMax
	o := (y*c.w + x) * 4
	c.px[o+0] = byte(b)
	c.px[o+1] = byte(g)
	c.px[o+2] = byte(r)
	c.px[o+3] = 0
}

func (r *wireReader) pixel(f pixfmt) uint32 {
	n := f.bpp / 8
	b := r.take(n)
	var v uint32
	if f.bigEndian {
		for i := 0; i < n; i++ {
			v = v<<8 | uint32(b[i])
		}
	} else {
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint32(b[i])
		}
	}
	return v
}

// handshake consumes the server's half of the RFB 3.8 opening and returns the
// geometry and pixel format it advertised.
func (r *wireReader) handshake() (int, int, pixfmt) {
	r.t.Helper()
	if v := string(r.take(12)); v != "RFB 003.008\n" {
		r.t.Fatalf("ProtocolVersion is %q", v)
	}
	if n := r.u8(); n != 1 {
		r.t.Fatalf("number-of-security-types is %d, want 1", n)
	}
	if s := r.u8(); s != 1 {
		r.t.Fatalf("security type offered is %d, want 1 (None)", s)
	}
	if res := r.u32(); res != 0 {
		r.t.Fatalf("SecurityResult is %d, want 0", res)
	}
	w, h := r.u16(), r.u16()
	raw := r.take(16)
	f := pixfmt{
		bpp: int(raw[0]), depth: int(raw[1]),
		bigEndian: raw[2] != 0, trueColor: raw[3] != 0,
		rMax:   int(binary.BigEndian.Uint16(raw[4:6])),
		gMax:   int(binary.BigEndian.Uint16(raw[6:8])),
		bMax:   int(binary.BigEndian.Uint16(raw[8:10])),
		rShift: int(raw[10]), gShift: int(raw[11]), bShift: int(raw[12]),
	}
	nameLen := r.u32()
	r.take(nameLen)
	if !f.trueColor {
		r.t.Fatalf("this decoder handles true-colour only; the server advertised "+
			"true-colour=%v", f.trueColor)
	}
	return w, h, f
}

// update decodes one FramebufferUpdate onto the canvas and returns the number of
// rectangles and the encodings it saw.
func (r *wireReader) update(c *canvas, f pixfmt) (int, map[int]int) {
	r.t.Helper()
	if typ := r.u8(); typ != 0 {
		r.t.Fatalf("message type %d where a FramebufferUpdate was expected", typ)
	}
	r.u8() // padding
	n := r.u16()
	seen := map[int]int{}
	for i := 0; i < n; i++ {
		x, y, w, h := r.u16(), r.u16(), r.u16(), r.u16()
		enc := r.u32()
		seen[enc]++
		switch enc {
		case 0:
			for yy := 0; yy < h; yy++ {
				for xx := 0; xx < w; xx++ {
					c.set(x+xx, y+yy, r.pixel(f), f)
				}
			}
		case 1:
			r.copyRect(c, x, y, w, h)
		case 5:
			r.hextile(c, f, x, y, w, h)
		default:
			r.t.Fatalf("rectangle %d uses encoding %d, which no client was told to "+
				"expect", i, enc)
		}
	}
	return n, seen
}

// hextile decodes one Hextile rectangle. Written from the RFB 3.8 specification
// rather than from the encoder, which is the only way it can disagree with it.
//
// It also MEASURES each tile. Hextile can inflate — a dithered block fragments
// into roughly 190 subrectangles where the raw pixels are cheaper — so "no tile
// costs more than Raw would have" is a property worth checking, and it is the
// only thing between this encoding and a coin toss. The worst overshoot is
// recorded for the caller to assert on.
func (r *wireReader) hextile(c *canvas, f pixfmt, rx, ry, rw, rh int) {
	r.t.Helper()
	nbytes := f.bpp / 8
	var bg, fg uint32
	for ty := 0; ty < rh; ty += 16 {
		th := 16
		if ty+th > rh {
			th = rh - ty
		}
		for tx := 0; tx < rw; tx += 16 {
			tw := 16
			if tx+tw > rw {
				tw = rw - tx
			}
			before := r.pos
			r.hextileTile(c, f, rx+tx, ry+ty, tw, th, &bg, &fg)
			spent := r.pos - before
			if over := spent - (1 + tw*th*nbytes); over > r.worstOver {
				r.worstOver = over
				r.worstX, r.worstY = rx+tx, ry+ty
				r.worstSpent, r.worstRaw = spent, 1+tw*th*nbytes
			}
		}
	}
}

func (r *wireReader) hextileTile(c *canvas, f pixfmt, ox, oy, tw, th int, bg, fg *uint32) {
	r.t.Helper()
	const (
		hexRaw         = 1
		bgSpecified    = 2
		fgSpecified    = 4
		anySubrects    = 8
		subrectsColour = 16
	)
	mask := r.u8()
	if mask&hexRaw != 0 {
		for yy := 0; yy < th; yy++ {
			for xx := 0; xx < tw; xx++ {
				c.set(ox+xx, oy+yy, r.pixel(f), f)
			}
		}
		return
	}
	if mask&bgSpecified != 0 {
		*bg = r.pixel(f)
	}
	if mask&fgSpecified != 0 {
		*fg = r.pixel(f)
	}
	for yy := 0; yy < th; yy++ {
		for xx := 0; xx < tw; xx++ {
			c.set(ox+xx, oy+yy, *bg, f)
		}
	}
	if mask&anySubrects == 0 {
		return
	}
	nsub := r.u8()
	for s := 0; s < nsub; s++ {
		colour := *fg
		if mask&subrectsColour != 0 {
			colour = r.pixel(f)
		}
		xy := r.u8()
		wh := r.u8()
		sx, sy := xy>>4, xy&0x0f
		sw, sh := (wh>>4)+1, (wh&0x0f)+1
		if sx+sw > tw || sy+sh > th {
			r.t.Fatalf("subrectangle %d of the tile at (%d,%d) runs outside it: "+
				"offset (%d,%d) size %dx%d in a %dx%d tile",
				s, ox, oy, sx, sy, sw, sh, tw, th)
		}
		for yy := 0; yy < sh; yy++ {
			for xx := 0; xx < sw; xx++ {
				c.set(ox+sx+xx, oy+sy+yy, colour, f)
			}
		}
	}
}

// copyRect applies encoding 1: move a region of the framebuffer the client
// already has. Sixteen bytes, whatever the size of the region.
//
// THE SOURCE IS READ IN FULL BEFORE ANYTHING IS WRITTEN. That is the strict
// reading of the specification and the only one a server may rely on; doing it
// row by row in place would smear an overlapping copy in one direction and work
// in the other, which would make this decoder agree with a server that is only
// accidentally right.
func (r *wireReader) copyRect(c *canvas, x, y, w, h int) {
	r.t.Helper()
	sx := r.u16()
	sy := r.u16()
	if sx < 0 || sy < 0 || sx+w > c.w || sy+h > c.h {
		r.t.Fatalf("CopyRect source (%d,%d) %dx%d lies outside the %dx%d "+
			"framebuffer", sx, sy, w, h, c.w, c.h)
	}
	if x+w > c.w || y+h > c.h {
		r.t.Fatalf("CopyRect destination (%d,%d) %dx%d lies outside the %dx%d "+
			"framebuffer", x, y, w, h, c.w, c.h)
	}
	r.copies++
	buf := make([]byte, w*h*4)
	for row := 0; row < h; row++ {
		copy(buf[row*w*4:(row+1)*w*4], c.px[((sy+row)*c.w+sx)*4:((sy+row)*c.w+sx+w)*4])
	}
	for row := 0; row < h; row++ {
		copy(c.px[((y+row)*c.w+x)*4:((y+row)*c.w+x+w)*4], buf[row*w*4:(row+1)*w*4])
	}
}

// comparePixels reports the first difference, with coordinates — "the images
// differ" is not a usable failure for an encoder.
func comparePixels(t *testing.T, got *canvas, wantFile string, label string, f pixfmt) {
	t.Helper()
	want, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatalf("captured frame unreadable: %v", err)
	}
	if len(want) != len(got.px) {
		t.Fatalf("%s: captured frame is %d bytes, canvas is %d", label, len(want), len(got.px))
	}
	// THE EXPECTATION IS QUANTISED THE SAME WAY. A client that asked for 8bpp
	// gets three bits of red; comparing that against the captured 8-bit value
	// would fail on every pixel and say nothing about the encoder. At 32bpp with
	// max 255 this is the identity, so it changes none of the other tests.
	q := func(v byte, max int) byte { return byte((int(v) * max) / 255) }
	diff := 0
	first := -1
	for i := 0; i < len(want); i += 4 {
		if q(want[i], f.bMax) != got.px[i] ||
			q(want[i+1], f.gMax) != got.px[i+1] ||
			q(want[i+2], f.rMax) != got.px[i+2] {
			diff++
			if first < 0 {
				first = i / 4
			}
		}
	}
	if diff == 0 {
		return
	}
	x, y := first%got.w, first/got.w
	o := first * 4
	t.Errorf("%s: %d of %d pixels decode differently (%.3f%%). First at (%d,%d): "+
		"wire says B=%02x G=%02x R=%02x, the captured screen has B=%02x G=%02x R=%02x",
		label, diff, len(want)/4, 100*float64(diff)/float64(len(want)/4), x, y,
		got.px[o], got.px[o+1], got.px[o+2],
		want[o], want[o+1], want[o+2])
}

// decodeStream decodes `frames` updates and checks each against its capture.
func decodeStream(t *testing.T, prefix string, res probeResult, frames int) map[int]int {
	enc, _ := decodeStreamCounting(t, prefix, res, frames)
	return enc
}

func decodeStreamCounting(t *testing.T, prefix string, res probeResult, frames int) (map[int]int, int) {
	t.Helper()
	b, err := os.ReadFile(prefix + ".rfb")
	if err != nil {
		t.Fatalf("the harness wrote no stream: %v", err)
	}
	r := &wireReader{b: b, t: t}
	w, h, adv := r.handshake()
	if w != res.Width || h != res.Height {
		t.Fatalf("ServerInit says %dx%d, the harness captured %dx%d",
			w, h, res.Width, res.Height)
	}
	if adv.bpp != 32 {
		t.Errorf("ServerInit advertises %d bpp; this server's own format is 32", adv.bpp)
	}
	// RECTANGLES ARE IN THE CLIENT'S FORMAT, not the advertised one. Decoding
	// with the ServerInit format was the first version of this and it is wrong
	// the moment a viewer sends SetPixelFormat — which real viewers do for their
	// low-colour modes.
	f := res.clientFormat()
	c := newCanvas(w, h)
	all := map[int]int{}
	for i := 0; i < frames; i++ {
		_, seen := r.update(c, f)
		for k, v := range seen {
			all[k] += v
		}
		comparePixels(t, c, fmt.Sprintf("%s.frame%d", prefix, i),
			fmt.Sprintf("frame %d", i), f)
	}
	if r.pos != len(b) {
		t.Errorf("%d byte(s) of the stream were never consumed; the server sent "+
			"something this decoder does not account for", len(b)-r.pos)
	}
	// NO TILE MAY COST MORE THAN RAW. Hextile inflates on fragmented content,
	// so the encoder decomposes a tile, works out the cost and falls back to the
	// raw pixels when they are cheaper. Without this assertion that guard is
	// invisible: removing it left every other test green, because the stream is
	// still far smaller than all-Raw overall.
	if r.worstOver > 0 {
		t.Errorf("the tile at (%d,%d) cost %d bytes where its raw pixels would have "+
			"cost %d (+%d). Hextile must never be bigger than Raw for a tile — "+
			"the encoder is meant to compare and fall back",
			r.worstX, r.worstY, r.worstSpent, r.worstRaw, r.worstOver)
	}
	return all, r.copies
}

// Raw first. This is the measurement baseline and the proof that the harness and
// this decoder agree about the protocol BEFORE any encoder is added — otherwise
// a later mismatch cannot be attributed to either side.
func TestRawEncodingDecodesToTheCapturedScreen(t *testing.T) {
	bin := buildProbe(t)
	res, prefix := runProbe(t, bin, false, 2)
	enc := decodeStream(t, prefix, res, 2)

	if enc[0] == 0 {
		t.Error("no Raw rectangle was sent although Raw was the only encoding offered")
	}
	for e := range enc {
		if e != 0 {
			t.Errorf("encoding %d appeared although the client offered only Raw", e)
		}
	}
	full := res.Width * res.Height * 4
	t.Logf("Raw: %d bytes for a full frame + one incremental update at %dx%d "+
		"(a full frame alone is %d)", res.Sent, res.Width, res.Height, full)
	if res.Sent < int64(full) {
		t.Errorf("the stream is %d bytes, less than one uncompressed frame (%d); "+
			"the forced first update must carry the whole screen", res.Sent, full)
	}
}

// Hextile has to decode to EXACTLY the captured screen. This is the test the
// whole harness exists for: a wrong subrectangle offset or a background that
// leaks from the previous tile does not crash and does not shrink the stream —
// it quietly paints the operator a slightly wrong desktop.
func TestHextileDecodesToTheCapturedScreenAndIsSmallerThanRaw(t *testing.T) {
	bin := buildProbe(t)

	hxRes, hxPrefix := runProbe(t, bin, true, 2)
	enc := decodeStream(t, hxPrefix, hxRes, 2)
	if enc[5] == 0 {
		t.Fatal("no Hextile rectangle was sent although the client offered it first; " +
			"the server is still on Raw and the saving below would be imaginary")
	}

	rawRes, rawPrefix := runProbe(t, bin, false, 2)
	decodeStream(t, rawPrefix, rawRes, 2)

	t.Logf("800x600, one full frame + one incremental update: Raw %d bytes, "+
		"Hextile %d bytes (%.1fx smaller)", rawRes.Sent, hxRes.Sent,
		float64(rawRes.Sent)/float64(hxRes.Sent))

	if hxRes.Sent >= rawRes.Sent {
		t.Errorf("Hextile sent %d bytes against Raw's %d; the encoding exists to be "+
			"smaller on a desktop-shaped screen", hxRes.Sent, rawRes.Sent)
	}
	// A guard against celebrating a broken encoder: an encoder that dropped
	// tiles would also be "smaller". The pixel comparison above is what makes
	// this number mean anything, and this is the floor below which the saving
	// is too good to be true for a frame containing a noise block.
	if hxRes.Sent < 10000 {
		t.Errorf("Hextile sent only %d bytes for a frame that contains a 240x100 "+
			"block of random pixels; that block cannot compress, so this is "+
			"missing data rather than good compression", hxRes.Sent)
	}
}

// A client that does not offer Hextile must still get Raw. The negotiation is
// the one place where a server can lock out a viewer: a client sent an encoding
// it never asked for cannot decode the rectangle, and the RFB protocol gives it
// no way to say so.
func TestAClientThatDoesNotOfferHextileGetsRaw(t *testing.T) {
	bin := buildProbe(t)
	res, prefix := runProbe(t, bin, false, 3)
	enc := decodeStream(t, prefix, res, 3)
	if enc[5] != 0 {
		t.Errorf("%d Hextile rectangle(s) were sent to a client that offered only "+
			"Raw; it has no way to decode them and no way to complain", enc[5])
	}
	if enc[0] == 0 {
		t.Error("the client that offered only Raw received no Raw rectangle either")
	}
}

// A viewer in a low-colour mode must get correct pixels, and the encoder's
// cost comparison must still hold at a depth where it can actually lose.
//
// Two reasons this is here. The server has always accepted SetPixelFormat and
// nothing ever checked the pixels afterwards. And the per-tile "never bigger
// than Raw" guard is UNREACHABLE at 32bpp — 255 mono subrectangles cost 520
// bytes against 1025 for the raw pixels — so a falsification that removed it
// changed nothing measurable until this test existed. At 8bpp the same tile is
// 513 against 257 and the guard is the only thing preventing inflation.
func TestReducedColourDepthDecodesExactlyAndStillBeatsRaw(t *testing.T) {
	bin := buildProbe(t)
	for _, bpp := range []int{16, 8} {
		hxRes, hxPrefix := runProbeBpp(t, bin, true, 2, bpp)
		enc := decodeStream(t, hxPrefix, hxRes, 2)
		if enc[5] == 0 {
			t.Errorf("%dbpp: no Hextile rectangle was sent", bpp)
			continue
		}
		rawRes, rawPrefix := runProbeBpp(t, bin, false, 2, bpp)
		decodeStream(t, rawPrefix, rawRes, 2)

		t.Logf("%2dbpp: Raw %d bytes, Hextile %d bytes (%.1fx smaller)",
			bpp, rawRes.Sent, hxRes.Sent, float64(rawRes.Sent)/float64(hxRes.Sent))
		if hxRes.Sent >= rawRes.Sent {
			t.Errorf("%dbpp: Hextile sent %d bytes against Raw's %d",
				bpp, hxRes.Sent, rawRes.Sent)
		}
	}
}

// THE DEMO TARGET'S OWN SIZE. "4 MB per frame at 1280x800" is the figure the
// code comments and the docs quote, so it is measured here rather than asserted
// in prose — and so is what replaces it.
//
// The saving grows with the screen because the complicated content (a window,
// text, a noise block, a dither block, a checkerboard) is a fixed size and the
// rest is flat background, which is also what happens to a real desktop when
// someone buys a bigger monitor.
func TestTheDemoTargetsFrameIsNoLongerFourMegabytes(t *testing.T) {
	bin := buildProbe(t)
	const w, h = 1280, 800

	rawRes, rawPrefix := runProbeSize(t, bin, false, 2, 32, w, h)
	decodeStream(t, rawPrefix, rawRes, 2)
	hxRes, hxPrefix := runProbeSize(t, bin, true, 2, 32, w, h)
	decodeStream(t, hxPrefix, hxRes, 2)

	fullRaw := w * h * 4
	t.Logf("%dx%d: one uncompressed frame is %d bytes. Raw stream %d, "+
		"Hextile stream %d (%.1fx smaller)", w, h, fullRaw,
		rawRes.Sent, hxRes.Sent, float64(rawRes.Sent)/float64(hxRes.Sent))

	if rawRes.Sent < int64(fullRaw) {
		t.Fatalf("the Raw stream is %d bytes, under one full frame (%d) — the "+
			"baseline this is measured against is wrong", rawRes.Sent, fullRaw)
	}
	// The claim being pinned: a full frame of this desktop no longer costs
	// megabytes. Generous on purpose — this is a floor under a regression, not a
	// target to tune against.
	if hxRes.Sent > 600*1024 {
		t.Errorf("the Hextile stream is %d bytes for %dx%d; the encoding is meant "+
			"to bring a desktop-shaped frame well under a megabyte", hxRes.Sent, w, h)
	}
}

// CopyRect, which is the encoding that can corrupt a screen most quietly.
//
// Sixteen bytes move a region the client already has, so a dragged window costs
// nothing to send — provided three things hold, and all three are invisible
// when they do not:
//
//  1. the SOURCE is the client's framebuffer, which holds the previous frame
//     only until something else in this same update overwrites it;
//  2. with one shift for the whole frame, a CopyRect whose destination was
//     another's source has to come second — the memmove direction rule;
//  3. the shift is GUESSED from one 16x16 probe block, so every tile it claims
//     must be verified in full before it is copied.
//
// The scene drags a window containing a photograph down-right and then back, so
// the shift is negative in one update and positive in the next. Only one of the
// two emission orders is right for each, and the decoder applies rectangles in
// the order they arrive — so getting it wrong shows up as pixels.
func TestCopyRectMovesAWindowAndTheScreenIsStillRight(t *testing.T) {
	bin := buildProbe(t)
	const frames = 4

	noCR, noCRPrefix := runProbeFull(t, bin, true, false, frames, 32, 800, 600)
	decodeStream(t, noCRPrefix, noCR, frames)

	crRes, crPrefix := runProbeFull(t, bin, true, true, frames, 32, 800, 600)
	enc, copies := decodeStreamCounting(t, crPrefix, crRes, frames)

	rawRes, rawPrefix := runProbeFull(t, bin, false, false, frames, 32, 800, 600)
	decodeStream(t, rawPrefix, rawRes, frames)

	if copies == 0 || enc[1] == 0 {
		t.Fatal("not a single CopyRect was sent although the client offered the " +
			"encoding and the scene drags a window; the saving below would be " +
			"measuring nothing")
	}
	t.Logf("4 frames (base, cursor, window dragged, dragged back) at 800x600: "+
		"Raw %d, Hextile %d, Hextile+CopyRect %d — %d CopyRect(s) saved %d bytes (%.0f%%)",
		rawRes.Sent, noCR.Sent, crRes.Sent, copies, noCR.Sent-crRes.Sent,
		100*float64(noCR.Sent-crRes.Sent)/float64(noCR.Sent))

	if crRes.Sent >= noCR.Sent {
		t.Errorf("with CopyRect the stream is %d bytes against %d without; moving a "+
			"region must not cost more than describing it", crRes.Sent, noCR.Sent)
	}
}

// A client that does not offer CopyRect must never be sent one. There is no way
// for it to say it could not decode the rectangle.
func TestAClientThatDoesNotOfferCopyRectNeverGetsOne(t *testing.T) {
	bin := buildProbe(t)
	res, prefix := runProbeFull(t, bin, true, false, 4, 32, 800, 600)
	enc, copies := decodeStreamCounting(t, prefix, res, 4)
	if enc[1] != 0 || copies != 0 {
		t.Errorf("%d CopyRect(s) were sent to a client that offered Hextile and Raw "+
			"only", copies)
	}
}
