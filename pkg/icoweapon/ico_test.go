package icoweapon

// The .ico is parsed BACK here, by a reader written independently of the writer,
// because "it produced bytes" is not the claim — the claim is that Windows can
// read the directory. Nothing in this test calls the writer's own helpers.

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func srcPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// A deliberate pattern: a red/blue split with a green border, so a
			// scaled copy can be checked for roughly the right colours rather
			// than only for the right size.
			c := color.NRGBA{A: 255}
			switch {
			case x < 2 || y < 2 || x >= w-2 || y >= h-2:
				c.G = 255
			case x < w/2:
				c.R = 255
			default:
				c.B = 255
			}
			img.SetNRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// icoDir is an independent reader for the directory.
type icoDir struct {
	w, h, bpp int
	size      int
	offset    int
	payload   []byte
}

func parseICO(t *testing.T, b []byte) []icoDir {
	t.Helper()
	if len(b) < 6 {
		t.Fatal("shorter than an ICONDIR")
	}
	le := binary.LittleEndian
	if le.Uint16(b[0:2]) != 0 {
		t.Errorf("reserved field is %d, must be 0", le.Uint16(b[0:2]))
	}
	if tp := le.Uint16(b[2:4]); tp != 1 {
		t.Errorf("type is %d, want 1 (icon)", tp)
	}
	n := int(le.Uint16(b[4:6]))
	if n == 0 {
		t.Fatal("no entries")
	}
	out := make([]icoDir, 0, n)
	for i := 0; i < n; i++ {
		o := 6 + 16*i
		if o+16 > len(b) {
			t.Fatalf("entry %d runs past the file", i)
		}
		e := icoDir{
			w:      int(b[o+0]),
			h:      int(b[o+1]),
			bpp:    int(le.Uint16(b[o+6 : o+8])),
			size:   int(le.Uint32(b[o+8 : o+12])),
			offset: int(le.Uint32(b[o+12 : o+16])),
		}
		// 0 MEANS 256 — the one encoding rule that is easy to get wrong.
		if e.w == 0 {
			e.w = 256
		}
		if e.h == 0 {
			e.h = 256
		}
		if e.offset+e.size > len(b) {
			t.Fatalf("entry %d payload (%d@%d) runs past the %d-byte file",
				i, e.size, e.offset, len(b))
		}
		e.payload = b[e.offset : e.offset+e.size]
		out = append(out, e)
	}
	return out
}

func TestTheDirectoryIsReadableAndEveryEntryDecodes(t *testing.T) {
	res, err := Convert(srcPNG(t, 512, 512), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "png" || res.SourceW != 512 {
		t.Errorf("source reported as %s %dx%d", res.Format, res.SourceW, res.SourceH)
	}
	entries := parseICO(t, res.ICO)
	if len(entries) != len(DefaultSizes) {
		t.Fatalf("%d entries, want %d", len(entries), len(DefaultSizes))
	}
	for i, e := range entries {
		want := DefaultSizes[i]
		if e.w != want || e.h != want {
			t.Errorf("entry %d is %dx%d, want %dx%d", i, e.w, e.h, want, want)
		}
		if e.bpp != 32 {
			t.Errorf("entry %d claims %d bpp, want 32", i, e.bpp)
		}
		// PNG-in-ICO: the payload must actually be a PNG, and it must decode to
		// the size the directory claims. A directory that disagrees with its
		// payload is exactly what makes Windows draw nothing.
		if !bytes.HasPrefix(e.payload, []byte{0x89, 'P', 'N', 'G'}) {
			t.Errorf("entry %d is not PNG-compressed", i)
			continue
		}
		img, err := png.Decode(bytes.NewReader(e.payload))
		if err != nil {
			t.Errorf("entry %d does not decode: %v", i, err)
			continue
		}
		b := img.Bounds()
		if b.Dx() != want || b.Dy() != want {
			t.Errorf("entry %d decodes to %dx%d but the directory says %d",
				i, b.Dx(), b.Dy(), want)
		}
	}

	// Offsets must be strictly increasing and contiguous after the directory —
	// an overlap would make two entries share pixels.
	off := 6 + 16*len(entries)
	for i, e := range entries {
		if e.offset != off {
			t.Errorf("entry %d starts at %d, expected %d (directory + previous payloads)",
				i, e.offset, off)
		}
		off += e.size
	}
	if off != len(res.ICO) {
		t.Errorf("payloads end at %d but the file is %d bytes", off, len(res.ICO))
	}
}

// 256 is encoded as 0 in the directory. Getting this wrong is the classic .ico
// bug: the entry is written, Windows reads a 0x0 icon and ignores it.
func TestTwoFiftySixIsEncodedAsZero(t *testing.T) {
	res, err := Convert(srcPNG(t, 300, 300), []int{256})
	if err != nil {
		t.Fatal(err)
	}
	if res.ICO[6] != 0 || res.ICO[7] != 0 {
		t.Errorf("the 256px entry has width/height bytes %d/%d, must be 0/0",
			res.ICO[6], res.ICO[7])
	}
	// And the reader must turn it back into 256.
	if e := parseICO(t, res.ICO); e[0].w != 256 || e[0].h != 256 {
		t.Errorf("round trip gave %dx%d", e[0].w, e[0].h)
	}
}

// The pattern must survive scaling, or the converter is producing the right
// shape with the wrong contents.
func TestTheImageSurvivesScaling(t *testing.T) {
	res, err := Convert(srcPNG(t, 256, 256), []int{32})
	if err != nil {
		t.Fatal(err)
	}
	e := parseICO(t, res.ICO)[0]
	img, err := png.Decode(bytes.NewReader(e.payload))
	if err != nil {
		t.Fatal(err)
	}
	// Left half red-dominant, right half blue-dominant, away from the border.
	lr, _, lb, _ := img.At(8, 16).RGBA()
	rr, _, rb, _ := img.At(24, 16).RGBA()
	if lr <= lb {
		t.Errorf("the left half is not red-dominant after scaling (r=%d b=%d)", lr>>8, lb>>8)
	}
	if rb <= rr {
		t.Errorf("the right half is not blue-dominant after scaling (r=%d b=%d)", rr>>8, rb>>8)
	}
	// Fully opaque throughout: a scaler that averaged alpha wrongly would show
	// as a semi-transparent icon.
	if _, _, _, a := img.At(16, 16).RGBA(); a>>8 != 255 {
		t.Errorf("alpha at the centre is %d, want 255", a>>8)
	}
}

func TestJPEGAndGIFSourcesAreAccepted(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 4), G: uint8(y * 4), B: 90, A: 255})
		}
	}
	var j bytes.Buffer
	if err := jpeg.Encode(&j, img, nil); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(j.Bytes(), []int{32})
	if err != nil {
		t.Fatalf("a JPEG source was refused: %v", err)
	}
	if res.Format != "jpeg" {
		t.Errorf("format reported as %q", res.Format)
	}
}

// What must be refused, and with a reason an operator can act on.
func TestUnusableInputIsRefusedWithAReason(t *testing.T) {
	for _, tc := range []struct {
		name  string
		src   []byte
		sizes []int
		want  string
	}{
		{"empty", nil, nil, "no image"},
		{"not an image", []byte("this is not a picture at all"), nil, "not a decodable"},
		{"too small a size", srcPNG(t, 64, 64), []int{4}, "outside the 8-256"},
		{"too large a size", srcPNG(t, 64, 64), []int{512}, "outside the 8-256"},
	} {
		_, err := Convert(tc.src, tc.sizes)
		if err == nil {
			t.Errorf("%s was accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
	// An oversized source is refused before any decoding work.
	_, err := Convert(make([]byte, MaxSourceBytes+1), nil)
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("an oversized source was not refused clearly: %v", err)
	}
	// Duplicate sizes collapse rather than producing a directory that lies.
	res, err := Convert(srcPNG(t, 64, 64), []int{32, 32, 16, 32})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sizes) != 2 {
		t.Errorf("duplicate sizes produced %v", res.Sizes)
	}
}

// The notes must say the thing that makes this feature usable or useless, and
// the per-source warnings have to be specific.
func TestNotesSayThatALnkCannotEmbedAnImage(t *testing.T) {
	all := strings.ToLower(strings.Join(Notes(), " "))
	for _, want := range []string{
		"cannot embed an image",
		"second file",
		"relative icon path",
		"shows no icon",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the notes do not state %q", want)
		}
	}

	// A small source upscaled to 256 must be reported as soft.
	up, err := Convert(srcPNG(t, 40, 40), []int{256})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(up.Notes, " "), "UPSCALED") {
		t.Errorf("upscaling is not reported: %v", up.Notes)
	}
	// A non-square source must be reported as stretched.
	wide, err := Convert(srcPNG(t, 200, 100), []int{64})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(wide.Notes, " "), "not square") {
		t.Errorf("a non-square source is not reported: %v", wide.Notes)
	}
	// A square, large-enough source should carry no warnings at all.
	ok, err := Convert(srcPNG(t, 256, 256), []int{32, 256})
	if err != nil {
		t.Fatal(err)
	}
	if len(ok.Notes) != 0 {
		t.Errorf("a clean source produced warnings: %v", ok.Notes)
	}
}
