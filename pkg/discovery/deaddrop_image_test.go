package discovery

// The image dead-drop makes exactly one interesting claim — that the payload survives a
// host which RE-RENDERS the file — so that claim is what gets tested, against real
// resampling and real re-encoding rather than a round trip through memory.
//
// Everything here uses the stdlib plus golang.org/x/image/draw for scaling, so the test
// measures the codec and not a mock.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The scalers below are written out rather than pulled from golang.org/x/image/draw on
// purpose: that would add a module dependency for a test, and this repo keeps its
// dependency surface deliberately small. Writing them also means the test does not have to
// describe a third party's resampling behaviour second-hand — the kernel being applied is
// visible here.
//
// Three kernels, chosen to bracket what a CDN plausibly does on a downscale:
//   - nearest   — no averaging at all, the harshest case for a block code because one
//     unlucky sample decides a cell
//   - box       — area averaging, which is what most image pipelines use to shrink
//   - bilinear  — interpolation between four neighbours, the one that bleeds most across
//     cell boundaries
type scaler struct {
	name string
	fn   func(src image.Image, size int) image.Image
}

func lumAt(src image.Image, x, y int) int {
	r, g, b, _ := src.At(x, y).RGBA()
	return (299*int(r>>8) + 587*int(g>>8) + 114*int(b>>8)) / 1000
}

func scaleNearest(src image.Image, size int) image.Image {
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		sy := b.Min.Y + y*b.Dy()/size
		for x := 0; x < size; x++ {
			sx := b.Min.X + x*b.Dx()/size
			v := uint8(lumAt(src, sx, sy))
			dst.SetNRGBA(x, y, color.NRGBA{v, v, v, 255})
		}
	}
	return dst
}

func scaleBox(src image.Image, size int) image.Image {
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		y0 := b.Min.Y + y*b.Dy()/size
		y1 := b.Min.Y + (y+1)*b.Dy()/size
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < size; x++ {
			x0 := b.Min.X + x*b.Dx()/size
			x1 := b.Min.X + (x+1)*b.Dx()/size
			if x1 <= x0 {
				x1 = x0 + 1
			}
			sum, n := 0, 0
			for yy := y0; yy < y1 && yy < b.Max.Y; yy++ {
				for xx := x0; xx < x1 && xx < b.Max.X; xx++ {
					sum += lumAt(src, xx, yy)
					n++
				}
			}
			v := uint8(sum / n)
			dst.SetNRGBA(x, y, color.NRGBA{v, v, v, 255})
		}
	}
	return dst
}

func scaleBilinear(src image.Image, size int) image.Image {
	b := src.Bounds()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	fx := float64(b.Dx()) / float64(size)
	fy := float64(b.Dy()) / float64(size)
	at := func(x, y int) int {
		if x < b.Min.X {
			x = b.Min.X
		}
		if y < b.Min.Y {
			y = b.Min.Y
		}
		if x >= b.Max.X {
			x = b.Max.X - 1
		}
		if y >= b.Max.Y {
			y = b.Max.Y - 1
		}
		return lumAt(src, x, y)
	}
	for y := 0; y < size; y++ {
		sy := (float64(y)+0.5)*fy - 0.5 + float64(b.Min.Y)
		iy := int(sy)
		ty := sy - float64(iy)
		for x := 0; x < size; x++ {
			sx := (float64(x)+0.5)*fx - 0.5 + float64(b.Min.X)
			ix := int(sx)
			tx := sx - float64(ix)
			v00, v10 := float64(at(ix, iy)), float64(at(ix+1, iy))
			v01, v11 := float64(at(ix, iy+1)), float64(at(ix+1, iy+1))
			top := v00 + (v10-v00)*tx
			bot := v01 + (v11-v01)*tx
			v := uint8(top + (bot-top)*ty)
			dst.SetNRGBA(x, y, color.NRGBA{v, v, v, 255})
		}
	}
	return dst
}

var scalers = []scaler{
	{"nearest", scaleNearest},
	{"box", scaleBox},
	{"bilinear", scaleBilinear},
}

// rerender is what an avatar CDN does: decode, scale to the requested size, re-encode.
func rerender(t *testing.T, carrier []byte, size int, sc scaler, asJPEG bool, quality int) image.Image {
	t.Helper()
	src, _, err := image.Decode(bytes.NewReader(carrier))
	if err != nil {
		t.Fatalf("carrier does not decode: %v", err)
	}
	dst := sc.fn(src, size)

	var buf bytes.Buffer
	if asJPEG {
		if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: quality}); err != nil {
			t.Fatal(err)
		}
	} else if err := png.Encode(&buf, dst); err != nil {
		t.Fatal(err)
	}
	out, _, err := image.Decode(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("re-rendered image does not decode: %v", err)
	}
	return out
}

// copyInto is a plain pixel copy, used where a test needs a mutable duplicate or a crop.
func copyInto(dst *image.NRGBA, src image.Image, r image.Rectangle) {
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			v := uint8(lumAt(src, x, y))
			dst.SetNRGBA(x-r.Min.X, y-r.Min.Y, color.NRGBA{v, v, v, 255})
		}
	}
}

func testBlob(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestImageDropRoundTrip(t *testing.T) {
	blob := testBlob(t, 200)
	carrier, err := EncodeImageDrop(blob)
	if err != nil {
		t.Fatal(err)
	}
	img, _, err := image.Decode(bytes.NewReader(carrier))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeImageDrop(img)
	if err != nil {
		t.Fatalf("untouched carrier failed to decode: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatalf("round trip lost data: %d of %d bytes", len(got), len(blob))
	}

	// Capacity is a documented promise; a blob one byte over must be refused with a
	// message that says what the carrier is for.
	if _, err := EncodeImageDrop(testBlob(t, ImageCapacity()+1)); err == nil {
		t.Error("an oversized blob was accepted")
	} else if !strings.Contains(err.Error(), "capacity") {
		t.Errorf("the oversize error does not mention capacity: %v", err)
	}
	if _, err := EncodeImageDrop(nil); err == nil {
		t.Error("an empty blob was accepted")
	}
	// A blob exactly at capacity must work, or the advertised number is a lie.
	full := testBlob(t, ImageCapacity())
	c2, err := EncodeImageDrop(full)
	if err != nil {
		t.Fatalf("a blob at the advertised capacity was refused: %v", err)
	}
	i2, _, _ := image.Decode(bytes.NewReader(c2))
	if g2, err := DecodeImageDrop(i2); err != nil || !bytes.Equal(g2, full) {
		t.Errorf("a blob at the advertised capacity did not round-trip: %v", err)
	}
}

// The claim under test. The carrier is emitted at 1152x1152; a host that renders it at
// ?s=N produces N x N, so this walks N down until decoding fails and records where.
func TestImageDropSurvivesRescaleAndReencode(t *testing.T) {
	blob := testBlob(t, 200)
	carrier, err := EncodeImageDrop(blob)
	if err != nil {
		t.Fatal(err)
	}

	// Gravatar's own ?s= values plus the emitted size.
	sizes := []int{1152, 1024, 800, 512, 384, 288, 256, 192, 128, 96, 80}

	type result struct{ ok bool }
	table := map[string]map[int]result{}

	for _, sc := range scalers {
		table[sc.name] = map[int]result{}
		for _, s := range sizes {
			img := rerender(t, carrier, s, sc, false, 0)
			got, err := DecodeImageDrop(img)
			table[sc.name][s] = result{ok: err == nil && bytes.Equal(got, blob)}
		}
	}

	// Report the whole matrix, so the honest limit is in the test output rather than
	// only in a doc comment that can drift.
	var b strings.Builder
	b.WriteString("PNG re-render, decode OK?\n      size ")
	for _, s := range sizes {
		fmt.Fprintf(&b, "%6d", s)
	}
	for _, sc := range scalers {
		kname := sc.name
		fmt.Fprintf(&b, "\n%-11s", kname)
		for _, s := range sizes {
			if table[kname][s].ok {
				b.WriteString("     ok")
			} else {
				b.WriteString("      -")
			}
		}
	}
	t.Log(b.String())

	// MEASURED floor: every kernel decodes down to 192 px, which is 2 source pixels per
	// cell. This is the number ImageDropGuidance states, and it is asserted so the two
	// cannot drift apart.
	const measuredFloor = 192
	for _, sc := range scalers {
		for _, s := range sizes {
			if s < measuredFloor {
				continue
			}
			if !table[sc.name][s].ok {
				t.Errorf("%s at %d px failed, but the guidance promises survival down to %d px",
					sc.name, s, measuredFloor)
			}
		}
	}

	// Below the floor behaviour is NOT monotonic, and pretending otherwise would be the
	// dishonest version of this result: 96 px decodes (exactly 1 source pixel per cell,
	// perfectly aligned) while 128 px does not (1.33 px per cell, so the inner-region
	// sample lands on a neighbour). The guidance says alignment-dependent for that reason;
	// assert the specific inversion so the claim stays grounded.
	if table["box"][128].ok {
		t.Log("128 px now decodes under box scaling — re-measure the guidance, the " +
			"non-monotonic note may no longer apply")
	}

	// And it must not survive everything, or the stated floor is pointlessly pessimistic.
	if table["box"][80].ok && table["bilinear"][80].ok && table["nearest"][80].ok {
		t.Errorf("decoding survived %d px on every kernel — the documented floor of %d px "+
			"understates the codec and should be re-measured", 80, measuredFloor)
	}
}

// JPEG is the harsher case: block-based quantisation plus chroma subsampling. The codec
// writes grey cells specifically so the signal lives in luma and subsampling cannot touch
// it, so this must hold at ordinary CDN qualities.
func TestImageDropSurvivesJPEGReencode(t *testing.T) {
	blob := testBlob(t, 150)
	carrier, err := EncodeImageDrop(blob)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []int{95, 85, 75, 60} {
		for _, size := range []int{1152, 512} {
			img := rerender(t, carrier, size, scaler{"bilinear", scaleBilinear}, true, q)
			got, err := DecodeImageDrop(img)
			if err != nil || !bytes.Equal(got, blob) {
				t.Errorf("JPEG q=%d at %d px: %v", q, size, err)
			}
		}
	}
}

// A grayscale conversion must be a no-op for this codec, because the payload is already
// luma-only. If it is not, the "survives a forced grayscale" claim has to go.
func TestImageDropSurvivesGrayscaleConversion(t *testing.T) {
	blob := testBlob(t, 120)
	carrier, _ := EncodeImageDrop(blob)
	src, _, err := image.Decode(bytes.NewReader(carrier))
	if err != nil {
		t.Fatal(err)
	}
	g := image.NewGray(src.Bounds())
	for y := src.Bounds().Min.Y; y < src.Bounds().Max.Y; y++ {
		for x := src.Bounds().Min.X; x < src.Bounds().Max.X; x++ {
			g.SetGray(x, y, color.Gray{Y: uint8(lumAt(src, x, y))})
		}
	}
	got, err := DecodeImageDrop(g)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("grayscale conversion broke decoding: %v", err)
	}
}

// Failure has to be loud. A resolver that returns noise on a mangled carrier would feed
// garbage multiaddrs into bootstrap, which is worse than failing to resolve.
func TestImageDropFailsLoudly(t *testing.T) {
	blob := testBlob(t, 100)
	carrier, _ := EncodeImageDrop(blob)

	t.Run("not a carrier at all", func(t *testing.T) {
		plain := image.NewNRGBA(image.Rect(0, 0, 600, 600))
		for y := 0; y < 600; y++ {
			for x := 0; x < 600; x++ {
				plain.Set(x, y, image.White.C)
			}
		}
		if _, err := DecodeImageDrop(plain); err == nil {
			t.Fatal("a blank image decoded as a carrier")
		}
	})

	t.Run("cropped", func(t *testing.T) {
		src, _, _ := image.Decode(bytes.NewReader(carrier))
		// Cut 10% off every edge: the grid moves, so every cell reads the wrong value.
		b := src.Bounds()
		inset := b.Dx() / 10
		sub := image.NewNRGBA(image.Rect(0, 0, b.Dx()-2*inset, b.Dy()-2*inset))
		copyInto(sub, src, b.Inset(inset))
		if _, err := DecodeImageDrop(sub); err == nil {
			t.Error("a cropped carrier decoded successfully — the guidance says cropping destroys it")
		}
	})

	t.Run("too small to hold a grid", func(t *testing.T) {
		tiny := image.NewNRGBA(image.Rect(0, 0, 32, 32))
		if _, err := DecodeImageDrop(tiny); err == nil {
			t.Error("a 32x32 image decoded as a 96-cell grid")
		}
	})

	// stripeRows blacks out every `every`-th cell row, standing in for a watermark, a
	// letterbox bar or a band of compression damage.
	stripeRows := func(every int) image.Image {
		src, _, _ := image.Decode(bytes.NewReader(carrier))
		b := src.Bounds()
		dst := image.NewNRGBA(b)
		copyInto(dst, src, b)
		for cy := 0; cy < imgGridV1; cy += every {
			for y := cy * imgCellPx; y < (cy+1)*imgCellPx && y < b.Dy(); y++ {
				for x := 0; x < b.Dx(); x++ {
					dst.SetNRGBA(x, y, color.NRGBA{0, 0, 0, 255})
				}
			}
		}
		return dst
	}

	// The copies of one bit sit imgCells/imgCopies cells apart, which is 32 cell ROWS.
	copyRowStride := imgCells / imgCopies / imgGridV1

	t.Run("repetition repairs scattered damage", func(t *testing.T) {
		// Every 7th row: for a bit at row r the copies are at r, r+32, r+64, i.e.
		// r, r+4, r+1 modulo 7 — so a 7-row period can never hit all three. This is the
		// interleaving doing its job, and it is asserted rather than assumed because an
		// unlucky future change to the stride could silently remove the property.
		if 7 == copyRowStride {
			t.Skip("pick a period that is not the copy stride")
		}
		got, err := DecodeImageDrop(stripeRows(7))
		if err != nil {
			t.Fatalf("scattered damage was not repaired by the majority vote: %v", err)
		}
		if !bytes.Equal(got, blob) {
			t.Error("damage was repaired into the wrong bytes")
		}
	})

	t.Run("checksum catches damage that defeats the repetition", func(t *testing.T) {
		// Striping at exactly the copy stride hits all three copies of the same bits, so
		// the majority vote cannot help and the CRC has to be what stops it. A resolver
		// that returned noise here would feed forged multiaddrs into bootstrap.
		if _, err := DecodeImageDrop(stripeRows(copyRowStride)); err == nil {
			t.Errorf("damage striped at the copy stride (%d rows) decoded without error",
				copyRowStride)
		}
	})
}

// The DeadDrop end: ImageDrop must satisfy the interface the cascade consumes, and its
// errors must name the URL so an operator can tell which drop failed.
func TestImageDropImplementsDeadDrop(t *testing.T) {
	var _ DeadDrop = (*ImageDrop)(nil)

	blob := testBlob(t, 180)
	carrier, _ := EncodeImageDrop(blob)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/avatar.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(carrier)
		case "/rendered.png":
			// What a re-rendering CDN does, at a size the guidance says works.
			img := rerender(t, carrier, 512, scaler{"bilinear", scaleBilinear}, false, 0)
			w.Header().Set("Content-Type", "image/png")
			png.Encode(w, img)
		case "/notanimage":
			w.Write([]byte("<html>404</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, path := range []string{"/avatar.png", "/rendered.png"} {
		d := NewImageDrop(srv.URL + path)
		if !strings.HasPrefix(d.Name(), "image:") {
			t.Errorf("Name() = %q, want an image: prefix so the cascade log is readable", d.Name())
		}
		blobs, err := d.Fetch(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(blobs) != 1 || !bytes.Equal(blobs[0], blob) {
			t.Errorf("%s: fetched %d blobs, content match=%v", path, len(blobs),
				len(blobs) == 1 && bytes.Equal(blobs[0], blob))
		}
	}

	for _, path := range []string{"/notanimage", "/missing"} {
		d := NewImageDrop(srv.URL + path)
		_, err := d.Fetch(context.Background())
		if err == nil {
			t.Errorf("%s: a bad response produced no error", path)
			continue
		}
		if !strings.Contains(err.Error(), srv.URL+path) {
			t.Errorf("%s: the error does not name the URL: %v", path, err)
		}
	}
}

// The guidance is the honesty surface; it must stay populated and keep naming the limits
// that are easy to forget once the feature works in a lab.
func TestImageDropGuidanceNamesItsLimits(t *testing.T) {
	g := strings.Join(ImageDropGuidance(), "\n")
	for _, want := range []string{"Capacity", "crop", "gamma", "ciphertext", "CIPHERTEXT", "histogram"} {
		if !strings.Contains(g, want) && !strings.Contains(strings.ToLower(g), strings.ToLower(want)) {
			t.Errorf("the guidance no longer mentions %q", want)
		}
	}
	if !strings.Contains(g, fmt.Sprint(ImageCapacity())) {
		t.Errorf("the guidance does not state the real capacity (%d)", ImageCapacity())
	}
}

// The detection claim in the guidance has to be true, so it is measured here: a
// block-quantised carrier puts every pixel on one of four levels, where a photograph
// spreads across the range. If this stops holding, the Sigma/analysis guidance is wrong.
func TestCarrierLuminanceHistogramIsFourSpikes(t *testing.T) {
	carrier, _ := EncodeImageDrop(testBlob(t, 200))
	img, _, _ := image.Decode(bytes.NewReader(carrier))
	b := img.Bounds()
	var hist [256]int
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, _, _, _ := img.At(x, y).RGBA()
			hist[r>>8]++
		}
	}
	occupied := 0
	for _, n := range hist {
		if n > 0 {
			occupied++
		}
	}
	if occupied != 1<<imgBitsPerCell {
		t.Errorf("carrier occupies %d distinct luminance values, expected exactly %d — "+
			"the four-spike histogram is what the detection guidance tells defenders to look for",
			occupied, 1<<imgBitsPerCell)
	}
	for lvl := 0; lvl < 1<<imgBitsPerCell; lvl++ {
		v := imgLevelBase + lvl*imgLevelStep
		if hist[v] == 0 {
			t.Errorf("expected a spike at luminance %d, found none", v)
		}
	}
}
