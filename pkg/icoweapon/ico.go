// Package icoweapon turns an operator-supplied image into a Windows .ico so a
// shortcut can display it.
//
// # Read this before using it, because the obvious assumption is wrong
//
// A .lnk CANNOT CARRY AN IMAGE. Its IconLocation is a PATH, resolved on the
// VICTIM's machine when Explorer draws the shortcut. That is why the builder
// defaults to shell32.dll: a file that is guaranteed to be there. Converting a
// picture here produces a SECOND FILE that has to arrive on the target as well,
// and if it is not at the path the .lnk names, Explorer falls back to a generic
// icon — the shortcut still works, it just looks like nothing.
//
// So there are exactly two honest ways to use this:
//
//   - PUT THE .ico IN THE CONTAINER next to the .lnk (the ISO or VHD tab) and
//     give the shortcut a RELATIVE icon path. Both files travel together, the
//     relative path is resolved against the folder the .lnk sits in. This is the
//     INTENDED arrangement — and it is untested on Windows from here: no
//     Explorer has drawn one of these icons in this project. Treat it as the
//     design, not as a measurement.
//   - Drop the .ico somewhere predictable on the target first (a prior foothold,
//     a writable share) and name that absolute path. Then it is a second
//     artefact on disk, with everything that implies.
//
// A loose .lnk downloaded on its own with a relative icon path shows no icon.
// That is not a bug in this package and it cannot be fixed here.
//
// # What it does
//
// Decodes PNG, JPEG or GIF and writes a multi-size .ico whose entries are
// PNG-compressed. Windows Vista and later read PNG-in-ICO, and 256x256 entries
// essentially have to be PNG — the uncompressed BMP form of one is a megabyte.
// Scaling is a box filter written here rather than pulled in: the sizes are
// small, the inputs are already images, and a dependency for nine lines of
// averaging is not a trade worth making.
package icoweapon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"  // registered for Decode
	_ "image/jpeg" // registered for Decode
	"image/png"
)

// DefaultSizes are the entries Explorer actually asks for: 16 in lists, 32 on
// the desktop, 48 in medium icon view, 256 for the preview pane. 64 and 128 are
// included because Windows scales from the nearest larger entry and the jump
// from 48 to 256 is visible.
var DefaultSizes = []int{16, 32, 48, 64, 128, 256}

// MaxSourceBytes caps the input. An icon is a small image; anything larger is
// either a mistake or an attempt to make the console do a lot of work.
const MaxSourceBytes = 12 << 20

// Result is the produced icon plus what an operator needs to know about it.
type Result struct {
	ICO []byte `json:"-"`
	// Sizes actually written, in the order they appear in the directory.
	Sizes []int `json:"sizes"`
	// SourceW/SourceH are the decoded source dimensions, reported because a
	// 40x40 source upscaled to 256 looks soft and the operator should see why.
	SourceW int `json:"sourceW"`
	SourceH int `json:"sourceH"`
	// Format is the decoded source format as reported by image.Decode.
	Format string   `json:"format"`
	Notes  []string `json:"notes"`
}

// Notes is the honesty surface for a card.
func Notes() []string {
	return []string{
		"A .lnk CANNOT EMBED AN IMAGE. Its icon location is a PATH resolved on the victim's machine, so this produces a SECOND FILE that has to arrive there too.",
		"THE INTENDED ARRANGEMENT: put the .ico in the ISO or VHD next to the .lnk and give the shortcut a RELATIVE icon path, so both travel together. ⚠ UNTESTED ON WINDOWS from here — no Explorer in this project has drawn one of these. The .ico itself is verified (the directory is parsed back and every entry decodes); whether Explorer picks it up through a relative path is not.",
		"A LOOSE .lnk WITH A RELATIVE ICON PATH SHOWS NO ICON — Explorer falls back to a generic one. The shortcut still launches; it just looks like nothing. That cannot be fixed from here.",
		"An .ico beside a document is itself a small oddity. A shortcut that borrows shell32.dll leaves no extra file at all, which is quieter — this is a trade, not an upgrade.",
		"Windows reads PNG-compressed entries from Vista onwards. 256x256 is written as PNG because the uncompressed form of one entry is about a megabyte.",
	}
}

// Convert decodes src and writes a multi-size .ico.
func Convert(src []byte, sizes []int) (*Result, error) {
	if len(src) == 0 {
		return nil, errors.New("icoweapon: no image supplied")
	}
	if len(src) > MaxSourceBytes {
		return nil, fmt.Errorf("icoweapon: source is %d bytes, over the %d-byte cap — an icon is a "+
			"small image", len(src), MaxSourceBytes)
	}
	img, format, err := image.Decode(bytes.NewReader(src))
	if err != nil {
		return nil, fmt.Errorf("icoweapon: not a decodable PNG, JPEG or GIF: %w", err)
	}
	if len(sizes) == 0 {
		sizes = DefaultSizes
	}

	// Validate and de-duplicate, keeping the given order. A duplicate entry is
	// not fatal for Windows but it is a directory that lies about itself.
	seen := map[int]bool{}
	clean := make([]int, 0, len(sizes))
	for _, s := range sizes {
		if s < 8 || s > 256 {
			return nil, fmt.Errorf("icoweapon: %dpx is outside the 8-256 range an .ico directory "+
				"can describe (the width/height bytes are 0-255, with 0 meaning 256)", s)
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		clean = append(clean, s)
	}

	type entry struct {
		size int
		png  []byte
	}
	entries := make([]entry, 0, len(clean))
	for _, s := range clean {
		scaled := scaleBox(img, s, s)
		var buf bytes.Buffer
		// BestCompression: this file ships next to the payload, and a smaller
		// one is one less thing to explain. The pixels are unaffected.
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&buf, scaled); err != nil {
			return nil, err
		}
		entries = append(entries, entry{size: s, png: buf.Bytes()})
	}

	// ICONDIR: reserved(2)=0, type(2)=1 (icon), count(2)
	var out bytes.Buffer
	le := binary.LittleEndian
	hdr := make([]byte, 6)
	le.PutUint16(hdr[2:4], 1)
	le.PutUint16(hdr[4:6], uint16(len(entries)))
	out.Write(hdr)

	// Offsets start after the directory.
	offset := 6 + 16*len(entries)
	for _, e := range entries {
		d := make([]byte, 16)
		// 0 MEANS 256 in both the width and the height byte. Writing 256 into a
		// single byte would wrap to 0 anyway, but doing it deliberately is the
		// difference between "handled" and "accidentally correct".
		d[0] = byte(e.size % 256)
		d[1] = byte(e.size % 256)
		d[2] = 0                 // palette colours: 0 for a true-colour image
		d[3] = 0                 // reserved
		le.PutUint16(d[4:6], 1)  // colour planes
		le.PutUint16(d[6:8], 32) // bits per pixel
		le.PutUint32(d[8:12], uint32(len(e.png)))
		le.PutUint32(d[12:16], uint32(offset))
		out.Write(d)
		offset += len(e.png)
	}
	for _, e := range entries {
		out.Write(e.png)
	}

	b := img.Bounds()
	return &Result{
		ICO: out.Bytes(), Sizes: clean,
		SourceW: b.Dx(), SourceH: b.Dy(), Format: format,
		Notes: sourceNotes(b.Dx(), b.Dy(), clean),
	}, nil
}

// sourceNotes says what the operator should expect from THIS source, rather
// than repeating the generic text.
func sourceNotes(w, h int, sizes []int) []string {
	var out []string
	max := 0
	for _, s := range sizes {
		if s > max {
			max = s
		}
	}
	if w < max || h < max {
		out = append(out, fmt.Sprintf("the source is %dx%d and the largest entry is %dpx, so that "+
			"entry is UPSCALED and will look soft. Supply a larger image if the preview pane matters.",
			w, h, max))
	}
	if w != h {
		out = append(out, fmt.Sprintf("the source is %dx%d, not square: it is scaled to a square and "+
			"will look stretched. Crop it first if that matters.", w, h))
	}
	return out
}

// scaleBox resizes with a box filter: each destination pixel averages the
// source pixels that map onto it.
//
// Written here rather than imported. The alternative is a dependency for an
// averaging loop, and the inputs are small images whose quality ceiling is set
// by the source, not by the filter — a 32x32 icon does not benefit from
// Lanczos. Downscaling averages (which is what avoids the aliasing a
// nearest-neighbour shrink produces); upscaling falls back to nearest, because
// inventing detail would only look like a different kind of wrong.
func scaleBox(src image.Image, w, h int) *image.NRGBA {
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	if sw == 0 || sh == 0 {
		return dst
	}
	// Fast path: identical size, no resampling at all.
	if sw == w && sh == h {
		draw.Draw(dst, dst.Bounds(), src, sb.Min, draw.Src)
		return dst
	}
	for y := 0; y < h; y++ {
		y0 := sb.Min.Y + y*sh/h
		y1 := sb.Min.Y + (y+1)*sh/h
		if y1 <= y0 {
			y1 = y0 + 1
		}
		for x := 0; x < w; x++ {
			x0 := sb.Min.X + x*sw/w
			x1 := sb.Min.X + (x+1)*sw/w
			if x1 <= x0 {
				x1 = x0 + 1
			}
			var rs, gs, bs, as, n uint64
			for yy := y0; yy < y1; yy++ {
				for xx := x0; xx < x1; xx++ {
					r, g, b, a := src.At(xx, yy).RGBA()
					rs += uint64(r >> 8)
					gs += uint64(g >> 8)
					bs += uint64(b >> 8)
					as += uint64(a >> 8)
					n++
				}
			}
			if n == 0 {
				n = 1
			}
			i := dst.PixOffset(x, y)
			dst.Pix[i+0] = uint8(rs / n)
			dst.Pix[i+1] = uint8(gs / n)
			dst.Pix[i+2] = uint8(bs / n)
			dst.Pix[i+3] = uint8(as / n)
		}
	}
	return dst
}
