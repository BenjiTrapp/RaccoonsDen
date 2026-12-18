package texpdf

// The PDF writer: objects, the page tree, text, vector graphics, images and
// link annotations. Hand-written against the PDF 1.7 specification because the
// alternative was a dependency, and a report generator that pulls in a PDF
// library pulls that library's CVEs into the one binary an operator runs.
//
// Deliberately uncompressed content streams. A report is a few hundred
// kilobytes either way, and an uncompressed stream can be read with `strings`
// and diffed — which is how most of this was debugged, and how a reviewer can
// check a claim about what the renderer emits without trusting this code.

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg" // registers the JPEG decoder for DecodeConfig
	"image/png"
	"math"
	"strings"
)

// Pt is a PDF point: 1/72 inch. Every coordinate in this package is in points
// with the origin at the BOTTOM-LEFT of the page, as PDF defines it — the one
// place a renderer gets silently wrong, so it is stated once here and the
// layout converts from its own top-down model exactly once (see layout.go).
type Pt = float64

// Unit conversions, named so call sites read as the document does.
const (
	Cm Pt = 28.3464567 // 1 cm in points
	Mm Pt = 2.83464567
	In Pt = 72
)

// Paper sizes.
var (
	A4     = [2]Pt{595.276, 841.890}
	Letter = [2]Pt{612, 792}
)

// RGB is a colour in 0..1 components, as PDF operators take them.
type RGB struct{ R, G, B float64 }

// RGBFromHex parses "#1F3A5F" (or "1F3A5F"). An unparsable value yields black
// and false, so a caller can fall back rather than emit an invalid operator.
func RGBFromHex(h string) (RGB, bool) {
	h = strings.TrimPrefix(strings.TrimSpace(h), "#")
	if len(h) != 6 {
		return RGB{}, false
	}
	var v [3]int64
	for i := 0; i < 3; i++ {
		hi, ok1 := hexVal(h[i*2])
		lo, ok2 := hexVal(h[i*2+1])
		if !ok1 || !ok2 {
			return RGB{}, false
		}
		v[i] = int64(hi)*16 + int64(lo)
	}
	return RGB{float64(v[0]) / 255, float64(v[1]) / 255, float64(v[2]) / 255}, true
}

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

var (
	Black = RGB{0, 0, 0}
	White = RGB{1, 1, 1}
)

// Doc is a PDF document under construction.
type Doc struct {
	W, H  Pt
	pages []*Page
	cur   *Page

	// images holds each distinct image once, keyed by content hash, so a logo
	// repeated on every page is embedded once.
	images   []*xImage
	imageIdx map[string]int

	// fontsUsed records which base-14 faces actually appear, so the resource
	// dictionary does not declare six fonts for a document that uses two.
	fontsUsed [fontCount]bool

	// Meta goes into the Info dictionary.
	Title, Author, Subject, Creator string

	// outline entries become PDF bookmarks.
	outline []bookmark
}

type bookmark struct {
	title string
	level int
	page  int
	y     Pt
}

// Page is one page's content stream plus its annotations.
type Page struct {
	buf   bytes.Buffer
	links []linkAnnot
	// fill/stroke/font state, tracked so the stream does not re-emit an
	// operator that is already in effect (smaller stream, easier to read).
	curFill, curStroke RGB
	curFont            Font
	curSize            float64
	haveFill, haveStk  bool
	haveFont           bool
}

type linkAnnot struct {
	x, y, w, h Pt
	uri        string
	destPage   int
	destY      Pt
}

type xImage struct {
	data           []byte
	w, h           int
	colorSpace     string
	bitsPerComp    int
	filter         string // "DCTDecode" for JPEG, "FlateDecode" for our PNG re-encode
	smask          []byte // soft mask (alpha), already flate-compressed
	smaskW, smaskH int
}

// NewDoc starts a document of the given page size.
func NewDoc(size [2]Pt) *Doc {
	return &Doc{W: size[0], H: size[1], imageIdx: map[string]int{}}
}

// NewPage appends a page and makes it current.
func (d *Doc) NewPage() *Page {
	p := &Page{}
	d.pages = append(d.pages, p)
	d.cur = p
	return p
}

// Page returns the current page, creating one if needed.
func (d *Doc) Page() *Page {
	if d.cur == nil {
		return d.NewPage()
	}
	return d.cur
}

// PageCount is the number of pages so far.
func (d *Doc) PageCount() int { return len(d.pages) }

// Bookmark records an outline entry pointing at the current page.
func (d *Doc) Bookmark(title string, level int, y Pt) {
	if strings.TrimSpace(title) == "" {
		return
	}
	d.outline = append(d.outline, bookmark{title: title, level: level, page: len(d.pages) - 1, y: y})
}

// ── graphics state ──

func (d *Doc) SetFill(c RGB) {
	p := d.Page()
	if p.haveFill && p.curFill == c {
		return
	}
	fmt.Fprintf(&p.buf, "%.4f %.4f %.4f rg\n", c.R, c.G, c.B)
	p.curFill, p.haveFill = c, true
}

func (d *Doc) SetStroke(c RGB) {
	p := d.Page()
	if p.haveStk && p.curStroke == c {
		return
	}
	fmt.Fprintf(&p.buf, "%.4f %.4f %.4f RG\n", c.R, c.G, c.B)
	p.curStroke, p.haveStk = c, true
}

func (d *Doc) SetLineWidth(w Pt) {
	fmt.Fprintf(&d.Page().buf, "%.3f w\n", w)
}

// SetDash sets a dash pattern; on=0 resets to solid.
func (d *Doc) SetDash(on, off Pt) {
	p := d.Page()
	if on <= 0 {
		p.buf.WriteString("[] 0 d\n")
		return
	}
	fmt.Fprintf(&p.buf, "[%.2f %.2f] 0 d\n", on, off)
}

// ── drawing ──

func (d *Doc) Rect(x, y, w, h Pt, fill bool) {
	op := "S"
	if fill {
		op = "f"
	}
	fmt.Fprintf(&d.Page().buf, "%.3f %.3f %.3f %.3f re %s\n", x, y, w, h, op)
}

// RectFillStroke draws a filled rectangle with a different border colour.
func (d *Doc) RectFillStroke(x, y, w, h Pt, fill, stroke RGB, lw Pt) {
	d.SetFill(fill)
	d.SetStroke(stroke)
	d.SetLineWidth(lw)
	fmt.Fprintf(&d.Page().buf, "%.3f %.3f %.3f %.3f re B\n", x, y, w, h)
}

func (d *Doc) Line(x1, y1, x2, y2 Pt) {
	fmt.Fprintf(&d.Page().buf, "%.3f %.3f m %.3f %.3f l S\n", x1, y1, x2, y2)
}

// Circle approximates a circle with four Béziers (the standard 0.5523 magic
// constant — the error is under 0.02% of the radius, far below print
// resolution).
func (d *Doc) Circle(cx, cy, r Pt, fill bool) {
	const k = 0.5522847498
	p := &d.Page().buf
	fmt.Fprintf(p, "%.3f %.3f m\n", cx+r, cy)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx+r, cy+r*k, cx+r*k, cy+r, cx, cy+r)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx-r*k, cy+r, cx-r, cy+r*k, cx-r, cy)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx-r, cy-r*k, cx-r*k, cy-r, cx, cy-r)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx+r*k, cy-r, cx+r, cy-r*k, cx+r, cy)
	if fill {
		p.WriteString("f\n")
	} else {
		p.WriteString("S\n")
	}
}

// CircleFillStroke is a filled circle with a distinct ring colour, which is
// what every attack-flow node is.
func (d *Doc) CircleFillStroke(cx, cy, r Pt, fill, stroke RGB, lw Pt) {
	d.SetFill(fill)
	d.SetStroke(stroke)
	d.SetLineWidth(lw)
	const k = 0.5522847498
	p := &d.Page().buf
	fmt.Fprintf(p, "%.3f %.3f m\n", cx+r, cy)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx+r, cy+r*k, cx+r*k, cy+r, cx, cy+r)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx-r*k, cy+r, cx-r, cy+r*k, cx-r, cy)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx-r, cy-r*k, cx-r*k, cy-r, cx, cy-r)
	fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", cx+r*k, cy-r, cx+r, cy-r*k, cx+r, cy)
	p.WriteString("B\n")
}

// Wedge draws a pie slice from startDeg to endDeg (degrees, counter-clockwise
// positive, measured from the positive x axis), filled. Approximated with
// Béziers in ≤90° arcs, which is where a naive single-curve implementation
// visibly bulges.
func (d *Doc) Wedge(cx, cy, r Pt, startDeg, endDeg float64) {
	p := &d.Page().buf
	fmt.Fprintf(p, "%.3f %.3f m\n", cx, cy)
	a0 := startDeg * math.Pi / 180
	fmt.Fprintf(p, "%.3f %.3f l\n", cx+r*math.Cos(a0), cy+r*math.Sin(a0))

	total := endDeg - startDeg
	segs := int(math.Ceil(math.Abs(total) / 90))
	if segs < 1 {
		segs = 1
	}
	step := total / float64(segs)
	for i := 0; i < segs; i++ {
		s := (startDeg + float64(i)*step) * math.Pi / 180
		e := (startDeg + float64(i+1)*step) * math.Pi / 180
		// Bézier control-point distance for a circular arc of angle (e-s).
		k := 4.0 / 3.0 * math.Tan((e-s)/4)
		x1, y1 := cx+r*math.Cos(s), cy+r*math.Sin(s)
		x2, y2 := cx+r*math.Cos(e), cy+r*math.Sin(e)
		c1x, c1y := x1-k*r*math.Sin(s), y1+k*r*math.Cos(s)
		c2x, c2y := x2+k*r*math.Sin(e), y2-k*r*math.Cos(e)
		fmt.Fprintf(p, "%.3f %.3f %.3f %.3f %.3f %.3f c\n", c1x, c1y, c2x, c2y, x2, y2)
	}
	p.WriteString("h f\n")
}

// Arrow draws a line with a solid triangular head at (x2,y2).
func (d *Doc) Arrow(x1, y1, x2, y2 Pt, head Pt) {
	ang := math.Atan2(y2-y1, x2-x1)
	// Stop the shaft at the base of the head so the point is not blunted by
	// the stroke's own width.
	bx, by := x2-head*math.Cos(ang), y2-head*math.Sin(ang)
	d.Line(x1, y1, bx, by)
	p := &d.Page().buf
	const spread = 0.42 // radians, ≈24° half-angle
	fmt.Fprintf(p, "%.3f %.3f m %.3f %.3f l %.3f %.3f l h f\n",
		x2, y2,
		x2-head*math.Cos(ang-spread), y2-head*math.Sin(ang-spread),
		x2-head*math.Cos(ang+spread), y2-head*math.Sin(ang+spread))
}

// ── text ──

// Text draws s with its LEFT baseline at (x,y).
// Text draws s at (x,y), switching face for any pictograph inside it.
//
// THE SPLIT IS HERE AND NOT AT THE CALL SITES. ✓ ✗ ■ ▸ ★ ≥ ≤ ≈ have no WinAnsi
// byte, so the body face cannot draw them; they live in two other base-14
// faces. Doing it in the one place that puts text on a page means the cover,
// the figure labels and the running prose all get it — the version that only
// handled running prose left the cover printing "$\geq$45s jitter \ding{51}"
// where the TeX engine drew "≥45s jitter ✓", which is the same engine-dependent
// document this whole exercise is about.
//
// Monospaced runs are NOT split: a pictograph inside pasted tool output belongs
// to a column that has to stay aligned, and the symbol faces have no
// monospaced advance.
func (d *Doc) Text(x, y Pt, f Font, size float64, c RGB, s string) {
	for _, run := range splitPictographRuns(f, s) {
		d.text1(x, y, run.font, size, c, run.text)
		x += Pt(TextWidth(run.font, size, run.text))
	}
}

func (d *Doc) text1(x, y Pt, f Font, size float64, c RGB, s string) {
	if s == "" {
		return
	}
	d.fontsUsed[f] = true
	d.SetFill(c)
	p := d.Page()
	fmt.Fprintf(&p.buf, "BT /F%d %.2f Tf %.3f %.3f Td ", int(f), size, x, y)
	p.buf.Write(pdfStringFor(f, s))
	p.buf.WriteString(" Tj ET\n")
}

// TextCentered centres s on x.
func (d *Doc) TextCentered(x, y Pt, f Font, size float64, c RGB, s string) {
	d.Text(x-RunsWidth(f, size, s)/2, y, f, size, c, s)
}

// TextRight right-aligns s to end at x.
func (d *Doc) TextRight(x, y Pt, f Font, size float64, c RGB, s string) {
	d.Text(x-RunsWidth(f, size, s), y, f, size, c, s)
}

// TextRotated draws s rotated by deg degrees about (x,y) — used for the
// Threat Box's y-axis label.
func (d *Doc) TextRotated(x, y Pt, deg float64, f Font, size float64, c RGB, s string) {
	if s == "" {
		return
	}
	d.fontsUsed[f] = true
	d.SetFill(c)
	rad := deg * math.Pi / 180
	cos, sin := math.Cos(rad), math.Sin(rad)
	p := d.Page()
	fmt.Fprintf(&p.buf, "BT /F%d %.2f Tf %.5f %.5f %.5f %.5f %.3f %.3f Tm ",
		int(f), size, cos, sin, -sin, cos, x, y)
	p.buf.Write(pdfString(s))
	p.buf.WriteString(" Tj ET\n")
}

// Underline draws a rule under a text run, for links.
func (d *Doc) Underline(x, y, w Pt, c RGB) {
	d.SetStroke(c)
	d.SetLineWidth(0.4)
	d.Line(x, y-1.4, x+w, y-1.4)
}

// pdfStringFor is pdfString, but for ZapfDingbats and Symbol it writes the
// glyph CODE instead of a WinAnsi byte: in those faces the string is a sequence
// of font codes, not of characters, so re-encoding would ask for the wrong
// glyph. A rune with no code in the table cannot be drawn by that face and is
// skipped rather than written as "?", which in ZapfDingbats is a pair of
// scissors.
func pdfStringFor(f Font, s string) []byte {
	if !builtinEncoding(f) {
		return pdfString(s)
	}
	out := make([]byte, 0, len(s)+2)
	out = append(out, '(')
	for _, r := range s {
		k, ok := pictograph[r]
		if !ok || k.font != f {
			continue
		}
		switch k.code {
		case '(', ')', '\\':
			out = append(out, '\\', k.code)
		default:
			out = append(out, k.code)
		}
	}
	return append(out, ')')
}

// pdfString escapes a WinAnsi byte string as a PDF literal string.
func pdfString(s string) []byte {
	raw := EncodeWinAnsi(sanitizeUTF8(s))
	out := make([]byte, 0, len(raw)+2)
	out = append(out, '(')
	for _, b := range raw {
		switch b {
		case '(', ')', '\\':
			out = append(out, '\\', b)
		case '\r':
			out = append(out, '\\', 'r')
		case '\n':
			out = append(out, '\\', 'n')
		default:
			out = append(out, b)
		}
	}
	return append(out, ')')
}

// ── links ──

// LinkURI makes a rectangle clickable, opening uri.
func (d *Doc) LinkURI(x, y, w, h Pt, uri string) {
	if strings.TrimSpace(uri) == "" {
		return
	}
	p := d.Page()
	p.links = append(p.links, linkAnnot{x: x, y: y, w: w, h: h, uri: uri})
}

// LinkInternal makes a rectangle jump to a position on another page.
func (d *Doc) LinkInternal(x, y, w, h Pt, page int, destY Pt) {
	p := d.Page()
	p.links = append(p.links, linkAnnot{x: x, y: y, w: w, h: h, destPage: page + 1, destY: destY})
}

// ── images ──

// AddImage decodes PNG or JPEG bytes and returns a handle for DrawImage. A
// JPEG is embedded verbatim (DCTDecode — the PDF viewer owns the decode); a PNG
// is re-encoded to a raw flate stream because PDF cannot consume a PNG
// container, and its alpha channel becomes a soft mask so a transparent logo
// does not land on a black square.
func (d *Doc) AddImage(data []byte) (int, int, int, error) {
	key := imageKey(data)
	if idx, ok := d.imageIdx[key]; ok {
		im := d.images[idx]
		return idx, im.w, im.h, nil
	}

	if len(data) > 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return 0, 0, 0, fmt.Errorf("jpeg: %w", err)
		}
		cs := "DeviceRGB"
		if cfg.ColorModel == color.GrayModel {
			cs = "DeviceGray"
		}
		im := &xImage{data: data, w: cfg.Width, h: cfg.Height,
			colorSpace: cs, bitsPerComp: 8, filter: "DCTDecode"}
		d.images = append(d.images, im)
		idx := len(d.images) - 1
		d.imageIdx[key] = idx
		return idx, im.w, im.h, nil
	}

	src, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("png: %w", err)
	}
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	rgb := make([]byte, 0, w*h*3)
	var alpha []byte
	hasAlpha := false
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := src.At(x, y).RGBA()
			if a != 0xffff {
				hasAlpha = true
			}
			// Un-premultiply: image/color returns alpha-premultiplied values,
			// and embedding them premultiplied darkens every semi-transparent
			// pixel toward black.
			if a == 0 {
				rgb = append(rgb, 0xff, 0xff, 0xff)
			} else {
				rgb = append(rgb,
					byte(r*0xffff/a>>8), byte(g*0xffff/a>>8), byte(bl*0xffff/a>>8))
			}
			alpha = append(alpha, byte(a>>8))
		}
	}
	im := &xImage{w: w, h: h, colorSpace: "DeviceRGB", bitsPerComp: 8, filter: "FlateDecode"}
	im.data = flate(rgb)
	if hasAlpha {
		im.smask = flate(alpha)
		im.smaskW, im.smaskH = w, h
	}
	d.images = append(d.images, im)
	idx := len(d.images) - 1
	d.imageIdx[key] = idx
	return idx, w, h, nil
}

// DrawImage places image idx with its bottom-left at (x,y) at the given size.
func (d *Doc) DrawImage(idx int, x, y, w, h Pt) {
	if idx < 0 || idx >= len(d.images) {
		return
	}
	p := &d.Page().buf
	// cm maps the unit square to the target rectangle; q/Q keep the transform
	// from leaking into whatever is drawn next.
	fmt.Fprintf(p, "q %.3f 0 0 %.3f %.3f %.3f cm /Im%d Do Q\n", w, h, x, y, idx)
}
