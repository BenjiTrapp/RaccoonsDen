package texpdf

// PDF serialisation: object numbering, the xref table and the trailer.
//
// The file layout is the simplest one the specification allows — a flat object
// list, a classic (non-stream) cross-reference table, no object streams, no
// compression of the xref. That makes the output verifiable by reading it,
// which matters more here than a few kilobytes: this renderer has no reference
// implementation to diff against, so the ability to open the artifact in a text
// editor and check an offset by hand is a debugging tool we keep on purpose.

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// flate zlib-compresses b, which is what PDF's FlateDecode expects.
func flate(b []byte) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	zw.Write(b)
	zw.Close()
	return out.Bytes()
}

func imageKey(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// writer accumulates numbered objects and their byte offsets.
type writer struct {
	buf     bytes.Buffer
	offsets []int // offsets[i] is the file offset of object i+1
}

func (w *writer) obj(body string) int {
	num := len(w.offsets) + 1
	w.offsets = append(w.offsets, w.buf.Len())
	fmt.Fprintf(&w.buf, "%d 0 obj\n%s\nendobj\n", num, body)
	return num
}

// objStream writes an object whose dictionary is followed by a stream.
func (w *writer) objStream(dict string, data []byte) int {
	num := len(w.offsets) + 1
	w.offsets = append(w.offsets, w.buf.Len())
	fmt.Fprintf(&w.buf, "%d 0 obj\n<< %s /Length %d >>\nstream\n", num, dict, len(data))
	w.buf.Write(data)
	w.buf.WriteString("\nendstream\nendobj\n")
	return num
}

// reserve claims an object number before its body is known, which the page
// tree needs (pages reference their parent and the parent references them).
func (w *writer) reserve() int {
	w.offsets = append(w.offsets, -1)
	return len(w.offsets)
}

func (w *writer) fill(num int, body string) {
	w.offsets[num-1] = w.buf.Len()
	fmt.Fprintf(&w.buf, "%d 0 obj\n%s\nendobj\n", num, body)
}

// Bytes serialises the document.
func (d *Doc) Bytes() []byte {
	w := &writer{}
	w.buf.WriteString("%PDF-1.7\n")
	// A binary comment line tells every tool that handles this file that it is
	// binary, which stops a transport from "helpfully" translating line endings.
	w.buf.Write([]byte{'%', 0xE2, 0xE3, 0xCF, 0xD3, '\n'})

	pagesNum := w.reserve()

	// Fonts. Only the faces actually used are declared.
	fontNums := map[Font]int{}
	for f := Font(0); f < fontCount; f++ {
		if !d.fontsUsed[f] {
			continue
		}
		// ZapfDingbats and Symbol keep their OWN encoding: byte 51 in
		// ZapfDingbats is a check mark, and naming WinAnsi here would ask the
		// reader for the glyph called "3" instead.
		enc := " /Encoding /WinAnsiEncoding"
		if builtinEncoding(f) {
			enc = ""
		}
		// …and they also need a /ToUnicode map, or every tool that reads text
		// out of the file sees the CODE: a tick extracted as the digit "3".
		toUni := ""
		if cmap := toUnicodeCMap(f); cmap != nil {
			toUni = fmt.Sprintf(" /ToUnicode %d 0 R", w.objStream("", cmap))
		}
		fontNums[f] = w.obj(fmt.Sprintf(
			"<< /Type /Font /Subtype /Type1 /BaseFont /%s%s%s >>",
			baseFontName[f], enc, toUni))
	}

	// Images, each with its soft mask when it has one.
	imgNums := make([]int, len(d.images))
	for i, im := range d.images {
		smaskRef := ""
		if im.smask != nil {
			sm := w.objStream(fmt.Sprintf(
				"/Type /XObject /Subtype /Image /Width %d /Height %d "+
					"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode",
				im.smaskW, im.smaskH), im.smask)
			smaskRef = fmt.Sprintf(" /SMask %d 0 R", sm)
		}
		imgNums[i] = w.objStream(fmt.Sprintf(
			"/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /%s "+
				"/BitsPerComponent %d /Filter /%s%s",
			im.w, im.h, im.colorSpace, im.bitsPerComp, im.filter, smaskRef), im.data)
	}

	// The resource dictionary is shared by every page: one dictionary object
	// instead of one per page, which also means a page cannot accidentally
	// reference a font it did not declare.
	var res bytes.Buffer
	res.WriteString("<< /ProcSet [/PDF /Text /ImageB /ImageC] /Font << ")
	for f, num := range fontNums {
		fmt.Fprintf(&res, "/F%d %d 0 R ", int(f), num)
	}
	res.WriteString(">>")
	if len(imgNums) > 0 {
		res.WriteString(" /XObject << ")
		for i, num := range imgNums {
			fmt.Fprintf(&res, "/Im%d %d 0 R ", i, num)
		}
		res.WriteString(">>")
	}
	res.WriteString(" >>")
	resNum := w.obj(res.String())

	// Pages: reserve every page object first so link annotations can point at
	// a page that has not been written yet.
	pageNums := make([]int, len(d.pages))
	for i := range d.pages {
		pageNums[i] = w.reserve()
	}

	for i, p := range d.pages {
		content := w.objStream("/Filter /FlateDecode", flate(p.buf.Bytes()))

		annots := ""
		if len(p.links) > 0 {
			var a bytes.Buffer
			a.WriteString(" /Annots [")
			for _, l := range p.links {
				if l.uri != "" {
					fmt.Fprintf(&a,
						"<< /Type /Annot /Subtype /Link /Border [0 0 0] "+
							"/Rect [%.3f %.3f %.3f %.3f] /A << /Type /Action /S /URI /URI %s >> >> ",
						l.x, l.y, l.x+l.w, l.y+l.h, string(pdfString(l.uri)))
					continue
				}
				if l.destPage >= 1 && l.destPage <= len(pageNums) {
					fmt.Fprintf(&a,
						"<< /Type /Annot /Subtype /Link /Border [0 0 0] "+
							"/Rect [%.3f %.3f %.3f %.3f] /Dest [%d 0 R /XYZ 0 %.3f null] >> ",
						l.x, l.y, l.x+l.w, l.y+l.h, pageNums[l.destPage-1], l.destY)
				}
			}
			a.WriteString("]")
			annots = a.String()
		}

		w.fill(pageNums[i], fmt.Sprintf(
			"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.3f %.3f] "+
				"/Resources %d 0 R /Contents %d 0 R%s >>",
			pagesNum, d.W, d.H, resNum, content, annots))
	}

	var kids bytes.Buffer
	kids.WriteString("[")
	for _, n := range pageNums {
		fmt.Fprintf(&kids, "%d 0 R ", n)
	}
	kids.WriteString("]")
	w.fill(pagesNum, fmt.Sprintf("<< /Type /Pages /Count %d /Kids %s >>",
		len(d.pages), kids.String()))

	outlinesNum := d.writeOutline(w, pageNums)

	info := w.obj(fmt.Sprintf(
		"<< /Title %s /Author %s /Subject %s /Creator %s /Producer %s /CreationDate (D:%s) >>",
		string(pdfString(d.Title)), string(pdfString(d.Author)),
		string(pdfString(d.Subject)), string(pdfString(nz(d.Creator, "Raccoon's Den report engine"))),
		string(pdfString("Raccoon's Den report engine (built-in renderer)")),
		time.Now().UTC().Format("20060102150405Z")))

	catalogBody := fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R", pagesNum)
	if outlinesNum > 0 {
		// /Outlines WITHOUT /PageMode /UseOutlines: the bookmarks exist and
		// every reader offers them, but the sidebar does not open by itself.
		// Forcing it open costs a third of the width in the console's own PDF
		// pane, and a 15-page report does not need a navigation tree more than
		// it needs the page.
		catalogBody += fmt.Sprintf(" /Outlines %d 0 R", outlinesNum)
	}
	catalogBody += " >>"
	catalog := w.obj(catalogBody)

	// xref
	start := w.buf.Len()
	fmt.Fprintf(&w.buf, "xref\n0 %d\n", len(w.offsets)+1)
	w.buf.WriteString("0000000000 65535 f \n")
	for _, off := range w.offsets {
		if off < 0 {
			// A reserved object that was never filled would corrupt the file;
			// point it at offset 0 and mark it free rather than emit a bad
			// offset, so a reader reports a missing object instead of garbage.
			w.buf.WriteString("0000000000 65535 f \n")
			continue
		}
		fmt.Fprintf(&w.buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&w.buf, "trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(w.offsets)+1, catalog, info, start)

	return w.buf.Bytes()
}

// writeOutline emits PDF bookmarks from the recorded sections. Returns 0 when
// there are none.
func (d *Doc) writeOutline(w *writer, pageNums []int) int {
	if len(d.outline) == 0 {
		return 0
	}
	// Flatten to top level only. A nested outline needs First/Last/Parent
	// chains per level, and a wrong chain makes some readers refuse the whole
	// document — a flat list of sections is worth more than a risky tree.
	var tops []bookmark
	for _, b := range d.outline {
		if b.level == 0 {
			tops = append(tops, b)
		}
	}
	if len(tops) == 0 {
		return 0
	}
	root := w.reserve()
	nums := make([]int, len(tops))
	for i := range tops {
		nums[i] = w.reserve()
	}
	for i, b := range tops {
		prev, next := "", ""
		if i > 0 {
			prev = fmt.Sprintf(" /Prev %d 0 R", nums[i-1])
		}
		if i < len(tops)-1 {
			next = fmt.Sprintf(" /Next %d 0 R", nums[i+1])
		}
		pg := 0
		if b.page >= 0 && b.page < len(pageNums) {
			pg = pageNums[b.page]
		}
		w.fill(nums[i], fmt.Sprintf(
			"<< /Title %s /Parent %d 0 R%s%s /Dest [%d 0 R /XYZ 0 %.3f null] >>",
			string(pdfString(b.title)), root, prev, next, pg, b.y))
	}
	w.fill(root, fmt.Sprintf("<< /Type /Outlines /First %d 0 R /Last %d 0 R /Count %d >>",
		nums[0], nums[len(nums)-1], len(tops)))
	return root
}

func nz(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
