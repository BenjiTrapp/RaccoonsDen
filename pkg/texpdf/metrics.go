// Package texpdf renders the report engine's LaTeX subset to PDF, in Go, with
// no external TeX distribution.
//
// WHY THIS EXISTS. A client receives a PDF. The obvious way to produce one is
// to drive a real TeX engine, and when one is installed that is exactly what
// happens (see engine.go) — real TeX is better at typesetting than this will
// ever be. But an operator laptop frequently has no 2–5 GB TeX distribution and
// an air-gapped one cannot acquire it, and "install TeX Live first" is not an
// acceptable answer for the one artifact the whole engagement is for. So the
// console carries its own renderer, the same way it carries its own SQLite
// (wazero) rather than linking CGO.
//
// WHAT IT IS, PRECISELY. A renderer for the subset of LaTeX that the engine's
// own shipped template uses — the subset is documented in
// docs/REPORT_ENGINE_BLUEPRINT.md §5 and the template's preamble is the
// contract. It is NOT a TeX implementation: there is no macro expansion engine,
// no hyphenation dictionary, no microtypography, no float placement algorithm
// of record, and no package support. It produces a good, correct, readable PDF.
// It does not produce a TeX PDF, and the console says which engine made an
// artifact rather than implying they are interchangeable.
//
// HOW IT STAYS HONEST. Anything outside the subset is not guessed at: the
// renderer records every unsupported construct by name and returns them, so the
// compile log can say "\\usepackage{tcolorbox} is not supported by the built-in
// renderer — install a TeX engine for this project" instead of silently
// dropping a box. A figure is drawn from the machine-readable sidecar the
// generator emits (reportdoc.FigureDataPrefix), never by re-parsing the TikZ
// fallback.
//
// OPERATOR-ONLY. Imported by the controller, never by the rascal.
package texpdf

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// Font identifies one of the PDF base-14 faces this renderer uses. Base-14
// means NO FONT FILE IS EMBEDDED OR LICENSED: every conforming PDF reader has
// these, which is why a 40-page report comes out as a few hundred kilobytes
// and why this package needs no font assets.
type Font int

const (
	FontRegular Font = iota
	FontBold
	FontItalic
	FontBoldItalic
	FontMono
	FontMonoBold
	// FontDingbats and FontSymbol are the other two base-14 faces, and they are
	// here so that the pictographs an operator types are DRAWN rather than
	// degraded to ASCII: ✓ ✗ ■ ▸ ★ come out of ZapfDingbats and ≥ ≤ ≈ out of
	// Symbol. No font file is embedded for them either.
	//
	// They are not reachable through Bold()/Italic() and never carry prose —
	// each is used for exactly one glyph at a time, inside a run of body text.
	FontDingbats
	FontSymbol
	fontCount
)

// baseFontName is the PDF BaseFont for each face.
var baseFontName = [fontCount]string{
	FontRegular:    "Helvetica",
	FontBold:       "Helvetica-Bold",
	FontItalic:     "Helvetica-Oblique",
	FontBoldItalic: "Helvetica-BoldOblique",
	FontMono:       "Courier",
	FontMonoBold:   "Courier-Bold",
	FontDingbats:   "ZapfDingbats",
	FontSymbol:     "Symbol",
}

// builtinEncoding reports whether a face must use its OWN encoding rather than
// WinAnsi. ZapfDingbats and Symbol are not Latin text fonts: byte 51 in
// ZapfDingbats is a check mark, and re-encoding it as WinAnsi would ask for the
// glyph named "3".
func builtinEncoding(f Font) bool { return f == FontDingbats || f == FontSymbol }

// Bold/Italic return the face with that attribute added, so the layout can
// combine \textbf inside a heading without a lookup table at every call site.
func (f Font) Bold() Font {
	switch f {
	case FontRegular, FontBold:
		return FontBold
	case FontItalic, FontBoldItalic:
		return FontBoldItalic
	case FontMono, FontMonoBold:
		return FontMonoBold
	}
	return f
}

func (f Font) Italic() Font {
	switch f {
	case FontRegular, FontItalic:
		return FontItalic
	case FontBold, FontBoldItalic:
		return FontBoldItalic
	}
	return f // Courier-Oblique exists but is not used; mono stays upright
}

func (f Font) Mono() Font {
	if f == FontBold || f == FontBoldItalic || f == FontMonoBold {
		return FontMonoBold
	}
	return FontMono
}

// ── widths ──
//
// Glyph advances for the base-14 faces, in 1/1000 em (the PDF text-space unit).
// These are the Adobe AFM values. Only two tables are needed for the four
// Helvetica faces: in the base-14 set an oblique face has the SAME advances as
// its upright counterpart, and Courier is monospaced at 600 throughout.
//
// Getting these right is not cosmetic — every line break, every table column
// and every centred title is computed from them, so a wrong table shows up as
// text running past a margin.

var helvetica = map[rune]int{
	' ': 278, '!': 278, '"': 355, '#': 556, '$': 556, '%': 889, '&': 667, '\'': 191,
	'(': 333, ')': 333, '*': 389, '+': 584, ',': 278, '-': 333, '.': 278, '/': 278,
	'0': 556, '1': 556, '2': 556, '3': 556, '4': 556, '5': 556, '6': 556, '7': 556,
	'8': 556, '9': 556, ':': 278, ';': 278, '<': 584, '=': 584, '>': 584, '?': 556,
	'@': 1015, 'A': 667, 'B': 667, 'C': 722, 'D': 722, 'E': 667, 'F': 611, 'G': 778,
	'H': 722, 'I': 278, 'J': 500, 'K': 667, 'L': 556, 'M': 833, 'N': 722, 'O': 778,
	'P': 667, 'Q': 778, 'R': 722, 'S': 667, 'T': 611, 'U': 722, 'V': 667, 'W': 944,
	'X': 667, 'Y': 667, 'Z': 611, '[': 278, '\\': 278, ']': 278, '^': 469, '_': 556,
	'`': 333, 'a': 556, 'b': 556, 'c': 500, 'd': 556, 'e': 556, 'f': 278, 'g': 556,
	'h': 556, 'i': 222, 'j': 222, 'k': 500, 'l': 222, 'm': 833, 'n': 556, 'o': 556,
	'p': 556, 'q': 556, 'r': 333, 's': 500, 't': 278, 'u': 556, 'v': 500, 'w': 722,
	'x': 500, 'y': 500, 'z': 500, '{': 334, '|': 260, '}': 334, '~': 584,
}

var helveticaBold = map[rune]int{
	' ': 278, '!': 333, '"': 474, '#': 556, '$': 556, '%': 889, '&': 722, '\'': 238,
	'(': 333, ')': 333, '*': 389, '+': 584, ',': 278, '-': 333, '.': 278, '/': 278,
	'0': 556, '1': 556, '2': 556, '3': 556, '4': 556, '5': 556, '6': 556, '7': 556,
	'8': 556, '9': 556, ':': 333, ';': 333, '<': 584, '=': 584, '>': 584, '?': 611,
	'@': 975, 'A': 722, 'B': 722, 'C': 722, 'D': 722, 'E': 667, 'F': 611, 'G': 778,
	'H': 722, 'I': 278, 'J': 556, 'K': 722, 'L': 611, 'M': 833, 'N': 722, 'O': 778,
	'P': 667, 'Q': 778, 'R': 722, 'S': 667, 'T': 611, 'U': 722, 'V': 667, 'W': 944,
	'X': 667, 'Y': 667, 'Z': 611, '[': 333, '\\': 278, ']': 333, '^': 584, '_': 556,
	'`': 333, 'a': 556, 'b': 611, 'c': 556, 'd': 611, 'e': 556, 'f': 333, 'g': 611,
	'h': 611, 'i': 278, 'j': 278, 'k': 556, 'l': 278, 'm': 889, 'n': 611, 'o': 611,
	'p': 611, 'q': 611, 'r': 389, 's': 556, 't': 333, 'u': 611, 'v': 556, 'w': 778,
	'x': 556, 'y': 556, 'z': 500, '{': 389, '|': 280, '}': 389, '~': 584,
}

// punctWidth covers the non-ASCII characters this report actually contains:
// German umlauts, the typographic dashes and quotes the generator emits, and
// the arrows/bullets used in tables. An accented Latin letter has the advance
// of its base letter in these faces, which accentFold exploits rather than
// listing 200 more entries.
var punctWidth = map[rune]int{
	'—': 1000, '–': 556, '‘': 222, '’': 222, '“': 333, '”': 333, '„': 333,
	'…': 1000, '•': 350, '·': 278, '°': 400, '±': 584, '×': 584, '÷': 584,
	'€': 556, '£': 556, '§': 556, '©': 737, '®': 737, '¶': 537, 'ß': 611,
	'→': 1000, '←': 1000, '↑': 1000, '↓': 1000, '✓': 1000, '≥': 584, '≤': 584,
	'\u00a0': 278, // non-breaking space
}

// accentFold maps an accented rune to the unaccented letter whose advance it
// shares. Used for width lookup AND for the WinAnsi fallback when a glyph is
// outside the encoding.
func accentFold(r rune) rune {
	switch r {
	case 'ä', 'à', 'á', 'â', 'ã', 'å', 'æ':
		return 'a'
	case 'Ä', 'À', 'Á', 'Â', 'Ã', 'Å', 'Æ':
		return 'A'
	case 'ë', 'è', 'é', 'ê':
		return 'e'
	case 'Ë', 'È', 'É', 'Ê':
		return 'E'
	case 'ï', 'ì', 'í', 'î':
		return 'i'
	case 'Ï', 'Ì', 'Í', 'Î':
		return 'I'
	case 'ö', 'ò', 'ó', 'ô', 'õ', 'ø':
		return 'o'
	case 'Ö', 'Ò', 'Ó', 'Ô', 'Õ', 'Ø':
		return 'O'
	case 'ü', 'ù', 'ú', 'û':
		return 'u'
	case 'Ü', 'Ù', 'Ú', 'Û':
		return 'U'
	case 'ç':
		return 'c'
	case 'Ç':
		return 'C'
	case 'ñ':
		return 'n'
	case 'Ñ':
		return 'N'
	case 'ý', 'ÿ':
		return 'y'
	}
	// Everything beyond Latin-1 comes from the inverse of the accent table, so
	// that every character EscapeTeX can emit has a fold. See foldFromAccented.
	if b, ok := foldFromAccented[r]; ok {
		return b
	}
	return r
}

// RuneWidth returns the advance of r in the given face, in 1/1000 em.
func RuneWidth(f Font, r rune) int {
	if f == FontMono || f == FontMonoBold {
		return 600 // Courier is monospaced, every glyph
	}
	if builtinEncoding(f) {
		// r is still the CHARACTER here, so it has to go through the same table
		// the drawing code uses to reach the glyph code. The first version keyed
		// on byte(r), which truncates the rune — byte('≥') is 0x65 — so every
		// advance fell back to the default and the ≥ on the page carried a
		// visible gap after it. Found by looking at the output, not by the
		// compile, because a wrong advance is never an error.
		if k, ok := pictograph[r]; ok && k.font == f {
			if w, ok := symbolAdvance[k]; ok {
				return w
			}
		}
		return 750
	}
	table := helvetica
	if f == FontBold || f == FontBoldItalic {
		table = helveticaBold
	}
	if w, ok := table[r]; ok {
		return w
	}
	if w, ok := punctWidth[r]; ok {
		return w
	}
	if folded := accentFold(r); folded != r {
		if w, ok := table[folded]; ok {
			return w
		}
	}
	// An unknown glyph is rendered as '?', so it must be measured as one —
	// measuring it as zero makes the line it sits on overflow silently.
	return table['?']
}

// TextWidth returns the width of s at the given size, in points.
func TextWidth(f Font, size float64, s string) float64 {
	total := 0
	for _, r := range s {
		total += RuneWidth(f, r)
	}
	return float64(total) * size / 1000
}

// ── encoding ──

// winAnsi maps a rune to its WinAnsiEncoding byte. Returns 0 and false when the
// rune has no WinAnsi code point, in which case the caller folds or substitutes.
//
// WinAnsiEncoding is chosen because it covers Latin-1 plus the typographic
// characters a report uses (em dash, curly quotes, ellipsis, euro) in one
// single-byte encoding — so no CID font, no embedded font file, and no
// ToUnicode CMap is needed for a German-language report.
func winAnsi(r rune) (byte, bool) {
	switch {
	// Tab, newline and carriage return pass through so pdfString can escape
	// them as \n / \r rather than substituting them with '?'. They are the
	// only control characters a document legitimately contains.
	case r == '\t' || r == '\n' || r == '\r':
		return byte(r), true
	case r >= 0x20 && r <= 0x7e:
		return byte(r), true
	case r >= 0xa0 && r <= 0xff:
		return byte(r), true
	}
	switch r {
	case '€':
		return 0x80, true
	case '‚':
		return 0x82, true
	case '„':
		return 0x84, true
	case '…':
		return 0x85, true
	case '†':
		return 0x86, true
	case '‡':
		return 0x87, true
	case '‰':
		return 0x89, true
	case '‹':
		return 0x8b, true
	// WinAnsiEncoding carries the OE ligatures, Scaron/Zcaron, Ydieresis and the
	// circumflex and tilde modifiers, and this table was missing all of them.
	// Found end to end: EscapeTeX turns œ into \oe{}, the renderer turns that
	// back into œ, and œ then encoded as "?" — a French client name with a hole
	// in it. The others are in the same byte range and would have gone the same
	// way.
	case 'Œ':
		return 0x8c, true
	case 'œ':
		return 0x9c, true
	case 'Š':
		return 0x8a, true
	case 'š':
		return 0x9a, true
	case 'Ž':
		return 0x8e, true
	case 'ž':
		return 0x9e, true
	case 'Ÿ':
		return 0x9f, true
	case 'ˆ':
		return 0x88, true
	case '˜':
		return 0x98, true
	case '\u2122': // ™
		return 0x99, true
	case '‘':
		return 0x91, true
	case '’':
		return 0x92, true
	case '“':
		return 0x93, true
	case '”':
		return 0x94, true
	case '•':
		return 0x95, true
	case '–':
		return 0x96, true
	case '—':
		return 0x97, true
	case '›':
		return 0x9b, true
	}
	return 0, false
}

// EncodeWinAnsi converts a UTF-8 string into a WinAnsi byte string for a PDF
// literal, substituting where it must. Substitution is deliberate and visible:
// an arrow becomes "->", a checkmark becomes "x", an unmappable letter falls
// back to its unaccented form, and anything left becomes '?' — never silently
// dropped, because a missing character in a finding changes its meaning.
func EncodeWinAnsi(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if b, ok := winAnsi(r); ok {
			out = append(out, b)
			continue
		}
		if sub, ok := asciiSubstitute[r]; ok {
			out = append(out, sub...)
			continue
		}
		if folded := accentFold(r); folded != r {
			if b, ok := winAnsi(folded); ok {
				out = append(out, b)
				continue
			}
		}
		out = append(out, '?')
	}
	return out
}

// asciiSubstitute is the visible-degradation table for glyphs WinAnsi lacks but
// this report emits.
var asciiSubstitute = map[rune][]byte{
	'→': []byte("->"), '←': []byte("<-"), '↑': []byte("^"), '↓': []byte("v"),
	'✓': []byte("x"), '≥': []byte(">="), '≤': []byte("<="), '≈': []byte("~"),
	'▸': []byte(">"), '▾': []byte("v"), '│': []byte("|"), '─': []byte("-"),
	'═': []byte("="), '•': []byte("-"),
}

// Unsupported collects constructs the renderer met and did not implement, so
// the compile log can name them. It de-duplicates and counts, because "there
// are 41 \tcolorbox environments" is more useful than 41 identical lines.
type Unsupported struct {
	counts map[string]int

	// diags carries the same notes WITH A PLACE TO GO. locate is installed by
	// the renderer and answers "where am I" at the moment Note is called.
	//
	// WHY A HOOK AND NOT A PARAMETER. Note is called from fourteen places
	// across the interpreter, and threading a position through all of them
	// would have been fourteen chances to pass the wrong one — and a merge
	// conflict with every concurrent edit to the same switch statements. The
	// renderer knows where it is; it says so once, here.
	diags  []Diagnostic
	locate func() (file string, line int)
}

// Locator installs the position source. Called once by the renderer.
func (u *Unsupported) Locator(f func() (string, int)) { u.locate = f }

// Diagnostics returns one entry per place something unsupported was met, up to
// a cap: a pathological document must not turn a compile response into
// megabytes of identical complaints.
func (u *Unsupported) Diagnostics() []Diagnostic { return u.diags }

// Note records one unsupported construct.
func (u *Unsupported) Note(what string) {
	if u.counts == nil {
		u.counts = map[string]int{}
	}
	const maxDiags = 200
	if u.locate != nil && len(u.diags) < maxDiags {
		file, line := u.locate()
		u.diags = append(u.diags, Diagnostic{
			File: file, Line: line, Severity: SevWarning,
			Message: what, Engine: EngineBuiltin,
		})
	}
	u.counts[what]++
}

// Empty reports whether everything met was supported.
func (u *Unsupported) Empty() bool { return len(u.counts) == 0 }

// Lines returns one human-readable line per distinct construct, most frequent
// first, each naming the count.
func (u *Unsupported) Lines() []string {
	type kv struct {
		what string
		n    int
	}
	all := make([]kv, 0, len(u.counts))
	for w, n := range u.counts {
		all = append(all, kv{w, n})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n > all[j].n
		}
		return all[i].what < all[j].what
	})
	out := make([]string, 0, len(all))
	for _, e := range all {
		if e.n == 1 {
			out = append(out, e.what)
			continue
		}
		out = append(out, e.what+" ("+itoa(e.n)+"×)")
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// validUTF8 reports whether s is well-formed UTF-8; a project file arrives
// from a store column and could in principle be anything.
func validUTF8(s string) bool { return utf8.ValidString(s) }

// sanitizeUTF8 replaces invalid UTF-8 with U+FFFD so the renderer never indexes
// past a malformed sequence.
func sanitizeUTF8(s string) string {
	if validUTF8(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}
