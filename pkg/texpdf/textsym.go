package texpdf

import (
	"fmt"
	"sort"
	"strings"
)

// The mirror of reportdoc's escape table.
//
// WHY THIS FILE EXISTS. The template selects T1/EC fonts, and a raw non-ASCII
// byte reaches such a font as that byte — where the slot usually holds a
// DIFFERENT glyph. Measured against tectonic over U+00A0–U+00FF: 35 of 96
// characters came out as something else, every one of them silently (`·` as
// `ů`, `°` as `ř`, `ß` as `SS`, so "Weiß Straße" printed "WeiSS StraSSe").
// reportdoc.EscapeTeX therefore turns every such character into the TeX command
// for it, and this table turns the commands back into characters so that THIS
// renderer draws what the TeX engine would draw.
//
// Two tables in two packages are exactly the kind of pair that drifts, so the
// guard is not a comparison of the tables: a test compiles a document
// containing every character through EscapeTeX and this renderer and reads the
// result back out of the PDF.
//
// Characters this renderer cannot draw at all end up in EncodeWinAnsi's
// degradation table instead (an arrow becomes "->"), which is a visible
// compromise rather than a silent loss.
var textSymbol = map[string]string{
	// Punctuation.
	"textendash":         "\u2013",
	"textemdash":         "\u2014",
	"textquoteleft":      "\u2018",
	"textquoteright":     "\u2019",
	"textquotedblleft":   "\u201c",
	"textquotedblright":  "\u201d",
	"textellipsis":       "\u2026",
	"textbullet":         "\u2022",
	"textdagger":         "\u2020",
	"textdaggerdbl":      "\u2021",
	"textperthousand":    "\u2030",
	"guilsinglleft":      "\u2039",
	"guilsinglright":     "\u203a",
	"texteuro":           "\u20ac",
	"texttrademark":      "\u2122",
	"textleftarrow":      "\u2190",
	"textuparrow":        "\u2191",
	"textrightarrow":     "\u2192",
	"textdownarrow":      "\u2193",
	"textexclamdown":     "\u00a1",
	"textcent":           "\u00a2",
	"textsterling":       "\u00a3",
	"textcurrency":       "\u00a4",
	"textyen":            "\u00a5",
	"textbrokenbar":      "\u00a6",
	"textsection":        "\u00a7",
	"textasciidieresis":  "\u00a8",
	"textcopyright":      "\u00a9",
	"textordfeminine":    "\u00aa",
	"guillemotleft":      "\u00ab",
	"textlnot":           "\u00ac",
	"textregistered":     "\u00ae",
	"textasciimacron":    "\u00af",
	"textdegree":         "\u00b0",
	"textpm":             "\u00b1",
	"texttwosuperior":    "\u00b2",
	"textthreesuperior":  "\u00b3",
	"textasciiacute":     "\u00b4",
	"textmu":             "\u00b5",
	"textparagraph":      "\u00b6",
	"textperiodcentered": "\u00b7",
	"textonesuperior":    "\u00b9",
	"textordmasculine":   "\u00ba",
	"guillemotright":     "\u00bb",
	"textonequarter":     "\u00bc",
	"textonehalf":        "\u00bd",
	"textthreequarters":  "\u00be",
	"textquestiondown":   "\u00bf",
	"texttimes":          "\u00d7",
	"textdiv":            "\u00f7",
	"ss":                 "\u00df",

	// Standalone letter macros, for the Latin Extended-A letters that have no
	// decomposition: \l{} is ł, \dj{} is đ.
	"DJ": "Đ",
	"L":  "Ł",
	"NG": "Ŋ",
	"OE": "Œ",
	"dj": "đ",
	"i":  "ı",
	"l":  "ł",
	"ng": "ŋ",
	"oe": "œ",

	// Synonyms the shipped prose and an operator's own LaTeX also use. They are
	// not emitted by EscapeTeX but cost nothing to accept.
	"S":         "\u00a7",
	"P":         "\u00b6",
	"pounds":    "\u00a3",
	"copyright": "\u00a9",
	"dag":       "\u2020",
	"ddag":      "\u2021",
}

// accented maps a TeX accent control symbol plus its one-letter argument to the
// precomposed character: \"{y} is ÿ.
//
// EscapeTeX needs exactly one of these — ÿ is the second letter the fonts get
// wrong, after ß — but an operator writing their own chapters types \"o and \'e,
// and until now the scanner emitted the accent symbol as literal text, so
// `\"{y}` reached the page as `"y`.
// accented maps a TeX accent command plus its one-letter argument to the
// precomposed character.
//
// GENERATED from the Unicode decompositions of U+0100–U+017F, because
// reportdoc.EscapeTeX now emits those forms for every character in that block —
// the engine drops the raw letters, so a Latvian or Czech client name reaches
// the document as \c{g} and \v{e} and has to come back out of them here.
var accented = map[string]map[string]string{
	"\"": {"A": "Ä", "E": "Ë", "I": "Ï", "O": "Ö", "U": "Ü", "Y": "Ÿ", "a": "ä", "e": "ë", "i": "ï", "o": "ö", "u": "ü", "y": "ÿ"},
	"'":  {"A": "Á", "C": "Ć", "E": "É", "I": "Í", "L": "Ĺ", "N": "Ń", "O": "Ó", "R": "Ŕ", "S": "Ś", "U": "Ú", "Y": "Ý", "Z": "Ź", "a": "á", "c": "ć", "e": "é", "i": "í", "l": "ĺ", "n": "ń", "o": "ó", "r": "ŕ", "s": "ś", "u": "ú", "y": "ý", "z": "ź"},
	".":  {"C": "Ċ", "E": "Ė", "G": "Ġ", "I": "İ", "Z": "Ż", "c": "ċ", "e": "ė", "g": "ġ", "z": "ż"},
	"=":  {"A": "Ā", "E": "Ē", "I": "Ī", "O": "Ō", "U": "Ū", "a": "ā", "e": "ē", "i": "ī", "o": "ō", "u": "ū"},
	"H":  {"O": "Ő", "U": "Ű", "o": "ő", "u": "ű"},
	"^":  {"A": "Â", "C": "Ĉ", "E": "Ê", "G": "Ĝ", "H": "Ĥ", "I": "Î", "J": "Ĵ", "O": "Ô", "S": "Ŝ", "U": "Û", "W": "Ŵ", "Y": "Ŷ", "a": "â", "c": "ĉ", "e": "ê", "g": "ĝ", "h": "ĥ", "i": "î", "j": "ĵ", "o": "ô", "s": "ŝ", "u": "û", "w": "ŵ", "y": "ŷ"},
	"`":  {"A": "À", "E": "È", "I": "Ì", "O": "Ò", "U": "Ù", "a": "à", "e": "è", "i": "ì", "o": "ò", "u": "ù"},
	"c":  {"C": "Ç", "G": "Ģ", "K": "Ķ", "L": "Ļ", "N": "Ņ", "R": "Ŗ", "S": "Ş", "T": "Ţ", "c": "ç", "g": "ģ", "k": "ķ", "l": "ļ", "n": "ņ", "r": "ŗ", "s": "ş", "t": "ţ"},
	"k":  {"A": "Ą", "E": "Ę", "I": "Į", "U": "Ų", "a": "ą", "e": "ę", "i": "į", "u": "ų"},
	"r":  {"A": "Å", "U": "Ů", "a": "å", "u": "ů"},
	"u":  {"A": "Ă", "E": "Ĕ", "G": "Ğ", "I": "Ĭ", "O": "Ŏ", "U": "Ŭ", "a": "ă", "e": "ĕ", "g": "ğ", "i": "ĭ", "o": "ŏ", "u": "ŭ"},
	"v":  {"C": "Č", "D": "Ď", "E": "Ě", "L": "Ľ", "N": "Ň", "R": "Ř", "S": "Š", "T": "Ť", "Z": "Ž", "c": "č", "d": "ď", "e": "ě", "l": "ľ", "n": "ň", "r": "ř", "s": "š", "t": "ť", "z": "ž"},
	"~":  {"A": "Ã", "I": "Ĩ", "N": "Ñ", "O": "Õ", "U": "Ũ", "a": "ã", "i": "ĩ", "n": "ñ", "o": "õ", "u": "ũ"},
}

// accentedChar resolves one accent application, or reports that it is not one.
func accentedChar(symbol, arg string) (string, bool) {
	tbl, ok := accented[symbol]
	if !ok {
		return "", false
	}
	c, ok := tbl[arg]
	return c, ok
}

// ── pictographs, drawn rather than degraded ─────────────────────────────────
//
// These are the characters that have NO text-mode command in base LaTeX and no
// WinAnsi byte, so until now TeX dropped them (with a warning) while this
// renderer substituted ASCII — the two engines shipped different documents.
//
// Both sides now draw them from the SAME font. On the TeX side pifont's
// \ding{N} selects ZapfDingbats; here the same code is written directly. The
// codes were not guessed: a \ding{32..255} chart was compiled and read off the
// page, which is also how the near-misses were settled — 55 is ✗ and 56 the
// heavier ✘, 228 is the filled right triangle, and ZapfDingbats has no plain
// hollow square at all, so □ uses 111, the closest it carries (a hollow square
// with a drop shadow).
//
// ≥ ≤ ≈ come from Symbol instead, because they are relations rather than
// pictographs and TeX sets them in maths mode.
type symbolKey struct {
	font Font
	code byte
}

// pictograph maps a rune to the face and code that draw it.
var pictograph = map[rune]symbolKey{
	'\u2713': {FontDingbats, 51},  // ✓
	'\u2717': {FontDingbats, 55},  // ✗
	'\u25a0': {FontDingbats, 110}, // ■
	'\u25a1': {FontDingbats, 111}, // □ — hollow square with a shadow
	'\u25b2': {FontDingbats, 115}, // ▲
	'\u25bc': {FontDingbats, 116}, // ▼
	'\u25be': {FontDingbats, 116}, // ▾ — the same glyph; ZapfDingbats has one size
	'\u25b8': {FontDingbats, 228}, // ▸
	'\u2605': {FontDingbats, 72},  // ★
	'\u2606': {FontDingbats, 73},  // ☆
	'\u25c6': {FontDingbats, 117}, // ◆
	'\u25cf': {FontDingbats, 108}, // ●
	'\u25cb': {FontDingbats, 109}, // ○
	'\u2265': {FontSymbol, 0xB3},  // ≥
	'\u2264': {FontSymbol, 0xA3},  // ≤
	'\u2248': {FontSymbol, 0xBB},  // ≈
	'\u2260': {FontSymbol, 0xB9},  // ≠
}

// dingCode maps pifont's \ding{N} argument to the rune it draws, so the macro
// handler and this table cannot disagree about which glyph is which.
var dingCode = func() map[byte]rune {
	m := map[byte]rune{}
	for r, k := range pictograph {
		if k.font == FontDingbats {
			m[k.code] = r
		}
	}
	return m
}()

// symbolAdvance holds the advance of exactly the glyphs above, in 1/1000 em.
//
// NOT FROM MEMORY. The first version of this table was written from
// recollection of the Adobe metrics and was wrong for ten of its twelve
// entries — code 55 by 211 units, which put a visible gap after every ✗ on the
// page. A wrong advance is never an error and never a warning; it is only
// visible if you look. These values were read out of the hmtx table of the
// system ZapfDingbats and Symbol with a script, scaled from the fonts' own
// units-per-em.
//
// They are not a full table for two fonts nothing else uses: a glyph with no
// entry is measured at 750, which is why only the codes actually emitted are
// here.
var symbolAdvance = map[symbolKey]int{
	{FontDingbats, 51}:  755, // ✓
	{FontDingbats, 55}:  571, // ✗ — narrow, and the one the guess got worst
	{FontDingbats, 72}:  816, // ★
	{FontDingbats, 73}:  823, // ☆
	{FontDingbats, 108}: 791, // ●
	{FontDingbats, 109}: 873, // ○
	{FontDingbats, 110}: 761, // ■
	{FontDingbats, 111}: 762, // □
	{FontDingbats, 115}: 892, // ▲
	{FontDingbats, 116}: 892, // ▼
	{FontDingbats, 117}: 788, // ◆
	{FontDingbats, 228}: 917, // ➤
	{FontSymbol, 0xA3}:  549, // ≤
	{FontSymbol, 0xB3}:  549, // ≥
	{FontSymbol, 0xB9}:  549, // ≠
	{FontSymbol, 0xBB}:  549, // ≈
}

// PictographAdvance reports the measured advance of a pictograph, in 1/1000 em,
// and whether there is one.
//
// Exported for the test that pins it: a glyph with no measured advance falls
// back to a nominal value, and a wrong advance is never an error and never a
// warning — it shows only as a gap on the page, which is how the first version
// of symbolAdvance shipped ten wrong entries.
func PictographAdvance(r rune) (int, bool) {
	k, ok := pictograph[r]
	if !ok {
		return 0, false
	}
	w, ok := symbolAdvance[k]
	return w, ok
}

// PictographGlyph reports the font index and glyph code that draw r, for the
// test that checks the console actually switched face.
//
// WHY THE FONT AND NOT THE TEXT. The glyph code is a byte, and for a check mark
// it is 51 — which is also the ASCII digit "3". Reading the page back therefore
// cannot tell "drew ZapfDingbats 51" from "printed a 3", and the first version
// of that test would have passed on exactly the bug it was written for, where
// \ding{51} put the digits "51" into the prose. The face is the distinguishing
// fact.
func PictographGlyph(r rune) (font int, code byte, ok bool) {
	k, ok := pictograph[r]
	if !ok {
		return 0, 0, false
	}
	return int(k.font), k.code, true
}

// ── drawing a string that mixes faces ───────────────────────────────────────

type pictoRun struct {
	font Font
	text string
}

// splitPictographRuns cuts s into runs, giving every pictograph the face that
// can draw it.
//
// MONOSPACED TEXT IS SPLIT TOO, which the first version did not do. The reason
// for the exception was column alignment in pasted tool output — but TeX does
// not keep alignment either: \ding and maths mode change font inside
// \ttfamily just the same. Keeping the exception meant the cover's C2 line,
// which is monospaced, read ">=45s jitter x" in the console and "≥45s jitter ✓"
// in TeX. Agreeing with the other engine matters more than a column, and the
// box-drawing characters that actually appear in aligned output are mapped to
// ASCII by the escaper before they ever reach here.
func splitPictographRuns(f Font, s string) []pictoRun {
	if s == "" {
		return nil
	}
	if builtinEncoding(f) {
		return []pictoRun{{f, s}}
	}
	var out []pictoRun
	var plain strings.Builder
	flush := func() {
		if plain.Len() > 0 {
			out = append(out, pictoRun{f, plain.String()})
			plain.Reset()
		}
	}
	for _, c := range s {
		if k, ok := pictograph[c]; ok {
			flush()
			out = append(out, pictoRun{k.font, string(c)})
			continue
		}
		plain.WriteRune(c)
	}
	flush()
	return out
}

// RunsWidth is TextWidth for a string that may change face part-way, which is
// what centring and right-aligning such a string needs. Measuring it with
// TextWidth alone would use the body face's advance for a glyph drawn from
// ZapfDingbats and put the line off centre.
func RunsWidth(f Font, size float64, s string) float64 {
	total := 0.0
	for _, run := range splitPictographRuns(f, s) {
		total += TextWidth(run.font, size, run.text)
	}
	return total
}

// toUnicodeCMap builds the /ToUnicode stream for a symbol face, mapping each
// glyph code this renderer emits back to the character it stands for.
//
// WHY A PDF NEEDS TOLD TWICE. The page already draws the right glyph: code 51 in
// ZapfDingbats is a check mark and looks like one. But a code is not a
// character, and without this map every tool that reads TEXT out of the file —
// pdftotext, a search box, a screen reader, copy and paste — sees the byte 51
// and reports the ASCII digit "3". Measured: "jitter ✓ Weiß" extracted as
// "jitter 3 Weiß" before this existed.
//
// Only the codes in the shared table are listed, which is exactly the set that
// can appear.
func toUnicodeCMap(f Font) []byte {
	type pair struct {
		code byte
		ch   rune
	}
	var ps []pair
	for r, k := range pictograph {
		if k.font == f {
			ps = append(ps, pair{k.code, r})
		}
	}
	if len(ps) == 0 {
		return nil
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].code < ps[j].code })

	var b strings.Builder
	b.WriteString("/CIDInit /ProcSet findresource begin\n" +
		"12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<00> <FF>\nendcodespacerange\n")
	// bfchar sections take at most 100 entries each, which this never reaches,
	// but the loop is written so that it would not matter.
	for i := 0; i < len(ps); i += 100 {
		chunk := ps[i:min(i+100, len(ps))]
		fmt.Fprintf(&b, "%d beginbfchar\n", len(chunk))
		for _, p := range chunk {
			fmt.Fprintf(&b, "<%02X> <%04X>\n", p.code, p.ch)
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return []byte(b.String())
}

// foldFromAccented is the inverse of the accent table: ň → n, ā → a, ş → s.
//
// WHY IT IS DERIVED AND NOT WRITTEN. accentFold had a hand-written switch
// covering Latin-1, which was enough until EscapeTeX started emitting the
// Latin Extended-A letters — and then "Plzeň" encoded as "Plze?" on the cover,
// because ň was not in it. The accent table already knows which letter every
// accented character sits on; inverting it covers all of them and cannot drift.
var foldFromAccented = func() map[rune]rune {
	m := map[rune]rune{}
	for _, tbl := range accented {
		for base, ch := range tbl {
			b := []rune(base)
			c := []rune(ch)
			if len(b) == 1 && len(c) == 1 {
				m[c[0]] = b[0]
			}
		}
	}
	// The letters with no accent to strip, resolved to what they are made of.
	for ch, base := range map[rune]rune{'ł': 'l', 'Ł': 'L', 'đ': 'd', 'Đ': 'D',
		'ŋ': 'n', 'Ŋ': 'N', 'ħ': 'h', 'Ħ': 'H', 'ı': 'i', 'ſ': 's', 'ĸ': 'k'} {
		m[ch] = base
	}
	return m
}()

// FoldsToASCII reports whether this renderer can degrade r to a letter it can
// encode, and EncodableInWinAnsi whether it can encode r directly.
//
// Exported for the test that pins the pair: every character the escaper emits
// has to satisfy one of the two, or the console draws a question mark where the
// TeX engine draws the letter. That is how "Plzeň" became "Plze?" on a cover —
// accentFold's hand-written switch covered Latin-1 and not Latin Extended-A.
func FoldsToASCII(r rune) bool {
	f := accentFold(r)
	if f == r {
		return false
	}
	_, ok := winAnsi(f)
	return ok
}

func EncodableInWinAnsi(r rune) (byte, bool) { return winAnsi(r) }
