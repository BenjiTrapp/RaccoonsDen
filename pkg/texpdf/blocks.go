package texpdf

// Blocks: paragraphs, headings, lists, tables, callouts, figures and the
// template's own macros. This is where the LaTeX subset is actually
// interpreted.

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	alignLeft = iota
	alignCenter
	alignRight
)

// ── paragraphs ──

// flushPara line-breaks and draws whatever has accumulated, then resets.
func (r *renderer) flushPara() {
	spans := r.para.spans
	r.para.spans = nil
	bullet, hang := r.para.bullet, r.para.hanging
	r.para.bullet = ""
	if len(spans) == 0 {
		return
	}
	// Collapse runs of whitespace across span boundaries, and drop a paragraph
	// that is only whitespace — the template has many of those between macros.
	if allSpace(spans) {
		return
	}

	width := r.x1 - r.x0 - r.para.indent - hang
	lines := breakLines(spans, width)
	lead := r.leading()

	for li, ln := range lines {
		r.need(lead)
		baseline := r.y(r.cur + lead*0.78)
		x := r.x0 + r.para.indent + hang
		switch r.para.align {
		case alignCenter:
			x += (width - lineWidth(ln)) / 2
		case alignRight:
			x += width - lineWidth(ln)
		}
		if li == 0 && bullet != "" {
			// The marker sits in the hanging indent, so wrapped lines align
			// under the text rather than under the bullet.
			r.doc.Text(x-hang, baseline, r.st.font, r.st.size, r.st.color, bullet)
		}
		for _, sp := range ln {
			if strings.TrimSpace(sp.text) != "" || sp.link != "" {
				r.doc.Text(x, baseline, sp.font, sp.size, sp.color, sp.text)
				if sp.link != "" {
					w := TextWidth(sp.font, sp.size, sp.text)
					r.doc.Underline(x, baseline, w, sp.color)
					r.doc.LinkURI(x, baseline-2, w, sp.size*1.1, sp.link)
				}
			}
			x += TextWidth(sp.font, sp.size, sp.text)
		}
		r.advance(lead)
	}
	r.advance(r.st.size * 0.42) // \parskip
}

func (r *renderer) leading() Pt { return r.st.size * 1.38 }

func allSpace(spans []span) bool {
	for _, s := range spans {
		if strings.TrimSpace(s.text) != "" {
			return false
		}
	}
	return true
}

func lineWidth(ln []span) Pt {
	var w Pt
	for _, s := range ln {
		w += TextWidth(s.font, s.size, s.text)
	}
	return w
}

// breakLines is greedy word wrapping across styled spans.
//
// Greedy, not Knuth–Plass: the optimal-fit algorithm needs hyphenation to pay
// off, and there is no hyphenation dictionary here. Greedy with no hyphenation
// is what a reader sees as "slightly loose right margin", which is honest;
// optimal-fit without hyphenation mostly moves the looseness around.
func breakLines(spans []span, width Pt) [][]span {
	return wrapSpans(spans, width, false)
}

// breakLinesHard is breakLines for a context with no margin to overflow into —
// a TABLE CELL. In a paragraph an over-wide word may run past the right margin:
// it is ugly but it is readable, and there is no hyphenation dictionary here to
// split it honestly. In a cell the space to the right belongs to the NEXT
// COLUMN, so the same behaviour printed a 52-character peer identifier straight
// through the neighbouring cell's text. Breaking mid-word is wrong in prose and
// right here.
func breakLinesHard(spans []span, width Pt) [][]span {
	return wrapSpans(spans, width, true)
}

func wrapSpans(spans []span, width Pt, hard bool) [][]span {
	// A WORD IS A RUN OF NON-SPACE TEXT, EVEN ACROSS STYLE CHANGES. This is the
	// whole point of the type: "(\rdAssessment-001)," arrives as three spans —
	// "(", the expanded identifier, "-001)," — with no space between them, and
	// treating each as breakable produced exactly the two faults a reader
	// notices in a deliverable: an opening bracket stranded at the end of a
	// line, and "DEMO-NORDBRUECKE" split from "-003". A break may only happen
	// where there is whitespace, so that is what the wrapper measures.
	type word struct {
		pieces []span
		w      Pt
	}
	var words []word
	var seps [][]span // seps[i] is the whitespace BEFORE words[i]; nil for the first
	var cw word
	var pending []span

	flushWord := func() {
		if len(cw.pieces) == 0 {
			return
		}
		words = append(words, cw)
		seps = append(seps, pending)
		cw, pending = word{}, nil
	}

	for _, sp := range spans {
		for _, piece := range splitKeepSpaces(sp.text) {
			s := sp
			s.text = piece
			w := TextWidth(sp.font, sp.size, piece)
			if strings.TrimSpace(piece) == "" {
				flushWord()
				pending = append(pending, s)
				continue
			}
			cw.pieces = append(cw.pieces, s)
			cw.w += w
		}
	}
	flushWord()

	var lines [][]span
	var cur []span
	var curW Pt
	appendSpans := func(add []span) {
		for _, s := range add {
			// Merge into the previous span when the style matches, so a
			// sentence does not become one PDF text object per word.
			if n := len(cur); n > 0 && sameStyle(cur[n-1], s) {
				cur[n-1].text += s.text
				continue
			}
			cur = append(cur, s)
		}
	}

	for i, wd := range words {
		sepW := Pt(0)
		for _, s := range seps[i] {
			sepW += TextWidth(s.font, s.size, s.text)
		}
		if len(cur) > 0 && curW+sepW+wd.w > width {
			lines = append(lines, trimTrailingSpace(cur))
			cur, curW = nil, 0
			sepW = 0 // a line never starts with the space that was broken at
		} else if len(cur) > 0 {
			appendSpans(seps[i])
			curW += sepW
		}
		if hard && wd.w > width {
			// Chop it into column-wide chunks. Each chunk but the last ends a
			// line, so the cell grows downward instead of sideways.
			chunks := splitToFit(wd.pieces, width)
			for ci, chunk := range chunks {
				appendSpans(chunk)
				if ci < len(chunks)-1 {
					lines = append(lines, cur)
					cur, curW = nil, 0
				}
			}
			curW = spansWidth(cur)
			continue
		}
		// A single word wider than the line (a long URL, a path) is placed
		// anyway: overflowing one line is better than looping forever, and in
		// a paragraph the margin is the only thing it runs into.
		appendSpans(wd.pieces)
		curW += wd.w
	}
	if len(cur) > 0 {
		lines = append(lines, trimTrailingSpace(cur))
	}
	if len(lines) == 0 {
		lines = append(lines, nil)
	}
	return lines
}

// splitToFit breaks one over-wide word into runs that each fit in width,
// rune by rune so a multi-byte character is never cut in half.
func splitToFit(pieces []span, width Pt) [][]span {
	var out [][]span
	var cur []span
	curW := Pt(0)
	for _, sp := range pieces {
		run := sp
		run.text = ""
		runW := Pt(0)
		for _, r := range sp.text {
			rw := TextWidth(sp.font, sp.size, string(r))
			if curW+runW+rw > width && (len(cur) > 0 || run.text != "") {
				if run.text != "" {
					cur = append(cur, run)
				}
				out = append(out, cur)
				cur, curW = nil, 0
				run.text, runW = "", 0
			}
			run.text += string(r)
			runW += rw
		}
		if run.text != "" {
			cur = append(cur, run)
			curW += runW
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	if len(out) == 0 {
		out = append(out, pieces)
	}
	return out
}

func spansWidth(ln []span) Pt {
	var w Pt
	for _, s := range ln {
		w += TextWidth(s.font, s.size, s.text)
	}
	return w
}

func sameStyle(a span, b span) bool {
	return a.font == b.font && a.size == b.size && a.color == b.color && a.link == b.link
}

// splitKeepSpaces splits into words and the whitespace between them, so the
// wrapper can decide what to drop at a line end.
func splitKeepSpaces(s string) []string {
	var out []string
	start, inSpace := 0, false
	for i, c := range s {
		sp := c == ' ' || c == '\t' || c == '\n'
		if i == 0 {
			inSpace = sp
			continue
		}
		if sp != inSpace {
			out = append(out, s[start:i])
			start, inSpace = i, sp
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func trimTrailingSpace(ln []span) []span {
	for len(ln) > 0 {
		last := ln[len(ln)-1]
		if strings.TrimSpace(last.text) == "" {
			ln = ln[:len(ln)-1]
			continue
		}
		ln[len(ln)-1].text = strings.TrimRight(last.text, " \t\n")
		break
	}
	return ln
}

// ── headings ──

var headingScale = map[string]float64{
	"section": 1.55, "subsection": 1.25, "subsubsection": 1.05, "paragraph": 1.0,
}
var headingLevel = map[string]int{
	"section": 0, "subsection": 1, "subsubsection": 2, "paragraph": 3,
}

func (r *renderer) heading(kind, raw string) {
	r.flushPara()
	base := strings.TrimSuffix(kind, "*")
	scale := headingScale[base]
	level := headingLevel[base]
	size := r.opt.BaseSize * scale

	spaceBefore := size * 1.1
	if r.cur == 0 {
		spaceBefore = 0
	}
	// Keep a heading with at least two lines of what follows, or it strands at
	// the foot of a page.
	r.need(spaceBefore + size*1.4 + r.leading()*2)
	r.advance(spaceBefore)

	// Numbering, exactly as the article class does it: starred headings are
	// never numbered, and secnumdepth decides how deep numbering goes.
	num := ""
	if !strings.HasSuffix(kind, "*") && level < 3 && level < r.secNumDepth {
		r.secNum[level]++
		for i := level + 1; i < len(r.secNum); i++ {
			r.secNum[i] = 0
		}
		parts := make([]string, 0, level+1)
		for i := 0; i <= level; i++ {
			parts = append(parts, strconv.Itoa(r.secNum[i]))
		}
		num = strings.Join(parts, ".")
	}
	r.lastNum = num

	plain := unescapeTeX(stripMacros(r.expandDefs(raw)))
	if num != "" {
		plain = num + "  " + plain
	}
	// The accent mark before a top-level number, which is the cover's red at the
	// size of a word. Drawn rather than set as text: it has to align with the
	// heading's cap height, and the template does the same with a \rule in the
	// titleformat label.
	if level == 0 && num != "" {
		a := r.colors["rdcoveraccent"]
		if a == (RGB{}) {
			a = r.colors["rdaccent"]
		}
		r.doc.SetFill(a)
		// Hanging in the margin, 2.2mm clear of the text block — the same offset
		// the template's \makebox uses. Drawn inline it sat on top of the number.
		r.doc.Rect(r.x0-2.2*Mm-2.4, r.y(r.cur)-Pt(size)*0.86, 2.4, Pt(size)*0.84, true)
	}

	r.push()
	r.st.size = size
	if level <= 1 {
		r.st.color = r.colors["rdprimary"]
	}
	r.st.font = r.st.font.Bold()
	r.para.align = alignLeft
	if num != "" {
		r.addText(num + "\u00a0\u00a0")
	}
	r.walk(scanArg(raw))
	r.flushPara()
	r.pop()

	// OFF BY ONE UNTIL MEASURED: headingLevel is 0-based (section = 0) while
	// LaTeX's tocdepth is 1-based (section = 1), so "<=" listed a section at
	// tocdepth 0, where LaTeX lists nothing at all. The numbering test a few
	// lines up already used "<" against the same 0-based level, which is what
	// made the inconsistency findable.
	if !strings.HasSuffix(kind, "*") && level < r.tocDepth {
		r.toc = append(r.toc, tocEntry{title: plain, level: level,
			page: r.doc.PageCount(), y: r.y(r.cur)})
		r.doc.Bookmark(plain, level, r.y(r.cur))
	}
	r.advance(size * 0.25)
}

// stripMacros removes macro calls from a string, leaving their text arguments —
// for a TOC line or a bookmark, which cannot carry formatting.
func stripMacros(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
			i++
		}
		i-- // the loop's own i++ consumes the delimiter
	}
	out := strings.ReplaceAll(b.String(), "{", "")
	out = strings.ReplaceAll(out, "}", "")
	return strings.Join(strings.Fields(out), " ")
}

// ── macros ──

func (r *renderer) macro(n node, nodes []node, idx *int) {
	// A HANDLER THAT WALKS ITS OWN ARGUMENT MUST NOT LOSE ITS PLACE. Almost
	// every branch below renders a sub-source (\textbf's argument, a
	// \finding's seven parts, a footnote's text), and that inner walk sets the
	// position from the ARGUMENT's offsets — which belong to a string, not to
	// the file. Without this restore, \footnote on line 6 reported line 1,
	// because the diagnostic was recorded after its own argument had been
	// walked. One defer here fixes it for all fourteen Note sites and every
	// future one.
	at := r.curPos
	defer func() { r.curPos = at }()

	arg := func(i int) string {
		if i < len(n.args) {
			return n.args[i]
		}
		return ""
	}

	// In the preamble only declarations run. Anything else is silently
	// ignored rather than reported: a \vspace or a \centering ahead of
	// \begin{document} is legal TeX that simply has nothing to act on, and
	// listing it as "unsupported" would cry wolf.
	if !r.inDoc && !preambleOK(n.text) {
		return
	}

	switch n.text {
	// — no-ops: real declarations this renderer does not need to act on —
	case "setcounter":
		// Only two counters mean anything here. Everything else is TeX
		// bookkeeping this renderer does not keep.
		switch strings.TrimSpace(arg(0)) {
		case "secnumdepth":
			r.secNumDepth = atoiOr(arg(1), r.secNumDepth)
		case "tocdepth":
			r.tocDepth = atoiOr(arg(1), r.tocDepth)
		}

	case "documentclass", "usepackage", "geometry", "hypersetup", "pagestyle",
		"thispagestyle", "fancyhf", "fancyfoot", "fancyhead", "renewcommand",
		"renewcommand*", "titleformat", "titlespacing", "titlespacing*",
		"addbibresource", "setlength", "addtolength", "arrayrulecolor",
		"DeclareFieldFormat", "AddToShipoutPictureBG", "fancypagestyle",
		"addtocounter", "refstepcounter", "stepcounter", "endhead", "endfoot",
		"centering", "noindent", "par", "nopagebreak", "pagebreak", "raggedright",
		"ttfamily", "normalfont", "protect", "relax", "ignorespaces",
		"arraystretch", "fboxsep", "parindent", "parskip", "bfseries",
		"itshape", "scshape", "sffamily", "keepaspectratio", "shortstack",
		"definecolorset", "pie", "foreach", "draw", "fill", "filldraw", "node",
		"scope", "clip", "path", "rule":
		if n.text == "centering" {
			r.para.align = alignCenter
		}
		if n.text == "par" {
			r.flushPara()
		}
		if n.text == "bfseries" {
			r.st.font = r.st.font.Bold()
		}
		if n.text == "itshape" {
			r.st.font = r.st.font.Italic()
		}
		if n.text == "ttfamily" {
			r.st.font = r.st.font.Mono()
		}

	// — font size switches —
	case "Huge":
		r.st.size = r.opt.BaseSize * 2.2
	case "LARGE":
		r.st.size = r.opt.BaseSize * 1.9
	case "Large":
		r.st.size = r.opt.BaseSize * 1.5
	case "large":
		r.st.size = r.opt.BaseSize * 1.25
	case "normalsize":
		r.st.size = r.opt.BaseSize
	case "small":
		r.st.size = r.opt.BaseSize * 0.9
	case "footnotesize":
		r.st.size = r.opt.BaseSize * 0.82
	case "scriptsize":
		r.st.size = r.opt.BaseSize * 0.72
	case "tiny":
		r.st.size = r.opt.BaseSize * 0.6

	// — inline styling —
	case "textbf":
		r.addStyled(arg(0), func(s *styleState) { s.font = s.font.Bold() })
	case "textit", "emph":
		r.addStyled(arg(0), func(s *styleState) { s.font = s.font.Italic() })
	case "texttt":
		r.addStyled(arg(0), func(s *styleState) { s.font = s.font.Mono() })
	case "underline", "textsc", "textsf":
		r.addStyled(arg(0), func(s *styleState) {})
	case "textcolor":
		c := r.color(arg(0))
		r.addStyled(arg(1), func(s *styleState) { s.color = c })

	// — escapes the scanner passed through as macros —
	case "textbackslash":
		r.addText(`\`)
	case "textasciitilde":
		r.addText("~")
	case "textasciicircum":
		r.addText("^")
	case "footnote", "footnotemark", "footnotetext":
		// NOT a real footnote: there is no per-page collection pass here. But
		// the first version appended the note's text straight into the running
		// sentence — "Eine Fussnotehier steht sie" — which corrupts the prose
		// rather than merely losing the formatting. Bracketed inline keeps the
		// sentence readable and the content present, and the log says what
		// happened.
		if body := strings.TrimSpace(arg(0)); body != "" {
			r.addText(" [")
			r.walk(scanArg(body))
			r.addText("]")
		}
		r.unsup.Note("\\footnote — set inline in brackets, not at the foot of the page")
	case "ldots", "dots":
		r.addText("…")
	case "rdImage":
		// The template's \includegraphics wrapper. The renderer already draws a
		// labelled placeholder and warns for a missing asset, so it only has to
		// unwrap the macro — the point of \rdImage is the TeX side, where a
		// missing file is a hard error.
		r.image(arg(1), arg(0))
	case "IfFileExists":
		// Decided against the assets this project actually carries, which is the
		// same question the TeX engine asks the filesystem.
		if _, ok := r.opt.Assets[strings.TrimSpace(unescapeTeX(arg(0)))]; ok {
			r.walk(scanArg(arg(1)))
			return
		}
		r.walk(scanArg(arg(2)))
	case "rdMissingAsset":
		r.addText("[missing asset: " + strings.TrimSpace(arg(0)) + "]")
		r.warnAt("missing asset " + strings.TrimSpace(arg(0)) +
			": the document says so where the image belongs")
	case "ding":
		// pifont's \ding{N} selects ZapfDingbats code N. The table is shared
		// with the escaper so the two cannot disagree about which code is which
		// glyph; a code this renderer has no entry for is named in the log
		// rather than drawn as whatever happens to sit at that slot.
		n := atoiOr(strings.TrimSpace(arg(0)), -1)
		if c, ok := dingCode[byte(n)]; ok && n >= 0 && n < 256 {
			r.addText(string(c))
			return
		}
		r.unsup.Note(fmt.Sprintf("\\ding{%s} — not in the shared ZapfDingbats table", arg(0)))
	case "geq", "ge":
		r.addText("≥")
	case "leq", "le":
		r.addText("≤")
	case "approx":
		r.addText("≈")
	case "neq", "ne":
		r.addText("≠")
	case "c", "v", "u", "H", "k", "r", "d", "b", "t":
		// TeX accent commands. \c{} on its own is the spacing cedilla; with a
		// letter it is that letter accented, which the shared table resolves —
		// \v{e} is ě. A combination the table does not carry draws the LETTER
		// bare rather than dropping it: visible, and never silent.
		a := strings.TrimSpace(arg(0))
		if a == "" {
			if n.text == "c" {
				r.addText("¸")
			}
			return
		}
		if c, ok := accentedChar(n.text, a); ok {
			r.addText(c)
			return
		}
		r.addText(a)
		r.unsup.Note("\\" + n.text + "{…} — accent not composed, letter drawn bare")
	case "nbspace", "nobreakspace":
		r.addText("\u00a0")
	case "hfill", "quad", "qquad":
		r.addText("  ")
	case "space":
		r.addText(" ")

	// — spacing —
	case "vspace", "vspace*":
		r.flushPara()
		r.advance(r.lenToPt(arg(0)))
	case "smallskip":
		r.flushPara()
		r.advance(r.opt.BaseSize * 0.3)
	case "medskip":
		r.flushPara()
		r.advance(r.opt.BaseSize * 0.6)
	case "bigskip":
		r.flushPara()
		r.advance(r.opt.BaseSize * 1.1)
	case "hspace", "hspace*":
		w := r.lenToPt(arg(0))
		// Rendered as spaces, which is what it is used for here (the evidence
		// block's indentation).
		r.addText(strings.Repeat(" ", int(math.Max(1, w/TextWidth(r.st.font, r.st.size, " ")))))
	case "newpage", "clearpage":
		r.flushPara()
		if r.cur > 0 {
			r.newPage()
		}

	// — structure —
	case "section", "section*", "subsection", "subsection*",
		"subsubsection", "subsubsection*", "paragraph", "paragraph*":
		r.heading(n.text, arg(0))

	case "input", "include":
		r.include(arg(0))

	case "tableofcontents":
		r.flushPara()
		r.tocWanted = true
		r.tocPage = r.doc.PageCount() - 1
		r.newPage() // reserve this page; filled in at the end

	case "printbibliography":
		r.bibliography()

	// — definitions —
	case "def":
		// The scanner gave us the name as arg 0 only if it was braced; \def is
		// written \def\name{value}, so the name arrives as the next nodes.
		r.readDef(nodes, idx)
	case "newcommand", "providecommand":
		name := strings.TrimPrefix(strings.TrimSpace(arg(0)), "\\")
		if name == "" {
			break
		}
		// A macro WITH PARAMETERS (\newcommand{\finding}[7]{…}) is not stored.
		// There is no parameter substitution in this renderer, so storing the
		// body would mean printing "#1" where an argument belongs — which is
		// exactly what the template's own \finding, \rdSeverity and
		// \rdEvidence bodies would have produced. Those three are implemented
		// natively instead; any OTHER parameterised macro is reported, so an
		// operator who defines one learns why their text came out unstyled.
		// Either the parameter count says so, or the body contains a "#"
		// placeholder. The second test is belt and braces: a definition whose
		// body carries "#1" must never be stored, because storing it is how a
		// bare "#1" reaches the page — and the parameter count can be missing
		// for a \def written in TeX's own parameter-text form.
		if atoiOr(n.opt, 0) > 0 || strings.Contains(arg(1), "#") {
			if !r.nativeMacro(name) {
				r.unsup.Note("\\newcommand{\\" + name + "} with arguments — " +
					"its body is not expanded by the built-in renderer")
			}
			break
		}
		if _, exists := r.defs[name]; !exists || n.text == "newcommand" {
			r.defs[name] = arg(1)
		}
	case "definecolor":
		if c, ok := RGBFromHex(arg(2)); ok && strings.EqualFold(arg(1), "HTML") {
			r.colors[strings.TrimSpace(arg(0))] = c
		}

	// — conditionals —
	case "rdIfSet":
		if strings.TrimSpace(r.expandDefs(arg(0))) != "" {
			r.walk(scanArg(arg(1)))
		} else {
			r.walk(scanArg(arg(2)))
		}
	case "rdIfText":
		if strings.TrimSpace(stripMacros(arg(0))) != "" {
			r.walk(scanArg(arg(1)))
		} else {
			r.walk(scanArg(arg(2)))
		}
	case "ifnum":
		r.ifnum(nodes, idx)
	case "fi", "else":
		// Consumed by ifnum; a stray one is harmless.

	// — citations and links —
	case "cite", "parencite", "autocite", "textcite":
		r.cite(arg(0))
	case "url":
		u := strings.TrimSpace(unescapeTeX(arg(0)))
		r.push()
		r.st.font = r.st.font.Mono()
		r.st.color = r.colors["rdaccent"]
		r.st.link = u
		// addVerbatim, not addText: a URL path may legitimately contain "--",
		// and an en dash in a link a reader is meant to retype is a broken
		// link that LOOKS correct.
		r.addVerbatim(u)
		r.pop()
	case "href":
		u := strings.TrimSpace(unescapeTeX(arg(0)))
		r.addStyled(arg(1), func(s *styleState) {
			s.color = r.colors["rdaccent"]
			s.link = u
		})
	case "label":
		// A label takes the number of the heading it follows, which is how
		// \ref{sec:findings} becomes "4" rather than a bare section sign.
		if key := strings.TrimSpace(arg(0)); key != "" && r.lastNum != "" {
			r.found[key] = r.lastNum
		}
	case "ref":
		if n, ok := r.labels[strings.TrimSpace(arg(0))]; ok && n != "" {
			r.addText(n)
			break
		}
		// An unresolved reference is marked, not silently empty: real TeX
		// prints "??" for the same reason.
		r.addText("??")
		r.warnAt(fmt.Sprintf("\\ref{%s}: no such label in the project", strings.TrimSpace(arg(0))))
	case "pageref":
		r.addText("??")

	// — the template's own macros —
	case "rdTitlePage":
		// The template's cover is a tikzpicture wrapped in \rdFigure{cover};
		// drawing it here means \rdTitlePage works even if an operator
		// simplified the macro.
		r.drawCover()
	case "rdFigure":
		r.figure(arg(0), arg(1))
	case "rdSeverity":
		r.severityBadge(strings.TrimSpace(arg(0)))
	case "rdEvidence":
		r.evidence(arg(0), arg(1))
	case "finding":
		r.finding(n.args)
	case "rdHeadRow", "rdTintRow", "rowcolor":
		// Handled by the table reader; outside one they mean nothing.
	case "rdHeadCell":
		r.addStyled(arg(0), func(s *styleState) {
			s.font = s.font.Bold()
			s.color = White
		})
	case "rdPadThree", "arabic", "value", "thefinding", "thepage":
		r.addText("")
	case "colorbox", "fcolorbox":
		r.callout(r.color(arg(0)), arg(1))
	case "includegraphics":
		r.image(arg(0), n.opt)
	case "caption":
		r.caption(arg(0))

	default:
		// A \def'd macro from config.tex (every \rd… identity string).
		if v, ok := r.defs[n.text]; ok {
			r.walk(scanArg(v))
			return
		}
		// A text symbol: \textdegree, \textperiodcentered, \ss and the rest of
		// the table EscapeTeX emits. Consulted here rather than as fifty more
		// cases above, and BEFORE the unsupported path — until this existed the
		// renderer dropped every one of them, so a document escaped for a real
		// TeX engine lost its punctuation in the console.
		if c, ok := textSymbol[n.text]; ok {
			r.addText(c)
			return
		}
		// Unknown: render its arguments so no words are lost, and record the
		// macro by name so the compile log can say what was not honoured.
		if len(n.args) > 0 {
			for _, a := range n.args {
				r.walk(scanArg(a))
			}
		}
		if isReportable(n.text) {
			r.unsup.Note("\\" + n.text)
		}
	}
}

// isReportable filters the noise out of the unsupported list: a TikZ primitive
// inside a figure fallback is EXPECTED to be unhandled (the figure is drawn
// from its sidecar instead), so reporting it would bury the one line that
// matters under forty that do not.
func isReportable(name string) bool {
	switch name {
	case "begin", "end", "fill", "draw", "filldraw", "node", "foreach", "scope",
		"clip", "path", "shortstack", "pgf", "tikz", "definecolor", "coordinate",
		"pgfmathsetmacro", "useasboundingbox":
		return false
	}
	return true
}

// preambleOK lists the macros that may run before \begin{document}: the ones
// that declare something this renderer consults later. Everything else in the
// preamble is dropped.
func preambleOK(name string) bool {
	switch name {
	case "def", "newcommand", "renewcommand", "renewcommand*", "providecommand",
		"definecolor", "input", "include", "ifnum", "else", "fi",
		// setcounter belongs here: config.tex sets secnumdepth and tocdepth,
		// config.tex is \input from the PREAMBLE, and dropping it there meant
		// this renderer silently used its own article-class defaults while a
		// real TeX engine obeyed the file. The comment next to those defaults
		// claimed "config.tex overrides it" — it could not.
		"setcounter":
		return true
	}
	return false
}

// nativeMacro reports whether the renderer implements a parameterised template
// macro itself, so redefining it in the preamble is expected rather than a
// limitation worth logging.
func (r *renderer) nativeMacro(name string) bool {
	switch name {
	case "finding", "rdSeverity", "rdEvidence", "rdFigure", "rdTitlePage",
		"rdIfSet", "rdIfText", "rdHeadCell", "rdHeadRow", "rdTintRow", "rdPadThree",
		// All three are implemented natively, so a \providecommand for them is
		// expected — the preamble defines rdImage and rdMissingAsset, and
		// config.tex carries fallbacks for projects older than the macros.
		// Without this the compile log said their bodies were not expanded:
		// true, and misleading.
		"rdImage", "rdMissingAsset", "ding":
		return true
	}
	return false
}

// defStorable rejects a definition body that carries a parameter placeholder.
// See the \newcommand branch: an unexpanded "#1" on the page is worse than a
// macro that renders as its own argument.
func defStorable(body string) bool { return !strings.Contains(body, "#") }

// readDef handles \def\name{value}: the scanner emitted \def as a macro with no
// braced name, so the name is the following macro node and the value the group
// after it.
func (r *renderer) readDef(nodes []node, idx *int) {
	i := *idx
	if i+1 >= len(nodes) || nodes[i+1].kind != nMacro {
		return
	}
	name := nodes[i+1].text
	// \def\rdCompany{Acme}: the scanner may already have attached the group as
	// an argument of the NAME macro (arity 0 means it did not), so look at both.
	if len(nodes[i+1].args) > 0 {
		if defStorable(nodes[i+1].args[0]) {
			r.defs[name] = nodes[i+1].args[0]
		}
		*idx = i + 1
		return
	}
	if i+2 < len(nodes) && nodes[i+2].kind == nGroup {
		if body := flatten(nodes[i+2].kids); defStorable(body) {
			r.defs[name] = body
		}
		*idx = i + 2
		return
	}
	*idx = i + 1
}

// flatten renders a node list back to approximate source, for storing a \def.
func flatten(nodes []node) string {
	var b strings.Builder
	for _, n := range nodes {
		switch n.kind {
		case nText:
			b.WriteString(n.text)
		case nMacro:
			b.WriteString("\\" + n.text)
			for _, a := range n.args {
				b.WriteString("{" + a + "}")
			}
		case nGroup:
			b.WriteString("{" + flatten(n.kids) + "}")
		case nMath:
			b.WriteString("$" + n.text + "$")
		case nRowEnd:
			b.WriteString("\\\\")
		case nAmp:
			b.WriteString("&")
		case nPar:
			b.WriteString("\n\n")
		}
	}
	return b.String()
}

// ifnum evaluates the one comparison shape the template uses:
// \ifnum\rdShowX=1 … \fi. Anything else is treated as TRUE, because omitting
// content on a condition this renderer failed to parse is the worse error.
func (r *renderer) ifnum(nodes []node, idx *int) {
	i := *idx
	// Collect the condition until a '=' appears in a text node.
	cond := ""
	// tail is whatever followed the comparison inside that same text node. It
	// has to be put BACK into the taken arm: the scanner has no reason to
	// split "=1 INCLUDED" into two nodes, so consuming the whole node would
	// swallow the first words of the guarded chapter. In the shipped template
	// the tail happens to be only whitespace, which is exactly why this was
	// worth a test rather than an assumption.
	tail := ""
	j := i + 1
	for ; j < len(nodes); j++ {
		if nodes[j].kind == nMacro {
			cond += "\\" + nodes[j].text
			continue
		}
		if nodes[j].kind == nText {
			txt := nodes[j].text
			eq := strings.IndexByte(txt, '=')
			if eq < 0 {
				cond += txt
				continue
			}
			// Everything up to and including the comparison's digit belongs to
			// the condition; the rest is content.
			k := eq + 1
			for k < len(txt) && txt[k] >= '0' && txt[k] <= '9' {
				k++
			}
			cond += txt[:k]
			tail = txt[k:]
			j++
			break
		}
	}
	lhs, rhs, _ := strings.Cut(cond, "=")
	lhs = strings.TrimSpace(r.expandDefs(strings.TrimSpace(lhs)))
	rhs = strings.TrimSpace(rhs)
	truth := lhs == rhs || lhs == ""

	// Walk to the matching \fi, honouring \else, and render only the taken arm.
	depth := 0
	var taken, other []node
	if strings.TrimSpace(tail) != "" {
		taken = append(taken, node{kind: nText, text: tail})
	}
	target := &taken
	for ; j < len(nodes); j++ {
		n := nodes[j]
		if n.kind == nMacro {
			switch n.text {
			case "ifnum", "ifx", "if", "ifdim":
				depth++
			case "else":
				if depth == 0 {
					target = &other
					continue
				}
			case "fi":
				if depth == 0 {
					goto done
				}
				depth--
			}
		}
		*target = append(*target, n)
	}
done:
	*idx = j
	if truth {
		r.walk(taken)
	} else {
		r.walk(other)
	}
}

// include renders another project file. A missing file is a warning, not a
// failure: a report with one chapter missing is still worth reading, and the
// log names what was absent.
func (r *renderer) include(name string) {
	name = strings.TrimSpace(unescapeTeX(name))
	if name == "" {
		return
	}
	candidates := []string{name, name + ".tex"}
	for _, c := range candidates {
		if body, ok := r.opt.Files[c]; ok {
			r.flushPara()
			r.harvestFigureData(body)
			// Walk the chapter AS the chapter: without this the file and line
			// of every diagnostic inside it would be main.tex's \input line,
			// which is the one place an operator cannot fix anything.
			savedFile, savedSrc, savedPos := r.curFile, r.curSrc, r.curPos
			r.curFile, r.curSrc = c, body
			r.walk(scan(body))
			r.curFile, r.curSrc, r.curPos = savedFile, savedSrc, savedPos
			r.flushPara()
			return
		}
	}
	r.warnAt(fmt.Sprintf("\\input{%s}: no such file in the project", name))
}

func (r *renderer) color(name string) RGB {
	name = strings.TrimSpace(name)
	if c, ok := r.colors[name]; ok {
		return c
	}
	// xcolor's "name!NN" tint syntax, blended toward white.
	if base, pct, ok := strings.Cut(name, "!"); ok {
		if c, found := r.colors[strings.TrimSpace(base)]; found {
			f := float64(atoiOr(pct, 100)) / 100
			return RGB{
				R: c.R*f + (1 - f), G: c.G*f + (1 - f), B: c.B*f + (1 - f),
			}
		}
	}
	if c, ok := RGBFromHex(name); ok {
		return c
	}
	return Black
}

// ── citations ──

func (r *renderer) cite(keys string) {
	var labels []string
	for _, k := range strings.Split(keys, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		n, ok := r.bibIndex[k]
		if !ok {
			r.bibKeys = append(r.bibKeys, k)
			n = len(r.bibKeys)
			r.bibIndex[k] = n
			if _, known := r.bibData[k]; !known {
				r.warnAt(fmt.Sprintf("\\cite{%s}: no such entry in the bibliography", k))
			}
		}
		labels = append(labels, fmt.Sprintf("%d", n))
	}
	if len(labels) == 0 {
		return
	}
	r.push()
	r.st.color = r.colors["rdprimary"]
	r.addText("[" + strings.Join(labels, ", ") + "]")
	r.pop()
}

func (r *renderer) bibliography() {
	r.flushPara()
	if len(r.bibKeys) == 0 {
		r.push()
		r.st.font = r.st.font.Italic()
		r.addText("No techniques are cited in this report.")
		r.flushPara()
		r.pop()
		return
	}
	for i, key := range r.bibKeys {
		e := r.bibData[key]
		r.need(r.leading() * 2)
		r.push()
		r.st.size = r.opt.BaseSize * 0.9
		r.addText(fmt.Sprintf("[%d] ", i+1))
		r.push()
		r.st.font = r.st.font.Mono()
		r.addText(key)
		r.pop()
		if e.title != "" {
			r.addText(" — " + e.title)
		}
		if e.note != "" {
			r.addText(". ")
			r.push()
			r.st.font = r.st.font.Mono()
			r.st.size = r.opt.BaseSize * 0.78
			r.st.color = r.colors["rdaccent"]
			r.st.link = e.note
			r.addText(e.note)
			r.pop()
		}
		r.flushPara()
		r.pop()
	}
}

// ── table of contents ──

// fillTOC renders the collected entries onto the page reserved for them. It
// runs AFTER the body, because a TOC cannot know its page numbers before the
// body has been laid out — which is also why real TeX needs two passes and
// this renderer needs only one: it keeps the page object and writes into it.
func (r *renderer) fillTOC() {
	if r.tocPage < 0 || r.tocPage >= r.doc.PageCount() {
		return
	}
	saveCur, savePage := r.cur, r.doc.cur
	r.doc.cur = r.doc.pages[r.tocPage]
	r.cur = 0

	r.push()
	r.st.size = r.opt.BaseSize * 1.55
	r.st.font = FontBold
	r.st.color = r.colors["rdprimary"]
	r.addText("Contents")
	r.flushPara()
	r.pop()
	r.advance(r.opt.BaseSize * 0.6)

	for _, e := range r.toc {
		if e.level > 2 {
			continue
		}
		size := r.opt.BaseSize * []float64{1.0, 0.92, 0.85}[e.level]
		indent := Pt(e.level) * 14
		lead := size * 1.55
		if lead > r.room() {
			break // the TOC gets one page; a longer one would overwrite the body
		}
		baseline := r.y(r.cur + size)
		num := fmt.Sprintf("%d", e.page)
		f := FontRegular
		if e.level == 0 {
			f = FontBold
		}
		title := e.title
		// Trim a title that would collide with its page number.
		avail := (r.x1 - r.x0) - indent - 34
		for TextWidth(f, size, title) > avail && len(title) > 4 {
			title = title[:len(title)-2]
		}
		r.doc.Text(r.x0+indent, baseline, f, size, Black, title)
		// Dot leader, which is what makes a TOC readable at a glance.
		tw := TextWidth(f, size, title)
		dotFrom := r.x0 + indent + tw + 4
		dotTo := r.x1 - 20
		if dotTo > dotFrom {
			r.doc.SetFill(r.colors["rdrule"])
			for x := dotFrom; x < dotTo; x += 4 {
				r.doc.Circle(x, baseline+2, 0.4, true)
			}
		}
		r.doc.TextRight(r.x1, baseline, f, size, Black, num)
		r.doc.LinkInternal(r.x0+indent, baseline-2, r.x1-r.x0-indent, size*1.2,
			e.page-1, e.y)
		r.advance(lead)
	}

	r.doc.cur, r.cur = savePage, saveCur
}

// drawFooters stamps every page after the cover with the running foot the
// template declares — classification left, assessment centre, company + page
// number right — and with the two full-bleed edge bars that tie a chapter page
// to the cover.
//
// THE BARS MIRROR THE COVER AT INTERIOR SCALE. The cover is full-bleed navy with
// red rules at the head and a dark band at the foot; a page that has to be READ
// stays white, so the same motif appears as a 1.5mm red bar at the top edge and
// a navy one at the bottom. No tint behind the text and no grid: nothing that
// costs legibility. The template draws them with eso-pic under the same
// page-number condition, and a test pins that the cover is excluded from both.
func (r *renderer) drawFooters() {
	// LIGATURES HERE TOO, for the same reason the cover needs them: FooterLeft
	// defaults to the classification, so "TLP:RED -- VERTRAULICH" printed two
	// hyphens on EVERY page while the identical string in the prose became an en
	// dash. Found by a test that checked the whole document rather than only the
	// cover — the narrower assertion would have passed and shipped it.
	left := ligatures(unescapeTeX(r.def("rdFooterLeft")))
	mid := unescapeTeX(r.def("rdAssessment"))
	right := ligatures(unescapeTeX(r.def("rdFooterRight")))
	// Reversed out of the band, so the greys come from the cover's palette
	// rather than from the body text's.
	grey := r.colors["rdcovergray"]
	if grey == (RGB{}) {
		grey = r.colors["rdsevinfo"]
	}
	silver := r.colors["rdcoversilver"]
	if silver == (RGB{}) {
		silver = White
	}
	tlp := strings.TrimSpace(unescapeTeX(r.def("rdTLP")))
	tlpCol := r.colors["rdtlp"]
	if tlpCol == (RGB{}) {
		tlpCol = grey
	}
	accent := r.colors["rdcoveraccent"]
	if accent == (RGB{}) {
		accent = r.colors["rdaccent"]
	}
	// The foot sits INSIDE a navy band — the cover's 34mm footer at interior
	// scale. 8mm puts the baseline near the band's middle, which is the number
	// the template's \footskip is tuned to as well; the first version left the
	// text hard against the band's top edge in both renderers.
	const footBand = 15 * Mm
	y := 8 * Mm
	for i, p := range r.doc.pages {
		if i == 0 && r.hasCover {
			continue // the cover carries its own classification line
		}
		r.doc.cur = p
		// The accent bar at the top edge, and the navy foot BAND with the same
		// accent hairline on top that the cover's footer band carries.
		bar := 1.5 * Mm
		r.doc.SetFill(accent)
		r.doc.Rect(0, r.opt.Paper[1]-bar, r.opt.Paper[0], bar, true)
		r.doc.SetFill(r.colors["rdcover"])
		r.doc.Rect(0, 0, r.opt.Paper[0], footBand, true)
		r.doc.SetStroke(accent)
		r.doc.SetLineWidth(0.8)
		r.doc.Line(0, footBand, r.opt.Paper[0], footBand)
		size := r.opt.BaseSize * 0.72
		// The TLP label keeps its standard colour in the foot as well. A marking
		// is only a marking if it is on every page, and one rendered grey on
		// page 4 and red on page 1 is the sort of inconsistency a reader reads
		// as decoration.
		if tlp != "" {
			r.doc.Text(r.x0, y, FontBold, size, tlpCol, tlp)
			if left != "" {
				sep := "  |  "
				r.doc.Text(r.x0+Pt(TextWidth(FontBold, size, tlp)), y,
					FontRegular, size, silver, sep+left)
			}
		} else if left != "" {
			r.doc.Text(r.x0, y, FontRegular, size, silver, left)
		}
		if mid != "" {
			r.doc.TextCentered((r.x0+r.x1)/2, y, FontRegular, size, grey, mid)
		}
		tail := fmt.Sprintf("%d", i+1)
		if right != "" {
			tail = right + "  |  " + tail
		}
		r.doc.TextRight(r.x1, y, FontRegular, size, silver, tail)
	}
}
