package texpdf

// The renderer: nodes in, pages out.
//
// LAYOUT MODEL. One vertical cursor, top-down, in points from the top of the
// text area. Everything is a block: a paragraph, a heading, a list, a table, a
// figure, a callout. A block measures itself, asks for a page break if it does
// not fit, then draws. The conversion from this top-down model to PDF's
// bottom-up coordinates happens in exactly ONE function (y()), because doing it
// per-draw-call is how a renderer ends up with one figure mirrored.
//
// WHAT IT DOES NOT DO, and says so instead: float placement (a figure is set
// where it appears — [H] is the only honest interpretation of what this does),
// hyphenation, widow/orphan control beyond keeping a heading with its first
// line, and multi-column anything.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Options configure one render.
type Options struct {
	// Paper is A4 or Letter.
	Paper [2]Pt
	// Margins in points.
	Left, Right, Top, Bottom Pt
	// BaseSize is the body font size; headings scale from it.
	BaseSize float64
	// Files is the project: path → contents, as the store holds it.
	Files map[string]string
	// Assets is path → raw image bytes.
	Assets map[string][]byte
	// Entry is the file to start from.
	Entry string
}

// DefaultOptions mirrors the shipped template's geometry
// (margin=2.5cm, left=3cm, right=2cm, top/bottom=2.2cm).
func DefaultOptions() Options {
	return Options{
		Paper: A4, Left: 3 * Cm, Right: 2 * Cm, Top: 2.2 * Cm, Bottom: 2.2 * Cm,
		BaseSize: 11, Entry: "main.tex",
	}
}

// Result is what a render produced.
type Result struct {
	PDF         []byte
	Pages       int
	Unsupported []string
	// Warnings are problems that did not stop the render: a missing image, an
	// unresolvable citation, an \input that does not exist.
	Warnings []string
	// Diagnostics are the same messages with a file and a line, so an editor
	// can offer to jump there. This is the difference between a log and a
	// usable compile result.
	Diagnostics []Diagnostic
}

type styleState struct {
	font  Font
	size  float64
	color RGB
	link  string
}

type span struct {
	text  string
	font  Font
	size  float64
	color RGB
	link  string
}

type renderer struct {
	opt Options
	doc *Doc

	// geometry
	x0, x1 Pt // text area left/right in PDF points
	cur    Pt // vertical cursor, points FROM THE TOP of the text area
	height Pt // usable text height

	st    styleState
	stack []styleState
	para  paraState

	colors map[string]RGB
	defs   map[string]string // \def'd macros (config.tex's \rd… strings)
	counts map[string]int

	// secNumDepth mirrors LaTeX's counter: 1 numbers sections, 2 also
	// subsections, 3 also subsubsections, 0 numbers nothing. config.tex sets
	// it, and getting it wrong is visible — a client who quotes "section 4.2"
	// needs the numbers to exist and to match whatever a TeX rebuild produces.
	secNumDepth int
	// secNum holds the running section/subsection/subsubsection counters.
	secNum [3]int
	// tocDepth is how deep the table of contents goes.
	tocDepth int
	// labels maps a \label key to a heading number, as resolved by the
	// PREVIOUS pass; \ref reads it. found is what THIS pass resolved, and is
	// what the next pass is seeded with — kept apart so a label that has been
	// deleted from the document cannot survive in the map forever.
	labels  map[string]string
	found   map[string]string
	lastNum string

	// tocWanted is set by \tableofcontents; the entries are collected during
	// the single pass and the page is filled in at the end, which is why the
	// renderer reserves a page for it rather than rendering it in place.
	tocWanted bool
	tocPage   int
	toc       []tocEntry

	// bibliography
	bibKeys  []string       // in first-citation order
	bibIndex map[string]int // key → [n]
	bibData  map[string]bibEntry

	// figures carries the sidecar data keyed by figure kind, filled while
	// scanning a generated file and consumed by the \rdFigure that follows.
	figures map[string]*figureData

	unsup Unsupported
	warn  []string
	// diags are the warnings WITH a position, parallel to warn.
	diags []Diagnostic

	// curFile / curSrc / curPos are where the walk currently is. include()
	// saves and restores them, so a diagnostic from inside a chapter names the
	// chapter and not main.tex.
	curFile string
	curSrc  string
	curPos  int

	// drewFigure records that the \rdFigure immediately preceding a
	// tikzpicture drew it natively, so the fallback is skipped rather than
	// reported as unsupported.
	drewFigure bool
	// hasCover suppresses the running foot on the title page.
	hasCover bool
	// inDoc is false until \begin{document}; see walk().
	inDoc bool
	// inCell is true while a table cell is being measured, when nothing may
	// be drawn on the page because the row's position is not yet known.
	inCell bool
}

type tocEntry struct {
	title string
	level int
	page  int
	y     Pt
}

type bibEntry struct {
	title string
	note  string
}

// Render renders a project to PDF.
//
// IT RUNS THE DOCUMENT MORE THAN ONCE, for the same reason TeX does: a
// \ref{sec:journal} in chapter 5 can point at a \label in the appendix, and a
// single pass has not met the label yet. The template contains exactly such a
// forward reference, so one pass printed "??" where a section number belongs.
//
// Each pass is seeded with the labels the previous one resolved, and the loop
// stops as soon as they stop changing (at most maxPasses, like latexmk's rerun
// limit). Resolving a reference changes the width of a line, which can move a
// page break, which can move the very number being referenced — so convergence
// is checked rather than assumed. A render is ~15 ms, so the extra passes cost
// nothing worth optimising.
func Render(opt Options) (Result, error) {
	if opt.Paper[0] == 0 {
		opt.Paper = A4
	}
	if opt.BaseSize == 0 {
		opt.BaseSize = 11
	}
	if opt.Entry == "" {
		opt.Entry = "main.tex"
	}
	if _, ok := opt.Files[opt.Entry]; !ok {
		return Result{}, fmt.Errorf("entry file %q is not in the project", opt.Entry)
	}

	const maxPasses = 4
	labels := map[string]string{}
	var res Result
	for pass := 0; pass < maxPasses; pass++ {
		out, found, err := renderPass(opt, labels)
		if err != nil {
			return Result{}, err
		}
		res = out
		if sameLabels(labels, found) {
			break
		}
		labels = found
	}
	return res, nil
}

// sameLabels reports whether two label maps agree, which is this renderer's
// convergence test.
func sameLabels(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// renderPass renders the document once, with the labels a previous pass
// resolved, and returns the labels this pass resolved.
func renderPass(opt Options, known map[string]string) (Result, map[string]string, error) {
	src := opt.Files[opt.Entry]

	r := &renderer{
		opt:      opt,
		doc:      NewDoc(opt.Paper),
		colors:   defaultColors(),
		defs:     map[string]string{},
		counts:   map[string]int{},
		bibIndex: map[string]int{},
		bibData:  map[string]bibEntry{},
		labels:   map[string]string{},
		found:    map[string]string{},
		figures:  map[string]*figureData{},
	}
	for k, v := range known {
		r.labels[k] = v
	}
	r.curFile, r.curSrc = opt.Entry, src
	r.unsup.Locator(r.location)
	r.x0 = opt.Left
	r.x1 = opt.Paper[0] - opt.Right
	r.height = opt.Paper[1] - opt.Top - opt.Bottom
	r.st = styleState{font: FontRegular, size: opt.BaseSize, color: Black}
	// The article-class defaults, for a document that sets no counters. A
	// scaffolded report DOES set them, from config.tex — which this renderer
	// ignored until "setcounter" was added to preambleOK.
	r.secNumDepth = 2
	r.tocDepth = 3

	// Pre-read every .bib in the project so a \cite can resolve before the
	// bibliography is printed.
	for path, body := range opt.Files {
		if strings.HasSuffix(path, ".bib") {
			r.readBib(body)
		}
	}

	r.doc.NewPage()
	r.cur = 0
	// The ENTRY FILE, so its offsets are real: scan, not scanArg.
	r.walk(scan(src))
	r.flushPara()

	if r.tocWanted {
		r.fillTOC()
	}
	r.drawFooters()

	r.doc.Title = r.def("rdTitle")
	r.doc.Author = r.def("rdVendor")
	r.doc.Subject = r.def("rdAssessment")

	return Result{
		PDF:         r.doc.Bytes(),
		Pages:       r.doc.PageCount(),
		Unsupported: r.unsup.Lines(),
		Warnings:    r.warn,
		Diagnostics: append(r.unsup.Diagnostics(), r.diags...),
	}, r.found, nil
}

func defaultColors() map[string]RGB {
	m := map[string]RGB{
		"black": Black, "white": White,
		"red":   {0.8, 0.1, 0.1},
		"green": {0.1, 0.6, 0.3},
		"blue":  {0.1, 0.2, 0.6},
		"gray":  {0.5, 0.5, 0.5},
		"grey":  {0.5, 0.5, 0.5},
	}
	// The template's own palette, as preamble.tex declares it. config.tex
	// redefines these with \definecolor and the renderer picks that up.
	for name, hex := range map[string]string{
		"rdprimary": "#1F3A5F", "rdaccent": "#2E8B74", "rdalert": "#B3344A",
		"rdimpact": "#FFF8E6", "rdadvice": "#EEF4FB", "rdcover": "#22262B",
		"rdsevcritical": "#8E1B2E", "rdsevhigh": "#C2452D", "rdsevmedium": "#C8922A",
		"rdsevlow": "#3F7F6B", "rdsevinfo": "#5A6B7C", "rdrule": "#D4D9DE",
		"rdrowtint": "#F2F5F8", "rdchev": "#E4E8EC",
	} {
		if c, ok := RGBFromHex(hex); ok {
			m[name] = c
		}
	}
	return m
}

// ── vertical space / pages ──

// y converts the top-down cursor to a PDF baseline coordinate. THE ONLY PLACE
// the flip happens.
func (r *renderer) y(offsetFromTop Pt) Pt {
	return r.opt.Paper[1] - r.opt.Top - offsetFromTop
}

func (r *renderer) room() Pt { return r.height - r.cur }

// need asks for h points of vertical space, breaking the page if short.
func (r *renderer) need(h Pt) {
	if r.cur > 0 && h > r.room() {
		r.newPage()
	}
}

func (r *renderer) newPage() {
	r.doc.NewPage()
	r.cur = 0
}

func (r *renderer) advance(h Pt) { r.cur += h }

// ── style stack ──

func (r *renderer) push() { r.stack = append(r.stack, r.st) }
func (r *renderer) pop() {
	if n := len(r.stack); n > 0 {
		r.st = r.stack[n-1]
		r.stack = r.stack[:n-1]
	}
}

// ── the walk ──

// para accumulates spans until a paragraph break flushes it.
type paraState struct {
	spans   []span
	align   int // 0 left, 1 center, 2 right
	indent  Pt
	bullet  string
	hanging Pt
}

func (r *renderer) walk(nodes []node) {
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		// A negative offset means "this came from a macro argument, not from a
		// file" — keep the caller's position (see scanArg).
		if n.pos >= 0 {
			r.curPos = n.pos
		}
		// THE PREAMBLE PRODUCES NO INK. Everything before \begin{document} is
		// declarations: \documentclass, \usepackage, the \providecommand
		// defaults, the macro bodies with their #1 parameters. Walking it as
		// content is not a cosmetic error — it prints the template's own
		// source, parameter markers and all, ahead of the report. So the walk
		// drops content nodes until the document opens, and macro() lets only
		// declarations through (see preambleOK).
		if !r.inDoc {
			switch n.kind {
			case nEnvBegin:
				if n.text == "document" {
					i = r.environment(n, nodes, i)
					continue
				}
				// A preamble environment (fancypagestyle's body) declares; it
				// does not print.
				_, end := collectEnv(nodes, i, n.text)
				i = end
				continue
			case nMacro:
				r.macro(n, nodes, &i)
				continue
			default:
				continue
			}
		}
		switch n.kind {
		case nText:
			r.addText(n.text)
		case nPar:
			r.flushPara()
		case nRowEnd:
			// Outside a table a \\ is a line break; the simplest faithful
			// rendering is to end the paragraph.
			r.flushPara()
		case nAmp:
			r.addText(" ")
		case nMath:
			r.noteMath(n.text)
			if n.opt == mathDisplay {
				r.displayMath(mathToText(n.text))
				continue
			}
			r.addText(mathToText(n.text))
		case nGroup:
			r.push()
			r.walk(n.kids)
			r.pop()
		case nEnvBegin:
			i = r.environment(n, nodes, i)
		case nEnvEnd:
			// A stray \end: ignore.
		case nMacro:
			r.macro(n, nodes, &i)
		}
	}
}

// location answers "which file and line is the walk on", converting the
// scanner's byte offset exactly once. This is the only place offsets become
// line numbers.
func (r *renderer) location() (string, int) {
	if r.curSrc == "" {
		return r.curFile, 0
	}
	pos := r.curPos
	if pos < 0 {
		pos = 0
	}
	if pos > len(r.curSrc) {
		pos = len(r.curSrc)
	}
	return r.curFile, 1 + strings.Count(r.curSrc[:pos], "\n")
}

// warnAt records a warning with the place it happened. Warnings without a
// position still go through warn alone — a missing bibliography entry is about
// the document, not about a line.
func (r *renderer) warnAt(msg string) {
	r.warn = append(r.warn, msg)
	file, line := r.location()
	const maxDiags = 200
	if len(r.diags) < maxDiags {
		r.diags = append(r.diags, Diagnostic{
			File: file, Line: line, Severity: SevWarning,
			Message: msg, Engine: EngineBuiltin,
		})
	}
}

// addText appends text in the current style to the open paragraph.
func (r *renderer) addText(s string) {
	if s == "" {
		return
	}
	txt := s
	// A monospaced run is something the reader will retype — a command, a
	// path, a flag. "--recursive" must keep both hyphens, so ligatures are
	// applied to prose only.
	if r.st.font != FontMono && r.st.font != FontMonoBold {
		txt = ligatures(s)
	}
	r.addSpansSplittingPictographs(txt)
}

// addSpansSplittingPictographs appends the run, giving every pictograph its own
// span in the face that can draw it.
//
// IT IS SEPARATE FROM Doc.Text's SPLIT ON PURPOSE. Doc.Text splits again when it
// draws, which is what the cover and the figure labels need; this one exists so
// the PARAGRAPH LAYOUT measures each piece with the right face. Without it a
// line containing a tick is measured with the body font's advance for it and
// drawn with ZapfDingbats', and the line breaks in the wrong place. Both use the
// same splitter, so they cannot disagree about where the boundaries are.
func (r *renderer) addSpansSplittingPictographs(txt string) {
	r.noteFolded(txt)
	for _, run := range splitPictographRuns(r.st.font, txt) {
		r.para.spans = append(r.para.spans, span{
			text: run.text, font: run.font, size: r.st.size,
			color: r.st.color, link: r.st.link,
		})
	}
}

// noteFolded records once that the page carries characters WinAnsi cannot hold,
// which this renderer folds to their unaccented letter — ā as a, ş as s.
//
// It is not a loss and it is not wrong, but it IS a difference from what a real
// TeX engine draws, and until this existed it happened without a word. An
// operator comparing the preview with the compiled deliverable deserves to know
// which of the two is the approximation.
func (r *renderer) noteFolded(txt string) {
	for _, c := range txt {
		if c < 0x80 {
			continue
		}
		if _, ok := pictograph[c]; ok {
			continue
		}
		if _, ok := winAnsi(c); ok {
			continue
		}
		if accentFold(c) != c {
			r.unsup.Note("accented characters folded to ASCII — this renderer " +
				"encodes WinAnsi, a TeX engine draws them in full")
			return
		}
	}
}

// ligatures applies TeX's text-mode input ligatures, which are not decoration:
// the shipped template's prose is written with "---" where an em dash belongs
// and “ ” where typographic quotes belong, because that is how one writes
// LaTeX. Rendering them literally prints three hyphens in a client deliverable.
//
// Mono text is excluded by addText itself, because a path or a command line
// containing "--flag" must keep both hyphens. Body-face text that is still
// literal — a URL — goes through addVerbatim.
func ligatures(s string) string {
	if !strings.ContainsAny(s, "-`'~!?") {
		return s
	}
	rep := strings.NewReplacer(
		"---", "—", "--", "–", "``", "“", "''", "”", ",,", "„",
		"!`", "¡", "?`", "¿", "~", "\u00a0",
	)
	return rep.Replace(s)
}

// addVerbatim appends text with no ligature substitution, for anything the
// reader will retype even when it is set in the body face: a URL.
func (r *renderer) addVerbatim(s string) {
	if s == "" {
		return
	}
	r.para.spans = append(r.para.spans, span{
		text: s, font: r.st.font, size: r.st.size, color: r.st.color, link: r.st.link,
	})
}

// addStyled renders raw LaTeX in a temporarily modified style — the mechanism
// behind \textbf{...}, \textcolor{c}{...} and every other wrapping macro.
func (r *renderer) addStyled(raw string, mod func(*styleState)) {
	r.push()
	mod(&r.st)
	r.walk(scanArg(raw))
	r.pop()
}

// def returns a \def'd value with its own macros expanded one level, which is
// all config.tex needs (\def\rdFooterLeft{Confidential}).
func (r *renderer) def(name string) string {
	v := r.defs[name]
	if v == "" {
		return ""
	}
	return r.expandDefs(v)
}

// expandDefs substitutes \rdX macros inside a string, bounded so a macro that
// refers to itself cannot loop.
func (r *renderer) expandDefs(s string) string {
	for pass := 0; pass < 4 && strings.Contains(s, "\\"); pass++ {
		changed := false
		for name, val := range r.defs {
			for _, form := range []string{"\\" + name + "{}", "\\" + name + " ", "\\" + name} {
				if strings.Contains(s, form) {
					s = strings.ReplaceAll(s, form, val)
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	return s
}

// mathToText renders inline math as PLAIN TEXT. This is not a formula
// typesetter and does not pretend to be one: there is no box model for
// superscripts, no radical, no matrix, no operator spacing.
//
// What it must do is fail READABLY. The first version leaked whatever it did
// not know straight into the page, so "$\alpha \times \beta$" printed the
// backslash, and — worse — "\frac{1}{3}" printed as "13", which does not look
// broken at all: it looks like the number thirteen. A renderer that cannot do
// something must not produce a confident wrong answer, so a fraction becomes
// "1/3" and an unknown math command loses its backslash and keeps its name,
// where a reader can see it for what it is.
func mathToText(s string) string {
	s = mathFracs(s)
	rep := strings.NewReplacer(
		`\vert`, "|", `\rightarrow`, "→", `\leftarrow`, "←", `\to`, "→",
		`\times`, "×", `\cdot`, "·", `\pm`, "±", `\geq`, "≥", `\leq`, "≤",
		`\neq`, "≠", `\approx`, "≈", `\ll`, "<<", `\gg`, ">>",
		`\%`, "%", `\&`, "&", `\$`, "$", `\#`, "#",
		`\,`, " ", `\;`, " ", `\:`, " ", `\!`, "", `\ `, " ",
		`\left`, "", `\right`, "", `\quad`, "  ", `\qquad`, "   ",
		`\dots`, "…", `\ldots`, "…", `\cdots`, "…",
	)
	s = rep.Replace(s)
	// Whatever is left with a backslash is a command this renderer does not
	// know. Keep the NAME, drop the backslash: "alpha" is a word a reader
	// understands, "\alpha" is a leak that looks like a bug in the document.
	s = mathUnknownRe.ReplaceAllString(s, "$1")
	s = strings.ReplaceAll(s, "{", "")
	s = strings.ReplaceAll(s, "}", "")
	return strings.Join(strings.Fields(s), " ")
}

var (
	mathUnknownRe = regexp.MustCompile(`\\([A-Za-z]+)`)
	mathFracRe    = regexp.MustCompile(`\\(?:d|t)?frac\s*\{([^{}]*)\}\s*\{([^{}]*)\}`)
)

// mathFracs rewrites \frac{a}{b} as "a/b", innermost first so a nested
// fraction still comes out as an expression rather than as digits run together.
func mathFracs(s string) string {
	for i := 0; i < 4; i++ {
		out := mathFracRe.ReplaceAllString(s, "($1)/($2)")
		if out == s {
			break
		}
		s = out
	}
	return s
}

// noteMath records ONCE that the document contains formulae this renderer
// flattened instead of typesetting. The output is readable either way, but a
// compile log that does not mention it would let an operator believe the
// formula was set properly — and the two renderers differ here more than
// anywhere else in the subset.
func (r *renderer) noteMath(body string) {
	if strings.ContainsAny(body, `\^_`) {
		r.unsup.Note("math is rendered as plain text, not typeset " +
			"(no superscripts, fractions or symbols) — install a TeX engine for formulae")
	}
}

// displayMath sets a formula on its own centred line, which is the one thing
// about display math this renderer can honour.
func (r *renderer) displayMath(txt string) {
	if strings.TrimSpace(txt) == "" {
		return
	}
	r.flushPara()
	r.advance(r.opt.BaseSize * 0.3)
	r.push()
	r.para.align = alignCenter
	r.st.font = r.st.font.Italic()
	r.addText(txt)
	r.flushPara()
	r.pop()
	r.para.align = alignLeft
	r.advance(r.opt.BaseSize * 0.3)
}

// atoiOr parses an integer, returning def on failure.
func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

// lenToPt parses a LaTeX length ("0.6cm", "2em", "12pt", "0.85\linewidth").
func (r *renderer) lenToPt(s string) Pt {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	width := r.x1 - r.x0
	for _, rel := range []string{`\linewidth`, `\textwidth`, `\columnwidth`} {
		if strings.Contains(s, rel) {
			f := strings.TrimSpace(strings.Replace(s, rel, "", 1))
			if f == "" {
				return width
			}
			if v, err := strconv.ParseFloat(f, 64); err == nil {
				return v * width
			}
			return width
		}
	}
	num := strings.TrimRight(s, "abcdefghijklmnopqrstuvwxyz")
	unit := strings.TrimPrefix(s, num)
	v, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil {
		return 0
	}
	switch unit {
	case "cm":
		return v * Cm
	case "mm":
		return v * Mm
	case "in":
		return v * In
	case "pt", "bp":
		return v
	case "em":
		return v * r.st.size
	case "ex":
		return v * r.st.size * 0.52
	}
	return v
}

// readBib parses the generated bibliography well enough to render entry
// labels: @book{KEY, … title = {…}, note = {\url{…}} …}.
func (r *renderer) readBib(src string) {
	for _, chunk := range strings.Split(src, "@book{")[1:] {
		end := strings.Index(chunk, "\n}")
		if end < 0 {
			end = len(chunk)
		}
		body := chunk[:end]
		comma := strings.IndexByte(body, ',')
		if comma < 0 {
			continue
		}
		key := strings.TrimSpace(body[:comma])
		e := bibEntry{}
		for _, line := range strings.Split(body[comma:], "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(strings.TrimLeft(k, " ,"))
			v = strings.TrimSpace(v)
			v = strings.TrimSuffix(v, ",")
			v = strings.TrimPrefix(v, "{")
			v = strings.TrimSuffix(v, "}")
			switch k {
			case "title":
				e.title = unescapeTeX(v)
			case "note":
				e.note = unescapeTeX(strings.TrimSuffix(strings.TrimPrefix(v, `\url{`), `}`))
			}
		}
		r.bibData[key] = e
	}
}

// unescapeTeX turns the generator's escapes back into characters, for places
// that need the plain string (a bibliography title, a bookmark, a TOC line).
//
// The text-symbol table is included because EscapeTeX emits those commands for
// every non-ASCII character: without them a bookmark for a section called
// "Angriff über 45°" read "Angriff ber 45".
func unescapeTeX(s string) string {
	pairs := []string{
		`\textbackslash{}`, `\`, `\&`, "&", `\%`, "%", `\#`, "#",
		`\_`, "_", `\$`, "$", `\{`, "{", `\}`, "}",
		`\textasciitilde{}`, "~", `\textasciicircum{}`, "^",
	}
	for name, ch := range textSymbol {
		pairs = append(pairs, `\`+name+`{}`, ch)
	}
	// The pictograph commands too, so a cover line or a bookmark carries the
	// character rather than "\ding{51}". Only the codes this project emits are
	// listed, which is exactly the shared table.
	for code, r := range dingCode {
		pairs = append(pairs, fmt.Sprintf(`\ding{%d}`, code), string(r))
	}
	for _, m := range []struct{ cmd, ch string }{
		{`$\geq$`, "≥"}, {`$\leq$`, "≤"}, {`$\approx$`, "≈"}, {`$\neq$`, "≠"},
	} {
		pairs = append(pairs, m.cmd, m.ch)
	}
	// An empty group produces nothing in TeX, and it is how the escaper stops
	// "--" from ligating into an en dash: "foo -{}-recursive". LAST in the list
	// so every "\name{}" above has already matched — and safe because a literal
	// brace in operator text arrives escaped as "\{", never bare.
	//
	// Without it the cover read "mesh/HTTPS -{}-jitter": drawCover writes
	// positioned strings and has no walker to swallow the group.
	pairs = append(pairs, "{}", "")
	return accentRe.ReplaceAllStringFunc(
		strings.NewReplacer(pairs...).Replace(s),
		func(m string) string {
			sub := accentRe.FindStringSubmatch(m)
			if c, ok := accentedChar(sub[1], sub[2]); ok {
				return c
			}
			// An accent this renderer cannot compose: keep the LETTER rather
			// than the command, so a client name reads "Plzen" instead of
			// "Plze\v{n}".
			return sub[2]
		})
}

// accentRe matches a TeX accent command applied to one letter: \v{n}, \'{c},
// \c{s}. unescapeTeX needs it because the COVER draws plain strings — it has no
// macro walker — and without this the console's cover read "Plze\v{n}" where
// the TeX engine drew "Plzeň". Two places on one page, found by looking at it.
var accentRe = regexp.MustCompile(`\\([a-zA-Z]|["'` + "`" + `^~=.])\{([A-Za-z])\}`)

// figureData is the decoded sidecar a generated figure carries.
type figureData struct {
	Kind   string `json:"kind"`
	Radius float64
	Slices []struct {
		Label string  `json:"label"`
		Value float64 `json:"value"`
		Color string  `json:"color"`
	} `json:"slices"`
	Actors []struct {
		Name       string `json:"name"`
		Capability int    `json:"cap"`
		Intent     int    `json:"intent"`
		Color      string `json:"color"`
	} `json:"actors"`
	Width  float64 `json:"w"`
	Height float64 `json:"h"`
	Nodes  []struct {
		Label     string  `json:"label"`
		Technique string  `json:"ttp"`
		Color     string  `json:"color"`
		X         float64 `json:"x"`
		Y         float64 `json:"y"`
	} `json:"nodes"`
	Edges []struct {
		X1 float64 `json:"x1"`
		Y1 float64 `json:"y1"`
		X2 float64 `json:"x2"`
		Y2 float64 `json:"y2"`
	} `json:"edges"`
	RadiusRaw float64 `json:"radius"`
}

// harvestFigureData reads the "% rdfig <kind> <base64>" sidecars out of a file
// before it is scanned, because the scanner drops comments.
func (r *renderer) harvestFigureData(src string) {
	const prefix = "% rdfig "
	for _, line := range strings.Split(src, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		kind, b64, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			continue
		}
		var fd figureData
		if json.Unmarshal(raw, &fd) != nil {
			continue
		}
		if fd.RadiusRaw > 0 {
			fd.Radius = fd.RadiusRaw
		}
		fd.Kind = kind
		r.figures[kind] = &fd
	}
}
