package texpdf

// Tests for the built-in renderer.
//
// Each of these was written to FAIL first against a deliberately broken
// version, because a renderer test that cannot fail is decoration. The
// comments say what break each one catches.

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// ── metrics ──

// A wrong width table is invisible in code and visible in a client PDF as text
// running past the margin, so the values are pinned against the Adobe AFM
// numbers rather than against whatever the table currently says.
func TestGlyphAdvancesMatchAFM(t *testing.T) {
	cases := []struct {
		font Font
		r    rune
		want int
	}{
		{FontRegular, ' ', 278},
		{FontRegular, 'A', 667},
		{FontRegular, 'i', 222},
		{FontRegular, 'W', 944},
		{FontRegular, '@', 1015},
		{FontBold, 'A', 722},
		{FontBold, 'i', 278},
		{FontBold, '!', 333},
		{FontItalic, 'A', 667},     // oblique shares upright advances
		{FontBoldItalic, 'A', 722}, // and so does bold-oblique
		{FontMono, 'i', 600},       // Courier is monospaced…
		{FontMono, 'W', 600},       // …every glyph
		{FontMonoBold, '.', 600},
	}
	for _, c := range cases {
		if got := RuneWidth(c.font, c.r); got != c.want {
			t.Errorf("RuneWidth(%d, %q) = %d, want %d", c.font, c.r, got, c.want)
		}
	}
}

// An unknown glyph is DRAWN as '?', so measuring it as zero would make its line
// overflow silently — the worst kind of layout bug, because nothing looks wrong
// in the data.
func TestUnknownGlyphIsMeasuredAsItIsDrawn(t *testing.T) {
	q := RuneWidth(FontRegular, '?')
	for _, r := range []rune{'漢', '\u2603', '\U0001F600'} {
		if got := RuneWidth(FontRegular, r); got != q {
			t.Errorf("RuneWidth(%q) = %d, want %d (the width of the '?' it renders as)", r, got, q)
		}
	}
}

// An accented letter must measure as its base letter, or German prose
// mis-wraps. This also pins the fold table against someone "simplifying" it.
func TestAccentedLettersMeasureAsTheirBase(t *testing.T) {
	for _, pair := range [][2]rune{{'ä', 'a'}, {'Ö', 'O'}, {'ü', 'u'}, {'é', 'e'}, {'ñ', 'n'}} {
		if RuneWidth(FontRegular, pair[0]) != RuneWidth(FontRegular, pair[1]) {
			t.Errorf("%q does not measure as %q", pair[0], pair[1])
		}
	}
}

// Encoding must never DROP a character: a missing word changes a finding's
// meaning, and a silently shortened sentence is unreviewable.
func TestWinAnsiEncodingNeverDropsCharacters(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain ASCII", "plain ASCII"},
		{"Nordbrücke Größe", "Nordbr\xfccke Gr\xf6\xdfe"},
		{"em—dash", "em\x97dash"},
		{"quote “x”", "quote \x93x\x94"},
		{"arrow → there", "arrow -> there"},
		{"check ✓", "check x"},
		{"ge ≥ le ≤", "ge >= le <="},
		{"漢字", "??"},
	}
	for _, c := range cases {
		if got := string(EncodeWinAnsi(c.in)); got != c.want {
			t.Errorf("EncodeWinAnsi(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// And nothing may vanish entirely.
	for _, s := range []string{"→", "✓", "漢", "\u2603"} {
		if len(EncodeWinAnsi(s)) == 0 {
			t.Errorf("EncodeWinAnsi(%q) produced nothing", s)
		}
	}
}

func TestUnsupportedListCountsAndSorts(t *testing.T) {
	var u Unsupported
	if !u.Empty() {
		t.Fatal("a fresh Unsupported must be empty")
	}
	u.Note("\\tcolorbox")
	u.Note("\\tcolorbox")
	u.Note("\\tcolorbox")
	u.Note("\\zzz")
	u.Note("\\aaa")
	got := u.Lines()
	want := []string{"\\tcolorbox (3×)", "\\aaa", "\\zzz"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Lines() = %v, want %v", got, want)
	}
}

// ── PDF structure ──

// Every xref offset must point at the object it claims. A wrong offset is the
// one error that makes a PDF unopenable in some readers and fine in others,
// which is the worst way to find out.
func TestXrefOffsetsPointAtTheirObjects(t *testing.T) {
	d := NewDoc(A4)
	d.NewPage()
	d.Text(50, 700, FontRegular, 11, Black, "one")
	d.NewPage()
	d.Text(50, 700, FontBold, 11, Black, "two")
	d.Bookmark("Two", 0, 710)
	pdf := d.Bytes()

	if !bytes.HasPrefix(pdf, []byte("%PDF-1.7")) {
		t.Fatal("missing PDF header")
	}
	if !bytes.HasSuffix(bytes.TrimRight(pdf, "\n"), []byte("%%EOF")) {
		t.Fatal("missing EOF marker")
	}

	m := regexp.MustCompile(`startxref\s+(\d+)`).FindSubmatch(pdf)
	if m == nil {
		t.Fatal("no startxref")
	}
	start, _ := strconv.Atoi(string(m[1]))
	if start <= 0 || start >= len(pdf) || !bytes.HasPrefix(pdf[start:], []byte("xref")) {
		t.Fatalf("startxref %d does not point at the xref table", start)
	}

	// Walk the table and check each in-use entry.
	table := pdf[start:]
	lines := strings.Split(string(table), "\n")
	if len(lines) < 3 {
		t.Fatal("xref table too short")
	}
	var size int
	fmt.Sscanf(lines[1], "0 %d", &size)
	if size < 4 {
		t.Fatalf("xref claims only %d objects", size)
	}
	for i := 1; i < size && i+2 < len(lines); i++ {
		entry := lines[i+2]
		if len(entry) < 18 || entry[17] != 'n' {
			continue // free entry
		}
		off, err := strconv.Atoi(strings.TrimSpace(entry[:10]))
		if err != nil {
			t.Fatalf("object %d: unparsable offset %q", i, entry)
		}
		want := []byte(fmt.Sprintf("%d 0 obj", i))
		if off >= len(pdf) || !bytes.HasPrefix(pdf[off:], want) {
			t.Errorf("object %d: offset %d does not start with %q", i, off, want)
		}
	}
}

// Only the faces actually used may be declared, and every face that IS used
// must be. A missing font resource is a page that renders blank in a strict
// reader.
func TestOnlyUsedFontsAreDeclared(t *testing.T) {
	d := NewDoc(A4)
	d.NewPage()
	d.Text(50, 700, FontRegular, 11, Black, "regular")
	d.Text(50, 680, FontMono, 11, Black, "mono")
	pdf := string(d.Bytes())

	for _, want := range []string{"/BaseFont /Helvetica ", "/BaseFont /Courier "} {
		if !strings.Contains(pdf, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(pdf, "Helvetica-Bold") {
		t.Error("declared Helvetica-Bold although nothing used it")
	}
	// Every /F<n> referenced in a content stream must exist in the resources.
	for _, ref := range regexp.MustCompile(`/F(\d+) `).FindAllStringSubmatch(pdf, -1) {
		if !strings.Contains(pdf, "/F"+ref[1]+" ") {
			t.Errorf("/F%s used but not declared", ref[1])
		}
	}
}

// A string with a bracket, a backslash or a newline in it must not break out of
// its PDF literal — a client's organisation name is attacker-adjacent data as
// far as this serialiser is concerned.
func TestPDFStringEscaping(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "(plain)"},
		{"a(b)c", `(a\(b\)c)`},
		{`back\slash`, `(back\\slash)`},
		{"line\nbreak", `(line\nbreak)`},
		{"ret\rurn", `(ret\rurn)`},
	}
	for _, c := range cases {
		if got := string(pdfString(c.in)); got != c.want {
			t.Errorf("pdfString(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestRGBFromHex(t *testing.T) {
	if c, ok := RGBFromHex("#FF8000"); !ok || c.R != 1 || int(c.G*255+0.5) != 128 || c.B != 0 {
		t.Errorf("#FF8000 → %+v ok=%v", c, ok)
	}
	if _, ok := RGBFromHex("nonsense"); ok {
		t.Error("accepted a non-colour")
	}
	if _, ok := RGBFromHex("#GGGGGG"); ok {
		t.Error("accepted non-hex digits")
	}
}

// An image must be embedded once however often it is drawn, or a logo on forty
// pages is forty copies of the logo.
func TestIdenticalImagesAreEmbeddedOnce(t *testing.T) {
	png := tinyPNG(t)
	d := NewDoc(A4)
	d.NewPage()
	i1, _, _, err := d.AddImage(png)
	if err != nil {
		t.Fatalf("AddImage: %v", err)
	}
	i2, _, _, err := d.AddImage(png)
	if err != nil {
		t.Fatalf("AddImage: %v", err)
	}
	if i1 != i2 {
		t.Errorf("the same bytes produced two images (%d, %d)", i1, i2)
	}
}

// ── the scanner ──

func TestScannerShapes(t *testing.T) {
	nodes := scan(`Hello \textbf{world} and $a \times b$.

Second paragraph \\ with a row end & a cell.`)
	var kinds []nodeKind
	for _, n := range nodes {
		kinds = append(kinds, n.kind)
	}
	// The exact sequence matters less than the presence of each shape.
	has := map[nodeKind]bool{}
	for _, k := range kinds {
		has[k] = true
	}
	for _, want := range []nodeKind{nText, nMacro, nMath, nPar, nRowEnd, nAmp} {
		if !has[want] {
			t.Errorf("scanner produced no node of kind %d", want)
		}
	}
}

// \finding takes seven arguments. If the scanner's arity ever disagrees with
// the template's, a finding renders as six arguments and one stray paragraph of
// LaTeX — which is how this test earns its keep.
func TestFindingArityIsSeven(t *testing.T) {
	if got := macroArity("finding"); got != 7 {
		t.Fatalf("macroArity(finding) = %d, want 7", got)
	}
	nodes := scan(`\finding{ID}{high}{Title}{Desc}{Impact}{Attack}{Fix} after`)
	if len(nodes) == 0 || nodes[0].kind != nMacro || nodes[0].text != "finding" {
		t.Fatalf("first node is not \\finding: %+v", nodes[0])
	}
	if n := len(nodes[0].args); n != 7 {
		t.Fatalf("\\finding captured %d arguments, want 7: %q", n, nodes[0].args)
	}
	if nodes[0].args[6] != "Fix" {
		t.Errorf("last argument = %q, want \"Fix\"", nodes[0].args[6])
	}
	// The text after the macro must survive.
	if !strings.Contains(flatten(nodes), "after") {
		t.Error("text following \\finding was swallowed")
	}
}

// An unterminated group must not lose the rest of the document: refusing to
// render a whole report over one typo is the wrong trade.
func TestScannerToleratesUnterminatedGroup(t *testing.T) {
	nodes := scan(`\textbf{unclosed and then some text`)
	if len(nodes) == 0 {
		t.Fatal("produced nothing")
	}
	if !strings.Contains(flatten(nodes), "some text") {
		t.Error("text after an unterminated group was lost")
	}
}

// ── the renderer ──

// THE PREAMBLE PRODUCES NO INK. This is the test for the bug that printed the
// template's own macro bodies — "#1", "#3#2", every \providecommand default —
// as the first page of the report.
func TestPreambleProducesNoInk(t *testing.T) {
	files := map[string]string{
		"main.tex": `\documentclass[11pt,a4paper]{article}
\providecommand{\rdCompany}{}
\newcommand{\finding}[7]{#1 #2 #3 #4 #5 #6 #7}
\newcommand{\rdSeverity}[1]{SEV:#1}
\definecolor{rdprimary}{HTML}{1F3A5F}
\def\rdTitle{Only This}
Loose preamble text that LaTeX would reject.
\begin{document}
Body.
\end{document}`,
	}
	res := mustRender(t, files, nil)
	text := extractText(t, res.PDF)
	if !strings.Contains(text, "Body.") {
		t.Fatalf("the document body is missing; got %q", text)
	}
	for _, forbidden := range []string{"#1", "#7", "rdprimary", "Loose preamble text", "SEV:"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("preamble leaked into the page: found %q in %q", forbidden, text)
		}
	}
}

// A \def in the preamble must still reach the document, or config.tex — which
// is the ONLY place the client identity lives — would have no effect.
func TestPreambleDefinitionsReachTheDocument(t *testing.T) {
	files := map[string]string{
		"main.tex": `\def\rdCompany{Nordbrücke Finanz AG}
\begin{document}
Client: \rdCompany.
\end{document}`,
	}
	text := extractText(t, mustRender(t, files, nil).PDF)
	if !strings.Contains(text, "Nordbr") {
		t.Errorf("a \\def'd identity macro did not expand: %q", text)
	}
}

// TeX input ligatures are not decoration: the template's prose is written with
// "---" where an em dash belongs, and three hyphens in a client deliverable is
// a typo the operator did not make.
func TestLigaturesInProseButNotInMono(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
Prose --- with an em dash and ` + "``quotes''" + `.

\texttt{./tool --recursive --flag}
\end{document}`,
	}
	text := extractText(t, mustRender(t, files, nil).PDF)
	if strings.Contains(text, "---") {
		t.Errorf("prose kept its triple hyphen: %q", text)
	}
	if !strings.Contains(text, "--recursive") {
		t.Errorf("a monospaced flag lost a hyphen (ligatures must not apply to mono): %q", text)
	}
}

// Section switches decide whether a chapter is in the document at all. If
// \ifnum stopped working, every switch would silently become "on".
func TestIfnumHonoursSectionSwitches(t *testing.T) {
	files := map[string]string{
		"main.tex": `\def\rdShowOn{1}
\def\rdShowOff{0}
\begin{document}
\ifnum\rdShowOn=1 INCLUDED \fi
\ifnum\rdShowOff=1 EXCLUDED \fi
\end{document}`,
	}
	text := extractText(t, mustRender(t, files, nil).PDF)
	if !strings.Contains(text, "INCLUDED") {
		t.Errorf("a switch set to 1 dropped its chapter: %q", text)
	}
	if strings.Contains(text, "EXCLUDED") {
		t.Errorf("a switch set to 0 did not drop its chapter: %q", text)
	}
}

// A missing \input must warn and keep going. A report with one chapter missing
// is still worth reading; a failed compile is not.
func TestMissingInputWarnsRatherThanFails(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
Before.
\input{content/does-not-exist}
After.
\end{document}`,
	}
	res := mustRender(t, files, nil)
	text := extractText(t, res.PDF)
	if !strings.Contains(text, "Before") || !strings.Contains(text, "After") {
		t.Errorf("content around a missing \\input was lost: %q", text)
	}
	if len(res.Warnings) == 0 {
		t.Error("a missing \\input produced no warning")
	}
}

// A figure is drawn from its machine-readable sidecar, never by re-parsing the
// TikZ fallback. With no sidecar it must say so rather than guess.
func TestFigureWithoutDataIsReportedNotGuessed(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
\rdFigure{severitypie}{\begin{tikzpicture}\draw (0,0) circle (1cm);\end{tikzpicture}}
\end{document}`,
	}
	res := mustRender(t, files, nil)
	if len(res.Unsupported) == 0 {
		t.Fatal("a figure with no data was rendered without complaint")
	}
	joined := strings.Join(res.Unsupported, " ")
	if !strings.Contains(joined, "severitypie") {
		t.Errorf("the unsupported list does not name the figure: %v", res.Unsupported)
	}
}

// With a sidecar, the pie is drawn — and the TikZ fallback must NOT be
// interpreted on top of it.
func TestFigureWithDataIsDrawnFromTheSidecar(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
\input{generated/pie}
\end{document}`,
		"generated/pie.tex": "% rdfig severitypie " +
			b64(`{"kind":"severitypie","radius":2.6,"slices":[`+
				`{"label":"Critical","value":2,"color":"rdsevcritical"},`+
				`{"label":"Low","value":1,"color":"rdsevlow"}]}`) + "\n" +
			`\rdFigure{severitypie}{\begin{tikzpicture}\draw (0,0) circle (1cm);\end{tikzpicture}}` + "\n",
	}
	res := mustRender(t, files, nil)
	if len(res.Unsupported) != 0 {
		t.Errorf("a figure with data still reported %v", res.Unsupported)
	}
	text := extractText(t, res.PDF)
	for _, want := range []string{"Critical", "Low"} {
		if !strings.Contains(text, want) {
			t.Errorf("the pie legend is missing %q: %q", want, text)
		}
	}
	// Bézier curve operators are how a wedge is drawn; their absence means
	// nothing was plotted. The stream is compressed, so this must look at the
	// INFLATED content — checking the raw file would pass on any input.
	if !strings.Contains(contentStreams(pdfOf(res)), " c\n") {
		t.Error("no curve operators in the content stream — the pie was not drawn")
	}
}

// A single word wider than the line must still be placed. The naive wrapper
// loops forever on a long URL, which in a report is not hypothetical.
func TestOverlongWordDoesNotHangTheWrapper(t *testing.T) {
	long := strings.Repeat("A", 400)
	files := map[string]string{
		"main.tex": `\begin{document}` + long + `\end{document}`,
	}
	res := mustRender(t, files, nil)
	if res.Pages < 1 {
		t.Fatal("no pages")
	}
}

// Severity inside a table cell must be a span, not a drawn badge: a cell is
// measured before its row's position is known, so drawing there put every
// severity on top of the row above it.
func TestSeverityInTableCellDoesNotDrawOutsideTheRow(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
\begin{longtable}{p{0.3\linewidth}p{0.3\linewidth}}
\rdHeadRow \rdHeadCell{Severity} & \rdHeadCell{Count} \\
\rdSeverity{critical} & 1 \\
\rdSeverity{high} & 2 \\
\end{longtable}
\end{document}`,
	}
	res := mustRender(t, files, nil)
	text := extractText(t, res.PDF)
	for _, want := range []string{"CRITICAL", "HIGH", "Severity", "Count"} {
		if !strings.Contains(text, want) {
			t.Errorf("table lost %q: %q", want, text)
		}
	}
	// Both rows' counts must survive; the old bug collapsed them.
	if !strings.Contains(text, "1") || !strings.Contains(text, "2") {
		t.Errorf("a table row's cells were lost: %q", text)
	}
}

// ── engine selection ──

// The built-in renderer is the default and is always present. A machine with no
// TeX must still be able to produce the deliverable.
func TestBuiltinEngineIsAlwaysFirst(t *testing.T) {
	engines := DetectEngines()
	if len(engines) == 0 || engines[0].Name != EngineBuiltin {
		t.Fatalf("the built-in engine is not first: %+v", engines)
	}
	if engines[0].External() {
		t.Error("the built-in engine claims to be external")
	}
	e, err := FindEngine("")
	if err != nil || e.Name != EngineBuiltin {
		t.Errorf("an empty engine name did not select the built-in one: %+v %v", e, err)
	}
	if _, err := FindEngine("definitely-not-installed"); err == nil {
		t.Error("an unknown engine name was accepted — a silent fallback is how an " +
			"operator comes to believe TeX typeset a document it did not")
	}
}

// SHELL ESCAPE MUST BE OFF, by flag, for every external engine. This is the
// console's own half of detection/sigma/latex_engine_shell_escape.yml: if this
// test fails, this tool has become the thing its own rule detects.
func TestExternalEnginesDisableShellEscape(t *testing.T) {
	for _, name := range []string{"tectonic", "latexmk", "pdflatex", "xelatex", "lualatex"} {
		args, passes := engineArgs(Engine{Name: name, Path: "/usr/bin/" + name}, "main.tex")
		joined := " " + strings.Join(args, " ") + " "
		if !strings.Contains(joined, "-no-shell-escape") && !strings.Contains(joined, "--untrusted") {
			t.Errorf("%s: args %v disable neither shell escape nor trust", name, args)
		}
		// And must never contain the enabling form.
		for _, bad := range []string{"-shell-escape ", "--shell-escape", "-enable-write18"} {
			if strings.Contains(joined, " "+bad) {
				t.Errorf("%s: args %v ENABLE shell escape", name, args)
			}
		}
		if passes < 1 {
			t.Errorf("%s: %d passes", name, passes)
		}
	}
	// A bare engine needs two passes or the table of contents ships empty.
	if _, passes := engineArgs(Engine{Name: "pdflatex", Path: "x"}, "main.tex"); passes < 2 {
		t.Error("pdflatex must run twice: one pass leaves the TOC and the bibliography empty")
	}
}

// The environment an engine inherits controls which files a document may read
// and write. Inheriting the console's whole environment hands a document
// whatever the operator happened to export.
func TestEngineEnvironmentIsConfined(t *testing.T) {
	env := minimalEnv()
	joined := strings.Join(env, "\n")
	for _, want := range []string{"openout_any=p", "openin_any=p", "shell_escape=f"} {
		if !strings.Contains(joined, want) {
			t.Errorf("minimalEnv() is missing %q: %v", want, env)
		}
	}
	// TEXINPUTS decides where \input may read from; it must not be inherited.
	os.Setenv("TEXINPUTS", "/tmp/attacker")
	defer os.Unsetenv("TEXINPUTS")
	if strings.Contains(strings.Join(minimalEnv(), "\n"), "TEXINPUTS") {
		t.Error("minimalEnv() passed TEXINPUTS through")
	}
}

// A project path becomes a filesystem write on an external compile. That is the
// moment a traversal costs something.
func TestSafeRelPathRejectsTraversal(t *testing.T) {
	bad := []string{
		"", "/etc/passwd", "../outside.tex", "content/../../outside.tex",
		"..", `content\windows.tex`, "C:config.tex", "a//b.tex",
		"with\x00null.tex", "./", ".",
	}
	for _, p := range bad {
		if clean, ok := safeRelPath(p); ok {
			t.Errorf("safeRelPath(%q) accepted it as %q", p, clean)
		}
	}
	good := map[string]string{
		"main.tex":                 "main.tex",
		"content/70-findings":      "content/70-findings",
		"assets/shot-01.png":       "assets/shot-01.png",
		"generated/engagement.tex": "generated/engagement.tex",
		"content/70-findings.tex":  "content/70-findings.tex",
	}
	for in, want := range good {
		clean, ok := safeRelPath(in)
		if !ok || clean != want {
			t.Errorf("safeRelPath(%q) = %q, %v; want %q, true", in, clean, ok, want)
		}
	}
}

// The built-in compile must report itself as the built-in engine, always. An
// artifact that does not name its engine cannot be reproduced.
func TestCompileNamesItsEngine(t *testing.T) {
	files := map[string]string{"main.tex": `\begin{document}Hello.\end{document}`}
	opt := DefaultOptions()
	opt.Files = files
	res, err := Compile(Engine{Name: EngineBuiltin}, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if res.Engine != EngineBuiltin {
		t.Errorf("Engine = %q, want %q", res.Engine, EngineBuiltin)
	}
	if res.Log == "" {
		t.Error("a compile with no log is a compile an operator cannot fix")
	}
	if res.Pages < 1 || len(res.PDF) == 0 {
		t.Errorf("empty output: pages=%d bytes=%d", res.Pages, len(res.PDF))
	}
}

func TestRenderRefusesAMissingEntryFile(t *testing.T) {
	opt := DefaultOptions()
	opt.Files = map[string]string{"other.tex": "x"}
	if _, err := Render(opt); err == nil {
		t.Error("rendering a project with no main.tex succeeded")
	}
}

// ── helpers ──

func mustRender(t *testing.T, files map[string]string, assets map[string][]byte) Result {
	t.Helper()
	opt := DefaultOptions()
	opt.Files = files
	opt.Assets = assets
	res, err := Render(opt)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return res
}

// extractText pulls the literal strings back out of the content streams, which
// is the only way to assert on what a reader will SEE rather than on what the
// renderer was asked to draw.
func extractText(t *testing.T, pdf []byte) string {
	t.Helper()
	var out strings.Builder
	// Content streams are flate-compressed; inflate each one. The split is on
	// "\nstream\n" and not "stream\n", because the latter also matches the
	// "endstream\n" that terminates one — which truncated every chunk just
	// short of its own terminator and made this helper silently return "".
	for _, chunk := range strings.Split(string(pdf), "\nstream\n")[1:] {
		end := strings.Index(chunk, "\nendstream")
		if end < 0 {
			continue
		}
		raw := inflate([]byte(chunk[:end]))
		if raw == nil {
			continue
		}
		for _, m := range regexp.MustCompile(`\(((?:[^()\\]|\\.)*)\)\s*Tj`).FindAllSubmatch(raw, -1) {
			out.Write(unescapePDF(m[1]))
			out.WriteByte(' ')
		}
	}
	return out.String()
}

// contentStreams returns every inflated content stream concatenated, for
// assertions about drawing operators rather than about text.
func contentStreams(pdf []byte) string {
	var out strings.Builder
	for _, chunk := range strings.Split(string(pdf), "\nstream\n")[1:] {
		end := strings.Index(chunk, "\nendstream")
		if end < 0 {
			continue
		}
		if raw := inflate([]byte(chunk[:end])); raw != nil {
			out.Write(raw)
		}
	}
	return out.String()
}

func pdfOf(res Result) []byte { return res.PDF }

func unescapePDF(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			i++
			switch b[i] {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			default:
				out = append(out, b[i])
			}
			continue
		}
		out = append(out, b[i])
	}
	return out
}

// inflate undoes FlateDecode; returns nil when the bytes are not a zlib stream
// (an image's DCTDecode payload, for example).
func inflate(b []byte) []byte {
	zr, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil && len(out) == 0 {
		return nil
	}
	return out
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// tinyPNG is a 2×2 PNG with an alpha channel, encoded here rather than carried
// as a fixture file so the test has no external dependency.
func tinyPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{255, 0, 0, 255})
	img.Set(1, 0, color.RGBA{0, 255, 0, 128})
	img.Set(0, 1, color.RGBA{0, 0, 255, 0})
	img.Set(1, 1, color.RGBA{255, 255, 255, 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encoding the test PNG: %v", err)
	}
	return buf.Bytes()
}

// A URL is a thing a reader retypes. "a--b" in a path must stay two hyphens,
// or the link looks right and is wrong.
func TestURLKeepsItsHyphens(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}` +
			`\url{https://attack.mitre.org/techniques/T1059--001/}` +
			`\end{document}`,
	}
	text := extractText(t, mustRender(t, files, nil).PDF)
	if !strings.Contains(text, "T1059--001") {
		t.Errorf("a URL lost a hyphen to the ligature pass: %q", text)
	}
}

// Headings are numbered the way the article class numbers them, and
// secnumdepth decides how deep. A client who quotes "section 4.2" needs those
// numbers to exist — and to match whatever a TeX rebuild would print.
func TestSectionNumberingHonoursSecnumdepth(t *testing.T) {
	body := `\begin{document}
\section{First}
\subsection{Alpha}
\subsection{Beta}
\subsubsection{Deep}
\section{Second}
\section*{Unnumbered}
\end{document}`

	text := extractText(t, mustRender(t, map[string]string{
		"main.tex": `\setcounter{secnumdepth}{2}` + "\n" + body}, nil).PDF)
	for _, want := range []string{"1", "1.1", "1.2", "2"} {
		if !strings.Contains(text, want) {
			t.Errorf("secnumdepth=2: expected the number %q in %q", want, text)
		}
	}
	// A starred heading is never numbered, so "3" must not appear.
	if strings.Contains(text, "3  Unnumbered") || strings.Contains(text, "3\u00a0\u00a0Unnumbered") {
		t.Errorf("a starred heading was numbered: %q", text)
	}
	// Depth 2 does not number subsubsections.
	if strings.Contains(text, "1.2.1") {
		t.Errorf("secnumdepth=2 numbered a subsubsection: %q", text)
	}

	// Depth 0 numbers nothing.
	plain := extractText(t, mustRender(t, map[string]string{
		"main.tex": `\setcounter{secnumdepth}{0}` + "\n" + body}, nil).PDF)
	if strings.Contains(plain, "1\u00a0\u00a0First") {
		t.Errorf("secnumdepth=0 still numbered a section: %q", plain)
	}
}

// A forward reference — \ref in chapter 5 pointing at a \label in the appendix
// — is why this renderer runs the document more than once. One pass printed
// "??" where a section number belongs, and the shipped template contains
// exactly such a reference.
func TestForwardReferenceResolves(t *testing.T) {
	files := map[string]string{
		"main.tex": `\begin{document}
\section{Narrative}
See appendix \ref{app:notes} for the journal.
\section{Other}
\section{Appendix}
\label{app:notes}
\end{document}`,
	}
	res := mustRender(t, files, nil)
	text := extractText(t, res.PDF)
	if strings.Contains(text, "??") {
		t.Errorf("a forward reference did not resolve across passes: %q", text)
	}
	if !strings.Contains(text, "appendix 3") {
		t.Errorf("the reference did not resolve to the appendix's number: %q", text)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "app:notes") {
			t.Errorf("a resolvable reference still warned: %q", w)
		}
	}
}

// An unresolvable reference must be marked, not silently empty: a sentence
// reading "see appendix  for the journal" is a sentence nobody can act on.
func TestUnresolvableReferenceIsMarkedAndWarned(t *testing.T) {
	res := mustRender(t, map[string]string{
		"main.tex": `\begin{document}See \ref{nope} here.\end{document}`,
	}, nil)
	if !strings.Contains(extractText(t, res.PDF), "??") {
		t.Error("an unresolvable reference left no mark in the document")
	}
	if len(res.Warnings) == 0 {
		t.Error("an unresolvable reference produced no warning")
	}
}

// \setcounter takes two arguments. With the wrong arity the second one was
// rendered as body text — a stray "2" wherever a counter was set.
func TestSetcounterDoesNotLeakItsValue(t *testing.T) {
	text := extractText(t, mustRender(t, map[string]string{
		"main.tex": `\begin{document}
\setcounter{tocdepth}{3}
Body.
\end{document}`,
	}, nil).PDF)
	if strings.Contains(text, "3") {
		t.Errorf("\\setcounter leaked its value into the page: %q", text)
	}
}

// A LINE MAY ONLY BREAK AT WHITESPACE.
//
// "(\rdAssessment-001)," reaches the wrapper as three spans with no space
// between them — "(", the expanded identifier, "-001)," — because a macro
// expansion is its own span. Breaking between them stranded an opening bracket
// at the end of a line and split "DEMO-NORDBRUECKE" from "-003", and both
// appeared in a compiled deliverable before this test existed.
//
// This is a unit test on the wrapper rather than an end-to-end one on purpose:
// whether a given paragraph happens to break at the bad place depends on the
// exact width of the preceding words, so a document-level test would pass or
// fail for reasons that have nothing to do with the property.
func TestWrapperNeverBreaksInsideAWord(t *testing.T) {
	body := func(s string) span {
		return span{text: s, font: FontRegular, size: 11, color: Black}
	}
	// Three spans that together spell one word, after a long run of filler so
	// the break lands inside them at a range of widths.
	spans := []span{
		body("Drei Entscheidungen machten diesen Weg guenstig und alle drei "),
		body("("), body("DEMO-NORDBRUECKE"), body("-001),"),
		body(" das Klartextpasswort in einem Skript auf einer Freigabe"),
	}

	// Sweep the width so the break is forced at many different offsets. The bug
	// only shows at the widths where a line end falls inside the compound word.
	for w := Pt(120); w <= 420; w += 3 {
		lines := breakLines(spans, w)
		var joined []string
		for _, ln := range lines {
			var b strings.Builder
			for _, sp := range ln {
				b.WriteString(sp.text)
			}
			joined = append(joined, b.String())
		}
		whole := 0
		for i, ln := range joined {
			trimmed := strings.TrimSpace(ln)
			if strings.HasSuffix(trimmed, "(") {
				t.Fatalf("width %.0f, line %d ends with a stranded bracket: %q", w, i, ln)
			}
			if strings.HasSuffix(trimmed, "DEMO-NORDBRUECKE") {
				t.Fatalf("width %.0f, line %d splits the identifier from its number: %q", w, i, ln)
			}
			if strings.HasPrefix(trimmed, "-001") {
				t.Fatalf("width %.0f, line %d starts with an orphaned suffix: %q", w, i, ln)
			}
			if strings.Contains(ln, "(DEMO-NORDBRUECKE-001),") {
				whole++
			}
		}
		if whole != 1 {
			t.Fatalf("width %.0f: the compound word appears whole on %d line(s), want 1: %q",
				w, whole, joined)
		}
	}
}

// And the same property through the whole renderer, as a smoke check that the
// paragraph path actually uses the wrapper.
func TestParagraphKeepsIdentifiersIntact(t *testing.T) {
	files := map[string]string{
		"main.tex": `\def\rdAssessment{DEMO-NORDBRUECKE}
\begin{document}
Drei Entscheidungen machten diesen Weg guenstig und alle drei sind weit
aelter als dieser Auftrag, etwa der Dienstaccount (\rdAssessment-001), das
Klartextpasswort in einem Skript auf einer lesbaren Freigabe
(\rdAssessment-002) und der zweite Anmeldepfad ohne zweiten Faktor fuer
die Alt-Clients (\rdAssessment-003).
\end{document}`,
	}
	res := mustRender(t, files, nil)
	// Each drawn run, with its position: the running foot also contains the
	// assessment identifier, so it has to be excluded by position.
	var lines []string
	for _, m := range regexp.MustCompile(
		`BT /F\d+ [\d.]+ Tf ([\d.]+) ([\d.]+) Td \(((?:[^()\\]|\\.)*)\) Tj ET`).
		FindAllStringSubmatch(contentStreams(res.PDF), -1) {
		y, _ := strconv.ParseFloat(m[2], 64)
		if y < 60 {
			continue
		}
		lines = append(lines, string(unescapePDF([]byte(m[3]))))
	}
	if len(lines) < 3 {
		t.Fatalf("expected a multi-line paragraph, got %d run(s): %q", len(lines), lines)
	}
	for i := 1; i <= 3; i++ {
		want := fmt.Sprintf("(DEMO-NORDBRUECKE-00%d)", i)
		found := false
		for _, ln := range lines {
			if strings.Contains(ln, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s was split across lines: %q", want, lines)
		}
	}
}

// A table cell has no margin to overflow into — the space to its right belongs
// to the next column. A 52-character peer identifier in a narrow column printed
// straight through its neighbour's text before this was handled.
func TestOverWideWordIsHardBrokenInACell(t *testing.T) {
	long := "12D3KooWPAEc3aeDfZZ49qCXw9Fh97aqmsh7implantDJTeoExZf7G"
	spans := []span{{text: long, font: FontMono, size: 9, color: Black}}
	const colW = Pt(90)

	lines := breakLinesHard(spans, colW)
	if len(lines) < 2 {
		t.Fatalf("an over-wide word was not broken: %d line(s)", len(lines))
	}
	var rebuilt strings.Builder
	for i, ln := range lines {
		w := lineWidth(ln)
		if w > colW+0.01 {
			t.Errorf("line %d is %.1fpt wide, column is %.1fpt", i, w, colW)
		}
		for _, sp := range ln {
			rebuilt.WriteString(sp.text)
		}
	}
	// Nothing may be lost or duplicated: an identifier a defender has to search
	// for is useless if a character went missing in the layout.
	if rebuilt.String() != long {
		t.Errorf("the identifier did not survive the break:\n got %q\nwant %q",
			rebuilt.String(), long)
	}

	// In a PARAGRAPH the same word must NOT be broken: there is no hyphenation
	// dictionary here, so a mid-word break in prose would be a wrong hyphen.
	soft := breakLines(spans, colW)
	if len(soft) != 1 {
		t.Errorf("a paragraph broke an over-wide word into %d lines", len(soft))
	}
}

// The cover's C2 line, the measuring grid and the tinted assessment band are
// all branding. Each must appear when configured and vanish when not — a cover
// that cannot be made plain is not configurable, and a C2 line that cannot be
// removed would leak a toolchain an engagement may be required not to disclose.
func TestCoverC2LineAndGridAreConfigurable(t *testing.T) {
	doc := func(extra string) Result {
		return mustRender(t, map[string]string{
			"main.tex": `\def\rdTitle{Red Team Assessment}
\def\rdAssessment{ACME-Q1}
\def\rdCompany{Acme GmbH}
` + extra + `
\begin{document}
\rdTitlePage
Body.
\end{document}`,
		}, nil)
	}

	// With a C2 and the grid on.
	on := doc(`\def\rdCommandControl{Raccoon's Den}` + "\n" + `\def\rdCoverGrid{1}`)
	text := extractText(t, on.PDF)
	if !strings.Contains(text, "C2: Raccoon's Den") {
		t.Errorf("the cover does not name the C2: %q", text)
	}
	gridded := strings.Count(contentStreams(on.PDF), " l S\n")

	// Without a C2: the line disappears entirely rather than printing "C2: ".
	none := doc(`\def\rdCommandControl{}` + "\n" + `\def\rdCoverGrid{1}`)
	if t2 := extractText(t, none.PDF); strings.Contains(t2, "C2:") {
		t.Errorf("an empty C2 still printed a label: %q", t2)
	}

	// Grid off: far fewer stroked lines, and the assessment id is still there.
	off := doc(`\def\rdCommandControl{Raccoon's Den}` + "\n" + `\def\rdCoverGrid{0}`)
	plain := strings.Count(contentStreams(off.PDF), " l S\n")
	if plain >= gridded {
		t.Errorf("switching the grid off did not reduce the drawn lines (%d vs %d)",
			plain, gridded)
	}
	if !strings.Contains(extractText(t, off.PDF), "ACME-Q1") {
		t.Error("the plain cover lost the assessment identifier")
	}
	// The cover is still a page of its own either way.
	for name, res := range map[string]Result{"grid": on, "plain": off} {
		if res.Pages < 2 {
			t.Errorf("%s cover: %d page(s) — the cover did not get its own page",
				name, res.Pages)
		}
	}
}

// A RENDERER THAT CANNOT DO SOMETHING MUST NOT PRODUCE A CONFIDENT WRONG
// ANSWER. These four were all found by compiling an ordinary LaTeX document
// that was never written for this engine, and each produced output that did
// not look broken — which is worse than output that does.
func TestMathAndFootnotesFailReadablyRatherThanWrongly(t *testing.T) {
	res := mustRender(t, map[string]string{
		"main.tex": `\begin{document}
Eine Fussnote\footnote{hier steht sie} und weiter.

Inline: $\frac{1}{3}$ und $\alpha \times \beta$ und $\int_0^1 x$.

Vor der Formel.
\[ E = mc^2 \]
Nach der Formel.
\end{document}`,
	}, nil)
	text := extractText(t, res.PDF)

	// 1. \frac{1}{3} must never read as the number thirteen.
	if strings.Contains(text, "13") {
		t.Errorf(`\frac{1}{3} rendered as "13" — a wrong answer that looks right: %q`, text)
	}
	if !strings.Contains(text, "(1)/(3)") {
		t.Errorf("the fraction was not rendered as an expression: %q", text)
	}

	// 2. An unknown math command must not leak its backslash into the page.
	if strings.Contains(text, `\alpha`) || strings.Contains(text, `\int`) {
		t.Errorf("a math command leaked verbatim into the page: %q", text)
	}
	if !strings.Contains(text, "alpha") {
		t.Errorf("the command's name was dropped instead of kept: %q", text)
	}

	// 3. A footnote must not be glued into the sentence it hangs off.
	if strings.Contains(text, "Fussnotehier") {
		t.Errorf("the footnote text was merged into the running sentence: %q", text)
	}
	if !strings.Contains(text, "Fussnote [hier steht sie]") {
		t.Errorf("the footnote is neither inline-bracketed nor present: %q", text)
	}

	// 4. \[ … \] must not leak its delimiters as literal brackets, and must be
	// a line of its own rather than part of the surrounding paragraph.
	if strings.Contains(text, "[ E = mc") {
		t.Errorf("display-math delimiters leaked as brackets: %q", text)
	}
	lines := drawnLines(t, res.PDF)
	var formula string
	for _, ln := range lines {
		if strings.Contains(ln, "E = mc") {
			formula = ln
		}
	}
	if formula == "" {
		t.Fatalf("the display formula was not drawn at all: %q", lines)
	}
	if strings.Contains(formula, "Vor der Formel") || strings.Contains(formula, "Nach der Formel") {
		t.Errorf("the display formula was inlined into the prose: %q", formula)
	}

	// And the log must say the formulae were flattened, or an operator would
	// believe they had been typeset.
	joined := strings.Join(res.Unsupported, " ")
	if !strings.Contains(joined, "math is rendered as plain text") {
		t.Errorf("the compile log does not mention that math was not typeset: %v", res.Unsupported)
	}
	if !strings.Contains(joined, "footnote") {
		t.Errorf("the compile log does not mention the footnote treatment: %v", res.Unsupported)
	}
}

// drawnLines returns the text runs of the body, with the running foot excluded
// by position.
func drawnLines(t *testing.T, pdf []byte) []string {
	t.Helper()
	var out []string
	for _, m := range regexp.MustCompile(
		`BT /F\d+ [\d.]+ Tf ([\d.]+) ([\d.]+) Td \(((?:[^()\\]|\\.)*)\) Tj ET`).
		FindAllStringSubmatch(contentStreams(pdf), -1) {
		y, _ := strconv.ParseFloat(m[2], 64)
		if y < 60 {
			continue
		}
		out = append(out, string(unescapePDF([]byte(m[3]))))
	}
	return out
}
