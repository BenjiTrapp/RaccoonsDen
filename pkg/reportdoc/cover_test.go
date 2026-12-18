package reportdoc_test

// The cover, end to end: scaffold a project, compile it with the built-in
// renderer, and check that the title page carries what it is supposed to.
//
// WHY THIS LIVES HERE AND NOT IN pkg/texpdf. The cover is drawn from the
// identity in config.tex, which only reportdoc knows how to write. A test in
// texpdf would have to hand-roll a config and would then pin the test's idea of
// the identity rather than the one a real project gets.

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/texpdf"
)

func coverBranding() reportdoc.Branding {
	b := reportdoc.Branding{
		Company:        "ACME CORP",
		Title:          "RED TEAM ASSESSMENT REPORT",
		Subtitle:       "Offensive Roots. Defensive Mission.",
		Assessment:     "RT-2026-0042",
		ReportDate:     "Oktober 2026",
		Classification: "TLP:RED -- VERTRAULICH",
		Author:         "Benji Trapp",
		Team:           "Raccoon Gang -- Purple Team",
		Website:        "benjitrapp.github.io",
		C2:             "Raccoon's Den",
		Engagement:     "cover-test",
	}
	b.Normalize("cover-test")
	return b
}

// pdfText pulls the visible text out of a PDF by inflating its content streams.
//
// TWO VERSIONS OF THIS WERE WRONG BEFORE THIS ONE, and both failed the same way
// — reporting that the cover had "dropped" fields that were plainly on the
// rendered page:
//
//   - a substring search on the RAW bytes matched only the strings that live
//     outside a compressed stream, i.e. the outline titles;
//   - a stream scanner that searched for "stream" matched the one inside
//     "endstream", so after the first object it inflated garbage.
//
// A test that passes for the wrong reason on half its inputs is worse than no
// test, which is why the scanner below is explicit about both.
func pdfText(t *testing.T, pdf []byte) string {
	t.Helper()
	var out bytes.Buffer
	streams := 0
	for off := 0; ; {
		i := bytes.Index(pdf[off:], []byte("stream"))
		if i < 0 {
			break
		}
		abs := off + i
		if abs >= 3 && bytes.Equal(pdf[abs-3:abs], []byte("end")) {
			off = abs + len("stream")
			continue
		}
		body := bytes.TrimLeft(pdf[abs+len("stream"):], "\r\n")
		j := bytes.Index(body, []byte("endstream"))
		if j < 0 {
			break
		}
		streams++
		if raw, err := inflate(body[:j]); err == nil {
			out.Write(raw)
		}
		off = (len(pdf) - len(body)) + j + len("endstream")
	}
	if streams == 0 || out.Len() == 0 {
		t.Fatalf("inflated nothing from %d stream(s); pdfText cannot see the page", streams)
	}
	return out.String()
}

// inflate accepts both framings: texpdf writes zlib-wrapped streams for images
// and raw deflate for page content.
func inflate(b []byte) ([]byte, error) {
	if zr, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
		defer zr.Close()
		return io.ReadAll(zr)
	}
	fr := flate.NewReader(bytes.NewReader(b))
	defer fr.Close()
	return io.ReadAll(fr)
}

func compileCover(t *testing.T, b reportdoc.Branding, assets map[string][]byte) texpdf.CompileResult {
	t.Helper()
	files, err := reportdoc.Scaffold(b)
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	fm := make(map[string]string, len(files))
	for _, f := range files {
		fm[f.Path] = f.Body
	}
	opt := texpdf.DefaultOptions()
	opt.Files = fm
	opt.Assets = assets

	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatalf("FindEngine: %v", err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return res
}

// The bundled logo must be a real PNG and must be what LogoPath points at by
// default. A cover whose badge is empty reads as an unfinished document, and the
// asset travels with the package so there is nothing for an operator to install.
func TestBundledCoverLogoIsAUsablePNG(t *testing.T) {
	data := reportdoc.DefaultLogo()
	if len(data) == 0 {
		t.Fatal("DefaultLogo returned nothing")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("the bundled logo does not decode as PNG: %v", err)
	}
	if b := img.Bounds(); b.Dx() < 400 || b.Dy() < 300 {
		t.Errorf("logo is %dx%d; the cover draws it at 34mm, which needs more pixels "+
			"than that to survive print", b.Dx(), b.Dy())
	}

	var b reportdoc.Branding
	b.Normalize("cover-test")
	if b.LogoPath != reportdoc.DefaultLogoPath {
		t.Errorf("LogoPath defaults to %q, want the bundled %q", b.LogoPath, reportdoc.DefaultLogoPath)
	}

	// Mutating the returned slice must not affect the next caller.
	data[0] = 0
	if reportdoc.DefaultLogo()[0] == 0 {
		t.Error("DefaultLogo hands out the embedded bytes themselves, so one caller can " +
			"corrupt the logo for every later one")
	}
}

// The cover's accent is its OWN colour. Sharing the document accent would either
// tint every heading red or leave the cover without the breach wedge that is its
// signature.
func TestCoverAccentIsSeparateFromTheDocumentAccent(t *testing.T) {
	var b reportdoc.Branding
	b.Normalize("cover-test")
	if b.CoverAccent == "" {
		t.Fatal("CoverAccent has no default")
	}
	if b.CoverAccent == b.ColorAccent {
		t.Errorf("CoverAccent and ColorAccent are both %q; the cover's red would follow "+
			"every re-brand of the document accent", b.CoverAccent)
	}
	cfg := b.TexConfig()
	for _, want := range []string{"rdcoveraccent", "rdcover"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.tex does not define %s, so the cover cannot draw it", want)
		}
	}
}

// The compiled cover has to carry the identity. This is the test that would have
// caught a cover that silently dropped a field when the design changed.
func TestCompiledCoverCarriesTheIdentity(t *testing.T) {
	res := compileCover(t, coverBranding(),
		map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()})

	if res.Pages < 2 {
		t.Fatalf("compiled %d page(s); a report is more than a cover", res.Pages)
	}
	pdf := pdfText(t, res.PDF)
	for _, want := range []string{
		"RED TEAM ASSESSMENT REPORT",
		"ACME CORP",
		"RT-2026-0042",
		"Oktober 2026",
		"Benji Trapp",
		"benjitrapp.github.io",
	} {
		if !strings.Contains(pdf, want) {
			t.Errorf("the PDF does not contain %q — the cover dropped a field", want)
		}
	}
	// "--" is TeX input for an en dash. The body already converts it; the cover
	// used to print two hyphens, which is the same string set two ways in one
	// document.
	if strings.Contains(pdf, "TLP:RED -- VERTRAULICH") {
		t.Error("the classification kept its literal \"--\"; cover text must get the same " +
			"ligature pass as the prose")
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "asset not in the project") {
			t.Errorf("the bundled logo was not found while compiling: %s", w)
		}
	}
}

// A project without the logo asset must still produce a cover, and must SAY the
// asset is missing. Drawing an empty badge and staying quiet is how an
// unfinished document reaches a client.
func TestMissingCoverLogoWarnsInsteadOfFailing(t *testing.T) {
	res := compileCover(t, coverBranding(), map[string][]byte{})
	if res.Pages < 2 {
		t.Fatalf("compiled %d page(s) without the logo; the cover should still draw", res.Pages)
	}
	var said bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "cover logo") {
			said = true
		}
	}
	if !said {
		t.Errorf("no warning named the missing cover logo; warnings were %v", res.Warnings)
	}
}

// THE TWO RENDERERS MUST AGREE. skel/preamble.tex draws the cover in TikZ for a
// real TeX engine; pkg/texpdf draws it natively for the console. The template's
// own comment says why it matters: "a cover that changes shape depending on
// which engine compiled it is the one difference a client would notice first".
//
// This cannot compare pixels — there is no TeX engine in CI — so it pins the
// LANDMARKS both implementations are written against. Every number below is a
// millimetre offset that appears in both files; if one moves, this fails and
// whoever moved it has to move the other.
func TestBothCoverRenderersShareTheSameLandmarks(t *testing.T) {
	// The TikZ cover lives in its own template file now, beside the chapters,
	// because that is where anyone looks for a design.
	tex, err := os.ReadFile("skel/cover.tex")
	if err != nil {
		t.Fatal(err)
	}
	gocover, err := os.ReadFile("../texpdf/env.go")
	if err != nil {
		t.Fatal(err)
	}
	ts, gs := string(tex), string(gocover)

	// Isolate the two cover routines so a number that merely occurs elsewhere in
	// either file cannot satisfy the check.
	tsCover := stripComments(between(t, ts, `\newcommand{\rdTitlePage}`, `\end{titlepage}}`), "%")
	gsCover := stripComments(between(t, gs, "func (r *renderer) drawCover()", "\nfunc prefixIfSet("), "//")

	for _, lm := range []struct {
		mm   string
		what string
	}{
		{"32", "the accent rule under the badge zone"},
		{"78", "the badge centre"},
		{"128", "the title"},
		{"178", "the separator"},
		{"186", "the client line"},
		{"196", "the engagement id"},
		{"206", "the report date"},
		{"216", "the C2 line"},
		{"34", "the footer band height"},
		{"23.5", "the badge ring radius"},
	} {
		if !strings.Contains(tsCover, lm.mm) {
			t.Errorf("the TikZ cover has no %s (%s)", lm.mm, lm.what)
		}
		if !strings.Contains(gsCover, lm.mm) {
			t.Errorf("the built-in cover has no %s (%s); the two renderers have drifted",
				lm.mm, lm.what)
		}
	}

	// Both must read the same identity. A field drawn by one renderer and not
	// the other is the drift this test exists to catch.
	for _, f := range []string{
		"rdClassification", "rdLogo", "rdTitle", "rdSubtitle", "rdOperation",
		"rdCompany", "rdAssessment", "rdReportDate", "rdCommandControl",
		"rdAuthor", "rdTeam", "rdWebsite",
	} {
		inTex := strings.Contains(tsCover, f)
		// The Go side reads \rdCommandControl under its config name.
		inGo := strings.Contains(gsCover, f)
		if inTex != inGo {
			t.Errorf("%s is drawn by %s but not the other", f,
				map[bool]string{true: "the TikZ cover", false: "the built-in cover"}[inTex])
		}
	}
}

// stripComments removes comment lines and trailing comments before a landmark
// search.
//
// WHY IT MATTERS: without it the test is satisfied by PROSE. A falsification
// that moved the separator in the TikZ cover and not in the Go one did not fire,
// because the comment explaining the move still contained the number. A geometry
// test that a sentence can satisfy is not a geometry test.
func stripComments(s, marker string) string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, marker) {
			continue
		}
		if i := strings.Index(ln, marker); i > 0 {
			// A TeX "\%" is an escaped percent, not a comment.
			if marker != "%" || ln[i-1] != '\\' {
				ln = ln[:i]
			}
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// between returns the slice of s between two markers, failing the test when
// either is missing — so a renamed function is a loud failure rather than a
// silently empty haystack that makes every assertion pass.
func between(t *testing.T, s, from, to string) string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("marker %q not found; this test's premise no longer holds", from)
	}
	rest := s[i:]
	j := strings.Index(rest, to)
	if j < 0 {
		t.Fatalf("end marker %q not found after %q", to, from)
	}
	return rest[:j]
}

// ── what only a real TeX engine could tell us ───────────────────────────────
//
// The three tests below guard faults that the built-in renderer CANNOT see,
// because it does not implement the constructs involved. All three were found by
// compiling a freshly scaffolded project with tectonic — the engine the exported
// archive's own README recommends — and all three made that compile fail or lose
// text on an unmodified template.

// The cover positions every element with ($<point>+(<offset>)$) arithmetic, which
// is a tikz `calc` construct. Without the library, pdflatex stops with "You need
// to say \usetikzlibrary{calc}" on page one.
func TestCoverCoordinateArithmeticHasItsTikzLibrary(t *testing.T) {
	// The cover and the package that makes it work are in DIFFERENT files now:
	// the design in cover.tex, \usetikzlibrary in preamble.tex where packages
	// belong. That split is exactly why this test is worth having.
	coverTex, err := os.ReadFile("skel/cover.tex")
	if err != nil {
		t.Fatal(err)
	}
	pre, err := os.ReadFile("skel/preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	ts := string(pre)
	cover := between(t, string(coverTex), `\newcommand{\rdTitlePage}`, `\end{titlepage}}`)
	if !strings.Contains(cover, "($") {
		t.Skip("the cover no longer uses coordinate arithmetic")
	}
	if !strings.Contains(ts, `\usetikzlibrary{calc}`) {
		t.Errorf("the cover uses ($...$) coordinate arithmetic in %d place(s) but the "+
			"preamble never loads tikz's calc library; a real TeX engine stops on the "+
			"title page", strings.Count(cover, "($"))
	}
}

// A generated stub interpolates its note into \textit{...}. One of those notes is
// "exercised ATT&CK techniques", and & outside a table is an alignment tab: a
// real engine stops with "Misplaced alignment tab character &" on a project
// nobody has touched yet.
func TestGeneratedStubNotesAreTexSafe(t *testing.T) {
	b := coverBranding()
	list, err := reportdoc.Scaffold(b)
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}
	files := make(map[string]string, len(list))
	for _, f := range list {
		files[f.Path] = f.Body
	}

	for path, body := range files {
		if !strings.HasPrefix(path, reportdoc.GeneratedDir) {
			continue
		}
		// Only the body matters; a % comment may hold anything.
		for _, ln := range strings.Split(body, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "%") {
				continue
			}
			for _, bad := range []string{"&", "#", "$"} {
				if i := strings.Index(ln, bad); i >= 0 && (i == 0 || ln[i-1] != '\\') {
					t.Errorf("%s has an unescaped %q in body text: %q", path, bad, ln)
				}
			}
		}
	}
}

// The template's prose must not carry glyphs a TeX engine cannot set. U+25B8 (▸)
// is absent from the EC fonts the preamble selects, and a missing character is
// only a WARNING: the engine drops it and the client reads "Engagement  Planner"
// with a hole in it. The built-in renderer substitutes ">" instead, so the two
// deliverables differed and neither said so.
func TestTemplateProseStaysInsideTheFontsItSelects(t *testing.T) {
	// MEASURED, NOT GUESSED. A document setting every suspect character was
	// compiled with tectonic and its "Missing character" warnings collected;
	// these 24 are what the EC fonts the preamble selects do not have. Umlauts,
	// accents and « » ° ± × ÷ £ ¥ © ® · § ¶ ¿ ¡ are all present, which is why
	// they are not listed. Comments are exempt: TeX never typesets them.
	outside := []rune{
		'–', '—', '‘', '’', '“', '”', '†', '‡', '•', '…', '‰', '‹', '›',
		'€', '™', '←', '↑', '→', '↓', '■', '□', '▸', '✓', '✗',
	}

	paths, err := filepath.Glob("skel/content/*.tex")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no skeleton content found: %v", err)
	}
	paths = append(paths, "skel/preamble.tex", "skel/main.tex")
	// The demo's authored chapters go through the same two engines and lose
	// characters the same way.
	demoProse, _ := filepath.Glob("../../demos/report-engine/prose/content/*.tex")
	if len(demoProse) < 9 {
		t.Fatalf("found %d demo prose files; expected nine", len(demoProse))
	}
	paths = append(paths, demoProse...)

	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for n, ln := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "%") {
				continue
			}
			// Strip trailing comments, which are also never typeset.
			if i := strings.Index(ln, "%"); i > 0 && ln[i-1] != '\\' {
				ln = ln[:i]
			}
			for _, r := range outside {
				if strings.ContainsRune(ln, r) {
					t.Errorf("%s:%d sets %q, which the selected fonts lack: TeX drops it "+
						"SILENTLY (a missing character is a warning, not an error) while the "+
						"built-in renderer substitutes ASCII, so the two engines ship "+
						"different text. Write the TeX input form instead -- two hyphens for "+
						"an en dash, three for an em dash", p, n+1, r)
				}
			}
		}
	}
}

// ── the blank contents page ─────────────────────────────────────────────────
//
// A freshly scaffolded report carried secnumdepth 0 and tocdepth 0, because
// nothing in the console sets those fields and Go's zero value for an int is
// indistinguishable from "unset". A real TeX engine honours them to the letter
// and shipped a "Contents" heading on an OTHERWISE BLANK PAGE, in every
// delivered PDF. The built-in renderer hid it by dropping \setcounter in the
// preamble altogether, so the console showed a full, numbered contents while the
// TeX deliverable showed nothing — the same project, two documents.

// A fresh project must ask for a contents list and numbered headings.
func TestFreshProjectNumbersItsSectionsAndListsThem(t *testing.T) {
	var b reportdoc.Branding
	b.Normalize("nordbruecke-2026")

	if b.TocDepth < 1 {
		t.Errorf("TocDepth defaults to %d, so \\tableofcontents typesets NOTHING and the "+
			"deliverable carries a blank Contents page", b.TocDepth)
	}
	if b.SecNumDepth < 1 {
		t.Errorf("SecNumDepth defaults to %d, so no heading is numbered and every "+
			"cross-reference in the prose points at an unnumbered section", b.SecNumDepth)
	}

	cfg := b.TexConfig()
	for _, want := range []string{
		`\setcounter{secnumdepth}{2}`,
		`\setcounter{tocdepth}{3}`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.tex does not contain %q", want)
		}
	}

	// Still idempotent, and still clamping nonsense.
	b2 := b
	b2.Normalize("nordbruecke-2026")
	if b2.TocDepth != b.TocDepth || b2.SecNumDepth != b.SecNumDepth {
		t.Error("Normalize is no longer idempotent on the depths")
	}
	b3 := reportdoc.Branding{TocDepth: 9, SecNumDepth: -4}
	b3.Normalize("x")
	if b3.TocDepth != 3 || b3.SecNumDepth != 2 {
		t.Errorf("out-of-range depths became %d/%d, want the defaults 3/2",
			b3.TocDepth, b3.SecNumDepth)
	}
}

// The built-in renderer must OBEY config.tex's counters, which arrive from the
// preamble via \input{config}. Until "setcounter" was added to the renderer's
// preamble whitelist it used its own defaults and silently disagreed with TeX.
func TestBuiltinRendererObeysCountersFromThePreamble(t *testing.T) {
	const body = `
\tableofcontents
\section{Alpha}
\subsection{Beta}
text
\end{document}`

	count := func(files map[string]string) int {
		opt := texpdf.DefaultOptions()
		opt.Files = files
		eng, err := texpdf.FindEngine("")
		if err != nil {
			t.Fatal(err)
		}
		res, err := texpdf.Compile(eng, opt)
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		// "Alpha" appears once as the heading; a second time means it was also
		// listed in the contents.
		return strings.Count(pdfText(t, res.PDF), "Alpha")
	}

	// tocdepth 0 means LaTeX lists nothing at all — not even sections.
	got := count(map[string]string{
		"main.tex":   "\\documentclass{article}\n\\input{config}\n\\begin{document}" + body,
		"config.tex": "\\setcounter{tocdepth}{0}\n",
	})
	if got != 1 {
		t.Errorf("with tocdepth 0 from config.tex, Alpha appears %d time(s); want 1 "+
			"(the heading only). The renderer is either ignoring \\setcounter in the "+
			"preamble or is off by one against LaTeX's 1-based tocdepth", got)
	}

	// The default depth must still list it.
	got = count(map[string]string{
		"main.tex": "\\documentclass{article}\n\\begin{document}" + body,
	})
	if got < 2 {
		t.Errorf("with no counters set, Alpha appears %d time(s); want it in the "+
			"contents as well", got)
	}
}

// ── no dead switches in config.tex ──────────────────────────────────────────

// Every macro config.tex defines must either be READ by the template or by the
// built-in renderer, or be identity VOCABULARY an operator can put in their own
// prose. Anything else is a setting that looks available and does nothing.
//
// This test exists because \rdLanguage was exactly that: Branding carried a
// "language" field documented as "en" | "de", Normalize clamped it, TexConfig
// emitted it, the preamble declared it with \providecommand — and not one line
// anywhere acted on it. A report could be set to German and came out in English
// without a word of complaint. The field is gone; the shipped template prose is
// English, and translating it is a real project (nine content files, the
// generated sections, and the auto-generated strings in BOTH renderers) rather
// than a switch.
func TestConfigTexDefinesNoDeadSwitches(t *testing.T) {
	// Identity values that may legitimately go unused by the shipped prose: an
	// operator writing their own chapters can reference any of them. They carry
	// no behaviour, so an unused one promises nothing.
	vocabulary := map[string]bool{
		"rdCompanyShort": true,
		"rdAddress":      true,
		"rdWebsite":      true,
		"rdVendor":       true,
		"rdOperation":    true,
		"rdSubtitle":     true,
		"rdCover":        true,
	}

	var b reportdoc.Branding
	b.Normalize("acme-2026")
	cfg := b.TexConfig()

	defined := regexp.MustCompile(`\\def\\(rd[A-Za-z]+)\{`).FindAllStringSubmatch(cfg, -1)
	if len(defined) < 10 {
		t.Fatalf("found only %d \\def\\rd… in config.tex; this test's premise no longer holds",
			len(defined))
	}

	// Everything that could read a macro: the skeleton, and the renderer.
	var readers strings.Builder
	paths, _ := filepath.Glob("skel/*.tex")
	more, _ := filepath.Glob("skel/content/*.tex")
	paths = append(paths, more...)
	goFiles, _ := filepath.Glob("../texpdf/*.go")
	for _, p := range goFiles {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		paths = append(paths, p)
	}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		readers.Write(raw)
	}
	all := readers.String()

	for _, m := range defined {
		name := m[1]
		if vocabulary[name] {
			continue
		}
		// \providecommand{\rdX}{} in the preamble is a DECLARATION, not a read:
		// it only gives the macro a safe empty value. Strip those before
		// counting, or every dead macro looks consumed.
		uses := strings.Count(all, name) -
			strings.Count(all, `\providecommand{\`+name+`}`)
		if uses <= 0 {
			t.Errorf("config.tex defines \\%s and nothing reads it: either the template "+
				"or pkg/texpdf has to act on it, or it belongs in the vocabulary list "+
				"with a reason", name)
		}
	}
}

// The shipped template prose is ENGLISH, and is meant to stay that way: the
// deliverable's language is a product decision, not an accident of whoever wrote
// a chapter last. This is a smoke test, not a language detector — German-only
// letters and a handful of unambiguous function words are enough to catch a
// chapter pasted in from a German report, which is the realistic way this drifts.
//
// There is deliberately NO language switch. One used to exist (Branding.Language,
// "en" | "de") and it changed nothing at all; translating the template means nine
// content files, the generated sections and the auto-generated strings in both
// renderers, which is a project rather than a field.
func TestShippedTemplateProseIsEnglish(t *testing.T) {
	germanOnly := "äöüÄÖÜß"
	germanWords := regexp.MustCompile(`(?i)\b(der|die|das|und|nicht|werden|eine[nr]?|ist|sind|dass|durch|wurde|kann|soll)\b`)

	paths, _ := filepath.Glob("skel/*.tex")
	more, _ := filepath.Glob("skel/content/*.tex")
	paths = append(paths, more...)
	if len(paths) < 10 {
		t.Fatalf("found %d skeleton files; this test's premise no longer holds", len(paths))
	}
	// The report-engine demo's authored chapters too. They are the demo's
	// CONTENT rather than part of the product — the shipped template stays
	// identity-free — but they are what an operator reads in the Report Writer
	// the first time they see the feature, and they were German while the
	// template they sit in was English.
	demo, _ := filepath.Glob("../../demos/report-engine/prose/content/*.tex")
	if len(demo) < 9 {
		t.Fatalf("found %d demo prose files; expected the nine authored chapters", len(demo))
	}
	paths = append(paths, demo...)

	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for n, ln := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "%") {
				continue
			}
			if i := strings.IndexAny(ln, germanOnly); i >= 0 {
				t.Errorf("%s:%d has %q; the shipped template is English",
					p, n+1, ln[i:i+2])
			}
			if m := germanWords.FindString(ln); m != "" {
				t.Errorf("%s:%d reads %q in %q; the shipped template is English",
					p, n+1, m, strings.TrimSpace(ln))
			}
		}
	}
}

// ── operator text survives both engines ─────────────────────────────────────

// unsafeChars are the characters the template's T1/EC fonts get wrong, measured
// by compiling U+00A0–U+00FF plus the common punctuation above it with tectonic
// and reading the result back out of the PDF. 35 of 96 Latin-1 codepoints came
// out as a DIFFERENT character and not one of them produced a warning.
//
// The two letters are the ones that matter in practice: ß printed as "SS", so
// "Weiß Straße" became "WeiSS StraSSe" in a client deliverable.
var unsafeChars = []rune{
	'\u2013', '\u2014', '\u2018', '\u2019', '\u201c', '\u201d', '\u2026',
	'\u2022', '\u2020', '\u2021', '\u2030', '\u2039', '\u203a', '\u20ac',
	'\u2122', '\u2190', '\u2191', '\u2192', '\u2193',
	'\u00a0', '\u00a1', '\u00a2', '\u00a3', '\u00a4', '\u00a5', '\u00a6',
	'\u00a7', '\u00a8', '\u00a9', '\u00aa', '\u00ab', '\u00ac', '\u00ae',
	'\u00af', '\u00b0', '\u00b1', '\u00b2', '\u00b3', '\u00b4', '\u00b5',
	'\u00b6', '\u00b7', '\u00b8', '\u00b9', '\u00ba', '\u00bb', '\u00bc',
	'\u00bd', '\u00be', '\u00bf', '\u00d7', '\u00f7', '\u00df', '\u00ff',
}

// EscapeTeX must leave no raw non-ASCII behind for any of them. This is the
// property that makes the REAL engine correct, and it is checkable without a TeX
// installation — which is the only reason it can be a test at all.
func TestEscapeTeXLeavesNoCharacterTheFontsGetWrong(t *testing.T) {
	for _, r := range unsafeChars {
		got := reportdoc.EscapeTeX(string(r))
		if strings.ContainsRune(got, r) {
			t.Errorf("EscapeTeX(%q) = %q and still contains the character; a T1 font "+
				"will draw a different glyph for it, silently", r, got)
			continue
		}
		for _, c := range got {
			if c > 126 {
				t.Errorf("EscapeTeX(%q) = %q, which still carries non-ASCII %q", r, got, c)
				break
			}
		}
	}

	// Letters that DO work must be left alone: escaping them would be churn,
	// and the measurement says ä ö ü é à ç are fine.
	for _, r := range []rune{'ä', 'ö', 'ü', 'é', 'à', 'ç', 'Ä', 'Ø'} {
		if got := reportdoc.EscapeTeX(string(r)); got != string(r) {
			t.Errorf("EscapeTeX(%q) = %q; this character renders correctly and should "+
				"pass through untouched", r, got)
		}
	}
}

// And the console's renderer must draw what the TeX engine would draw. This is
// the test that catches drift between the two tables, because it does not
// compare them: it compiles the escaped text and reads the page back.
func TestBothRenderersAgreeOnEscapedOperatorText(t *testing.T) {
	// One line per character so a failure names it.
	var body strings.Builder
	for i, r := range unsafeChars {
		fmt.Fprintf(&body, "M%02dX%sX\n\n", i, reportdoc.EscapeTeX(string(r)))
	}

	opt := texpdf.DefaultOptions()
	opt.Files = map[string]string{
		"main.tex": "\\documentclass{article}\n\\begin{document}\n" +
			body.String() + "\n\\end{document}",
	}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	page := pdfText(t, res.PDF)

	for i, r := range unsafeChars {
		m := regexp.MustCompile(fmt.Sprintf(`M%02dX(.*?)X`, i)).FindStringSubmatch(page)
		if m == nil {
			t.Errorf("%q: marker %02d is not on the page at all", r, i)
			continue
		}
		// The page is written in WinAnsi by the renderer's own EncodeWinAnsi,
		// so the comparison happens in that space with the SAME function. Any
		// ASCII degradation the renderer applies is then applied to the
		// expectation too, and a mismatch can only mean the renderer drew
		// something other than this character.
		want := string(texpdf.EncodeWinAnsi(string(r)))
		got := m[1]
		switch {
		case got == want:
			// exact
		case r == '\u00a0' && strings.TrimSpace(got) == "":
			// a no-break space is a space
		case strings.TrimSpace(got) == "":
			t.Errorf("%q came out EMPTY: EscapeTeX emitted %q and the renderer drew "+
				"nothing, so the console loses what TeX keeps",
				r, reportdoc.EscapeTeX(string(r)))
		case strings.ContainsAny(got, `\{}`):
			t.Errorf("%q came out as %q — the renderer printed the command instead of "+
				"honouring it", r, got)
		default:
			t.Errorf("%q came out as %q, want %q: the two tables have drifted",
				r, got, want)
		}
	}
}

// ── pictographs are drawn, not degraded ─────────────────────────────────────

// pictographChars are the characters that have no text-mode command in base
// LaTeX and no WinAnsi byte. Before this they were dropped by TeX and replaced
// with ASCII by the console; both now draw them from the SAME two PDF base-14
// faces — ZapfDingbats via pifont's \ding{N}, and Symbol for the relations.
var pictographChars = []rune{
	'✓', '✗', '■', '□', '▲', '▼', '▾', '▸', '★', '☆', '◆', '●', '○',
	'≥', '≤', '≈', '≠',
}

// Box drawing is deliberately NOT in that list: it appears in pasted tool output
// where the column has to stay aligned, and the symbol faces have no monospaced
// advance, so it becomes the ASCII character it stands in for.
var boxDrawing = map[rune]string{'│': "|", '─': "-", '═': "=", '┤': "|", '├': "|"}

func TestPictographsAreEscapedToDrawableCommands(t *testing.T) {
	for _, r := range pictographChars {
		got := reportdoc.EscapeTeX(string(r))
		if got == string(r) {
			t.Errorf("EscapeTeX(%q) left it unchanged; TeX drops it and the console "+
				"substitutes ASCII, so the two engines ship different text", r)
			continue
		}
		if !strings.HasPrefix(got, `\ding{`) && !strings.HasPrefix(got, "$\\") {
			t.Errorf("EscapeTeX(%q) = %q, which is neither a \\ding nor a maths "+
				"relation — nothing draws it", r, got)
		}
	}
	for r, want := range boxDrawing {
		if got := reportdoc.EscapeTeX(string(r)); got != want {
			t.Errorf("EscapeTeX(%q) = %q, want the ASCII %q: box drawing has to stay "+
				"monospaced", r, got, want)
		}
	}
}

// And the console must DRAW them, from the symbol face. This cannot be checked
// by reading the text back: ZapfDingbats code 51 is the byte "3", so a page
// showing the digit 3 and a page showing a tick are the same bytes. What
// distinguishes them is the FONT the run was set in, which the content stream
// names right before the string.
func TestConsoleDrawsPictographsRatherThanTheirCommands(t *testing.T) {
	var body strings.Builder
	for i, r := range pictographChars {
		fmt.Fprintf(&body, "M%02dX%sX\n\n", i, reportdoc.EscapeTeX(string(r)))
	}
	opt := texpdf.DefaultOptions()
	opt.Files = map[string]string{
		"main.tex": "\\documentclass{article}\n\\begin{document}\n" +
			body.String() + "\n\\end{document}",
	}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	runs := pdfRuns(t, res.PDF)

	for i, r := range pictographChars {
		wantFont, wantCode, ok := texpdf.PictographGlyph(r)
		if !ok {
			t.Errorf("%q is not in the renderer's pictograph table at all", r)
			continue
		}
		marker := fmt.Sprintf("M%02dX", i)
		var found bool
		for k, run := range runs {
			if run.text != marker || k+1 >= len(runs) {
				continue
			}
			found = true
			glyph := runs[k+1]
			if glyph.font != wantFont {
				t.Errorf("%q was set in font F%d, want the symbol face F%d — the "+
					"renderer printed the command's text instead of switching face",
					r, glyph.font, wantFont)
			}
			// string(byte) would widen to a rune: byte 228 becomes the two UTF-8
			// bytes of "ä", and the comparison fails on every code above 127.
			if glyph.text != string([]byte{wantCode}) {
				t.Errorf("%q drew %q, want glyph code %d", r, glyph.text, wantCode)
			}
		}
		if !found {
			t.Errorf("%q: marker %s is not on the page", r, marker)
		}
		if w, ok := texpdf.PictographAdvance(r); !ok || w <= 0 {
			t.Errorf("%q has no measured advance, so it falls back to a nominal width "+
				"and leaves a gap after it", r)
		}
	}
}

// pdfRuns returns the shown text runs in order, each with the font resource
// number in force when it was drawn.
func pdfRuns(t *testing.T, pdf []byte) []struct {
	font int
	text string
} {
	t.Helper()
	type run = struct {
		font int
		text string
	}
	tok := regexp.MustCompile(`/F(\d+)\s+[\d.]+\s+Tf|\(((?:[^()\\]|\\.)*)\)\s*Tj`)
	var out []run
	cur := -1
	for _, m := range tok.FindAllStringSubmatch(pdfText(t, pdf), -1) {
		if m[1] != "" {
			cur, _ = strconv.Atoi(m[1])
			continue
		}
		out = append(out, run{font: cur, text: m[2]})
	}
	if len(out) == 0 {
		t.Fatal("no text runs found in the PDF")
	}
	return out
}

// A missing asset must not cost the operator the whole PDF. In TeX
// \includegraphics on an absent path is a HARD error; the template therefore
// routes every image through \rdImage, and both engines then say what is missing
// where the image belongs.
func TestMissingAssetIsNamedRatherThanFatal(t *testing.T) {
	var b reportdoc.Branding
	b.Company = "ACME CORP"
	b.Normalize("acme-2026")
	files, err := reportdoc.Scaffold(b)
	if err != nil {
		t.Fatal(err)
	}
	// THE TWO HALVES ARE IN TWO FILES, and the check has to follow them. The
	// cover moved to cover.tex and this test kept looking for the logo call in
	// preamble.tex — so it passed because the string was no longer there, not
	// because the cover had been fixed. Asserting the macro is PRESENT in the
	// file that draws it cannot pass that way.
	fm := map[string]string{}
	var preamble, cover string
	for _, f := range files {
		fm[f.Path] = f.Body
		switch f.Path {
		case "preamble.tex":
			preamble = f.Body
		case "cover.tex":
			cover = f.Body
		}
	}
	if cover == "" {
		t.Fatal("no cover.tex in the scaffolded project")
	}
	if !strings.Contains(cover, `\rdImage{width=34mm}{\rdLogo}`) {
		t.Error("the cover does not draw its logo through \\rdImage; \\includegraphics " +
			"on a missing file stops a real engine with no PDF at all")
	}
	if strings.Contains(cover, `\includegraphics`) {
		t.Error("cover.tex calls \\includegraphics directly somewhere")
	}
	if !strings.Contains(preamble, `\IfFileExists`) {
		t.Error("\\rdImage does not test for the file, so it cannot be safer than " +
			"\\includegraphics")
	}

	// Compiled with NO assets at all: a document, and a warning naming the file.
	opt := texpdf.DefaultOptions()
	opt.Files = fm
	opt.Assets = map[string][]byte{}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile with no assets: %v", err)
	}
	if res.Pages < 2 {
		t.Fatalf("compiled %d page(s) without the logo", res.Pages)
	}
	var said bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "racoon.png") {
			said = true
		}
	}
	if !said {
		t.Errorf("nothing named the missing asset; warnings were %v", res.Warnings)
	}
}

// The subtitle is operator text and may end in a full stop. The intro used to
// append one regardless, so "Offensive Roots. Defensive Mission." read
// "Mission.." in the deliverable.
func TestSubtitleSentenceDoesNotDoubleTheFullStop(t *testing.T) {
	for _, p := range []string{
		"skel/content/00-introduction.tex",
		"../../demos/report-engine/prose/content/00-introduction.tex",
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `\rdSubtitle.\par`) {
			t.Errorf("%s still writes a full stop straight after \\rdSubtitle", p)
		}
	}
}

// The COVER has to draw them too, and that is a separate path: drawCover()
// writes positioned strings rather than paragraph spans, so the first version of
// this work left the cover printing "$\geq$45s jitter \ding{51}" where the TeX
// engine drew "≥45s jitter ✓". Found by looking at the two covers side by side,
// not by any compile.
func TestCoverDrawsPictographsInOperatorText(t *testing.T) {
	b := coverBranding()
	b.C2 = "Raccoon's Den · ≥45s jitter ✓ Weiß │ 30°"
	// A Czech client, because the cover draws positioned strings and has no
	// macro walker: without accent resolution in unescapeTeX it read
	// "Plze\v{n}" in two places while the TeX engine drew "Plzeň".
	b.Company = "Plzeň Finanz AG"
	b.Normalize("cover-test")

	res := compileCover(t, b,
		map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()})
	runs := pdfRuns(t, res.PDF)

	// Nothing on the page may show a raw command.
	for _, run := range runs {
		for _, bad := range []string{`\ding`, `\geq`, `\textperiodcentered`, `\ss`,
			`\v{`, `\'{`, `\u{`} {
			if strings.Contains(run.text, bad) {
				t.Errorf("the cover printed %q literally in run %q", bad, run.text)
			}
		}
	}

	// And the tick must be set in the symbol face, with its own code.
	wantFont, wantCode, ok := texpdf.PictographGlyph('✓')
	if !ok {
		t.Fatal("✓ is not in the pictograph table")
	}
	var drawn bool
	for _, run := range runs {
		if run.font == wantFont && run.text == string([]byte{wantCode}) {
			drawn = true
		}
	}
	if !drawn {
		t.Errorf("the cover never drew ✓ from font F%d; the C2 line degraded to ASCII "+
			"while the TeX engine draws the glyph", wantFont)
	}
}

// ── the client names, and the rule that closes the class ────────────────────

// Every character in Latin Extended-A is DROPPED by the engine — measured, 128
// of 128, with a warning and nothing on the page. That is a client name losing
// letters: Kraków survives (Latin-1) and Plzeň does not.
func TestLatinExtendedAIsEscapedToAccentCommands(t *testing.T) {
	// THE TEST ASKS FOR A COMMAND, NOT MERELY FOR A CHANGE. The first version
	// compared against the character itself, and a falsification that deleted
	// one table entry did not fire: the fallback rule turns an unmapped
	// character into "?", so the entry was missing and the output had still
	// changed. "?" in a client name is the fault, not the fix.
	//
	// Ŀ ŀ Ŧ ŧ have no decomposition and no standard command, and are the four
	// the fallback is allowed to catch.
	allowed := map[rune]bool{'Ŀ': true, 'ŀ': true, 'Ŧ': true, 'ŧ': true}
	var lost []rune
	for r := rune(0x100); r <= 0x17f; r++ {
		if allowed[r] {
			continue
		}
		got := reportdoc.EscapeTeX(string(r))
		if got == string(r) || strings.Contains(got, "?") {
			lost = append(lost, r)
		}
	}
	if len(lost) > 0 {
		t.Errorf("%d Latin Extended-A characters have no escape (%q); the engine drops "+
			"them and a client name loses letters or gains a question mark",
			len(lost), string(lost))
	}

	for _, c := range []struct{ in, want string }{
		{"Plzeň", `Plze\v{n}`},
		{"Kraków", "Kraków"}, // Latin-1, renders as the byte — left alone
		// ó is Latin-1 and reaches the T1 slot as its own byte, so it is left
		// alone; ź is Latin Extended-A and is not.
		{"Łódź", `\L{}ód\'{z}`},
	} {
		if got := reportdoc.EscapeTeX(c.in); got != c.want {
			t.Errorf("EscapeTeX(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The fallback rule: whatever neither engine can set becomes "?" rather than
// nothing. Lossy on purpose — a reader cannot tell a dropped glyph from a word
// that was never written.
func TestUnsettableCharactersBecomeAVisibleQuestionMark(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"⚠ warning", "(!) warning"}, // a named stand-in, not the glyph
		{"Ŀ", "?"},                   // no decomposition, no command
		{"日本", "??"},
		{"a😀b", "a?b"},
		{"ä ö ü é ç", "ä ö ü é ç"}, // these render; leave them alone
	} {
		if got := reportdoc.EscapeTeX(c.in); got != c.want {
			t.Errorf("EscapeTeX(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The escape table has a reversible half and a one-way half, and mixing them up
// is not a tidiness problem: inverting ſ→"s" turned every s in the document into
// ſ, so "generated/ttps.tex" became "generated/ttpſ.tex" and an ATT&CK tactic
// name came back mangled. Two unrelated tests caught it.
func TestUnescapeTeXDoesNotInventCharacters(t *testing.T) {
	for _, s := range []string{
		"generated/ttps.tex", "Credential Access", "a | b - c = d",
		"plain ascii sentence, with punctuation.",
	} {
		if got := reportdoc.UnescapeTeX(s); got != s {
			t.Errorf("UnescapeTeX(%q) = %q — it invented characters out of ASCII", s, got)
		}
	}
	// And the reversible half must still round-trip.
	for _, s := range []string{"45°", "a–b", "Weiß", "·", "≥", "ň", "“q”"} {
		if got := reportdoc.UnescapeTeX(reportdoc.EscapeTeX(s)); got != s {
			t.Errorf("round trip of %q gave %q", s, got)
		}
	}
}

// Every character the escaper can emit must come out of the CONSOLE as
// something, not as a question mark. Checked end to end rather than by
// reasoning about the fold table: the first version of this test asked whether
// the RUNE had a fold, which is the wrong question — most of these never reach
// the renderer as that rune, they arrive as the command the escaper emitted.
func TestNoEscapableCharacterDrawsAsAQuestionMarkInTheConsole(t *testing.T) {
	type probe struct {
		r   rune
		idx int
	}
	var probes []probe
	var body strings.Builder
	for r := rune(0xa0); r <= 0x17f; r++ {
		esc := reportdoc.EscapeTeX(string(r))
		if esc == "?" {
			continue // deliberately unsettable; the rule says so out loud
		}
		fmt.Fprintf(&body, "M%03dX%sX\n\n", len(probes), esc)
		probes = append(probes, probe{r, len(probes)})
	}
	opt := texpdf.DefaultOptions()
	opt.Files = map[string]string{
		"main.tex": "\\documentclass{article}\n\\begin{document}\n" +
			body.String() + "\n\\end{document}",
	}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	page := pdfText(t, res.PDF)

	var bad []string
	for _, p := range probes {
		m := regexp.MustCompile(fmt.Sprintf(`M%03dX(.*?)X`, p.idx)).FindStringSubmatch(page)
		if m == nil {
			bad = append(bad, fmt.Sprintf("%q: not on the page", p.r))
			continue
		}
		if strings.Contains(m[1], "?") {
			bad = append(bad, fmt.Sprintf("%q drew %q", p.r, m[1]))
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d character(s) reached the page as a question mark: %s",
			len(bad), strings.Join(bad, "; "))
	}
}

// The pictographs must be EXTRACTABLE, not only visible. A glyph code is not a
// character: without a /ToUnicode map, "jitter ✓ Weiß" copies out of the PDF as
// "jitter 3 Weiß".
func TestConsolePdfCarriesAToUnicodeMapForTheSymbolFaces(t *testing.T) {
	const want = "tick ✓ cross ✗ square ■ ge ≥"
	opt := texpdf.DefaultOptions()
	opt.Files = map[string]string{
		"main.tex": "\\documentclass{article}\n\\begin{document}\n" +
			reportdoc.EscapeTeX(want) + "\n\\end{document}",
	}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	pdf := string(res.PDF)
	if !strings.Contains(pdf, "/ToUnicode") {
		t.Fatal("no /ToUnicode entry at all; every symbol extracts as its glyph code")
	}
	// The CMap must name the characters, not the codes.
	for _, r := range []rune{'✓', '✗', '■', '≥'} {
		if !strings.Contains(pdf, fmt.Sprintf("<%04X>", r)) {
			t.Errorf("the ToUnicode map has no entry for %q", r)
		}
	}
}

// ── the interior pages carry the cover's motif ──────────────────────────────

// The cover is full-bleed navy with red rules at the head and a dark band at the
// foot. An interior page has to be READ, so it stays white and gets the same
// motif as two 1.5mm full-bleed bars — red at the top edge, navy at the bottom —
// plus the accent mark hanging beside each section number.
//
// THE COVER MUST BE EXCLUDED. It draws its own rules 2mm in, and a second red
// bar at the very edge reads as a printing error — the same mistake as the
// slanted rule, so it is tested for rather than left to the eye.
func TestInteriorPagesCarryTheEdgeBarsAndTheCoverDoesNot(t *testing.T) {
	res := compileCover(t, coverBranding(),
		map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()})
	if res.Pages < 3 {
		t.Fatalf("compiled %d page(s); need a cover and interior pages", res.Pages)
	}
	stream := pdfText(t, res.PDF)

	// A4 is 595.276 x 841.89pt. The top accent bar is 1.5mm = 4.252pt; the foot
	// is a 15mm BAND (42.520pt) with the running foot reversed out of it, which
	// is the cover's 34mm footer at interior scale.
	top := fmt.Sprintf("0.000 %.3f %.3f %.3f re f", 841.890-4.252, 595.276, 4.252)
	bottom := fmt.Sprintf("0.000 0.000 %.3f %.3f re f", 595.276, 42.520)

	gotTop := strings.Count(stream, top)
	gotBottom := strings.Count(stream, bottom)
	want := res.Pages - 1 // every page but the cover
	if gotTop != want {
		t.Errorf("%d top edge bar(s) for %d page(s); want %d — one per page except "+
			"the cover", gotTop, res.Pages, want)
	}
	if gotBottom != want {
		t.Errorf("%d bottom edge bar(s); want %d", gotBottom, want)
	}

	// And the template must carry the same two, under the same condition.
	tex, err := os.ReadFile("skel/preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	ts := string(tex)
	for _, want := range []string{
		`\AddToShipoutPictureBG`, `\ifnum\value{page}>1`,
		`\AtPageUpperLeft`, `\AtPageLowerLeft`,
	} {
		if !strings.Contains(ts, want) {
			t.Errorf("the template has no %s, so a real engine draws no edge bars", want)
		}
	}

	// THE TWO HEIGHTS HAVE TO AGREE, and nothing noticed when they did not: a
	// falsification that set the template's band to 1.5mm while the renderer
	// kept 15mm passed, because the checks above only ask whether the machinery
	// is PRESENT. Pinned in both files now, the way the cover's landmarks are.
	gocode, err := os.ReadFile("../texpdf/blocks.go")
	if err != nil {
		t.Fatal(err)
	}
	foot := between(t, string(gocode), "func (r *renderer) drawFooters()", "\n}")
	for _, pair := range []struct{ tex, golang, what string }{
		{`\setlength{\rdFootBand}{15mm}`, "footBand = 15 * Mm", "the foot band height"},
		{`\setlength{\rdEdgeBar}{1.5mm}`, "bar := 1.5 * Mm", "the top bar height"},
	} {
		if !strings.Contains(ts, pair.tex) {
			t.Errorf("the template does not set %s to the shared value (%s)",
				pair.what, pair.tex)
		}
		if !strings.Contains(foot, pair.golang) {
			t.Errorf("the renderer does not use the shared value for %s (%s)",
				pair.what, pair.golang)
		}
	}
}

// The section mark hangs in the margin in BOTH renderers. Drawn inline it pushed
// the number right in TeX and sat ON TOP of it in the console, which is what
// made hanging the right answer rather than a preference.
func TestSectionMarkHangsInTheMarginInBothRenderers(t *testing.T) {
	tex, err := os.ReadFile("skel/preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tex), `\makebox[0pt][r]{\textcolor{rdcoveraccent}`) {
		t.Error("the template sets the section mark inline; it has to hang so the text " +
			"block keeps its edge and both renderers agree")
	}

	gocode, err := os.ReadFile("../texpdf/blocks.go")
	if err != nil {
		t.Fatal(err)
	}
	head := between(t, string(gocode), "func (r *renderer) heading(", "\n\tr.push()")
	if !strings.Contains(head, "r.x0-2.2*Mm") {
		t.Error("the built-in renderer does not offset the section mark into the margin; " +
			"at r.x0 it is drawn over the section number")
	}
}

// ── the TLP marking ─────────────────────────────────────────────────────────

// A TLP level is its own field, not part of the classification string, because
// FIRST's TLP 2.0 defines five levels and asks for the label to be shown in its
// own colour — so the renderers have to KNOW the level rather than parse a
// sentence an operator typed.
func TestTLPIsItsOwnFieldWithTheStandardColour(t *testing.T) {
	var b reportdoc.Branding
	b.Normalize("acme-2026")

	// The default is the most restrictive level: an under-marked report is a
	// disclosure, an over-marked one is an inconvenience.
	if b.TLP != "RED" {
		t.Errorf("TLP defaults to %q, want RED", b.TLP)
	}
	if got := b.TLPLabel(); got != "TLP:RED" {
		t.Errorf("TLPLabel() = %q, want TLP:RED", got)
	}

	cfg := b.TexConfig()
	for _, want := range []string{
		`\def\rdTLP{TLP:RED}`,
		`\definecolor{rdtlp}{HTML}{FF2B2B}`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.tex does not contain %q", want)
		}
	}

	// A level nobody recognises is dropped rather than printed: a reader trusts
	// a marking, so a wrong one is worse than none.
	for _, bad := range []string{"PURPLE", "tlp:red", "SECRET", "RED!"} {
		var x reportdoc.Branding
		x.TLP = bad
		x.Normalize("acme-2026")
		if bad == "tlp:red" {
			// Case and spacing are normalised, not rejected.
			if x.TLP != "RED" {
				t.Errorf("TLP %q normalised to %q, want RED", bad, x.TLP)
			}
			continue
		}
		if x.TLP != "" {
			t.Errorf("TLP %q survived as %q; an unrecognised level must be dropped",
				bad, x.TLP)
		}
	}

	// Every standard level has a colour, and the palette cannot change it: an
	// operator re-branding the report must not be able to turn RED amber.
	for _, lvl := range []string{"CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"} {
		var x reportdoc.Branding
		x.TLP = lvl
		x.ColorAccent = "#00FF00"
		x.CoverAccent = "#00FF00"
		x.Normalize("acme-2026")
		cfg := x.TexConfig()
		if !strings.Contains(cfg, `\definecolor{rdtlp}{HTML}{`) {
			t.Errorf("%s: config.tex defines no rdtlp colour", lvl)
		}
		if strings.Contains(cfg, `\definecolor{rdtlp}{HTML}{00FF00}`) {
			t.Errorf("%s: the TLP colour followed the palette", lvl)
		}
	}
}

// The marking must be on EVERY page in the standard colour — the cover's line and
// the running foot — because a label shown red on page 1 and grey on page 4
// reads as decoration rather than as a marking.
func TestTLPLabelIsOnEveryPageInItsOwnColour(t *testing.T) {
	res := compileCover(t, coverBranding(),
		map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()})
	stream := pdfText(t, res.PDF)

	// FF2B2B as a PDF fill colour, then the label within the next few operators.
	re := regexp.MustCompile(`1\.0000 0\.1686 0\.1686 rg[^(]{0,120}\(TLP:RED\)`)
	got := len(re.FindAllString(stream, -1))
	if got != res.Pages {
		t.Errorf("the TLP label is drawn in its own colour on %d of %d pages; it belongs "+
			"on all of them — the cover's line and every running foot", got, res.Pages)
	}
}

// ── one type family for both engines ────────────────────────────────────────

// The console's renderer draws with the PDF base-14 faces — Helvetica and
// Courier — and the template used Computer Modern, so one project compiled two
// ways produced a serif document and a sans one. helvet and courier are URW's
// metric-compatible clones and ship with every TeX distribution.
//
// PINNED ON BOTH SIDES, because a template that quietly goes back to Computer
// Modern is exactly the kind of drift nobody notices until a client has two
// PDFs. What this does NOT fix is pagination: measured, the same project is 8
// pages in the console and 7 in TeX before and after, so the family is a
// house-style question and the page count is a line-breaking one.
func TestBothEnginesSelectTheSameTypeFamilies(t *testing.T) {
	tex, err := os.ReadFile("skel/preamble.tex")
	if err != nil {
		t.Fatal(err)
	}
	ts := stripComments(string(tex), "%")
	for _, want := range []string{
		`\usepackage{helvet}`,
		`\usepackage{courier}`,
		`\renewcommand{\familydefault}{\sfdefault}`,
	} {
		if !strings.Contains(ts, want) {
			t.Errorf("the template does not select the console's own faces: %s missing", want)
		}
	}

	// And the renderer must still be drawing with them.
	metrics, err := os.ReadFile("../texpdf/metrics.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"Helvetica"`, `"Courier"`} {
		if !strings.Contains(string(metrics), want) {
			t.Errorf("the renderer no longer uses %s, so the template now matches "+
				"nothing", want)
		}
	}
}

// "--" is the T1 input ligature for an en dash, in \texttt as well as in prose:
// measured, "foo --recursive" reached the page as "foo –recursive". A reader who
// retypes a flag out of the deliverable types the wrong thing.
func TestHyphenRunsSurviveBothEngines(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"foo --recursive", `foo -{}-recursive`},
		{"a -- b", `a -{}- b`},
		{"x---y", `x-{}-{}-y`},
		{"single-hyphen", "single-hyphen"},
	} {
		if got := reportdoc.EscapeTeX(c.in); got != c.want {
			t.Errorf("EscapeTeX(%q) = %q, want %q", c.in, got, c.want)
		}
	}

	// And the console must draw two hyphens, not the guard. The cover is the
	// path that got this wrong: it writes positioned strings, so the empty group
	// reached the page as "-{}-jitter" until unescapeTeX learned to drop it.
	b := coverBranding()
	b.C2 = "mesh/HTTPS --jitter 30%"
	b.Normalize("cover-test")
	res := compileCover(t, b,
		map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()})
	page := pdfText(t, res.PDF)
	if strings.Contains(page, "-{}-") {
		t.Error("the cover printed the ligature guard literally: unescapeTeX is not " +
			"dropping the empty group")
	}
	if !strings.Contains(page, "--jitter") {
		t.Error("the cover does not show \"--jitter\"; the flag lost a hyphen or the " +
			"guard swallowed one")
	}
}

// ── a project older than the macros it now receives ─────────────────────────

// preamble.tex is AUTHORED: written once when a project is created, and neither
// Sync nor a re-brand ever rewrites it — an operator is invited to edit it. So a
// project scaffolded before \ding and \rdImage existed keeps a preamble that
// defines neither, while the escaper and Sync happily emit both.
//
// MEASURED, not hypothetical: such a project, re-synced and compiled with
// tectonic, stopped at "Undefined control sequence" on \ding{51} and produced no
// PDF at all. config.tex is the one file a re-sync always rewrites, so that is
// where the fallbacks live.
func TestConfigTexCarriesFallbacksForOlderProjects(t *testing.T) {
	var b reportdoc.Branding
	b.Normalize("acme-2026")
	cfg := b.TexConfig()

	for _, want := range []string{
		`\providecommand{\rdMissingAsset}`,
		`\providecommand{\rdImage}`,
		`\providecommand{\ding}`,
		`\IfFileExists{#2}`, // the fallback must not be a bare \includegraphics
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config.tex has no %s, so a project older than the macro gets "+
				"\"Undefined control sequence\" and no PDF", want)
		}
	}

	// \providecommand, not \newcommand: an up-to-date preamble has to win.
	if strings.Contains(cfg, `\newcommand{\rdImage}`) ||
		strings.Contains(cfg, `\newcommand{\ding}`) {
		t.Error("config.tex uses \\newcommand for a compatibility fallback; in a current " +
			"project that is a redefinition, and with pifont loaded it is an error")
	}

	// main.tex must input the preamble FIRST, which is what makes
	// \providecommand a no-op in a current project.
	files, err := reportdoc.Scaffold(b)
	if err != nil {
		t.Fatal(err)
	}
	var main string
	for _, f := range files {
		if f.Path == reportdoc.MainTeX {
			main = f.Body
		}
	}
	ip := strings.Index(main, `\input{preamble}`)
	ic := strings.Index(main, `\input{config}`)
	if ip < 0 || ic < 0 {
		t.Fatalf("main.tex does not input both preamble and config (%d, %d)", ip, ic)
	}
	if ip > ic {
		t.Error("main.tex inputs config before preamble, so the fallbacks would " +
			"shadow the real definitions")
	}

	// And the console must still DRAW the pictograph rather than the fallback:
	// \ding has a native case, and the fallback must not shadow it.
	fm := map[string]string{}
	for _, f := range files {
		fm[f.Path] = f.Body
	}
	fm["content/70-findings.tex"] = "\\section{Findings}\n\nStatus " +
		reportdoc.EscapeTeX("✓ ok") + ".\n"
	opt := texpdf.DefaultOptions()
	opt.Files = fm
	opt.Assets = map[string][]byte{reportdoc.DefaultLogoPath: reportdoc.DefaultLogo()}
	eng, err := texpdf.FindEngine("")
	if err != nil {
		t.Fatal(err)
	}
	res, err := texpdf.Compile(eng, opt)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if strings.Contains(pdfText(t, res.PDF), "[?]") {
		t.Error("the console drew the compatibility fallback instead of the glyph; " +
			"config.tex's \\providecommand is shadowing the native \\ding")
	}
}

// The cover is a template file of its own, beside the chapters, and it is
// AUTHORED — Sync and a re-brand must never rewrite it.
//
// It was inside preamble.tex, which is where packages and page geometry live and
// not where anyone looks for a design. The one page a client sees first is also
// the one an engagement is most likely to want changed.
func TestCoverIsItsOwnAuthoredTemplateFile(t *testing.T) {
	var b reportdoc.Branding
	b.Normalize("acme-2026")
	files, err := reportdoc.Scaffold(b)
	if err != nil {
		t.Fatal(err)
	}
	var cover, preamble, main string
	for _, f := range files {
		switch f.Path {
		case "cover.tex":
			cover = f.Body
			if f.Kind != reportdoc.KindAuthored {
				t.Errorf("cover.tex is %v, want authored: a generated cover would be "+
					"overwritten the next time an operator pressed Sync", f.Kind)
			}
		case "preamble.tex":
			preamble = f.Body
		case reportdoc.MainTeX:
			main = f.Body
		}
	}
	if cover == "" {
		t.Fatal("no cover.tex in the scaffolded project")
	}
	if reportdoc.IsGenerated("cover.tex") {
		t.Error("cover.tex counts as generated, so the editor would refuse a write to it")
	}

	// The definition has to be in cover.tex and NOT left behind in the preamble.
	if !strings.Contains(cover, `\newcommand{\rdTitlePage}`) {
		t.Error("cover.tex does not define \\rdTitlePage")
	}
	if strings.Contains(preamble, `\newcommand{\rdTitlePage}`) {
		t.Error("preamble.tex still defines \\rdTitlePage; two definitions is an error " +
			"in TeX and a silent divergence in the console")
	}

	// And main.tex must input it AFTER config.tex, because every word the cover
	// prints is an identity macro from there, and BEFORE it is used.
	ic := strings.Index(main, `\input{config}`)
	iv := strings.Index(main, `\input{cover}`)
	iu := strings.Index(main, `\rdTitlePage`)
	if iv < 0 {
		t.Fatal("main.tex never inputs cover.tex")
	}
	if iv < ic {
		t.Error("main.tex inputs the cover before config.tex, so its identity macros " +
			"are not defined yet")
	}
	if iu < iv {
		t.Error("main.tex calls \\rdTitlePage before inputting the cover that defines it")
	}
}
