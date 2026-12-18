package texpdf

// Tests for the LaTeX coverage survey, and for the scanner bug it uncovered.

import (
	"strings"
	"testing"
)

func findConstruct(res SurveyResult, name string) (Construct, bool) {
	for _, c := range res.Constructs {
		if c.Name == name {
			return c, true
		}
	}
	return Construct{}, false
}

// The survey's verdict must be the RENDERER'S verdict, for both answers. If
// this inverts, the tool is worse than nothing: it would send someone to
// implement what already works.
func TestSurveyVerdictComesFromTheRenderer(t *testing.T) {
	res := Survey(map[string]string{
		"main.tex": `\begin{document}
\section{Head}
\textbf{bold} and \texttt{mono}.
\begin{itemize}\item one\end{itemize}
\begin{tcolorbox}boxed\end{tcolorbox}
\end{document}`,
	})

	for _, name := range []string{"section", "textbf", "texttt"} {
		c, ok := findConstruct(res, name)
		if !ok {
			t.Fatalf("the survey did not find \\%s at all", name)
		}
		if !c.Supported {
			t.Errorf("\\%s is implemented but reported as a gap", name)
		}
	}
	if c, ok := findConstruct(res, "tcolorbox"); !ok || c.Supported {
		t.Errorf("tcolorbox is not implemented but was not reported: %+v", c)
	}
}

// \item outside a list IS reported by the renderer, correctly — so a survey
// that probes it bare measures its own probe. This was a false negative in the
// first version, and it sat at the top of the work queue.
func TestSurveyProbesContextDependentMacrosInContext(t *testing.T) {
	res := Survey(map[string]string{
		"main.tex": `\begin{document}
\begin{itemize}
  \item one
  \item two
\end{itemize}
\end{document}`,
	})
	c, ok := findConstruct(res, "item")
	if !ok {
		t.Fatal("the survey did not find \\item")
	}
	if !c.Supported {
		t.Errorf("\\item was reported as a gap although lists render: %q", c.Note)
	}
	if c.Uses != 2 {
		t.Errorf("counted %d uses of \\item, want 2", c.Uses)
	}
}

// A macro the document defines itself is neither a gap nor a renderer feature.
// Counting the template's own \rd… vocabulary as missing buried the real gaps
// under thirty red herrings.
func TestSurveySeparatesTheCorpusOwnMacros(t *testing.T) {
	res := Survey(map[string]string{
		"config.tex": `\def\rdCompany{Acme}` + "\n" + `\def\rdTitle{Report}`,
		"main.tex": `\begin{document}
\rdCompany{} and \rdTitle{} and \rdCompany{} again.
\end{document}`,
	})

	c, ok := findConstruct(res, "rdCompany")
	if !ok {
		t.Fatal("the survey did not find \\rdCompany")
	}
	if !c.DefinedHere {
		t.Error("a \\def'd macro was not recognised as defined by the corpus")
	}
	if c.Unknown {
		t.Error("a defined macro was also marked unknown")
	}
	for _, g := range res.Gaps() {
		if g.Name == "rdCompany" || g.Name == "rdTitle" {
			t.Errorf("%s appears in the work queue although the corpus defines it", g.Name)
		}
	}
	// Its uses must not inflate or deflate coverage either way.
	if res.DefinedUses < 3 {
		t.Errorf("DefinedUses = %d, want at least 3", res.DefinedUses)
	}
}

// The same macro WITHOUT its definition is "unknown", not "unimplemented" —
// the usual cause being a survey of one chapter rather than of a project.
func TestSurveyMarksUndefinedProjectMacrosAsUnknown(t *testing.T) {
	res := Survey(map[string]string{
		"chapter.tex": `\begin{document}\rdCompany{} wrote this.\end{document}`,
	})
	c, ok := findConstruct(res, "rdCompany")
	if !ok {
		t.Fatal("the survey did not find \\rdCompany")
	}
	if !c.Unknown {
		t.Error("an undefined project macro was not marked unknown")
	}
	if res.UnknownUses() == 0 {
		t.Error("UnknownUses() is zero although an unknown macro was found")
	}
}

// Two bodies exist that the renderer never reads: the TikZ fallback of
// \rdFigure (it draws from the data sidecar) and the body of a parameterised
// \newcommand (never expanded). Surveying them made the first run 72% noise.
func TestSurveyIgnoresBodiesTheRendererNeverReads(t *testing.T) {
	res := Survey(map[string]string{
		"main.tex": `\newcommand{\rdSeverity}[1]{\colorbox{red}{\textcolor{white}{#1}}}
\begin{document}
\rdFigure{severitypie}{\begin{tikzpicture}\foreach \x in {1,2}{\fill (0,0) circle (1pt);}\end{tikzpicture}}
\end{document}`,
	})
	for _, name := range []string{"foreach", "fill", "colorbox", "textcolor"} {
		if c, ok := findConstruct(res, name); ok {
			t.Errorf("\\%s was surveyed although the renderer never reads that body "+
				"(%d use(s), supported=%v)", name, c.Uses, c.Supported)
		}
	}
	// The figure itself IS surveyed — it is a construct the renderer reads.
	if _, ok := findConstruct(res, "rdFigure"); !ok {
		t.Error("\\rdFigure itself was not surveyed")
	}
}

// Coverage is about how much of the DOCUMENT is handled, not how many distinct
// features exist: one unsupported construct used four hundred times matters
// more than forty used once.
func TestSurveyCoverageWeightsByUse(t *testing.T) {
	res := Survey(map[string]string{
		"main.tex": `\begin{document}
\textbf{a} \textbf{b} \textbf{c} \textbf{d} \textbf{e} \textbf{f} \textbf{g} \textbf{h} \textbf{i}
\begin{tcolorbox}one\end{tcolorbox}
\end{document}`,
	})
	if got := res.Coverage(); got < 0.8 || got > 0.95 {
		t.Errorf("Coverage() = %.3f for 9 supported and 1 unsupported use", got)
	}
	empty := Survey(map[string]string{"main.tex": `\begin{document}plain\end{document}`})
	if empty.Coverage() != 1 {
		t.Errorf("a document with no constructs has coverage %.3f, want 1", empty.Coverage())
	}
}

// THE BUG THE SURVEY FOUND. In \newcommand{\tool}[1]{\texttt{#1}} the optional
// argument sits BETWEEN the two mandatory ones, and the scanner only looked for
// it before the first. The body was therefore never captured and leaked onto
// the page as "[1]#1" — invisible in the preamble, where the template keeps its
// definitions, and printed for anyone declaring a shorthand mid-chapter.
func TestParameterisedNewcommandInTheBodyLeaksNothing(t *testing.T) {
	res := mustRender(t, map[string]string{
		"main.tex": `\begin{document}
Vor der Definition.
\newcommand{\tool}[1]{\texttt{#1}}
Nach der Definition: \tool{mein-werkzeug} laeuft.
\end{document}`,
	}, nil)
	text := extractText(t, res.PDF)

	if strings.Contains(text, "[1]") {
		t.Errorf("the parameter count leaked onto the page: %q", text)
	}
	if strings.Contains(text, "#1") {
		t.Errorf("an unexpanded parameter placeholder reached the page: %q", text)
	}
	// The sentence and the macro's argument must both survive.
	if !strings.Contains(text, "Nach der Definition: mein-werkzeug laeuft.") {
		t.Errorf("the sentence using the macro is wrong: %q", text)
	}
	// And the operator is told the macro was not expanded.
	if !strings.Contains(strings.Join(res.Unsupported, " "), "not expanded") {
		t.Errorf("the log does not say the macro body was not expanded: %v", res.Unsupported)
	}
}

// A definition whose body carries a placeholder must never be stored, even
// when the parameter count is missing — TeX's own \def parameter-text form has
// no [n] to read.
func TestDefWithAPlaceholderIsNotStored(t *testing.T) {
	res := mustRender(t, map[string]string{
		"main.tex": `\begin{document}
\def\sev{#1 severity}
Text \sev{} more text.
\end{document}`,
	}, nil)
	if text := extractText(t, res.PDF); strings.Contains(text, "#1") {
		t.Errorf("a \\def body with a placeholder reached the page: %q", text)
	}
}
