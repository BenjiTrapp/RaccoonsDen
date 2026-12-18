package texpdf

// Tests for compile diagnostics — the "click the error, land on the line" loop.

import (
	"strings"
	"testing"
)

// The positions must be RIGHT, and that is the whole value: an editor that
// jumps confidently to the wrong line is worse than one that does not jump.
// Every number below was wrong at some point during development, each for a
// different reason, which is why they are all pinned.
func TestBuiltinDiagnosticsPointAtTheRightFileAndLine(t *testing.T) {
	res := mustRender(t, map[string]string{
		"main.tex": `\begin{document}
Erste Zeile.
\input{content/kapitel}
\input{content/fehlt}
\end{document}`,
		"content/kapitel.tex": `Kapitel Zeile eins.
Zeile zwei.
\begin{tcolorbox}nicht unterstuetzt\end{tcolorbox}
Zeile vier.
\includegraphics{assets/fehlt.png}
Eine Fussnote\footnote{hier}.
\ref{gibtsnicht}
`,
	}, nil)

	got := map[string]string{}
	for _, d := range res.Diagnostics {
		// Index by a distinctive fragment of the message.
		switch {
		case strings.Contains(d.Message, "tcolorbox"):
			got["tcolorbox"] = d.Location()
		case strings.Contains(d.Message, "footnote"):
			got["footnote"] = d.Location()
		case strings.Contains(d.Message, "includegraphics"):
			got["image"] = d.Location()
		case strings.Contains(d.Message, "\\ref{"):
			got["ref"] = d.Location()
		case strings.Contains(d.Message, "\\input{"):
			got["input"] = d.Location()
		}
	}

	want := map[string]string{
		// An environment inside an included chapter: the chapter, not main.tex.
		"tcolorbox": "content/kapitel.tex:3",
		// A macro whose own ARGUMENT is walked before the note is recorded.
		// This reported line 1 until the argument scan was marked
		// position-less, because the inner walk adopted the argument's offsets.
		"footnote": "content/kapitel.tex:6",
		"image":    "content/kapitel.tex:5",
		"ref":      "content/kapitel.tex:7",
		// A failure in the ENTRY file, after a successful include has already
		// switched the current file and switched it back.
		"input": "main.tex:4",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s diagnostic is at %q, want %q", k, got[k], w)
		}
	}
	if len(res.Diagnostics) != len(want) {
		t.Errorf("got %d diagnostics, want %d: %+v", len(res.Diagnostics), len(want), res.Diagnostics)
	}
	for _, d := range res.Diagnostics {
		if d.Engine != EngineBuiltin {
			t.Errorf("a diagnostic does not name its engine: %+v", d)
		}
	}
}

// A real engine's log is parsed into the same shape. The patterns were written
// against an actual tectonic run; this pins them against that output rather
// than against a memory of what TeX logs look like.
func TestParseEngineLogRecognisesTheRealFormats(t *testing.T) {
	known := map[string]string{
		"main.tex":            "x",
		"content/kapitel.tex": "y",
		"kapitel.tex":         "z",
	}

	// tectonic's own format: file without extension.
	diags := ParseEngineLog("note: Running TeX ...\n"+
		"error: kapitel:2: Undefined control sequence\n", "tectonic", known)
	if len(diags) != 1 {
		t.Fatalf("tectonic format: got %d diagnostics: %+v", len(diags), diags)
	}
	if diags[0].Location() != "kapitel.tex:2" || diags[0].Severity != SevError {
		t.Errorf("tectonic format parsed as %+v", diags[0])
	}

	// -file-line-error, as pdflatex and latexmk emit it.
	diags = ParseEngineLog("./content/kapitel.tex:12: Missing $ inserted\n", "pdflatex", known)
	if len(diags) != 1 || diags[0].Location() != "content/kapitel.tex:12" {
		t.Errorf("file-line format parsed as %+v", diags)
	}

	// The classic format: no file on the error line, the number arrives later,
	// and the file has to come from the "(kapitel" the engine printed earlier.
	diags = ParseEngineLog("(main.tex (kapitel\n"+
		"! Undefined control sequence.\n"+
		"l.2 ...kommt ein Fehler: \\nicht\n", "xelatex", known)
	if len(diags) != 1 {
		t.Fatalf("classic format: got %d: %+v", len(diags), diags)
	}
	if diags[0].Line != 2 || diags[0].File != "kapitel.tex" {
		t.Errorf("classic format parsed as %+v", diags[0])
	}
	if strings.HasSuffix(diags[0].Message, ".") {
		t.Errorf("the trailing full stop was not trimmed: %q", diags[0].Message)
	}

	// A LaTeX warning with an input line.
	diags = ParseEngineLog("(main.tex\n"+
		"LaTeX Warning: Reference `sec:x' undefined on input line 42.\n", "xelatex", known)
	if len(diags) != 1 || diags[0].Severity != SevWarning || diags[0].Line != 42 {
		t.Errorf("warning parsed as %+v", diags)
	}

	// An overfull box is INFO, not a warning: a long report has dozens and
	// promoting them would bury the errors.
	diags = ParseEngineLog("(main.tex\n"+
		"Overfull \\hbox (12.34pt too wide) in paragraph at lines 10--12\n", "xelatex", known)
	if len(diags) != 1 || diags[0].Severity != SevInfo || diags[0].Line != 10 {
		t.Errorf("overfull box parsed as %+v", diags)
	}
}

// The engine's own bundle must stay out of the list: a diagnostic pointing at
// a .sty inside someone else's package is one the operator cannot act on, and
// a tectonic log mentions hundreds of them.
func TestParseEngineLogIgnoresFilesOutsideTheProject(t *testing.T) {
	known := map[string]string{"main.tex": "x"}
	diags := ParseEngineLog(
		"error: /usr/local/texlive/tex/latex/tcolorbox/tcolorbox.sty:412: Something\n"+
			"./tcolorbox.sty:99: Package error\n"+
			"error: main:7: a real one\n", "tectonic", known)

	for _, d := range diags {
		if strings.Contains(d.File, "texlive") || strings.HasSuffix(d.File, ".sty") {
			t.Errorf("a diagnostic points outside the project: %+v", d)
		}
	}
	found := false
	for _, d := range diags {
		if d.Location() == "main.tex:7" {
			found = true
		}
	}
	if !found {
		t.Errorf("the project's own diagnostic was dropped: %+v", diags)
	}
}

// Duplicates: tectonic reports the same fault twice, once in its own format and
// once inside the engine transcript it quotes.
func TestParseEngineLogDeduplicates(t *testing.T) {
	known := map[string]string{"main.tex": "x"}
	diags := ParseEngineLog(
		"error: main:2: Undefined control sequence\n"+
			"(main.tex\n"+
			"! Undefined control sequence.\n"+
			"l.2 \\foo\n", "tectonic", known)
	if len(diags) != 1 {
		t.Errorf("the same fault was reported %d times: %+v", len(diags), diags)
	}
}

// Packages: the question behind "can I install plugins".
func TestPackagesSeparateNativeFromNeedsEngine(t *testing.T) {
	pkgs := Packages(map[string]string{
		"main.tex": `\usepackage[utf8]{inputenc}
\usepackage{xcolor,graphicx}
\usepackage{tcolorbox}
\RequirePackage{eso-pic}`,
	})
	byName := map[string]Package{}
	for _, p := range pkgs {
		byName[p.Name] = p
	}
	for _, n := range []string{"inputenc", "xcolor", "graphicx", "tcolorbox", "eso-pic"} {
		if _, ok := byName[n]; !ok {
			t.Errorf("%s was not detected", n)
		}
	}
	if !byName["xcolor"].Builtin || !byName["graphicx"].Builtin {
		t.Error("a natively-covered package was reported as needing an engine")
	}
	if byName["tcolorbox"].Builtin || byName["eso-pic"].Builtin {
		t.Error("a package the renderer cannot provide was reported as native")
	}
	if byName["inputenc"].Options != "utf8" {
		t.Errorf("options were lost: %+v", byName["inputenc"])
	}
	// The actionable half comes first.
	if len(pkgs) > 0 && pkgs[0].Builtin {
		t.Errorf("the list does not put the packages needing an engine first: %+v", pkgs[0])
	}
	// Every entry explains itself; a bare name helps nobody.
	for _, p := range pkgs {
		if strings.TrimSpace(p.Note) == "" {
			t.Errorf("%s has no explanation", p.Name)
		}
	}
}
