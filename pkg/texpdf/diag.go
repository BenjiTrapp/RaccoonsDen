package texpdf

// Diagnostics: a compile message with a place to go.
//
// WHY THIS IS THE FEATURE AND NOT THE LOG. The loop that makes a LaTeX editor
// usable is "something is wrong → click → land on the line". Everything else is
// garnish. Until now a compile produced a blob of log text, which is what you
// get from a terminal and is precisely the part Overleaf replaced.
//
// TWO SOURCES, ONE SHAPE. The built-in renderer knows where it was when it met
// something it could not do, because the scanner tracks line numbers. A real
// engine says so in its log, in one of several formats depending on which
// engine and which flags. Both end up as []Diagnostic so the editor does not
// need to know which engine ran — and so switching engines does not silently
// lose the ability to jump to an error.
//
// WRITTEN AGAINST REAL OUTPUT. The patterns below were taken from an actual
// tectonic run on a deliberately broken document, not from memory of what TeX
// logs look like. The formats differ more than one would expect: tectonic
// reports "error: kapitel:2: Undefined control sequence" with the extension
// stripped, while the engine underneath it writes the classic "! Undefined
// control sequence." followed by "l.2 <context>" with no file name at all.

import (
	"regexp"
	"strconv"
	"strings"
)

// Severity levels, ordered by how much they should interrupt someone.
const (
	SevError   = "error"
	SevWarning = "warning"
	SevInfo    = "info"
)

// Diagnostic is one compile message, with the place it refers to when there is
// one.
type Diagnostic struct {
	// File is project-relative ("content/40-narrative.tex"), or "" when the
	// engine did not say.
	File string `json:"file,omitempty"`
	// Line is 1-based; 0 means the message is not about a particular line.
	Line int `json:"line,omitempty"`
	// Severity is SevError, SevWarning or SevInfo.
	Severity string `json:"severity"`
	// Message is the engine's own wording, trimmed. Not rewritten: an operator
	// searching the web for a TeX error needs the string TeX produced.
	Message string `json:"message"`
	// Engine names who said it, because the two engines disagree about what is
	// worth saying.
	Engine string `json:"engine,omitempty"`
}

// Location renders "file:line" for display, or "" when unknown.
func (d Diagnostic) Location() string {
	if d.File == "" {
		return ""
	}
	if d.Line <= 0 {
		return d.File
	}
	return d.File + ":" + strconv.Itoa(d.Line)
}

var (
	// tectonic: "error: kapitel:2: Undefined control sequence"
	// Also matches its warnings. The file name has no extension.
	reTectonic = regexp.MustCompile(`^(error|warning):\s+([^\s:][^:]*):(\d+):\s*(.*)$`)
	// -file-line-error (pdflatex/latexmk): "./content/x.tex:12: Missing $"
	reFileLine = regexp.MustCompile(`^\.?/?([^\s:]+\.(?:tex|sty|cls|bib)):(\d+):\s*(.*)$`)
	// classic TeX: "! Undefined control sequence." then "l.2 \foo"
	reBang = regexp.MustCompile(`^!\s+(.*)$`)
	reLDot = regexp.MustCompile(`^l\.(\d+)\s*(.*)$`)
	// "LaTeX Warning: Reference `x' undefined on input line 12."
	reLatexWarn = regexp.MustCompile(`^(?:LaTeX|Package|Class)\s*(?:\w+\s*)?Warning:\s*(.*?)(?:\s+on input line (\d+))?\.?$`)
	// "Overfull \hbox (12.3pt too wide) in paragraph at lines 10--12"
	reOverfull = regexp.MustCompile(`^(Overfull|Underfull)\s+\\[hv]box\s*\((.*?)\).*?at lines? (\d+)`)
	// The engine announces which file it is reading as "(main.tex" / "(kapitel".
	reOpenFile = regexp.MustCompile(`\(\.?/?([A-Za-z0-9_./-]+)`)
	// tectonic's error/warning lines WITHOUT a file:line. These carry the
	// fatal ones — "error: the external tool exited with an error code" — and
	// leaving them out was the defect that mattered most: a failed compile
	// showed forty harmless overfull boxes and not one word about the cause.
	reBarePrefixed = regexp.MustCompile(`^(error|warning):\s+(.*)$`)
	// An external tool's own error, as biber and makeindex report it.
	reToolError = regexp.MustCompile(`^(?:ERROR|FATAL)\s*-\s*(.*)$`)
	// Noise from the driver: which tool it is about to run, what it wrote.
	reDriverNote = regexp.MustCompile(`^note:\s`)
)

// isTypesettingRemark reports whether a message is an over/underfull box.
//
// These are downgraded to SevInfo even when the ENGINE calls them warnings,
// and that is a deliberate disagreement with the engine: a forty-page report
// produces dozens, almost all harmless, and leaving them at warning level is
// what buried a fatal biber error under forty entries in the console's own
// diagnostics list. Severity here means "how much should this interrupt the
// operator", which is not the same question the engine was answering.
func isTypesettingRemark(msg string) bool {
	return strings.HasPrefix(msg, "Overfull ") || strings.HasPrefix(msg, "Underfull ") ||
		strings.HasPrefix(msg, "Missing character:") ||
		strings.HasPrefix(msg, "could not represent character")
}

// ParseEngineLog turns an external engine's log into diagnostics.
//
// known is the set of project paths, used to turn an extension-less name
// ("kapitel") back into a real file ("kapitel.tex") and to reject the engine's
// own installation paths — a log mentions hundreds of .sty files from the
// bundle, and a diagnostic pointing into someone else's package is noise unless
// the operator can open it, which they cannot.
func ParseEngineLog(log, engine string, known map[string]string) []Diagnostic {
	var out []Diagnostic
	lines := strings.Split(log, "\n")

	// The most recently opened project file, for the classic format that
	// reports a line number with no file.
	current := ""
	seen := map[string]bool{}

	add := func(d Diagnostic) {
		d.Engine = engine
		d.Message = strings.TrimSpace(d.Message)
		if d.Message == "" {
			return
		}
		if isTypesettingRemark(d.Message) {
			d.Severity = SevInfo
		}
		// De-duplicate: tectonic reports the same fault twice, once in its own
		// format and once inside the engine transcript it quotes.
		key := d.Severity + "|" + d.File + "|" + strconv.Itoa(d.Line) + "|" + d.Message
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, d)
	}

	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Track which project file the engine is reading.
		for _, m := range reOpenFile.FindAllStringSubmatch(line, -1) {
			if p, ok := resolveProjectPath(m[1], known); ok {
				current = p
			}
		}

		if m := reTectonic.FindStringSubmatch(trimmed); m != nil {
			sev := SevError
			if m[1] == "warning" {
				sev = SevWarning
			}
			file, _ := resolveProjectPath(m[2], known)
			add(Diagnostic{File: file, Line: atoi(m[3]), Severity: sev, Message: m[4]})
			continue
		}
		if m := reFileLine.FindStringSubmatch(trimmed); m != nil {
			if file, ok := resolveProjectPath(m[1], known); ok {
				add(Diagnostic{File: file, Line: atoi(m[2]), Severity: SevError, Message: m[3]})
				continue
			}
		}
		if m := reBang.FindStringSubmatch(trimmed); m != nil {
			// The line number arrives a few lines later as "l.<n>".
			ln := 0
			for j := i + 1; j < len(lines) && j < i+6; j++ {
				if lm := reLDot.FindStringSubmatch(strings.TrimSpace(lines[j])); lm != nil {
					ln = atoi(lm[1])
					break
				}
			}
			add(Diagnostic{File: current, Line: ln, Severity: SevError,
				Message: strings.TrimSuffix(m[1], ".")})
			continue
		}
		if m := reBarePrefixed.FindStringSubmatch(trimmed); m != nil {
			// No file and no line: a message about the run as a whole. The
			// fatal ones live here, so they must not be dropped for lacking a
			// position — "produced no PDF" with no reason is the worst
			// possible compile result.
			sev := SevError
			if m[1] == "warning" {
				sev = SevWarning
			}
			add(Diagnostic{Severity: sev, Message: m[2]})
			continue
		}
		if reDriverNote.MatchString(trimmed) {
			continue // "note: Running TeX ...", "note: Writing ..." — progress, not a finding
		}
		if m := reLatexWarn.FindStringSubmatch(trimmed); m != nil {
			add(Diagnostic{File: current, Line: atoi(m[2]), Severity: SevWarning, Message: m[1]})
			continue
		}
		if m := reToolError.FindStringSubmatch(trimmed); m != nil {
			// biber, makeindex and friends run as external tools under
			// tectonic. Their failure aborts the compile, so it is an error
			// about the document even though it names no line.
			add(Diagnostic{Severity: SevError, Message: m[1]})
			continue
		}
		if m := reOverfull.FindStringSubmatch(trimmed); m != nil {
			// Informational on purpose. An overfull box is a typesetting
			// remark, and promoting it to a warning would bury the errors —
			// a long report has dozens and they are almost all harmless.
			add(Diagnostic{File: current, Line: atoi(m[3]), Severity: SevInfo,
				Message: m[1] + " box (" + m[2] + ")"})
			continue
		}
	}
	return out
}

// resolveProjectPath maps a name from a log back onto a project file. It
// returns false for anything not in the project, which is how the engine's own
// bundle (hundreds of .sty and .tfm files) is kept out of the editor's error
// list: a diagnostic the operator cannot navigate to is not a diagnostic.
func resolveProjectPath(name string, known map[string]string) (string, bool) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "./")
	if name == "" || known == nil {
		return "", false
	}
	if _, ok := known[name]; ok {
		return name, true
	}
	// tectonic strips the extension: "kapitel" → "kapitel.tex".
	if _, ok := known[name+".tex"]; ok {
		return name + ".tex", true
	}
	// A bare base name: match the one project file that ends with it, but only
	// when exactly one does, or the editor would jump to the wrong chapter.
	var hit string
	n := 0
	for p := range known {
		if p == name || strings.HasSuffix(p, "/"+name) || strings.HasSuffix(p, "/"+name+".tex") {
			hit = p
			n++
		}
	}
	if n == 1 {
		return hit, true
	}
	return "", false
}

func atoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}
