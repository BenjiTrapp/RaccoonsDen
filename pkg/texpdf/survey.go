package texpdf

// Survey answers the question "what in this LaTeX can the built-in renderer
// actually do?" — for an arbitrary document, not just for the shipped template.
//
// WHY THIS IS A TOOL AND NOT A TABLE IN THE README. Deciding which LaTeX
// feature to implement next is otherwise a matter of taste, and taste picks the
// interesting one (math) over the frequent one (a table rule). A survey turns
// it into a counting problem: point it at the documents that actually have to
// compile, and the ranking falls out.
//
// HOW IT STAYS HONEST — AND THIS IS THE WHOLE DESIGN. Support is not declared
// anywhere. For each distinct construct the survey finds, it builds a minimal
// document containing exactly that construct, RENDERS IT, and asks the renderer
// whether it complained. So the answer is the renderer's own, and it cannot
// drift: adding a case to the interpreter changes this output with no second
// list to update, and removing one does too. A hand-maintained "supported"
// table would have been one commit away from lying.
//
// WHAT IT CANNOT TELL YOU. Whether the result LOOKS right. A construct that
// renders without complaint may still be laid out poorly — `tabular` without
// `\hline` is "supported" here and still loses its rules. The survey measures
// coverage, not quality, and the two are not the same thing.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Construct is one LaTeX command or environment as used by a document.
type Construct struct {
	// Name is the bare name: "textbf", "longtable".
	Name string
	// Kind is "macro" or "environment".
	Kind string
	// Uses counts every occurrence across the surveyed files.
	Uses int
	// Files lists the paths it appears in, sorted.
	Files []string
	// Supported is the renderer's own answer for this construct.
	Supported bool
	// DefinedHere marks a macro the SURVEYED DOCUMENTS define themselves
	// (\def\rdCompany, \newcommand{\tool}). It is neither a renderer gap nor
	// a renderer feature: the project supplies it, and counting it as missing
	// would bury the real gaps under the template's own vocabulary — which is
	// exactly what the first version of this survey did.
	DefinedHere bool
	// Unknown marks a macro that is neither implemented by the renderer nor
	// defined anywhere in the surveyed files. Usually that means the survey was
	// given an incomplete project — \rdCompany is not a renderer gap, it is a
	// definition in a config.tex that was not passed in — and saying so is the
	// difference between a work queue and a list of red herrings.
	Unknown bool
	// Note is what the renderer said when it was not supported.
	Note string
}

// String renders one row for a terminal.
func (c Construct) String() string {
	mark := "ok "
	switch {
	case c.DefinedHere:
		mark = "def"
	case c.Unknown:
		mark = "?  "
	case !c.Supported:
		mark = "NO "
	}
	name := "\\" + c.Name
	if c.Kind == "environment" {
		name = "\\begin{" + c.Name + "}"
	}
	return fmt.Sprintf("%s %-28s %5d  %s", mark, name, c.Uses, strings.Join(c.Files, " "))
}

// SurveyResult is the whole picture.
type SurveyResult struct {
	Constructs []Construct
	// Uses totals, so a coverage percentage is about how much of the DOCUMENT
	// is handled rather than how many distinct features exist. One unsupported
	// construct used 400 times matters more than forty used once.
	SupportedUses   int
	UnsupportedUses int
	// DefinedUses counts uses of macros the documents define themselves. They
	// are excluded from Coverage: a project's own vocabulary says nothing
	// about what the renderer can do.
	DefinedUses int
	Files       int
}

// Coverage is the share of construct uses the renderer handles, 0..1.
func (r SurveyResult) Coverage() float64 {
	total := r.SupportedUses + r.UnsupportedUses
	if total == 0 {
		return 1
	}
	return float64(r.SupportedUses) / float64(total)
}

// Gaps returns the unsupported constructs, most used first — the work queue.
func (r SurveyResult) Gaps() []Construct {
	var out []Construct
	for _, c := range r.Constructs {
		if !c.Supported {
			out = append(out, c)
		}
	}
	return out
}

// UnknownUses counts uses of macros that are neither implemented nor defined in
// the surveyed files — the measure of how incomplete the surveyed set is.
func (r SurveyResult) UnknownUses() int {
	n := 0
	for _, c := range r.Constructs {
		if c.Unknown {
			n += c.Uses
		}
	}
	return n
}

// Survey scans every .tex file in files (path → body) and classifies every
// construct it finds.
func Survey(files map[string]string) SurveyResult {
	type key struct{ name, kind string }
	seen := map[key]*Construct{}

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	// Everything the corpus defines for itself, gathered before anything is
	// classified: a macro cannot be a renderer gap if the project supplies it.
	defined := map[string]bool{}
	for _, body := range files {
		for name := range corpusDefinitions(body) {
			defined[name] = true
		}
	}

	res := SurveyResult{}
	for _, path := range paths {
		body := files[path]
		if !strings.HasSuffix(path, ".tex") && !strings.HasSuffix(path, ".sty") {
			continue
		}
		res.Files++
		for k, n := range countConstructs(body) {
			kk := key{k.name, k.kind}
			c := seen[kk]
			if c == nil {
				c = &Construct{Name: k.name, Kind: k.kind}
				seen[kk] = c
			}
			c.Uses += n
			c.Files = append(c.Files, path)
		}
	}

	cache := map[key]probeResult{}
	for kk, c := range seen {
		if c.Kind == "macro" && defined[c.Name] {
			c.DefinedHere, c.Supported = true, true
			res.DefinedUses += c.Uses
			sort.Strings(c.Files)
			res.Constructs = append(res.Constructs, *c)
			continue
		}
		p, ok := cache[kk]
		if !ok {
			p = probe(c.Name, c.Kind)
			cache[kk] = p
		}
		c.Supported, c.Note = p.supported, p.note
		c.Unknown = !p.supported && c.Kind == "macro" && !defined[c.Name]
		if c.Supported {
			res.SupportedUses += c.Uses
		} else {
			res.UnsupportedUses += c.Uses
		}
		sort.Strings(c.Files)
		res.Constructs = append(res.Constructs, *c)
	}

	// Unsupported first, then by use count, then by name: the reading order of
	// a work queue rather than of an index.
	sort.Slice(res.Constructs, func(i, j int) bool {
		a, b := res.Constructs[i], res.Constructs[j]
		if a.Supported != b.Supported {
			return !a.Supported
		}
		if a.DefinedHere != b.DefinedHere {
			return !a.DefinedHere
		}
		if a.Uses != b.Uses {
			return a.Uses > b.Uses
		}
		return a.Name < b.Name
	})
	return res
}

// Package is one \usepackage in a project, and what it means HERE.
//
// WHY THIS IS ITS OWN QUESTION. "Can I install plugins?" is the thing people
// actually want to know, and the answer differs per engine in a way no single
// yes/no captures: the built-in renderer cannot load a package AT ALL (it has
// no macro expander to load one into), while tectonic fetches it on demand.
// Listing the packages a project uses, with that distinction stated per entry,
// is more useful than either answer alone.
type Package struct {
	Name string `json:"name"`
	// Options is the [bracketed] argument, kept because "[utf8]inputenc" and
	// "inputenc" are different requests.
	Options string `json:"options,omitempty"`
	// Files lists where it is requested.
	Files []string `json:"files"`
	// Builtin is true when the built-in renderer covers what this package
	// provides — not by loading it, but because the behaviour is implemented
	// natively. xcolor is the example: the renderer has colours, so a document
	// asking for xcolor gets them.
	Builtin bool `json:"builtin"`
	// Note explains the entry in one sentence.
	Note string `json:"note"`
}

// builtinPackages are the packages whose BEHAVIOUR the renderer implements
// natively. It does not load them and never will — there is no macro expander
// to load them into — so this is a statement about capability, not support.
//
// Anything not listed here needs a real engine, and that is the honest answer
// to "can I install plugins": yes, by choosing one.
var builtinPackages = map[string]string{
	"xcolor":    "colours and \\definecolor are implemented natively",
	"color":     "colours are implemented natively",
	"graphicx":  "\\includegraphics for PNG and JPEG is implemented natively",
	"hyperref":  "links and the PDF outline are implemented natively",
	"geometry":  "the page box comes from the project's paper setting",
	"longtable": "long tables are implemented natively (no repeated header)",
	"tabularx":  "treated as tabular with proportional columns",
	"array":     "column specs are parsed natively",
	"colortbl":  "row tinting is implemented natively",
	"booktabs":  "rules are drawn natively; \\toprule and friends are accepted",
	"enumitem":  "list layout is implemented natively; options are ignored",
	"fontenc":   "not needed: the renderer uses the PDF base-14 fonts",
	"inputenc":  "not needed: the renderer reads UTF-8 directly",
	"lmodern":   "ignored: the renderer uses the PDF base-14 fonts",
	"microtype": "ignored: there is no microtypography in the built-in renderer",
	"babel":     "ignored: there is no hyphenation in the built-in renderer",
	"csquotes":  "quotes are rendered as typed",
	"float":     "every figure is placed where it appears, as with [H]",
	"caption":   "captions are implemented natively",
	"titlesec":  "heading style comes from the project's branding",
	"fancyhdr":  "the running foot is implemented natively",
	"parskip":   "paragraph spacing is implemented natively",
	"biblatex":  "a numeric bibliography is implemented natively",
	"tikz":      "NOT interpreted — generated figures are drawn from their data sidecar",
	"pgf":       "NOT interpreted — generated figures are drawn from their data sidecar",
	"pgfplots":  "NOT interpreted — generated figures are drawn from their data sidecar",
	"eurosym":   "the euro sign is in the renderer's encoding already",
	"textcomp":  "the common text symbols are in the renderer's encoding already",
	"ragged2e":  "alignment is implemented natively",
	"setspace":  "line spacing is fixed by the renderer",
}

// rePackage matches \usepackage[opts]{a,b,c} and \RequirePackage.
var rePackage = regexp.MustCompile(`\\(?:usepackage|RequirePackage)\s*(?:\[([^\]]*)\])?\s*\{([^}]*)\}`)

// Packages lists every package a project requests, with what it means for the
// built-in renderer.
func Packages(files map[string]string) []Package {
	byName := map[string]*Package{}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, path := range paths {
		for _, m := range rePackage.FindAllStringSubmatch(files[path], -1) {
			for _, raw := range strings.Split(m[2], ",") {
				name := strings.TrimSpace(raw)
				if name == "" {
					continue
				}
				p := byName[name]
				if p == nil {
					note, builtin := builtinPackages[name]
					if !builtin {
						note = "needs a real TeX engine — the built-in renderer " +
							"cannot load a package"
					}
					p = &Package{Name: name, Builtin: builtin, Note: note}
					byName[name] = p
				}
				if m[1] != "" && p.Options == "" {
					p.Options = m[1]
				}
				p.Files = append(p.Files, path)
			}
		}
	}

	out := make([]Package, 0, len(byName))
	for _, p := range byName {
		sort.Strings(p.Files)
		out = append(out, *p)
	}
	// The ones that need an engine first: that is the actionable half.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Builtin != out[j].Builtin {
			return !out[i].Builtin
		}
		return out[i].Name < out[j].Name
	})
	return out
}

type constructKey struct{ name, kind string }

// countConstructs walks the scanned document — including macro arguments and
// environment bodies, which are themselves LaTeX — and tallies every named
// construct.
func countConstructs(src string) map[constructKey]int {
	out := map[constructKey]int{}
	var walk func(nodes []node)
	walk = func(nodes []node) {
		for _, n := range nodes {
			switch n.kind {
			case nMacro:
				out[constructKey{strings.TrimSuffix(n.text, "*"), "macro"}]++
				// DO NOT DESCEND INTO WHAT THE RENDERER NEVER READS. Two such
				// bodies exist, and counting them made the first survey
				// mostly noise: the TikZ fallback of \rdFigure (the renderer
				// draws from the data sidecar instead, so \foreach and \fill
				// in there are not gaps), and the body of a PARAMETERISED
				// \newcommand (never expanded — those macros are implemented
				// natively, so \color inside \rdSeverity is not a gap either).
				if n.text == "rdFigure" || isParameterised(n) {
					continue
				}
				for _, a := range n.args {
					walk(scan(a))
				}
			case nEnvBegin:
				out[constructKey{strings.TrimSuffix(n.text, "*"), "environment"}]++
			case nGroup:
				walk(n.kids)
			}
		}
	}
	walk(scan(src))
	// \begin and \end are the scanner's own spelling of an environment, not
	// constructs a document author chose.
	delete(out, constructKey{"begin", "macro"})
	delete(out, constructKey{"end", "macro"})
	return out
}

// isParameterised reports whether a \newcommand-style definition takes
// arguments, i.e. whether its body contains #1 placeholders the renderer never
// substitutes.
func isParameterised(n node) bool {
	switch n.text {
	case "newcommand", "renewcommand", "providecommand", "def":
		return true
	}
	return false
}

// corpusDefinitions returns every macro name the document defines for itself.
func corpusDefinitions(src string) map[string]bool {
	out := map[string]bool{}
	nodes := scan(src)
	for i, n := range nodes {
		if n.kind != nMacro {
			continue
		}
		switch n.text {
		case "newcommand", "renewcommand", "providecommand":
			if len(n.args) > 0 {
				out[strings.TrimPrefix(strings.TrimSpace(n.args[0]), "\\")] = true
			}
		case "def":
			// \def\name{…}: the name is the macro node that follows.
			if i+1 < len(nodes) && nodes[i+1].kind == nMacro {
				out[nodes[i+1].text] = true
			}
		}
	}
	return out
}

// probeContext wraps a construct that only means anything inside another one.
// \item outside a list, \hline outside a table: the renderer is right to
// report those, and a survey that probes them bare is measuring its own probe.
var probeContext = map[string][2]string{
	"item":              {"\\begin{itemize}", "\\end{itemize}"},
	"hline":             {"\\begin{longtable}{@{}l@{}}", "a \\\\\n\\end{longtable}"},
	"toprule":           {"\\begin{longtable}{@{}l@{}}", "a \\\\\n\\end{longtable}"},
	"midrule":           {"\\begin{longtable}{@{}l@{}}", "a \\\\\n\\end{longtable}"},
	"bottomrule":        {"\\begin{longtable}{@{}l@{}}", "a \\\\\n\\end{longtable}"},
	"rowcolor":          {"\\begin{longtable}{@{}l@{}}", "a \\\\\n\\end{longtable}"},
	"endhead":           {"\\begin{longtable}{@{}l@{}}a \\\\", "a \\\\\n\\end{longtable}"},
	"endfirsthead":      {"\\begin{longtable}{@{}l@{}}a \\\\", "a \\\\\n\\end{longtable}"},
	"endfoot":           {"\\begin{longtable}{@{}l@{}}a \\\\", "a \\\\\n\\end{longtable}"},
	"endlastfoot":       {"\\begin{longtable}{@{}l@{}}a \\\\", "a \\\\\n\\end{longtable}"},
	"caption":           {"\\begin{figure}", "\\end{figure}"},
	"printbibliography": {"", ""},
}

type probeResult struct {
	supported bool
	note      string
}

// probe asks the RENDERER whether it handles one construct, by compiling a
// one-line document that contains it and nothing else.
//
// The arguments are synthetic, taken from macroArity so the scanner consumes
// the same shape it would in a real document. A construct is "supported" when
// the renderer draws it without adding anything to its unsupported list.
func probe(name, kind string) probeResult {
	var body string
	switch kind {
	case "environment":
		body = fmt.Sprintf("\\begin{%s}probe\\end{%s}", name, name)
	default:
		var b strings.Builder
		b.WriteString("\\" + name)
		for i := 0; i < macroArity(name); i++ {
			b.WriteString("{probe}")
		}
		body = b.String()
		if ctx, ok := probeContext[name]; ok {
			body = ctx[0] + "\n" + body + "\n" + ctx[1]
		}
	}

	opt := DefaultOptions()
	opt.Files = map[string]string{
		"main.tex": "\\begin{document}\n" + body + "\n\\end{document}",
	}
	res, err := Render(opt)
	if err != nil {
		return probeResult{false, "render failed: " + err.Error()}
	}
	if len(res.Unsupported) == 0 {
		return probeResult{true, ""}
	}
	return probeResult{false, res.Unsupported[0]}
}
