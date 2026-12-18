package reportdoc

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

//go:embed skel
var skel embed.FS

// skelPlaceholder are the substitutions applied to a skeleton file at creation
// time. There are exactly three, and all for the same reason: \documentclass
// and \usepackage options are read before any macro exists, so paper size, font
// size and bibliography style cannot be referenced from config.tex and have to
// be baked in when the project is created.
//
// Everything else in the skeleton is verbatim LaTeX that reads its values from
// config.tex at compile time — which is why re-branding a report rewrites one
// generated file and leaves authored prose untouched.
//
// Plain string substitution rather than text/template: LaTeX is full of `{{`
// (`\rdIfSet{\rdCompany}{{\Huge …}}`), which a Go template parses as an action
// and rejects. A template engine whose delimiters must be escaped throughout
// the very language it templates is the wrong tool.
func skelPlaceholders(b Branding) *strings.Replacer {
	return strings.NewReplacer(
		"@@FONTSIZE@@", b.FontSize,
		"@@PAPER@@", b.Paper,
		"@@BIBSTYLE@@", b.BibStyle,
	)
}

// templatedSkel lists the skeleton files that carry a placeholder. Keeping it
// explicit means a substitution cannot silently start applying to a file that
// was never reviewed for it.
var templatedSkel = map[string]bool{
	"main.tex":     true,
	"preamble.tex": true,
}

// MainTeX is the project's entry file; the compiler starts here.
const MainTeX = "main.tex"

// ConfigTeX is the generated branding file.
const ConfigTeX = "config.tex"

// BibPath is the generated ATT&CK bibliography.
const BibPath = "bib/mitre_ttps.bib"

// GeneratedDir prefixes every file a sync may overwrite.
const GeneratedDir = "generated/"

// generatedStubs are the files Sync owns, with the placeholder each carries
// until the first sync runs. A project must compile the moment it is created —
// an \input pointing at a missing file is a LaTeX error, and "create then
// immediately fail" is a bad first impression of a report engine.
var generatedStubs = []struct{ path, note string }{
	{"engagement.tex", "scope, client and authorisation table"},
	{"timeline.tex", "the engagement phase plan"},
	{"severity.tex", "the finding severity distribution"},
	{"threat.tex", "modelled threat actors and the Threat Box"},
	{"attackflow.tex", "the Attack Flow graph"},
	{"ttps.tex", "exercised ATT&CK techniques"},
	{"findings.tex", "the findings register"},
	{"iocs.tex", "indicators observed in the audit log"},
	{"notes.tex", "the operator journal"},
}

// Scaffold materialises a complete, compilable report project for the given
// branding. Returned files are sorted by path, so a caller writing them into
// the store gets a deterministic order (and a deterministic test).
//
// The result is immediately compilable: generated files exist as honest
// placeholders naming what a sync will put there, and the bibliography is
// already populated from the embedded ATT&CK corpus.
func Scaffold(b Branding) ([]File, error) {
	b.Normalize(b.Engagement)
	repl := skelPlaceholders(b)

	var out []File

	// Authored + generated skeleton files.
	err := fs.WalkDir(skel, "skel", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel := strings.TrimPrefix(p, "skel/")
		raw, err := skel.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read skeleton %s: %w", rel, err)
		}
		body := string(raw)
		if templatedSkel[rel] {
			body = repl.Replace(body)
			if i := strings.Index(body, "@@"); i >= 0 {
				return fmt.Errorf("skeleton %s has an unsubstituted placeholder at offset %d", rel, i)
			}
		}
		out = append(out, File{Path: rel, Kind: KindAuthored, Body: body})
		return nil
	})
	if err != nil {
		return nil, err
	}

	// config.tex — generated, and the only file carrying an identity.
	out = append(out, File{Path: ConfigTeX, Kind: KindGenerated, Body: b.TexConfig()})

	// generated/* placeholders.
	for _, s := range generatedStubs {
		out = append(out, File{
			Path: GeneratedDir + s.path,
			Kind: KindGenerated,
			Body: stubBody(s.path, s.note),
		})
	}

	// The ATT&CK bibliography, offline from the embedded corpus.
	bib, err := Bibliography(nil)
	if err != nil {
		return nil, fmt.Errorf("build bibliography: %w", err)
	}
	out = append(out, File{Path: BibPath, Kind: KindGenerated, Body: bib})

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// stubBody is the placeholder a generated file carries before its first sync.
// It states what will replace it and emits a visible line in the PDF, because a
// silently empty section in a draft is how a report ships with a hole in it.
// THE NOTE IS ESCAPED ON ITS WAY INTO THE BODY, not into the comment. One of
// these notes is "exercised ATT&CK techniques", and an unescaped & is an
// alignment tab outside a table: a real TeX engine stops with "Misplaced
// alignment tab character &" on a FRESH, unmodified project. The built-in
// renderer never noticed because it does not implement alignment tabs, so the
// whole class of fault was invisible until the template was compiled with
// tectonic — which is the engine the exported archive's own README recommends.
func stubBody(name, note string) string {
	return fmt.Sprintf(`%% generated/%s — GENERATED. Replaced by %s on the next Sync.
%%
%% Do not edit: Report ▸ Sync rewrites this file from the engagement's
%% encrypted store, and your edit would be lost. Change the source instead
%% (the notepad, the findings register, the Attack Flow designer, Planner).

\textit{Not yet synchronised: %s.}
`, name, note, EscapeTeX(note))
}

// IsGenerated reports whether a project path is owned by Sync. Used by the API
// and the editor to refuse a write rather than accept an edit that the next
// sync silently discards.
func IsGenerated(p string) bool {
	p = path.Clean(strings.TrimSpace(p))
	return p == ConfigTeX || p == BibPath || strings.HasPrefix(p, GeneratedDir)
}

// ValidPath checks a project-relative path. It is deliberately strict: paths
// reach a filesystem on export, so traversal, absolute paths, backslashes and
// empty segments are all refused here rather than at the point where they would
// escape a directory.
func ValidPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("empty path")
	}
	if len(p) > 200 {
		return fmt.Errorf("path too long (%d chars, cap 200)", len(p))
	}
	if strings.ContainsAny(p, `\:`) {
		return fmt.Errorf("path %q must use forward slashes and no drive letter", p)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be relative", p)
	}
	if p != path.Clean(p) {
		return fmt.Errorf("path %q is not canonical (want %q)", p, path.Clean(p))
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path %q contains an invalid segment %q", p, seg)
		}
		if strings.HasPrefix(seg, "-") {
			return fmt.Errorf("path %q has a segment starting with '-'", p)
		}
		for _, r := range seg {
			ok := r == '-' || r == '_' || r == '.' ||
				(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !ok {
				return fmt.Errorf("path %q contains an unsupported character %q", p, r)
			}
		}
	}
	return nil
}
