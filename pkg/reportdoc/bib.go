package reportdoc

// The ATT&CK bibliography.
//
// A red-team report cites techniques, and a citation wants a bibliography entry
// rather than a bare identifier in brackets. The reference implementation of
// this idea downloads MITRE's `mitre/cti` repository at runtime and converts the
// STIX bundle to BibTeX with a Python script.
//
// This is that output, produced in Go from the STIX bundle ALREADY EMBEDDED in
// pkg/attackgroups — so it needs no network, no Python, and no second copy of a
// 5 MB corpus. The entry shape is kept compatible on purpose (one @book per
// technique, keyed on the bare ATT&CK id) so an operator who already has a
// document citing \cite{T1059.001} can point it at this file unchanged.
//
// Why @book rather than @misc: biblatex renders @misc without a stable
// publisher/title pairing in several common styles, and the citation label this
// report wants is "[T1059.001 — PowerShell]", which needs title and entrykey
// both present. @book gives that in every style we ship.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"internal/sync-mesh/pkg/attackgroups"
)

// bibAbstractCap bounds the abstract so a 900-entry bibliography stays a
// reasonable size. The full description is a paragraph or more per technique;
// what a reader needs in a bibliography is enough to recognise the technique.
const bibAbstractCap = 500

// Bibliography renders mitre_ttps.bib.
//
// When only is empty every technique in the corpus is emitted (~800 entries,
// which is what makes any \cite an operator writes resolve). When only is
// non-empty just those ids are emitted, plus the parent of every subtechnique
// requested — a report citing T1059.001 almost always also cites T1059, and a
// dangling parent is a "?" in the rendered PDF.
func Bibliography(only []string) (string, error) {
	techs, err := attackgroups.Techniques()
	if err != nil {
		return "", err
	}
	if len(techs) == 0 {
		return "", fmt.Errorf("ATT&CK corpus produced no techniques")
	}

	if len(only) > 0 {
		want := map[string]bool{}
		for _, id := range only {
			id = normalizeTechniqueID(id)
			if id == "" {
				continue
			}
			want[id] = true
			if parent, _, isSub := strings.Cut(id, "."); isSub {
				want[parent] = true
			}
		}
		filtered := make([]attackgroups.Technique, 0, len(want))
		for _, t := range techs {
			if want[t.ID] {
				filtered = append(filtered, t)
			}
		}
		techs = filtered
	}

	var b strings.Builder
	fmt.Fprintf(&b, `%% mitre_ttps.bib — GENERATED. Do not edit.
%%
%% MITRE ATT&CK for Enterprise, as citable bibliography entries. Built offline
%% from the console's own embedded ATT&CK corpus — nothing was downloaded to
%% produce this file, and regenerating it needs no network.
%%
%% Cite a technique by its bare identifier:  \cite{T1059.001}
%%
%% Entries: %d
%% Generated: %s
%% Source: MITRE ATT&CK for Enterprise (STIX 2.0 bundle, embedded)

`, len(techs), time.Now().UTC().Format("2006-01-02"))

	for _, t := range techs {
		writeBibEntry(&b, t)
	}
	return b.String(), nil
}

// writeBibEntry emits one @book entry. Every field value is BibTeX-escaped;
// the technique id is used verbatim as the entry key because it is already
// constrained to [A-Z0-9.] by ATT&CK itself.
func writeBibEntry(b *strings.Builder, t attackgroups.Technique) {
	fmt.Fprintf(b, "@book{%s,\n", t.ID)
	fmt.Fprintf(b, "  author       = {MITRE ATT\\&CK},\n")
	fmt.Fprintf(b, "  publisher    = {MITRE ATT\\&CK},\n")
	fmt.Fprintf(b, "  title        = {%s},\n", bibEscape(t.Name))
	fmt.Fprintf(b, "  year         = {%s},\n", attackCorpusYear)
	if t.URL != "" {
		fmt.Fprintf(b, "  note         = {\\url{%s}},\n", t.URL)
	}
	if abs := truncateRunes(bibEscape(stripHTMLTags(t.Description)), bibAbstractCap); abs != "" {
		fmt.Fprintf(b, "  abstract     = {%s},\n", abs)
	}
	if len(t.Tactics) > 0 {
		fmt.Fprintf(b, "  keywords     = {%s},\n", bibEscape(strings.Join(t.Tactics, ", ")))
	}
	if len(t.Platforms) > 0 {
		fmt.Fprintf(b, "  type         = {%s},\n", bibEscape(strings.Join(t.Platforms, ", ")))
	}
	b.WriteString("}\n\n")
}

// attackCorpusYear is the year stamped on every entry. It is the corpus's
// publication year, NOT time.Now(): a bibliography that changes its year
// whenever it is regenerated makes two builds of the same report differ, and
// the entry does not become a year newer because we rebuilt the file.
const attackCorpusYear = "2025"

// bibEscape makes arbitrary ATT&CK prose safe inside a braced BibTeX field.
//
// This is narrower than EscapeTeX on purpose: a BibTeX field value is already
// inside braces, so what must be neutralised is anything that would unbalance
// them or start a macro, while ampersands and underscores appear constantly in
// ATT&CK text and must survive readably.
var bibReplacer = strings.NewReplacer(
	`\`, `\textbackslash{}`,
	`{`, `\{`,
	`}`, `\}`,
	`&`, `\&`,
	`%`, `\%`,
	`$`, `\$`,
	`#`, `\#`,
	`_`, `\_`,
	`~`, `\textasciitilde{}`,
	`^`, `\textasciicircum{}`,
)

func bibEscape(s string) string {
	// Collapse whitespace first: a BibTeX value spanning lines is legal but
	// the corpus contains newlines inside descriptions, and a single line per
	// field keeps the generated file diffable.
	s = strings.Join(strings.Fields(s), " ")
	return bibReplacer.Replace(s)
}

// htmlTagRe matches an HTML tag. ATT&CK descriptions are authored in a markdown
// dialect that permits inline HTML, and <code>…</code> appears in hundreds of
// them. The group-dossier path shows that text in a web card where it is
// harmless; in a PDF bibliography it renders as the literal characters
// "<code>", so the tags are dropped here rather than in the shared corpus
// cleaner (whose other callers already handle them).
var htmlTagRe = regexp.MustCompile(`</?[a-zA-Z][a-zA-Z0-9]*(?:\s[^<>]*)?/?>`)

func stripHTMLTags(s string) string {
	return htmlTagRe.ReplaceAllString(s, "")
}

// truncateRunes cuts to at most n runes on a word boundary, appending an
// ellipsis. Rune-based so a multi-byte character is never split in half.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := string(r[:n])
	// Back off to the last space so the abstract does not end mid-word, and so
	// a truncation can never land inside an escape sequence like \&.
	if i := strings.LastIndex(cut, " "); i > n/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, `\`) + "…"
}

// normalizeTechniqueID accepts the shapes an operator or a store row may carry
// ("t1059.001", "T1059/001", " T1059 ") and returns the canonical "T1059.001",
// or "" if it is not a technique id at all.
func normalizeTechniqueID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "/", ".")
	s = strings.Trim(s, ".")
	if !strings.HasPrefix(s, "T") || len(s) < 2 {
		return ""
	}
	for _, r := range s[1:] {
		if (r < '0' || r > '9') && r != '.' {
			return ""
		}
	}
	return s
}

// CitedTechniques extracts the technique ids a project's LaTeX actually cites,
// so a bibliography can be narrowed to them. Returns canonical ids, sorted and
// deduplicated.
//
// It reads \cite{…} (and the \cite[opt]{…} / \parencite / \autocite variants)
// rather than scanning for anything T-shaped: a finding body mentioning T1059
// in prose is not a citation, and emitting an entry for it would be guessing.
func CitedTechniques(body string) []string {
	seen := map[string]bool{}
	for _, macro := range []string{`\cite`, `\parencite`, `\autocite`, `\textcite`} {
		rest := body
		for {
			i := strings.Index(rest, macro)
			if i < 0 {
				break
			}
			rest = rest[i+len(macro):]
			// Skip an optional [..] argument, then require a {..} group.
			arg := strings.TrimLeft(rest, " ")
			if strings.HasPrefix(arg, "[") {
				if j := strings.Index(arg, "]"); j >= 0 {
					arg = strings.TrimLeft(arg[j+1:], " ")
				}
			}
			if !strings.HasPrefix(arg, "{") {
				continue
			}
			j := strings.Index(arg, "}")
			if j < 0 {
				continue
			}
			for _, key := range strings.Split(arg[1:j], ",") {
				if id := normalizeTechniqueID(key); id != "" {
					seen[id] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
