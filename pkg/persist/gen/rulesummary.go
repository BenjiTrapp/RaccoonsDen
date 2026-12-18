// Command rulesummary generates pkg/persist/rulesummary_gen.go from the
// detection/sigma/*.yml rule files that declare a TECHNIQUE COVERAGE
// block: for each one, it reads `title`, `level`, every technique's own
// COVERED/NOT COVERED bullet, and the first sentence of each HONEST SCOPE
// "*" bullet, and writes one persist.RuleSummary entry per COVERED
// technique ID.
//
// This command deliberately does NOT import pkg/persist to learn which
// rule files to read or which technique IDs pair against them: ruleSummaries
// (rulesummary_gen.go) is itself part of package persist, so if this
// command imported persist, `go run ./gen` would need persist to already
// compile — which it cannot the moment rulesummary_gen.go is missing or
// stale, the exact situation a from-scratch (or `rm rulesummary_gen.go`)
// regeneration is in. Discovering paired rules from the rule files
// themselves — by the same TECHNIQUE COVERAGE marker
// detection_pairing_test.go already treats as this repo's own convention
// for "this rule pairs against named catalogue techniques" — breaks that
// cycle; `TestEveryPairedTechniqueHasASummary` (rulesummary_test.go), which
// DOES import persist and so only ever runs once this file already exists,
// is what checks the generator's technique set still matches the live
// catalogue.
//
// Ruling R93 decided this generator's package shape: its own `main`
// package, invoked by `go generate ./pkg/persist/` as `go run ./gen`, with
// NO `//go:build ignore` tag. A build-ignore-tagged file would be the only
// Go file in this directory, and a directory whose only Go file is
// ignore-tagged makes `go test ./pkg/...` fail with "build constraints
// exclude all Go files in ...", a hard error rather than a skip — the
// baseline this plan must keep green. Its own `main` package also keeps
// this generator inside `gofmt`, `go vet` and `go build ./...`: a generator
// nothing compiles is a generator that rots, and this one is the single
// source of a committed file.
//
// Spec decision B6: reading detection/sigma/*.yml at runtime would make the
// console depend on a repo checkout. This command runs only at generate
// time; the console (pkg/persist at runtime) never opens a file under
// detection/.
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v2"
)

// RuleSummary mirrors persist.RuleSummary field for field. It is redefined
// here, rather than imported, for exactly the bootstrap reason explained
// in the package doc comment above: this command must stay buildable even
// when pkg/persist is not (e.g. rulesummary_gen.go has just been deleted).
type RuleSummary struct {
	Path    string
	Title   string
	Level   string
	Covered string
	Gaps    []string
}

// sigmaDoc decodes only the fields this generator reads from a rule file.
// The coverage and HONEST SCOPE conventions live in `description` and
// nowhere else — the predecessor plan's Task 16 review (ruling R66 point 5)
// found a coverage-shaped line sitting in `falsepositives` or a YAML
// comment would satisfy a check that read the whole file instead of just
// this field — so title and level are the only other top-level keys read.
type sigmaDoc struct {
	Title       string `yaml:"title"`
	Level       string `yaml:"level"`
	Description string `yaml:"description"`
}

// coverageHeaderRE is this generator's discovery marker: the ACTUAL
// TECHNIQUE COVERAGE section header, not a forward reference to it (the
// shell-profile rule's own prose says "see TECHNIQUE COVERAGE below" twice
// before the real header). Anchoring on the header's own
// "(pkg/persist.Catalogue" parenthetical — which both shipped rules carry —
// is more specific than the bare words "TECHNIQUE COVERAGE" and is what a
// future unrelated rule's prose mentioning the same two words in passing
// must not accidentally satisfy.
var coverageHeaderRE = regexp.MustCompile(`TECHNIQUE COVERAGE \(pkg/persist\.Catalogue`)

// starBulletStartRE and hyphenBulletStartRE find the START of a bullet of
// each convention these rule files use. The bullet character is
// deliberately part of what is matched: a literal hyphen names a
// machine-checked COVERED/NOT COVERED claim (detection_pairing_test.go's
// coverageLineRE), a literal asterisk is ordinary prose everywhere else in
// the file, including inside HONEST SCOPE's own bullets. Collecting on
// EITHER marker without first scoping to the right section is the
// dispatch's named pitfall: the systemd-unit rule's own scope-description
// and watched-path prose carries "*" bullets (lines 11, 18, 46, 47) well
// before its HONEST SCOPE header at line 83, and the shell-profile rule's
// first HONEST SCOPE bullet ("profile-d NOT COVERED...") carries the words
// NOT COVERED but a "*" marker, not a "-" — it must never satisfy the
// hyphen-scoped Covered extraction below.
var (
	starBulletStartRE   = regexp.MustCompile(`(?m)^[ \t]*\*[ \t]+`)
	hyphenBulletStartRE = regexp.MustCompile(`(?m)^[ \t]*-[ \t]+`)
	coveredLineRE       = regexp.MustCompile(`^([a-z][a-z0-9-]*)\s+(COVERED|NOT COVERED)\b`)
)

// collectBullets finds every bullet marked by startRE in text and returns
// each one's full text, continuation lines joined. A bullet's continuation
// lines are indented under its marker, not re-marked themselves, so a scan
// that only looked at lines starting with the marker would silently
// truncate every multi-line bullet at its first physical line — both
// shipped rules' COVERED bullets (e.g. "systemd-user COVERED by arm 1
// (...) and arm 2 (...)." wraps across two lines) and every HONEST SCOPE
// bullet in both files are multi-line.
func collectBullets(text string, startRE *regexp.Regexp) []string {
	locs := startRE.FindAllStringIndex(text, -1)
	bullets := make([]string, 0, len(locs))
	for i, loc := range locs {
		end := len(text)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		bullets = append(bullets, joinContinuationLines(text[loc[1]:end]))
	}
	return bullets
}

// joinContinuationLines trims and joins one bullet's physical lines into a
// single line, so sentence-splitting never sees a line break that is only
// a wrapping artefact of the YAML file's own column width. A line whose
// trimmed text ends in "-" is a hyphen-wrapped word broken at the column
// edge (e.g. linux_systemd_unit_persistence.yml:117-118 wraps
// "load-bearing" as "load-" / "bearing") — joining it with an inserted
// space would ship "load- bearing" to the generated file, which is
// exactly what happened before this was caught (see coveredFromDescription
// and TestGapsMatchHandTranscribedGoldenStrings for how). Such a line is
// glued directly to the next one instead, with no space.
func joinContinuationLines(raw string) string {
	var b strings.Builder
	glue := false // true once the previous line written ended in "-"
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if b.Len() > 0 && !glue {
			b.WriteByte(' ')
		}
		b.WriteString(t)
		glue = strings.HasSuffix(t, "-")
	}
	return strings.TrimSpace(b.String())
}

// firstSentenceOf returns a joined bullet up to and including its first
// period-then-space, or the whole bullet if it has only one sentence (a
// bullet's last sentence ends at the bullet's own end, not at a trailing
// space the file never has).
func firstSentenceOf(s string) string {
	if idx := strings.Index(s, ". "); idx != -1 {
		return s[:idx+1]
	}
	return s
}

// gapsFromDescription scopes the "*" bullet collection to the HONEST SCOPE
// section: from its own header to the end of the description field, never
// to the whole description. Both shipped rules place HONEST SCOPE as the
// LAST section of their description, so "to the end of the field" and "to
// the next section header" agree for both files today; "to the end of the
// field" is chosen because it needs no second convention (recognising what
// counts as a "section header") on top of the one HONEST SCOPE already
// names for itself, and because a HONEST SCOPE section that stopped being
// last would be a rule-file restructure a human should notice and choose
// where to re-anchor this, not something this generator should guess at
// silently by pattern-matching the next all-caps line. The match is the
// FULL "HONEST SCOPE / what this does NOT catch:" string, never the bare
// words "HONEST SCOPE": both files also use those two words in ordinary
// forward-reference prose earlier ("see HONEST SCOPE below", "...bullets
// above and in HONEST SCOPE below...") well before the real header — the
// same forward-reference trap this generator's coverageHeaderRE already
// has to dodge for "TECHNIQUE COVERAGE".
func gapsFromDescription(path, description string) ([]string, error) {
	const sectionHeader = "HONEST SCOPE / what this does NOT catch:"
	idx := strings.Index(description, sectionHeader)
	if idx < 0 {
		return nil, fmt.Errorf("%s: no %q section found in description", path, sectionHeader)
	}
	bullets := collectBullets(description[idx:], starBulletStartRE)
	if len(bullets) == 0 {
		return nil, fmt.Errorf("%s: HONEST SCOPE section parsed with zero bullets", path)
	}
	gaps := make([]string, 0, len(bullets))
	for _, b := range bullets {
		gaps = append(gaps, firstSentenceOf(b))
	}
	return gaps, nil
}

// coveredFromDescription scopes the "-" bullet collection to the
// TECHNIQUE COVERAGE block: from its own header to the next section
// header (HONEST SCOPE) or the end of the description field if there is
// no next header. This is load-bearing, not cosmetic: the LAST hyphen
// bullet in both shipped rules is also the last bullet of any kind before
// HONEST SCOPE, so collectBullets' own "to the next bullet start, or to
// the end of the text" rule would otherwise swallow the entire HONEST
// SCOPE section into that one bullet's text — caught by hand-inspecting
// the first generated file, where systemd-system's and zshrc's Covered
// fields ran on for paragraphs instead of stopping at their own sentence.
// There are no hyphen bullets anywhere in either shipped rule outside the
// TECHNIQUE COVERAGE block, so this scoping changes nothing for either
// file today, but it is the only thing keeping it that way.
func coveredFromDescription(path, description string) (covered map[string]string, notCovered map[string]string, err error) {
	hdr := coverageHeaderRE.FindStringIndex(description)
	if hdr == nil {
		return nil, nil, fmt.Errorf("%s: no TECHNIQUE COVERAGE header found", path)
	}
	section := description[hdr[1]:]
	if end := strings.Index(section, "HONEST SCOPE / what this does NOT catch:"); end >= 0 {
		section = section[:end]
	}

	covered = map[string]string{}
	notCovered = map[string]string{}
	for _, b := range collectBullets(section, hyphenBulletStartRE) {
		m := coveredLineRE.FindStringSubmatch(b)
		if m == nil {
			return nil, nil, fmt.Errorf("%s: hyphen bullet does not match the COVERED/NOT COVERED convention: %q", path, b)
		}
		id, verdict := m[1], m[2]
		if _, dup := covered[id]; dup {
			return nil, nil, fmt.Errorf("%s: technique %q is given two coverage bullets", path, id)
		}
		if _, dup := notCovered[id]; dup {
			return nil, nil, fmt.Errorf("%s: technique %q is given two coverage bullets", path, id)
		}
		if verdict == "COVERED" {
			covered[id] = b
		} else {
			notCovered[id] = b
		}
	}
	return covered, notCovered, nil
}

// repoRoot walks up from the working directory to the directory holding
// this module's go.mod — the same convention detection_pairing_test.go's
// repoRootForDetectionTest already uses, reused here rather than
// reinvented (a second, subtly different convention for the same fact is
// exactly the drift spec decision B6 exists to prevent).
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && bytes.Contains(b, []byte("module internal/sync-mesh")) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod with module internal/sync-mesh not found above %s", dir)
		}
		dir = parent
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "rulesummary:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := repoRoot()
	if err != nil {
		return err
	}

	paths, err := filepath.Glob(filepath.Join(root, "detection", "sigma", "*.yml"))
	if err != nil {
		return err
	}
	sort.Strings(paths) // deterministic processing order, for deterministic errors

	summaries := map[string]RuleSummary{}

	for _, abs := range paths {
		rel, err := filepath.Rel(root, abs)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		body, err := os.ReadFile(abs)
		if err != nil {
			return fmt.Errorf("reading %s: %w", rel, err)
		}
		var doc sigmaDoc
		if err := yaml.Unmarshal(body, &doc); err != nil {
			return fmt.Errorf("%s: yaml parse: %w", rel, err)
		}
		if !coverageHeaderRE.MatchString(doc.Description) {
			continue // not a paired rule — no TECHNIQUE COVERAGE section
		}

		gaps, err := gapsFromDescription(rel, doc.Description)
		if err != nil {
			return err
		}
		covered, _, err := coveredFromDescription(rel, doc.Description)
		if err != nil {
			return err
		}
		if len(covered) == 0 {
			return fmt.Errorf("%s: has a TECHNIQUE COVERAGE section but names no COVERED technique", rel)
		}

		for id, coveredLine := range covered {
			if prev, dup := summaries[id]; dup {
				return fmt.Errorf("technique %q is COVERED by two different rules: %q and %q", id, prev.Path, rel)
			}
			summaries[id] = RuleSummary{
				Path:    rel,
				Title:   doc.Title,
				Level:   doc.Level,
				Covered: coveredLine,
				Gaps:    append([]string(nil), gaps...),
			}
		}
	}

	src, err := render(summaries)
	if err != nil {
		return err
	}

	out := filepath.Join(root, "pkg", "persist", "rulesummary_gen.go")
	return os.WriteFile(out, src, 0o644)
}

// render builds the generated Go source, gofmt-clean, with deterministic
// map-literal ordering (sorted by technique ID) so re-running the generator
// against unchanged rule files produces byte-identical output — the
// property `go generate && git diff --exit-code` depends on.
func render(summaries map[string]RuleSummary) ([]byte, error) {
	ids := make([]string, 0, len(summaries))
	for id := range summaries {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var b bytes.Buffer
	fmt.Fprint(&b, header)
	fmt.Fprintln(&b, "package persist")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "// ruleSummaries is keyed by technique ID, one entry per technique rather")
	fmt.Fprintln(&b, "// than one entry per rule: Path, Title, Level and Gaps are the rule's own")
	fmt.Fprintln(&b, "// fields, duplicated into every technique in its family, so RuleSummaryFor")
	fmt.Fprintln(&b, "// stays a single map lookup with no second join against a rule table.")
	fmt.Fprintln(&b, "var ruleSummaries = map[string]RuleSummary{")
	for _, id := range ids {
		s := summaries[id]
		fmt.Fprintf(&b, "\t%q: {\n", id)
		fmt.Fprintf(&b, "\t\tPath:    %q,\n", s.Path)
		fmt.Fprintf(&b, "\t\tTitle:   %q,\n", s.Title)
		fmt.Fprintf(&b, "\t\tLevel:   %q,\n", s.Level)
		fmt.Fprintf(&b, "\t\tCovered: %q,\n", s.Covered)
		fmt.Fprintln(&b, "\t\tGaps: []string{")
		for _, g := range s.Gaps {
			fmt.Fprintf(&b, "\t\t\t%q,\n", g)
		}
		fmt.Fprintln(&b, "\t\t},")
		fmt.Fprintln(&b, "\t},")
	}
	fmt.Fprintln(&b, "}")

	return format.Source(b.Bytes())
}

const header = `// Code generated by pkg/persist/gen from detection/sigma/*.yml. DO NOT EDIT.
//
// Invoked via opsec.go's //go:generate line (go run ./gen).
// TestGeneratedRuleSummaryMatchesTheRuleFiles (rulesummary_test.go)
// re-derives every entry below straight from the rule files and compares
// field by field — that test is what keeps this file honest; a rule file
// edited without re-running the generator fails it by name.
`
