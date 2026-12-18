package persist

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// ruleSummaryDoc decodes only the fields this test needs, the same
// description-field-only discipline detection_pairing_test.go's
// sigmaDescriptionDoc already established (R66 point 5): the coverage and
// HONEST SCOPE conventions live in `description` and nowhere else, so a
// test that happened to read the whole file would also happen to pass for
// a convention-shaped line sitting in `falsepositives` or a YAML comment.
type ruleSummaryDoc struct {
	Title       string `yaml:"title"`
	Level       string `yaml:"level"`
	Description string `yaml:"description"`
}

// starBulletStartRE and hyphenBulletStartRE find the START of a bullet of
// each convention this repo's rule files use. The marker character is
// deliberately part of what is matched, not an incidental detail: a
// hyphen names a machine-checked COVERED/NOT COVERED claim
// (coverageLineRE, detection_pairing_test.go), an asterisk is ordinary
// prose everywhere else in the file, including inside HONEST SCOPE itself
// (dispatch: lines 11, 18, 46, 47 of the systemd-unit rule all carry "*"
// bullets well before its own HONEST SCOPE header).
var (
	starBulletStartRE    = regexp.MustCompile(`(?m)^[ \t]*\*[ \t]+`)
	hyphenBulletStartRE  = regexp.MustCompile(`(?m)^[ \t]*-[ \t]+`)
	summaryCoveredLineRE = regexp.MustCompile(`^([a-z][a-z0-9-]*)\s+(COVERED|NOT COVERED)\b`)
	// summaryCoverageHeaderRE anchors on the ACTUAL TECHNIQUE COVERAGE
	// section header, not a forward reference to it — the shell-profile
	// rule's own prose says "see TECHNIQUE COVERAGE below" twice before
	// the real header.
	summaryCoverageHeaderRE = regexp.MustCompile(`TECHNIQUE COVERAGE \(pkg/persist\.Catalogue`)
)

// collectBullets re-derives this test's own copy of the joined-bullet
// collector the generator must also implement: a bullet's continuation
// lines are indented under its marker (dispatch), so a naive per-line scan
// would truncate every bullet at its first physical line. Both this test
// and the generator must agree on this shape, or the "guard" below would
// only ever be comparing two different, equally wrong readings of the
// same file.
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

// joinContinuationLines trims and joins the physical lines of one bullet
// into a single line, so sentence-splitting never sees a line break that
// is only a wrapping artefact of the YAML file's own column width. A line
// whose trimmed text ends in "-" is a hyphen-wrapped word broken at the
// column edge (e.g. linux_systemd_unit_persistence.yml:117-118 wraps
// "load-bearing" as "load-" / "bearing") and is glued directly to the
// next line, with no inserted space.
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

// firstSentenceOf returns the text up to and including the first
// period-then-space, or the whole (already trimmed) string if no such
// period exists — the bullet's last sentence, which ends at the bullet's
// own end rather than at a trailing space.
func firstSentenceOf(s string) string {
	if idx := strings.Index(s, ". "); idx != -1 {
		return s[:idx+1]
	}
	return s
}

// gapsFromDescription is this test's own re-derivation of Gaps: scope the
// "*" bullet collection to the HONEST SCOPE section — from its own
// (exact) header to the end of the description field, since both shipped
// rules place HONEST SCOPE last — never to the whole description, which
// would also fold the scope-description and watched-path "*" bullets that
// appear earlier in both files into the gap list (the dispatch's named
// pitfall). The header match is the FULL "HONEST SCOPE / what this does
// NOT catch:" string, not the bare words "HONEST SCOPE": both files also
// use those two words in ordinary forward-reference prose earlier
// ("see HONEST SCOPE below", "...bullets above and in HONEST SCOPE
// below...") well before the real header.
func gapsFromDescription(t *testing.T, path, description string) []string {
	t.Helper()
	const header = "HONEST SCOPE / what this does NOT catch:"
	idx := strings.Index(description, header)
	if idx < 0 {
		t.Fatalf("%s: no %q section found in description", path, header)
	}
	bullets := collectBullets(description[idx:], starBulletStartRE)
	if len(bullets) == 0 {
		t.Fatalf("%s: HONEST SCOPE section parsed with zero bullets", path)
	}
	gaps := make([]string, 0, len(bullets))
	for _, b := range bullets {
		gaps = append(gaps, firstSentenceOf(b))
	}
	return gaps
}

// coveredFromDescription scopes the "-" bullet collection to the
// TECHNIQUE COVERAGE block: from its own header to the next section
// header (HONEST SCOPE, by its full exact text — same reasoning as
// gapsFromDescription above) or the end of the description field if there
// is no next header. The LAST hyphen bullet in both shipped rules is also
// the last bullet of any kind before HONEST SCOPE, so collecting without
// this bound would fold the entire HONEST SCOPE section into that one
// bullet's text. There are no hyphen bullets anywhere in either shipped
// rule outside the TECHNIQUE COVERAGE block, so this scoping changes
// nothing for either file today, but it is the only thing keeping it
// that way.
func coveredFromDescription(t *testing.T, path, description string) map[string]string {
	t.Helper()
	hdr := summaryCoverageHeaderRE.FindStringIndex(description)
	if hdr == nil {
		t.Fatalf("%s: no TECHNIQUE COVERAGE header found", path)
	}
	section := description[hdr[1]:]
	if end := strings.Index(section, "HONEST SCOPE / what this does NOT catch:"); end >= 0 {
		section = section[:end]
	}

	out := map[string]string{}
	for _, b := range collectBullets(section, hyphenBulletStartRE) {
		m := summaryCoveredLineRE.FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("%s: hyphen bullet does not match the COVERED/NOT COVERED convention: %q", path, b)
		}
		id := m[1]
		if _, dup := out[id]; dup {
			t.Fatalf("%s: technique %q is given two coverage bullets", path, id)
		}
		out[id] = b
	}
	return out
}

// TestGeneratedRuleSummaryMatchesTheRuleFiles is the guard: it re-derives
// every summary straight from detection/sigma/*.yml, independent of
// rulesummary_gen.go, and compares field by field. Edit a rule file (a
// title, a HONEST SCOPE bullet, a COVERED line) without re-running the
// generator, and this must go red naming the exact field that drifted —
// "the summaries differ" is not this test; see the dispatch's required
// falsification.
func TestGeneratedRuleSummaryMatchesTheRuleFiles(t *testing.T) {
	root := repoRootForDetectionTest(t)

	type derived struct {
		path, title, level string
		gaps               []string
		covered            map[string]string
	}
	derivedByPath := map[string]derived{}

	for _, tq := range Catalogue() {
		if !strings.HasPrefix(tq.Detection, "detection/sigma/") {
			continue
		}
		path := tq.Detection
		if _, ok := derivedByPath[path]; !ok {
			body, err := os.ReadFile(filepath.Join(root, path))
			if err != nil {
				t.Fatalf("reading %s: %v", path, err)
			}
			var doc ruleSummaryDoc
			if err := yaml.Unmarshal(body, &doc); err != nil {
				t.Fatalf("%s: yaml parse: %v", path, err)
			}
			derivedByPath[path] = derived{
				path:    path,
				title:   doc.Title,
				level:   doc.Level,
				gaps:    gapsFromDescription(t, path, doc.Description),
				covered: coveredFromDescription(t, path, doc.Description),
			}
		}

		want := derivedByPath[path]
		got, ok := RuleSummaryFor(tq.ID)
		if !ok {
			t.Errorf("%s: RuleSummaryFor returned ok=false for a technique with a detection/sigma/ rule", tq.ID)
			continue
		}

		if got.Path != want.path {
			t.Errorf("%s: Path = %q, want %q", tq.ID, got.Path, want.path)
		}
		if got.Title != want.title {
			t.Errorf("%s: Title = %q, want %q", tq.ID, got.Title, want.title)
		}
		if got.Level != want.level {
			t.Errorf("%s: Level = %q, want %q", tq.ID, got.Level, want.level)
		}
		wantCovered, named := want.covered[tq.ID]
		if !named {
			t.Errorf("%s: %s names no COVERED/NOT COVERED bullet for this technique", tq.ID, path)
			continue
		}
		if got.Covered != wantCovered {
			t.Errorf("%s: Covered = %q, want %q", tq.ID, got.Covered, wantCovered)
		}
		if !reflect.DeepEqual(got.Gaps, want.gaps) {
			t.Errorf("%s: Gaps = %#v, want %#v", tq.ID, got.Gaps, want.gaps)
		}
	}
}

// TestEveryPairedTechniqueHasASummary is the brief's test for both
// directions: every technique whose Detection names a rule on disk has a
// summary, and RuleSummaryFor returns ok=false — never a zero struct,
// which would render as an empty rule in the card — for a technique whose
// Detection starts "no rule: ". It also checks the direction the brief's
// wording does not name but the dispatch's own asymmetry implies: a
// STRAY entry in ruleSummaries, for a technique ID the live catalogue
// does not name at all, would never be noticed by the loop above, which
// only ever walks Catalogue() and asks whether each entry HAS a summary —
// it never asks whether ruleSummaries has anything EXTRA. Comparing the
// generated map's size against the catalogue's own count of
// detection/sigma/-paired techniques closes that in one line.
func TestEveryPairedTechniqueHasASummary(t *testing.T) {
	wantCount := 0
	for _, tq := range Catalogue() {
		got, ok := RuleSummaryFor(tq.ID)
		switch {
		case strings.HasPrefix(tq.Detection, "detection/sigma/"):
			wantCount++
			if !ok {
				t.Errorf("%s: Detection %q names a rule, but RuleSummaryFor returned ok=false", tq.ID, tq.Detection)
			}
		case strings.HasPrefix(tq.Detection, "no rule: "):
			if ok {
				t.Errorf("%s: Detection %q states no rule, but RuleSummaryFor returned ok=true with %+v", tq.ID, tq.Detection, got)
			}
			if !reflect.DeepEqual(got, RuleSummary{}) {
				t.Errorf("%s: ok=false but RuleSummary is not the zero value: %+v", tq.ID, got)
			}
		}
	}

	if got, ok := RuleSummaryFor("not-a-real-technique-id"); ok || !reflect.DeepEqual(got, RuleSummary{}) {
		t.Errorf("RuleSummaryFor(unknown) = (%+v, %v), want (zero value, false)", got, ok)
	}

	if len(ruleSummaries) != wantCount {
		t.Errorf("ruleSummaries has %d entries, but the catalogue names %d technique(s) with a detection/sigma/ rule — a stray entry for a technique the catalogue no longer ships would land here", len(ruleSummaries), wantCount)
	}
}

// TestRuleSummaryCarriesAtLeastOneStatedGap is the brief's third test,
// verbatim name: a paired rule with zero HONEST SCOPE bullets parsed is a
// parse failure dressed as a clean rule, and both shipped rules in fact
// carry several, so this is a real assertion rather than a formality
// that would pass against an accidentally-empty Gaps slice too.
func TestRuleSummaryCarriesAtLeastOneStatedGap(t *testing.T) {
	seen := map[string]bool{}
	for _, tq := range Catalogue() {
		if !strings.HasPrefix(tq.Detection, "detection/sigma/") {
			continue
		}
		if seen[tq.Detection] {
			continue
		}
		seen[tq.Detection] = true

		summary, ok := RuleSummaryFor(tq.ID)
		if !ok {
			t.Fatalf("%s: RuleSummaryFor returned ok=false for a paired technique", tq.ID)
		}
		if len(summary.Gaps) == 0 {
			t.Errorf("%s: Gaps is empty for %s — a paired rule with no stated gaps is a parse failure, not a clean rule", tq.ID, tq.Detection)
		}
		for _, g := range summary.Gaps {
			if strings.TrimSpace(g) == "" {
				t.Errorf("%s: Gaps contains a blank entry: %#v", tq.ID, summary.Gaps)
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no paired technique found in the catalogue — test cannot assert anything")
	}
}

// TestGapsMatchHandTranscribedGoldenStrings is review finding 1(b)'s
// remedy (ruling R110). TestGeneratedRuleSummaryMatchesTheRuleFiles only
// proves that rulesummary_gen.go agrees with THIS FILE's own
// gapsFromDescription/coveredFromDescription — it was never able to prove
// either one is actually RIGHT, because both are separately-written but
// structurally identical copies of the same parsing logic as
// pkg/persist/gen/rulesummary.go's. A parsing-quality defect shared by
// both copies (as opposed to a drift between the committed file and a
// changed rule file, which IS a gap between independent things — the
// committed data and the live file — and so is NOT this blind spot) makes
// both sides agree and ships silently. This already happened once:
// linux_systemd_unit_persistence.yml:117-118 wraps "load-bearing" across
// a line break at the hyphen, and the original joinContinuationLines (in
// BOTH copies) inserted a space at every line break regardless, shipping
// "load- bearing" to rulesummary_gen.go with both tests green.
//
// The fix here is a hardcoded expectation, typed by reading the YAML
// source directly — NOT copied from rulesummary_gen.go's generated output,
// which would just move the same tautology one layer out — for one gap
// per rule, chosen so this test is itself a regression check for the
// exact defect above: the systemd-user case below is the very ExecStart
// bullet that shipped wrong, and the bashrc case is a second, differently-
// shaped bullet (no hyphen-wrap in it) so this test is not ONLY a
// hyphen-wrap regression check.
//
// The vscode-extension case was added in the detection fix round, for the
// review finding that the newest rule's generated strings had no
// independent golden at all. It is deliberately a THIRD shape: its first
// sentence wraps across two physical lines at a word that CONTAINS a
// hyphen but does not END in one ("operator-chosen" / "extensions"), so
// it must be joined WITH a space — the exact inverse of the "load-"/
// "bearing" case above. A joinContinuationLines "fix" that glued on any
// hyphen anywhere in the trailing word, rather than only a trailing one,
// would ship "operator-chosenextensions" with the other two cases still
// green.
func TestGapsMatchHandTranscribedGoldenStrings(t *testing.T) {
	cases := []struct {
		id  string
		gap string
	}{
		{
			id: "systemd-user",
			// Hand-transcribed from linux_systemd_unit_persistence.yml:117-122,
			// joining the "load-"/"bearing" line-wrap with NO space (the word
			// is "load-bearing"), and cutting at the first sentence's own
			// period ("...do it too.").
			gap: `ExecStart="<payload>" is quoted unconditionally by this family — load-bearing for the IMPLEMENT (it neutralises a leading -/@/+/!/: systemd ExecStart= prefix character and a space in the path) but NOT a detection signal: quoting ExecStart= is completely ordinary and most hand-written and packaged units do it too.`,
		},
		{
			id: "bashrc",
			// Hand-transcribed from linux_shell_profile_persistence.yml:73-79,
			// cutting at the first sentence's own period ("...carry out.").
			gap: `profile-d NOT COVERED, and deliberately absent from the catalogue (ruling R27): /etc/profile.d/x.sh is a brand-new file in a root-owned directory, not a slot inside a file that already belongs to someone else — a different artefact shape (KindDiscrete) than the one this family's executor installs (KindSlot), so this family's own shellProfilePath refuses the name outright and the catalogue does not advertise a technique this family cannot carry out.`,
		},
		{
			id: "vscode-extension-darwin",
			// Hand-transcribed from vscode_extension_persistence.yml's first
			// HONEST SCOPE bullet, joining the "operator-chosen"/"extensions"
			// line-wrap WITH a space (the word before the break is complete;
			// only a line ending in a bare "-" is a broken word), and cutting
			// at the first sentence's own period ("...by construction.").
			gap: "`--extensions-dir`: a fixed path list cannot see an operator-chosen extensions directory, by construction.",
		},
	}

	for _, c := range cases {
		summary, ok := RuleSummaryFor(c.id)
		if !ok {
			t.Fatalf("%s: RuleSummaryFor returned ok=false", c.id)
		}
		found := false
		for _, g := range summary.Gaps {
			if g == c.gap {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: Gaps does not contain the hand-transcribed golden string\n  want: %q\n  got:  %#v", c.id, c.gap, summary.Gaps)
		}
	}
}
