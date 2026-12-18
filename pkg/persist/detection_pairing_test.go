package persist

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// repoRootForDetectionTest walks up from the working directory to the
// directory holding this module's go.mod, the same convention already used
// by pkg/bandit/kat_test.go (repoRoot) and
// pkg/scanengine/ci_guard_test.go (findRepoRootForTest): `go test` sets the
// working directory to the package under test, so a Detection value such as
// "detection/sigma/linux_systemd_unit_persistence.yml" — a path relative to
// the repo root, not to pkg/persist — must be re-anchored before it can be
// opened. Walking up to go.mod is robust to however deep the caller sits in
// the tree, unlike a fixed count of "../", which breaks the moment either
// side of that relationship moves.
func repoRootForDetectionTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil &&
			bytes.Contains(b, []byte("module internal/sync-mesh")) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod with module internal/sync-mesh not found above the test directory")
		}
		dir = parent
	}
}

// TestEveryCatalogueFamilyHasARuleOrAStatedReason is the second half of the
// catalogue's detection contract: TestEveryTechniqueHasADetectionDecision
// (technique_test.go, task 1) already checks that every Detection value is
// well-formed — a clean detection/sigma/*.yml path or a non-empty "no rule: "
// sentence. That task could not also check the path EXISTS on disk, because at
// that point in the plan the rule files did not exist yet; this task is the one
// that writes them, so it is the one that gets to hold the catalogue to its
// word.
//
// This used to open "this task's half of ruling F3". That token carried TWO
// unrelated meanings from two plans' briefs — the other, with seven of the
// eight citations, is pkg/vscodeext's narrow-validation rule — so a reader
// landing here from the register could not tell which was meant. The rule
// above is stated in full, so the token was the only ambiguous part: dropped
// rather than renumbered, which leaves F3 with one meaning and invents no
// number in anyone's sequence. See docs/superpowers/rulings-persistence.md's
// F3 row.
func TestEveryCatalogueFamilyHasARuleOrAStatedReason(t *testing.T) {
	root := repoRootForDetectionTest(t)
	for _, tq := range Catalogue() {
		d := tq.Detection
		switch {
		case strings.HasPrefix(d, "detection/sigma/"):
			p := filepath.Join(root, d)
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s: Detection %q names a rule that does not exist on disk at %s: %v", tq.ID, d, p, err)
			}
		case strings.HasPrefix(d, "no rule: "):
			// Well-formedness (non-empty reason) is technique_test.go's job;
			// there is nothing further for THIS test to check for a stated
			// reason, since there is no file to confirm exists.
		default:
			t.Errorf("%s: Detection %q is neither a detection/sigma/ path nor a %q sentence", tq.ID, d, "no rule: ")
		}
	}
}

// coverageLineRE recognises this repo's machine-readable coverage
// convention for a family rule's description: a line starting with a
// LITERAL HYPHEN bullet ("-", never the "*" this repo's rules otherwise use
// for ordinary prose bullets, e.g. their HONEST SCOPE sections), naming one
// catalogue technique ID immediately followed by the verdict word COVERED
// or NOT COVERED, e.g. for a hypothetical two-member family "widget" where
// the rule catches member A but, for a stated reason, cannot see member B:
//
//   - widget-a COVERED by arm 1 (the widget directory) ...
//   - widget-b NOT COVERED: arm 1 only watches the directory, and widget-b
//     never touches it ...
//
// Both rules state this exact convention themselves, next to their own
// TECHNIQUE COVERAGE header — this comment is this test's reading of that
// stated convention, not the convention's only definition. The bullet
// character is deliberately part of what is checked, not an incidental
// detail: a technique that is out of SCOPE for a family entirely (named in
// HONEST SCOPE prose with the ordinary "*" bullet, e.g. "profile-d" in the
// shell-profile rule, which belongs to no family at all because R27 removed
// it from the catalogue) must not accidentally satisfy — or trip — the
// coverage check below, which only ever reasons about techniques that ARE
// in the rule's own family.
var coverageLineRE = regexp.MustCompile(`(?m)^\s*-\s+([a-z][a-z0-9-]*)\s+(COVERED|NOT COVERED)\b`)

// sigmaDescriptionDoc decodes only the one field this test reads. The brief
// says the coverage convention lives in the rule's "description" — not
// anywhere else in the file — so the test must look only there: a coverage-
// shaped line sitting in `falsepositives`, a YAML comment, or `references`
// must NOT satisfy this check, because those are not the field the
// convention is defined against.
type sigmaDescriptionDoc struct {
	Description string `yaml:"description"`
}

// TestEachRuleNamesTheTechniquesItCoversAndThoseItMisses is the brief's
// second test, verbatim name. It is deliberately NOT "does the technique ID
// appear somewhere in the description" — that version passes for a rule
// that mentions an ID once in passing, in the HONEST SCOPE prose, while
// never actually claiming to catch it. Instead it:
//
//  1. groups the catalogue by Family and, for each family that resolves to
//     an on-disk rule, reads that rule's coverage lines;
//  2. requires EVERY catalogue technique in that family to be named with an
//     explicit COVERED/NOT COVERED verdict — an ID present in the catalogue
//     but absent from the rule's coverage block is a silent drop;
//  3. requires every ID the rule DOES claim a verdict for to actually
//     belong to that family — an ID present in the rule's coverage block
//     but outside the family is the rule claiming coverage (or lack of it)
//     for a technique it was never paired against, which is the "thirty
//     rules that were never measured" failure the dispatch calls out by
//     name.
func TestEachRuleNamesTheTechniquesItCoversAndThoseItMisses(t *testing.T) {
	root := repoRootForDetectionTest(t)

	idsByFamily := map[Family][]string{}
	ruleByFamily := map[Family]string{}
	for _, tq := range Catalogue() {
		idsByFamily[tq.Family] = append(idsByFamily[tq.Family], tq.ID)
		if !strings.HasPrefix(tq.Detection, "detection/sigma/") {
			continue // "no rule: ..." — nothing on disk to read for this technique
		}
		if prev, ok := ruleByFamily[tq.Family]; ok && prev != tq.Detection {
			t.Fatalf("family %q names two different rules: %q and %q", tq.Family, prev, tq.Detection)
		}
		ruleByFamily[tq.Family] = tq.Detection
	}

	for family, wantIDs := range idsByFamily {
		rule, ok := ruleByFamily[family]
		if !ok {
			continue // every technique in this family states "no rule: ..."; nothing to pair against
		}
		body, err := os.ReadFile(filepath.Join(root, rule))
		if err != nil {
			t.Fatalf("family %q: reading %s: %v", family, rule, err)
		}
		var doc sigmaDescriptionDoc
		if err := yaml.Unmarshal(body, &doc); err != nil {
			t.Fatalf("family %q: %s: yaml parse: %v", family, rule, err)
		}

		claimed := map[string]string{} // technique ID -> COVERED | NOT COVERED
		for _, m := range coverageLineRE.FindAllStringSubmatch(doc.Description, -1) {
			id, verdict := m[1], m[2]
			if prev, dup := claimed[id]; dup {
				t.Errorf("%s: technique %q is given two different coverage verdicts (%q, then %q)", rule, id, prev, verdict)
				continue
			}
			claimed[id] = verdict
		}

		inFamily := map[string]bool{}
		for _, id := range wantIDs {
			inFamily[id] = true
			if _, named := claimed[id]; !named {
				t.Errorf("%s: catalogue technique %q (family %q) is not named in the rule's coverage block — silently dropped", rule, id, family)
			}
		}
		for id := range claimed {
			if !inFamily[id] {
				t.Errorf("%s: coverage block gives a verdict for %q, which is not a %q-family catalogue technique — "+
					"the rule is claiming coverage (or its absence) for a technique it was never paired against", rule, id, family)
			}
		}
	}
}

// sigmaTagsDoc decodes only the rule's `tags:` list — the OTHER half of a
// rule file's MITRE claim, next to the `description`'s COVERED/NOT COVERED
// block TestEachRuleNamesTheTechniquesItCoversAndThoseItMisses already
// checks. Nothing before this test compared a rule's tags against the
// catalogue's own Technique.MITRE: Task 11 shipped
// windows_dll_proxy_persistence.yml tagged "attack.t1574.002" (DLL Side-
// Loading) while Task 12's catalogue rows it pairs against both cite
// T1574.001 — a disagreement between two paired files that a human review
// had to find by reading both, the second time in two tasks that exact
// shape of gap went unguarded. This closes it mechanically.
type sigmaTagsDoc struct {
	Tags []string `yaml:"tags"`
}

// mitreCatalogueIDToSigmaTag converts a catalogue MITRE id ("T1574.001")
// to the tag form Sigma's own `attack.<technique>` convention requires
// ("attack.t1574.001") — the exact lowercasing both shipped rule files in
// this repo already use for every attack.t* tag.
func mitreCatalogueIDToSigmaTag(id string) string {
	return "attack." + strings.ToLower(id)
}

// TestEveryCatalogueTechniquesMITREAppearsInItsPairedRulesTags requires
// every MITRE id a catalogue technique cites to appear, in Sigma's own
// "attack.<id>" tag form, in the `tags:` list of the rule its own
// Detection field names. A technique with "no rule: <reason>" has nothing
// to check here — TestEveryCatalogueFamilyHasARuleOrAStatedReason already
// owns that half. This is deliberately narrower than "the tags list and
// the MITRE list are identical sets": a rule's tags may legitimately carry
// attack.persistence/attack.defense_evasion (tactic-level tags, not
// technique ids) that no Technique.MITRE entry would ever name, and a
// family rule shared by several techniques may carry one technique's extra
// id that another sibling in the same family does not cite — this test
// only ever asks "is MY technique's own claim present", never "is the
// rule's tag list exactly mine".
func TestEveryCatalogueTechniquesMITREAppearsInItsPairedRulesTags(t *testing.T) {
	root := repoRootForDetectionTest(t)
	cache := map[string][]string{} // rule path -> its own tags, read once

	for _, tq := range Catalogue() {
		if !strings.HasPrefix(tq.Detection, "detection/sigma/") {
			continue // "no rule: ..." — nothing on disk to compare tags against
		}
		tags, ok := cache[tq.Detection]
		if !ok {
			body, err := os.ReadFile(filepath.Join(root, tq.Detection))
			if err != nil {
				t.Fatalf("%s: reading %s: %v", tq.ID, tq.Detection, err)
			}
			var doc sigmaTagsDoc
			if err := yaml.Unmarshal(body, &doc); err != nil {
				t.Fatalf("%s: %s: yaml parse: %v", tq.ID, tq.Detection, err)
			}
			tags = doc.Tags
			cache[tq.Detection] = tags
		}
		tagSet := map[string]bool{}
		for _, tag := range tags {
			tagSet[tag] = true
		}
		for _, id := range tq.MITRE {
			want := mitreCatalogueIDToSigmaTag(id)
			if !tagSet[want] {
				t.Errorf("%s: catalogue cites MITRE %q, but its paired rule %s carries no %q tag (tags: %v) — "+
					"the catalogue and the rule it pairs against disagree about what this technique is",
					tq.ID, id, tq.Detection, want, tags)
			}
		}
	}
}
