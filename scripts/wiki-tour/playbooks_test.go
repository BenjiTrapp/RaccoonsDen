package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The playbooks must carry a drift check, and the wiki index must list all of
// them.
//
// WHY THIS TEST EXISTS AT ALL: docs/playbooks/ sits outside the mechanism that
// keeps docs/wiki/ honest — a wiki page without a tour entry fails
// TestEveryWikiPageIsEitherDemonstratedOrNamedAsProse, but nothing watches a
// playbook. These are documents that describe how this project works, so a
// playbook that drifts from the tree reads as a guarantee, which is precisely
// what the honesty contract forbids.
//
// It deliberately does NOT check the playbooks' content claims. A test cannot
// know whether "127 rule files" is still true; what it can enforce is that every
// playbook has the section where such a claim must be reconciled, and that the
// index does not silently lose one.
func playbookDir(t *testing.T) string {
	t.Helper()
	// The test runs from scripts/wiki-tour/.
	//
	// METHOD playbooks only. docs/playbooks/ itself holds the OPERATOR playbooks —
	// engagement workflows (initial access, AD pivoting, LoTS exfiltration,
	// cleanup) that chain real commands end to end. Those are a different genre
	// with a different contract: their index already carries the authorization
	// gate and the secrets-hygiene table, and a "PART 0 drift check" would be the
	// wrong demand on them. This guard would have been wrong to apply to a
	// directory it had not read — which is exactly the mistake that created the
	// method/ subdirectory in the first place.
	dir := filepath.Join("..", "..", "docs", "playbooks", "method")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("docs/playbooks/method is missing: %v", err)
	}
	return dir
}

func playbookFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(playbookDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, ".md") && n != "README.md" {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		t.Fatal("no playbooks found")
	}
	return out
}

func TestEveryPlaybookHasADriftCheck(t *testing.T) {
	for _, name := range playbookFiles(t) {
		b, err := os.ReadFile(filepath.Join(playbookDir(t), name))
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)

		if !strings.Contains(body, "PART 0: VERIFIED CURRENT STATE") {
			t.Errorf("%s has no \"PART 0: VERIFIED CURRENT STATE\" section. A playbook states "+
				"what the tree ACTUALLY does before it states what to do, or it reads as a "+
				"guarantee — the blueprint family uses the same heading for the same reason.", name)
		}

		// A drift check whose every row is a tick is not a drift check; it is a
		// brochure. Each playbook must name at least one thing this tree does
		// NOT do or does inconsistently.
		if !strings.Contains(body, "❌") && !strings.Contains(body, "⚠️") {
			t.Errorf("%s's drift check has no ❌ and no ⚠️ — every practice reported as fully "+
				"in place. That is a brochure, not a reconciliation.", name)
		}

		// And the playbook's own limits, because a method has them too.
		if !strings.Contains(strings.ToLower(body), "rest-gap") {
			t.Errorf("%s never mentions a rest-gap. The honesty contract applies to the "+
				"documentation of the method as much as to the features.", name)
		}
	}
}

func TestTheWikiIndexListsEveryPlaybook(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "wiki", "Playbooks.md"))
	if err != nil {
		t.Fatalf("the wiki index for the playbooks is missing: %v", err)
	}
	readme, err := os.ReadFile(filepath.Join(playbookDir(t), "README.md"))
	if err != nil {
		t.Fatalf("docs/playbooks/method/README.md is missing: %v", err)
	}

	for _, name := range playbookFiles(t) {
		if !strings.Contains(string(page), name) {
			t.Errorf("docs/wiki/Playbooks.md does not link %s, so the method is not discoverable "+
				"from the built wiki", name)
		}
		if !strings.Contains(string(readme), name) {
			t.Errorf("docs/playbooks/method/README.md does not link %s, so the directory's own "+
				"index is incomplete", name)
		}
	}
}
