package main

// Guards for the Sigma corpus that `go run ./kitgen detect validate` does not
// provide. That command is a schema lint: it has now passed, on three separate
// occasions, a rule file that no consumer could use —
//
//   * a YARA rule that did not compile with libyara,
//   * a Sigma file using `|notcontains`, which is not a modifier at all, so the
//     file did not even PARSE as Sigma,
//   * a Sigma file that was not valid YAML (an unquoted "Key: value" inside a
//     falsepositives list item), still reported as "ok".
//
// These two tests are the cheap half of what pySigma would tell us, in Go, with no
// new dependency and no network: the corpus must be parseable YAML, and it must not
// contain the one naming mistake that silently makes a rule unconvertible.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

func sigmaFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("..", "detection", "sigma", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) < 50 {
		t.Fatalf("only %d sigma files found — the glob is wrong, not the corpus", len(paths))
	}
	return paths
}

// Every rule file must be valid multi-document YAML. The failure mode this catches
// is specific and easy to introduce: prose in a `falsepositives:` or
// `description:` list item that contains "Something: value" or starts with a
// backtick turns the item into a mapping, or into nothing at all.
func TestSigmaCorpusIsValidYAML(t *testing.T) {
	for _, p := range sigmaFiles(t) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		n := 0
		for {
			var doc map[string]any
			err := dec.Decode(&doc)
			if err != nil {
				if err.Error() == "EOF" {
					break
				}
				t.Errorf("%s: document %d is not valid YAML: %v\n"+
					"  usually prose in a list item containing \"Word: value\", or one starting with a backtick — quote it",
					filepath.Base(p), n+1, err)
				break
			}
			if doc == nil {
				continue
			}
			n++
			// A CORRELATION RULE HAS NO `detection`, and that is the spec, not
			// a defect. Sigma correlation documents carry `correlation:` with a
			// type, the names of the rules they join, a group-by and a
			// timespan; the matching is done by the referenced rules. Requiring
			// `detection` of every document failed two legitimate temporal
			// correlations (hwbp_veh_evasion.yml, kerberos_abuse_bof.yml) from
			// the moment they were added, and nothing noticed because CI's test
			// job only runs ./pkg/... — this package is never run there.
			want := []string{"title", "id", "detection", "level"}
			if _, isCorrelation := doc["correlation"]; isCorrelation {
				want = []string{"title", "id", "correlation", "level"}
				// yaml/v2 decodes a NESTED mapping as map[any]any, not
				// map[string]any — the outer document is typed by the Decode
				// target, the inner one is not. Asserting the wrong type here
				// turned a valid rule into "correlation that is not a mapping".
				sub, ok := doc["correlation"].(map[any]any)
				if !ok {
					t.Errorf("%s: document %d has a correlation that is not a mapping", filepath.Base(p), n)
				} else {
					for _, k := range []string{"type", "rules"} {
						if _, ok := sub[k]; !ok {
							t.Errorf("%s: document %d is a correlation without %q, so it joins nothing",
								filepath.Base(p), n, k)
						}
					}
				}
			}
			for _, k := range want {
				if _, ok := doc[k]; !ok {
					t.Errorf("%s: document %d has no %q", filepath.Base(p), n, k)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no rule documents parsed", filepath.Base(p))
		}
	}
}

// A selection named not_* cannot be used. The Sigma condition grammar reads
// `not not_x` as TWO `not` operators and then fails on an undefined `_x`, so the
// rule is unconvertible by any pySigma backend — silently, because the schema is
// fine.
//
// Ten rules in this repo carried that mistake (not_the_browser, not_owner,
// not_teams, not_apple_keychain, not_apple_tcc, not_real_svchost) and were
// renamed. A newly written rule would reintroduce it, which is what this test is
// for: it bit the author of the browser-hook rules while writing them.
func TestNoSigmaSelectionIsNamedNot(t *testing.T) {
	// A top-level detection key, i.e. two spaces of indent then a name and a colon.
	sel := regexp.MustCompile(`(?m)^  (not_[A-Za-z0-9_]+)\s*:`)
	for _, p := range sigmaFiles(t) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range sel.FindAllStringSubmatch(string(b), -1) {
			t.Errorf("%s: the selection %q cannot be negated — `not %s` parses as two `not` "+
				"operators and the rule becomes unconvertible. Name it for what it MATCHES "+
				"(e.g. the_browser_itself) and let the condition's `not` do the negating.",
				filepath.Base(p), m[1], m[1])
		}
	}
}

// `|notcontains` and friends do not exist. Negation belongs in the condition, and
// comparing two event fields needs `|fieldref` — a plain '$Field' value is a
// literal string comparison that can never match.
func TestNoSigmaRuleUsesANonExistentModifier(t *testing.T) {
	bogus := regexp.MustCompile(`\|(not[a-z]+|isnot|neq|notequal)\s*:`)
	dollarRef := regexp.MustCompile(`(?m):\s*'\$[A-Za-z]`)
	for _, p := range sigmaFiles(t) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, m := range bogus.FindAllString(s, -1) {
			t.Errorf("%s: %q is not a Sigma modifier — the file will not parse. "+
				"Put the negation in the condition instead.", filepath.Base(p), strings.TrimSuffix(m, ":"))
		}
		for _, m := range dollarRef.FindAllString(s, -1) {
			if strings.Contains(s, "|fieldref") {
				continue // the rule knows about fieldref; a $ in prose is fine
			}
			t.Errorf("%s: %q looks like a field reference, but Sigma has no $ syntax — "+
				"this is a literal string comparison that can never match. Use |fieldref.",
				filepath.Base(p), strings.TrimSpace(m))
		}
	}
}
