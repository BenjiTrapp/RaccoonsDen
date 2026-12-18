package main

import (
	"strings"
	"testing"
)

func TestExtractTechIDs(t *testing.T) {
	got := extractTechIDs("used t1059 and T1003.002, again T1059; plus noise T99 and t1566.001")
	want := map[string]bool{"T1059": true, "T1003.002": true, "T1566.001": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want keys %v", got, want)
	}
	for _, id := range got {
		if !want[id] {
			t.Errorf("unexpected id %q (T99 must not match, ids must be upper-cased)", id)
		}
	}
}

func TestExtractFromGoals(t *testing.T) {
	// The [{label,quotes[]}] shape used by group TTPs / actor needs+obstacles.
	js := `[{"label":"Kerberoasting T1558.003","quotes":["also uses T1078 valid accounts"]},{"label":"no technique here"}]`
	ids := extractFromGoals(js)
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	if !seen["T1558.003"] || !seen["T1078"] {
		t.Fatalf("expected T1558.003 + T1078 from labels/quotes, got %v", ids)
	}

	// Non-goal-shaped raw string still gets scanned as a fallback.
	if raw := extractFromGoals("free text mentioning T1105"); len(raw) != 1 || raw[0] != "T1105" {
		t.Errorf("fallback scan failed: %v", raw)
	}
	if got := extractFromGoals("   "); got != nil {
		t.Errorf("blank should yield nil, got %v", got)
	}
}

func TestTacticRankOrders(t *testing.T) {
	if tacticRank("reconnaissance") >= tacticRank("execution") {
		t.Error("reconnaissance must sort before execution")
	}
	if tacticRank("impact") >= tacticRank("") {
		t.Error("unmapped/empty tactic must sort last (after impact)")
	}
	if tacticRank("bogus-tactic") != len(tacticOrder) {
		t.Error("unknown tactic must rank last")
	}
}

func TestNavigatorLayerColorsAndPriority(t *testing.T) {
	resp := attackLayerResp{
		Active: "Op Nordbrücke",
		Techniques: []*techState{
			{ID: "T1059", Name: "Command and Scripting", Tactic: "execution", Performed: true, Planned: true, Intel: true, Count: 3, Sources: []string{"audit: exec", "flow(done): shell"}},
			{ID: "T1566", Name: "Phishing", Tactic: "initial-access", Planned: true},
			{ID: "T1078", Name: "Valid Accounts", Tactic: "defense-evasion", Intel: true},
		},
		Counts: map[string]int{"performed": 1, "planned": 2, "intel": 2, "total": 3},
	}
	nav := toNavigatorLayer(resp)

	if nav.Domain != "enterprise-attack" || nav.Versions.Layer != "4.5" {
		t.Fatalf("unexpected layer envelope: %+v", nav.Versions)
	}
	if len(nav.LegendItems) != 3 {
		t.Errorf("expected 3 legend items, got %d", len(nav.LegendItems))
	}
	byID := map[string]navTech{}
	for _, nt := range nav.Techniques {
		byID[nt.TechniqueID] = nt
	}
	// Priority: performed wins even when planned+intel are also set.
	if byID["T1059"].Color != colPerformed {
		t.Errorf("performed technique must be red, got %q", byID["T1059"].Color)
	}
	if !strings.Contains(byID["T1059"].Comment, "performed×3") {
		t.Errorf("comment should carry the performed count: %q", byID["T1059"].Comment)
	}
	if byID["T1566"].Color != colPlanned {
		t.Errorf("planned-only must be amber, got %q", byID["T1566"].Color)
	}
	if byID["T1078"].Color != colIntel {
		t.Errorf("intel-only must be blue, got %q", byID["T1078"].Color)
	}
	// Sources fold into metadata for the Navigator hover card.
	var sawSources bool
	for _, m := range byID["T1059"].Metadata {
		if m.Name == "sources" && strings.Contains(m.Value, "flow(done): shell") {
			sawSources = true
		}
	}
	if !sawSources {
		t.Error("expected sources metadata on the combined technique")
	}
}

func TestSlugify(t *testing.T) {
	cases := map[string]string{
		"Op Nordbrücke":  "op-nordbrcke", // non-ascii dropped (no dash), space → single dash
		"  Alpha_Beta  ": "alpha-beta",
		"A---B":          "a-b",
		"!!!":            "",
	}
	for in, want := range cases {
		if got := slugify(in); got != want {
			t.Errorf("slugify(%q) = %q, want %q", in, got, want)
		}
	}
}
