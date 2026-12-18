package attackgroups

import (
	"strings"
	"testing"
)

// A tiny synthetic STIX 2.0 bundle: one group that uses one technique (with a
// tactic + a CVE in the technique description), one malware (with a CVE), plus a
// revoked group that must be ignored.
const synthBundle = `{"type":"bundle","objects":[
  {"type":"intrusion-set","id":"is--1","name":"Fancy Raccoon","aliases":["Fancy Raccoon","Trash Panda","APT-RC"],
   "description":"A test group. (Citation: Acme 2021)",
   "external_references":[{"source_name":"mitre-attack","external_id":"G9999","url":"https://attack.mitre.org/groups/G9999"},
                          {"source_name":"Acme","url":"https://acme.example/report"}]},
  {"type":"attack-pattern","id":"ap--1","name":"Spearphishing Link",
   "description":"Uses CVE-2017-0199 in a lure.",
   "external_references":[{"source_name":"mitre-attack","external_id":"T1566.002"}],
   "kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"initial-access"}]},
  {"type":"malware","id":"mal--1","name":"NutCracker",
   "description":"Drops via CVE-2021-36934.",
   "external_references":[{"source_name":"mitre-attack","external_id":"S9001"}]},
  {"type":"tool","id":"tool--1","name":"PsExec",
   "external_references":[{"source_name":"mitre-attack","external_id":"S0029"}]},
  {"type":"intrusion-set","id":"is--dead","name":"Ghost Group","revoked":true,
   "external_references":[{"source_name":"mitre-attack","external_id":"G0000"}]},
  {"type":"relationship","id":"r--1","relationship_type":"uses","source_ref":"is--1","target_ref":"ap--1","description":"The group sent links. (Citation: X)"},
  {"type":"relationship","id":"r--2","relationship_type":"uses","source_ref":"is--1","target_ref":"mal--1"},
  {"type":"relationship","id":"r--3","relationship_type":"uses","source_ref":"is--1","target_ref":"tool--1"}
]}`

func testIndex(t *testing.T) *index {
	t.Helper()
	idx, err := parseBundle([]byte(synthBundle))
	if err != nil {
		t.Fatalf("parseBundle: %v", err)
	}
	return idx
}

func TestParseIgnoresRevoked(t *testing.T) {
	idx := testIndex(t)
	if _, ok := idx.nameIdx["ghost group"]; ok {
		t.Error("revoked group should not be indexed")
	}
	if len(idx.setByID) != 1 {
		t.Errorf("want 1 live intrusion-set, got %d", len(idx.setByID))
	}
}

func TestSearchByAliasAndID(t *testing.T) {
	// Search runs against the package-global embed via load(); exercise the
	// matcher directly on the synthetic index instead.
	idx := testIndex(t)
	for _, q := range []string{"trash", "g9999", "fancy"} {
		var hit bool
		for _, id := range idx.order {
			if nodeMatches(idx.setByID[id], strings.ToLower(q)) {
				hit = true
			}
		}
		if !hit {
			t.Errorf("query %q should match Fancy Raccoon", q)
		}
	}
}

// ingestFrom mirrors Ingest but against an injected index (avoids the embed).
func ingestFrom(idx *index, nameOrID string) (*GroupProfile, error) {
	save := loaded
	loaded = idx
	loadedForTest = true
	defer func() { loaded = save; loadedForTest = false }()
	return Ingest(nameOrID)
}

func TestIngestMapsFields(t *testing.T) {
	idx := testIndex(t)
	p, err := ingestFrom(idx, "Trash Panda")
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if p.AttackID != "G9999" || p.Name != "Fancy Raccoon" {
		t.Errorf("id/name wrong: %+v", p)
	}
	if strings.Contains(p.Overview, "Citation") {
		t.Errorf("citation markers not stripped: %q", p.Overview)
	}
	// Aliases exclude the canonical name.
	for _, a := range p.Aliases {
		if a == "Fancy Raccoon" {
			t.Error("canonical name leaked into aliases")
		}
	}
	// Tools: both malware + tool, sorted.
	if len(p.Tools) != 2 || p.Tools[0] != "NutCracker" || p.Tools[1] != "PsExec" {
		t.Errorf("tools wrong: %v", p.Tools)
	}
	// One TTP with tactic + procedure note.
	if len(p.TTPs) != 1 {
		t.Fatalf("want 1 TTP, got %d: %+v", len(p.TTPs), p.TTPs)
	}
	if !strings.HasPrefix(p.TTPs[0].Label, "T1566.002 ") || !strings.Contains(p.TTPs[0].Label, "initial-access") {
		t.Errorf("TTP label wrong: %q", p.TTPs[0].Label)
	}
	if len(p.TTPs[0].Quotes) != 1 || strings.Contains(p.TTPs[0].Quotes[0], "Citation") {
		t.Errorf("TTP quote wrong: %v", p.TTPs[0].Quotes)
	}
	// CVEs harvested from technique + malware descriptions.
	if len(p.CVEs) != 2 {
		t.Errorf("want 2 CVEs, got %v", p.CVEs)
	}
	if p.CVEs[0] != "CVE-2017-0199" || p.CVEs[1] != "CVE-2021-36934" {
		t.Errorf("CVEs wrong/unsorted: %v", p.CVEs)
	}
	// References include the ATT&CK page + the report url.
	if len(p.References) < 2 || p.References[0] != "https://attack.mitre.org/groups/G9999" {
		t.Errorf("references wrong: %v", p.References)
	}
	if len(p.Gaps) == 0 {
		t.Error("gaps should be reported (motivation/sectors/regions)")
	}
}

func TestIngestNotFound(t *testing.T) {
	idx := testIndex(t)
	if _, err := ingestFrom(idx, "Nonexistent APT"); err == nil {
		t.Error("unknown group should error")
	}
}
