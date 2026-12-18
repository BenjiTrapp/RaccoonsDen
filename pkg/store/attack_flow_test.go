//go:build !nosqlite

package store

import "testing"

// The attack-flow doc is opaque to the store — it must round-trip byte-for-byte,
// upsert (single row), and return "" (not an error) before anything is set.
func TestAttackFlowRoundTrip(t *testing.T) {
	s := openTemp(t)

	got, err := s.GetAttackFlow()
	if err != nil {
		t.Fatalf("GetAttackFlow (empty): %v", err)
	}
	if got != "" {
		t.Fatalf("unset flow should be empty, got %q", got)
	}

	doc := `{"nodes":[{"id":"fn-1","label":"Lockpick","x":40,"y":40,"status":"done"}],"edges":[{"from":"fn-1","to":"fn-2"}]}`
	if err := s.SetAttackFlow(doc); err != nil {
		t.Fatalf("SetAttackFlow: %v", err)
	}
	got, err = s.GetAttackFlow()
	if err != nil {
		t.Fatalf("GetAttackFlow: %v", err)
	}
	if got != doc {
		t.Fatalf("round-trip mismatch:\n got %q\nwant %q", got, doc)
	}

	// Upsert replaces the single row rather than inserting a second.
	doc2 := `{"nodes":[],"edges":[]}`
	if err := s.SetAttackFlow(doc2); err != nil {
		t.Fatalf("SetAttackFlow (update): %v", err)
	}
	got, _ = s.GetAttackFlow()
	if got != doc2 {
		t.Fatalf("upsert did not replace: got %q want %q", got, doc2)
	}
}

// The CTI dossier fields (added after threat_group's first release) must
// round-trip, including references_ (a reserved-word column).
func TestThreatGroupCTIRoundTrip(t *testing.T) {
	s := openTemp(t)

	in := ThreatGroup{
		Name:       "Example Shopper",
		Origin:     "XX",
		Motivation: "Financial",
		Confidence: "High",
		Aliases:    `["APT-Example","Blue-Example"]`,
		Tools:      `["ExampleTool"]`,
		TTPs:       `[{"label":"T1566.001","quotes":["recruiter lure"]}]`,
		Modus:      "phish → foothold → cash-out",
		References: "https://attack.mitre.org/groups/G0000/\nCISA AA00-000A",
	}
	if err := s.SetThreatGroup(in); err != nil {
		t.Fatalf("SetThreatGroup: %v", err)
	}
	out, err := s.GetThreatGroup()
	if err != nil {
		t.Fatalf("GetThreatGroup: %v", err)
	}
	if out.Origin != in.Origin || out.Confidence != in.Confidence ||
		out.Aliases != in.Aliases || out.TTPs != in.TTPs ||
		out.Modus != in.Modus || out.References != in.References {
		t.Fatalf("CTI round-trip mismatch:\n got %+v\nwant %+v", out, in)
	}
}
