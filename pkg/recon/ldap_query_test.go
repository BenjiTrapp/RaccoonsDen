package recon

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

func sampleResult() QueryResult {
	return QueryResult{
		Filter: "(objectCategory=computer)",
		BaseDN: testBaseDN,
		Attrs:  []string{"cn", "operatingSystem"},
		Count:  2,
		Entries: []LDAPEntry{
			{DN: "CN=DC01," + testBaseDN, Attributes: map[string][]string{
				"cn":              {"DC01"},
				"operatingSystem": {"Windows Server 2022"},
			}},
			{DN: "CN=WS01," + testBaseDN, Attributes: map[string][]string{
				"cn":              {"WS01"},
				"operatingSystem": {"Windows 11"},
				"extra":           {"a", "b"},
			}},
		},
	}
}

func TestFormatJSON(t *testing.T) {
	out, err := sampleResult().Format("json")
	if err != nil {
		t.Fatal(err)
	}
	var back QueryResult
	if err := json.Unmarshal([]byte(out), &back); err != nil {
		t.Fatalf("json not round-trippable: %v", err)
	}
	if back.Count != 2 || len(back.Entries) != 2 {
		t.Errorf("bad json content: %+v", back)
	}
	// default format is also json
	if def, _ := sampleResult().Format(""); def != out {
		t.Error("empty format should equal json")
	}
}

func TestFormatTable(t *testing.T) {
	out, err := sampleResult().Format("table")
	if err != nil {
		t.Fatal(err)
	}
	// DN column first, then requested attrs; values present.
	if !strings.Contains(out, "dn") || !strings.Contains(out, "operatingSystem") {
		t.Errorf("missing header columns:\n%s", out)
	}
	if !strings.Contains(out, "DC01") || !strings.Contains(out, "Windows Server 2022") {
		t.Errorf("missing row values:\n%s", out)
	}
	// --attrs was set, so "extra" must NOT appear as a column.
	if strings.Contains(out, "extra") {
		t.Errorf("unrequested attr leaked into table:\n%s", out)
	}
	if !strings.Contains(out, "2 entries") {
		t.Errorf("missing count footer:\n%s", out)
	}
}

func TestFormatTableTruncatedMarker(t *testing.T) {
	r := sampleResult()
	r.Truncated = true
	r.Limit = 1
	out, _ := r.Format("table")
	if !strings.Contains(out, "TRUNCATED") {
		t.Errorf("truncated result must be flagged:\n%s", out)
	}
}

func TestFormatCSV(t *testing.T) {
	out, err := sampleResult().Format("csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatalf("invalid csv: %v", err)
	}
	if len(rows) != 3 { // header + 2 entries
		t.Fatalf("expected 3 rows, got %d: %v", len(rows), rows)
	}
	if rows[0][0] != "dn" {
		t.Errorf("first column should be dn, got %q", rows[0][0])
	}
}

// When no --attrs is given, columns fall back to the sorted union of present
// attributes (DN first) and multi-valued cells are joined.
func TestColumnsFallbackAndMultiValue(t *testing.T) {
	r := sampleResult()
	r.Attrs = nil
	cols := r.columns()
	if cols[0] != "dn" {
		t.Fatalf("dn must be first column, got %v", cols)
	}
	// union includes "extra"
	found := false
	for _, c := range cols {
		if c == "extra" {
			found = true
		}
	}
	if !found {
		t.Errorf("union columns missing 'extra': %v", cols)
	}
	if got := cell(r.Entries[1], "extra"); got != "a; b" {
		t.Errorf("multi-value cell join = %q want %q", got, "a; b")
	}
}

func TestFormatUnknown(t *testing.T) {
	if _, err := sampleResult().Format("xml"); err == nil {
		t.Error("unknown format should error")
	}
}

// TestSearchRaw_ContextCancelled confirms SearchRaw honours a cancelled context
// and returns before touching the (here nil) connection — the guard that keeps a
// cancelled --query/--preset from opening a search against the DC.
func TestSearchRaw_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := SearchRaw(ctx, nil, testBaseDN, "(objectClass=*)", nil, 0)
	if err == nil {
		t.Fatal("expected context error, got nil")
	}
	if res.Count != 0 || len(res.Entries) != 0 {
		t.Errorf("expected empty result on cancel, got count=%d", res.Count)
	}
}
