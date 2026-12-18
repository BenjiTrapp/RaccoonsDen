package egress

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLedgerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	l, err := OpenLedger(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	// Empty ledger is an empty set, not an error.
	if all, err := l.All(); err != nil || len(all) != 0 {
		t.Fatalf("empty All = %v, %v; want [], nil", all, err)
	}

	now := time.Unix(1700000000, 0).UTC()
	eps := []Endpoint{
		{ID: "gcp-eu", Provider: "gcp", Region: "europe-west1", URL: "https://a", Backend: BackendJumpHost, Created: now},
		{ID: "az-us", Provider: "azure", Region: "eastus", URL: "https://b", Backend: BackendProxyPerRegion, Target: "https://victim", Created: now},
	}
	if err := l.Add(eps...); err != nil {
		t.Fatalf("Add: %v", err)
	}
	// Add with same ID replaces, not duplicates.
	if err := l.Add(Endpoint{ID: "gcp-eu", Provider: "gcp", Region: "europe-west1", URL: "https://a2"}); err != nil {
		t.Fatalf("Add replace: %v", err)
	}
	all, err := l.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("len = %d, want 2 (replace, not append)", len(all))
	}
	// Sorted azure before gcp.
	if all[0].Provider != "azure" || all[1].Provider != "gcp" {
		t.Errorf("not sorted by provider: %v", all)
	}
	if all[1].URL != "https://a2" {
		t.Errorf("replace didn't take: %q", all[1].URL)
	}

	gcp, err := l.ByProvider("gcp")
	if err != nil || len(gcp) != 1 || gcp[0].ID != "gcp-eu" {
		t.Fatalf("ByProvider(gcp) = %v, %v", gcp, err)
	}

	if err := l.Remove("gcp-eu", "does-not-exist"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	all, _ = l.All()
	if len(all) != 1 || all[0].ID != "az-us" {
		t.Fatalf("after Remove = %v, want only az-us", all)
	}
}

func TestLedgerPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	l1, _ := OpenLedger(path)
	if err := l1.Add(Endpoint{ID: "x", Provider: "gcp"}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	l2, err := OpenLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	all, _ := l2.All()
	if len(all) != 1 || all[0].ID != "x" {
		t.Fatalf("did not persist: %v", all)
	}
}

func TestDefaultLedgerPathHonorsEnv(t *testing.T) {
	t.Setenv("RD_EGRESS_STATE", "/tmp/rd-egress-test.json")
	p, err := DefaultLedgerPath()
	if err != nil {
		t.Fatalf("DefaultLedgerPath: %v", err)
	}
	if p != "/tmp/rd-egress-test.json" {
		t.Fatalf("env override ignored: %q", p)
	}
}
