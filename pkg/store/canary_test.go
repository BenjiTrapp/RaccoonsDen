//go:build !nosqlite

package store

import (
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "eng.db"), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close(false) })
	return s
}

func TestCanaryTripUpsertDedup(t *testing.T) {
	s := openTestStore(t)

	row := CanaryTripRow{
		BuildID:   "deadbeefcafe",
		Source:    "self",
		Reason:    "sandbox",
		Host:      "analyst-vm",
		User:      "cuckoo",
		Detail:    "single logical CPU",
		Reaction:  "notify",
		TS:        1700000000,
		FirstSeen: "2026-09-30T00:00:00Z",
		LastSeen:  "2026-09-30T00:00:00Z",
	}
	if err := s.UpsertCanaryTrip(row); err != nil {
		t.Fatalf("upsert #1: %v", err)
	}
	// Same (build,reason,token,host) → dedupe, bump count, not a new row.
	row.LastSeen = "2026-09-30T01:00:00Z"
	row.Reaction = "notify+morph"
	if err := s.UpsertCanaryTrip(row); err != nil {
		t.Fatalf("upsert #2: %v", err)
	}
	// A different reason on the same build → a distinct row.
	row2 := row
	row2.Reason = "debugger"
	if err := s.UpsertCanaryTrip(row2); err != nil {
		t.Fatalf("upsert #3: %v", err)
	}

	trips, err := s.CanaryTrips()
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(trips) != 2 {
		t.Fatalf("want 2 distinct trips, got %d: %+v", len(trips), trips)
	}
	var sandbox *CanaryTripRow
	for i := range trips {
		if trips[i].Reason == "sandbox" {
			sandbox = &trips[i]
		}
	}
	if sandbox == nil {
		t.Fatal("sandbox trip missing")
	}
	if sandbox.Count != 2 {
		t.Fatalf("dedup count = %d, want 2", sandbox.Count)
	}
	if sandbox.Reaction != "notify+morph" {
		t.Fatalf("reaction not updated on dedup: %q", sandbox.Reaction)
	}
	if sandbox.FirstSeen != "2026-09-30T00:00:00Z" {
		t.Fatalf("first_seen must not move: %q", sandbox.FirstSeen)
	}
	if sandbox.LastSeen != "2026-09-30T01:00:00Z" {
		t.Fatalf("last_seen not bumped: %q", sandbox.LastSeen)
	}
}
