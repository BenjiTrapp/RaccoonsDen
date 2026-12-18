package persist

import (
	"path/filepath"
	"testing"
)

// TestSyncDirSucceedsOnAnExistingDirectory is the directory-fsync fix's
// (Minor 1, re-rated) baseline pin: saveLocked calls syncDir right after
// the rename that makes a written ledger real, so syncDir itself must not
// error on an ordinary, existing directory on ANY platform — the no-op
// !unix variant and the real unix variant must agree on this one case.
func TestSyncDirSucceedsOnAnExistingDirectory(t *testing.T) {
	if err := syncDir(t.TempDir()); err != nil {
		t.Errorf("syncDir on an existing directory returned an error: %v", err)
	}
}

// TestFileLedgerSaveStillSucceedsAfterTheDirSyncFix is a plain regression
// check that wiring syncDir into saveLocked (ledger.go) did not break the
// ordinary write path: every fileLedger.Add/Confirm/etc. call now runs
// through this on every write, so if it mishandled some ordinary case the
// whole ledger would start failing, not just this one path.
func TestFileLedgerSaveStillSucceedsAfterTheDirSyncFix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, damage, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	if damage != nil {
		t.Fatalf("fresh ledger reported damage: %v", damage)
	}
	added, err := ledger.Add(Entry{
		Engagement:  "eng-dirsync",
		Fingerprint: "fp-dirsync",
		TechniqueID: "fake-technique",
		Family:      FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if added.ID == "" {
		t.Fatal("Add returned an entry with no ID")
	}
}
