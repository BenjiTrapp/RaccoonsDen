//go:build nosqlite

package store

import (
	"errors"
	"testing"

	"internal/sync-mesh/pkg/persist"
)

// A build without SQLite has no store by design, which is "absent" and not
// "failed": SelectLedger falls back to the file without raising an alarm on
// every install.
func TestStubPersistLedgerIsAbsentNotFailed(t *testing.T) {
	l, damage, err := (&Store{}).PersistLedger()
	if l != nil || damage != nil || !errors.Is(err, persist.ErrNoStore) {
		t.Errorf("= %v, %v, %v, want only persist.ErrNoStore", l, damage, err)
	}
}
