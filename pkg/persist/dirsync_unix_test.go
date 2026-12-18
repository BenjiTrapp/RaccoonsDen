//go:build unix

package persist

import (
	"path/filepath"
	"testing"
)

// TestSyncDirReturnsAnErrorForANonexistentDirectory pins the REAL unix
// implementation's error path, falsifiable against a no-op: a no-op
// syncDir (the pre-fix behaviour, and the !unix variant by design) would
// return nil here regardless, which is exactly what must NOT happen on
// unix, where a directory handle is actually opened.
func TestSyncDirReturnsAnErrorForANonexistentDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := syncDir(missing); err == nil {
		t.Fatal("syncDir on a nonexistent directory returned nil — this platform's syncDir is not actually opening the directory")
	}
}
