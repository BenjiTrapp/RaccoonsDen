//go:build unix

package persist

import (
	"os"
	"testing"
)

// The ledger file's mode is only a real protection on unix. Ruling R89
// measured the Windows side and found 0666 where the code asks for 0600,
// so that platform gets its own test, stating the gap rather than
// asserting a privacy it does not have.

func TestLedgerFileIsPrivate(t *testing.T) {
	l, path := openTestLedger(t)
	mustAdd(t, l, intentFor("fp-1"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600: the rows name every host carrying persistence", perm)
	}
}
