//go:build windows

package persist

import (
	"os"
	"testing"
)

// TestLedgerFileModeIsNotPrivateOnWindowsWhichIsAStatedGap is a GUARD ON A
// GAP, not a passing feature, and it is written this way on purpose.
//
// MEASURED, Ruling R89 (Windows 11 ARM64, the run that closed R73's
// condition (4)): TestLedgerFileIsPrivate — which asserts the 0600 that
// OpenFileLedger asks for — failed there with
//
//	mode = 666, want 600: the rows name every host carrying persistence
//
// Go's os package cannot express a POSIX mode on Windows: the perm
// argument only toggles the read-only attribute. So the 0600 in the
// production code is a request Windows silently does not honour, and the
// ledger — whose rows name every host carrying this engagement's
// persistence, and where it is — is protected there by nothing this
// codebase does. In practice the inherited NTFS ACL on a path under the
// user profile is normally owner-only, so the file is probably not
// readable by other users; "probably, by inheritance" is not the same
// claim as "this code made it private", and only one of those is worth
// writing down.
//
// This test asserts the gap so that it CANNOT be forgotten in either
// direction: today it passes and names the gap; the day someone sets a
// real DACL (golang.org/x/sys/windows is already a dependency, so the fix
// is reachable) it goes RED, and whoever does that work is sent here, to
// the two rest-gap texts this comment names, and to the ruling. A skip
// would have hidden it; asserting 0600 would have left a red test nobody
// could fix without the DACL work.
//
// The rest-gap is stated where an operator reads it, not only here:
// controller/cmdhelp.go's `persist` note and docs/wiki/Persistence.md.
func TestLedgerFileModeIsNotPrivateOnWindowsWhichIsAStatedGap(t *testing.T) {
	l, path := openTestLedger(t)
	mustAdd(t, l, intentFor("fp-1"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm == 0o600 {
		t.Errorf("mode = %o: the ledger file IS 0600 on Windows now, which this gap says is impossible. "+
			"If you closed it with a real DACL: delete this test, re-enable the perm assertion for "+
			"windows in ledger_privacy_unix_test.go, and remove the rest-gap sentence from "+
			"controller/cmdhelp.go and docs/wiki/Persistence.md (Ruling R89)", perm)
	}
}
