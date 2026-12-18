//go:build unix

package persist

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This file holds the half of the stale-lock story that can only be BUILT
// on unix. Its Windows sibling (filelock_spin_windows_test.go) proves the
// same property about lockFileBySpin by constructing the premise the way
// Windows makes available, because the way this file constructs it —
// chmod 0500 on the parent directory — is a no-op there: Go's os.Chmod on
// Windows only toggles the read-only attribute, and on a directory it
// changes nothing that stops os.Remove. MEASURED, Ruling R89: before this
// split, the test below ran on Windows, its premise silently did not hold,
// os.Remove succeeded, lockFileBySpin returned no error, and the test
// failed with "succeeded against a stale lock it could never remove" —
// a false red that said nothing about the bound it was written to guard.

// R70's own reproduction: a lock file that IS stale (so lockFileBySpin
// takes the os.Remove branch) but whose os.Remove fails. The re-reviewer
// demonstrated the defect this way rather than inferring it — a verbatim
// copy of the function against a stale lock in a 0500 directory, still
// spinning at 4x lockSpinBound — and this test reproduces that exact
// setup against the real function, not a copy, so the same test is red
// before the fix and green after it.
//
// On unix, "a lock whose os.Remove fails" is produced here by chmod'ing
// the PARENT directory to 0500: os.Remove needs write permission on the
// directory entry lives in, not the file itself, so this reliably fails
// without needing a second OS user. This is also R73's condition (3), a
// live-holder-whose-lock-cannot-be-deleted test: it is the SAME failure
// mode as a genuinely live holder whose lock file this process cannot
// unlink, which is why these two findings close together. On Windows the
// premise has to be built differently and lives in
// filelock_spin_windows_test.go: a live holder there does NOT block the
// delete, because Go's os.OpenFile always passes FILE_SHARE_DELETE
// (measured, Ruling R89 — this comment previously claimed the opposite);
// only a FOREIGN holder that opened the file with no share mode does, and
// that is what the Windows sibling constructs.
//
// The call runs in a goroutine against a SELECT, not a bare call, so that
// if the bound ever regresses to unbounded again, this test FAILS with a
// clear message instead of hanging `go test` itself — the dispatch's own
// "guard the hang with a bounded wait" requirement. The timeout is 4x
// lockSpinBound, matching the multiple the original reproduction
// observed.
func TestLockFileBySpinDoesNotHangWhenAStaleLockCannotBeRemoved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: a 0500 directory does not stop os.Remove, so this test's premise (Remove fails) does not hold")
	}

	lockDir := filepath.Join(t.TempDir(), "lockdir")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatalf("creating the lock directory: %v", err)
	}
	path := filepath.Join(lockDir, "ledger.json.lock")
	if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
		t.Fatalf("planting the stale lock file: %v", err)
	}
	old := time.Now().Add(-(lockStaleAfter + time.Second))
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("backdating the lock file's mtime: %v", err)
	}
	if err := os.Chmod(lockDir, 0o500); err != nil {
		t.Fatalf("locking down the lock directory: %v", err)
	}
	t.Cleanup(func() {
		// t.TempDir's own cleanup needs write permission on lockDir to
		// remove it; restore that first or TempDir's cleanup fails too.
		if err := os.Chmod(lockDir, 0o700); err != nil {
			t.Errorf("restoring lock directory permissions: %v", err)
		}
	})

	type outcome struct {
		err error
	}
	done := make(chan outcome, 1)
	start := time.Now()
	go func() {
		_, err := lockFileBySpin(path)
		done <- outcome{err: err}
	}()

	select {
	case o := <-done:
		elapsed := time.Since(start)
		if o.err == nil {
			t.Fatalf("lockFileBySpin succeeded against a stale lock it could never remove — want an error once %s elapsed", lockSpinBound)
		}
		if elapsed > lockSpinBound+2*time.Second {
			t.Errorf("lockFileBySpin took %s to give up, want close to the %s bound", elapsed, lockSpinBound)
		}
	case <-time.After(lockSpinBound * 4):
		t.Fatal("lockFileBySpin did not return within 4x its own bound — a stale lock whose os.Remove fails is spinning unbounded again (Ruling R70)")
	}
}

// TestLockHeldOnUnixStaysNarrow is the other direction of R89's asymmetry,
// and Ruling R78's lesson applied: a classification that is right on one
// platform and wrong on its neighbour is worse than one that is uniformly
// weak, because nobody can see the asymmetry. Windows widened lockHeld for
// two measured reasons; unix must NOT inherit that widening, or a
// genuinely unwritable directory would take lockSpinBound to report what
// it can report immediately and accurately.
func TestLockHeldOnUnixStaysNarrow(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"already exists", os.ErrExist, true},
		{"permission denied on the directory", os.ErrPermission, false},
		{"path is simply not there", os.ErrNotExist, false},
		{"an unrelated failure", errors.New("disk on fire"), false},
	} {
		if got := lockHeld(c.err); got != c.want {
			t.Errorf("%s: lockHeld(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}
