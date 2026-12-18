//go:build windows

package persist

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// THE WINDOWS HALF OF R73, AND WHY IT IS A SEPARATE FILE.
//
// R73 said the file ledger's cross-process safety stays "unix-only and
// must be stated as a rest-gap" until, among other things, "a green
// windows-latest run is on the record". That run has now happened
// (Ruling R89) and it was RED, which is the whole reason the condition
// existed. Two of the three failures were defects; this file is the test
// side of the one that could not simply be fixed in place, because its
// unix sibling's premise cannot be CONSTRUCTED on Windows at all:
// chmod 0500 on a directory does not stop os.Remove there.
//
// What does stop it on Windows is a holder that opened the file with no
// share mode. Go cannot produce such a holder — os.OpenFile always passes
// FILE_SHARE_READ|WRITE|DELETE — so this file reaches for CreateFileW
// directly with dwShareMode = 0. That is not an exotic scenario dressed up
// as a test: an AV scanner, a backup agent or an indexer holding the lock
// file open is exactly the real Windows condition R70's bound exists for,
// and it is the one condition under which os.Remove genuinely fails.

// foreignExclusiveHolder opens path with NO sharing, the way a non-Go
// process (an AV scanner, a backup agent) holds a file it is reading. The
// returned close function releases it.
//
// Deliberately not os.OpenFile: the point of this helper is the share
// mode, which the os package does not expose and always sets to
// READ|WRITE|DELETE.
func foreignExclusiveHolder(t *testing.T, path string) func() {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("encoding %q for CreateFileW: %v", path, err)
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		0, // dwShareMode = 0: no other opener may read, write OR delete
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("opening %q with no share mode: %v", path, err)
	}
	closed := false
	closer := func() {
		if closed {
			return
		}
		closed = true
		if err := windows.CloseHandle(h); err != nil {
			t.Errorf("closing the foreign handle: %v", err)
		}
	}
	t.Cleanup(closer)
	return closer
}

// TestForeignExclusiveHolderGenuinelyBlocksRemoval is the premise check,
// and it is not optional ceremony. The unix sibling's premise failed
// SILENTLY on Windows for exactly one release — the test went red with a
// message about the bound, which is not what had broken — so this file
// asserts its own premise first. If a future Windows release starts
// allowing the delete, this fails here, naming the premise, instead of
// turning the test below into one that passes for no reason.
func TestForeignExclusiveHolderGenuinelyBlocksRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json.lock")
	if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
		t.Fatalf("planting the file: %v", err)
	}
	release := foreignExclusiveHolder(t, path)

	if err := os.Remove(path); err == nil {
		t.Fatal("os.Remove succeeded while a no-share-mode handle was open — this file's whole premise is gone, and the test below would pass for the wrong reason")
	}

	release()
	if err := os.Remove(path); err != nil {
		t.Errorf("os.Remove still failed after the foreign handle closed: %v — the premise is not the share mode after all", err)
	}
}

// TestLockFileBySpinDoesNotHangWhenAForeignHolderBlocksRemoval is R73's
// condition (3) built the Windows way: a lock file that IS stale, so
// lockFileBySpin takes the os.Remove branch, and whose os.Remove fails for
// as long as a foreign process holds it. Without R70's bound this spins at
// 100% CPU forever; with it, it must give up near lockSpinBound and return
// an error.
//
// Run against a SELECT rather than a bare call, like its unix sibling, so
// a regression to unbounded fails with a message instead of hanging
// `go test` itself.
func TestLockFileBySpinDoesNotHangWhenAForeignHolderBlocksRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json.lock")
	if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
		t.Fatalf("planting the stale lock file: %v", err)
	}
	old := time.Now().Add(-(lockStaleAfter + time.Second))
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("backdating the lock file's mtime: %v", err)
	}
	foreignExclusiveHolder(t, path)

	type outcome struct{ err error }
	done := make(chan outcome, 1)
	start := time.Now()
	go func() {
		release, err := lockFileBySpin(path)
		if release != nil {
			release()
		}
		done <- outcome{err: err}
	}()

	select {
	case o := <-done:
		elapsed := time.Since(start)
		if o.err == nil {
			t.Fatalf("lockFileBySpin succeeded against a stale lock a foreign holder made unremovable — want an error once %s elapsed", lockSpinBound)
		}
		if elapsed > lockSpinBound+2*time.Second {
			t.Errorf("lockFileBySpin took %s to give up, want close to the %s bound", elapsed, lockSpinBound)
		}
	case <-time.After(lockSpinBound * 4):
		t.Fatal("lockFileBySpin did not return within 4x its own bound — a stale lock whose os.Remove fails is spinning unbounded again (Ruling R70)")
	}
}

// TestLockHeldRecognisesTheWindowsWaysOfSayingHeld pins the classification
// R89 corrected, with the two errno values named rather than left to a
// comment. os.IsExist alone — what this code used before the Windows run —
// returns false for both, which is how a Windows console came to fail a
// ledger write where a unix console waits 20ms and succeeds.
func TestLockHeldRecognisesTheWindowsWaysOfSayingHeld(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"already exists", os.ErrExist, true},
		{"delete pending (access denied)", windows.ERROR_ACCESS_DENIED, true},
		{"foreign holder (sharing violation)", windows.ERROR_SHARING_VIOLATION, true},
		{"path is simply not there", os.ErrNotExist, false},
		{"an unrelated failure", errors.New("disk on fire"), false},
	} {
		if got := lockHeld(c.err); got != c.want {
			t.Errorf("%s: lockHeld(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}
