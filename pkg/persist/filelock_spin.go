package persist

import (
	"fmt"
	"os"
	"time"
)

// lockFileBySpin is filelock_other.go's engine, factored out with NO build
// tag so a test can exercise REAL cross-process-shaped mutual exclusion
// (two goroutines racing on one lock file) on every platform this
// repository's CI actually runs — not only Windows, where it is the only
// implementation available at all.
//
// I6 / Ruling R17: flock (filelock_unix.go) is unavailable on non-unix
// platforms, and the Makefile builds controller.exe (Makefile:77), so this
// is a shipped console platform, not a hypothetical one. "pkg/egress has
// the same limit" does not transfer: egress tracks cloud infrastructure,
// which has a second source of truth (the provider console still shows
// the resources even if the ledger is lost); a persistence ledger has
// NONE — a lost intent row here is persistence nobody can find, the exact
// anti-goal this subsystem exists to prevent.
//
// O_CREATE|O_EXCL gives real mutual exclusion with no new dependency: the
// file can only be created once, so a second caller racing to create it
// must wait — exactly what os.OpenFile already expresses, cross-platform,
// without reaching for LockFileEx. WHICH ERROR a loser gets is not
// cross-platform, though: unix says os.ErrExist and Windows has two more
// ways to say the same thing, which is why the classification lives in
// lockHeld (filelock_retry_*.go, Ruling R89) and not in an os.IsExist call
// here.
//
// Bounded retry: an unbounded spin could hang forever on a genuinely stuck
// lock. lockSpinBound caps the wait, past which this reports the lock as
// held rather than blocking the operator indefinitely — the substitute for
// what an exclusive flock gets for free (the kernel releases it when its
// holder's process exits, dead or not; a plain lock FILE has no kernel to
// do that for it).
//
// Stale-lock story: a lock file whose mtime is older than lockStaleAfter
// is treated as abandoned — left behind by a holder that crashed before
// its own unlock could remove it, since a live holder's unlock removes
// the file promptly — and is deleted before the next create attempt. The
// accepted gap this leaves, surfaced rather than hidden: a lock genuinely
// still held by a process that has been running longer than
// lockStaleAfter without ever reaching unlock (stuck, not crashed) is
// indistinguishable from an abandoned one and WILL be stolen. This is the
// same class of tradeoff a dead-man's-switch timeout always makes; closing
// it fully needs a liveness signal (a PID the current holder refreshes)
// that is more machinery than this sidecar-file lock is worth today.
func lockFileBySpin(path string) (func(), error) {
	deadline := time.Now().Add(lockSpinBound)
	for {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return func() {
				f.Close()
				os.Remove(path)
			}, nil
		}
		// Ruling R89: which errors mean "another holder has it, wait" is
		// PER-PLATFORM, and this used to assume unix's answer everywhere.
		// os.IsExist alone is correct on unix and wrong on Windows, where
		// a delete-pending name and a foreign holder's sharing violation
		// both mean exactly "held, retry" and neither is os.ErrExist.
		// Measured on a real Windows host, not inferred — see
		// filelock_retry_windows.go.
		if !lockHeld(err) {
			return nil, fmt.Errorf("persist ledger: open lock: %w", err)
		}
		if info, statErr := os.Stat(path); statErr == nil && lockIsStale(info.ModTime(), time.Now()) {
			// Removing someone else's lock file races harmlessly against
			// that holder's own unlock: os.Remove on an already-gone file
			// is silently ignored (os.IsNotExist on the NEXT create's own
			// failure, if any, is handled by retrying the loop), and the
			// following O_EXCL create is still the one authoritative
			// decision about who holds the lock next.
			//
			// Ruling R70: only loop straight back to the create attempt
			// when Remove actually cleared the file. When it fails — a
			// directory this process cannot write to, or (on Windows) a
			// FOREIGN holder that opened the lock file with no share
			// mode, which is the only Windows holder that can block a
			// delete, since Go's own os.OpenFile always passes
			// FILE_SHARE_DELETE (measured, Ruling R89; this comment
			// previously claimed a live Windows holder structurally
			// blocked it, and that was wrong about our own holders) —
			// this must fall through to the deadline check and the sleep
			// below like every other path through the loop. Skipping
			// both on every failed Remove was an unbounded, 100%-CPU
			// spin that never reached the "bounded retry" this function
			// documents, on exactly the holder this stale-lock story is
			// least able to tell apart from a crashed one.
			if err := os.Remove(path); err == nil {
				continue
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("persist ledger: lock %s is held and did not clear within %s", path, lockSpinBound)
		}
		time.Sleep(lockSpinInterval)
	}
}

// lockIsStale reports whether a lock file last modified at modTime, as of
// now, has been abandoned rather than genuinely held. Factored out as a
// pure function so its THRESHOLD behaviour is directly testable without
// needing to wait lockStaleAfter in real time.
func lockIsStale(modTime, now time.Time) bool {
	return now.Sub(modTime) > lockStaleAfter
}

const (
	lockSpinInterval = 20 * time.Millisecond
	lockSpinBound    = 5 * time.Second
	lockStaleAfter   = 2 * time.Minute
)
