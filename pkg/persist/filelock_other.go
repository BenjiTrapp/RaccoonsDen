//go:build !unix

package persist

// lockFile is the Windows (and any other non-unix) half of Ruling R17:
// flock is unavailable here, so lockFileBySpin (filelock_spin.go, no
// build tag so it can be exercised by a test on every CI platform) is the
// cross-process mutual exclusion this file used to leave as a documented
// no-op. See its doc for the full reasoning, the bounded-retry and
// stale-lock story, and the one gap that remains (a stuck-but-not-crashed
// holder past lockStaleAfter will have its lock stolen).
func lockFile(path string) (func(), error) {
	return lockFileBySpin(path)
}
