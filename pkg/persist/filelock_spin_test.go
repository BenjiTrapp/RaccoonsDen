package persist

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLockFileBySpinExcludesConcurrentCallers is I6's mutual-exclusion
// proof: two goroutines racing on the SAME lock path must never both be
// "inside the lock" at once — the entire reason this file exists on
// non-unix platforms, where flock is unavailable and the lock used to be
// a documented no-op (KNOWN GAP). It runs on every platform (no build
// tag), so CI catches a regression here without needing a Windows runner.
func TestLockFileBySpinExcludesConcurrentCallers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json.lock")

	const goroutines = 8
	const incrementsEach = 50
	var insideCount int32
	var maxObservedInside int32
	var counter int

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < incrementsEach; j++ {
				release, err := lockFileBySpin(path)
				if err != nil {
					t.Errorf("lockFileBySpin: %v", err)
					return
				}
				n := atomic.AddInt32(&insideCount, 1)
				for {
					old := atomic.LoadInt32(&maxObservedInside)
					if n <= old || atomic.CompareAndSwapInt32(&maxObservedInside, old, n) {
						break
					}
				}
				// The critical section: a non-atomic read-increment-write
				// that a RACE in the lock would corrupt — go test -race
				// would flag it, and a missed increment would show up in
				// the final count check below even without -race.
				counter++
				atomic.AddInt32(&insideCount, -1)
				release()
			}
		}()
	}
	wg.Wait()

	if maxObservedInside > 1 {
		t.Errorf("observed %d callers inside the lock at once, want never more than 1", maxObservedInside)
	}
	if want := goroutines * incrementsEach; counter != want {
		t.Errorf("counter = %d, want %d — a lost increment means the lock let two callers in at once", counter, want)
	}
	if _, err := os.Stat(path); err == nil {
		t.Errorf("lock file %s still exists after every holder released it", path)
	}
}

// lockHelperPathEnv carries the lock path into the re-exec'd helper below.
// An env var rather than a flag because the re-exec itself only passes
// -test.run — the same shape controller/persist_live_test.go's self-skip
// guard uses.
const lockHelperPathEnv = "RD_PERSIST_LOCK_HOLDER_PATH"

// lockHelperHoldDuration is how long the re-exec'd child in
// TestLockFileBySpinExcludesASecondProcess keeps the lock after taking
// it. It is longer than lockSpinBound so the parent's own attempt — which
// gives up after lockSpinBound — is guaranteed to observe the lock still
// held for its ENTIRE wait, rather than racing a release that might land
// inside the parent's retry window and let it through by luck.
const lockHelperHoldDuration = lockSpinBound + 2*time.Second

// TestLockFileBySpinHelperHoldsTheLock is not a test of its own; it is
// the re-exec'd child TestLockFileBySpinExcludesASecondProcess launches
// under -test.run to put a SECOND OS PROCESS behind the lock. Run
// directly (RD_PERSIST_LOCK_HOLDER_PATH unset, the normal case for every
// plain `go test`), it reports Skip and does nothing.
func TestLockFileBySpinHelperHoldsTheLock(t *testing.T) {
	path := os.Getenv(lockHelperPathEnv)
	if path == "" {
		t.Skip("helper for TestLockFileBySpinExcludesASecondProcess; only means something re-exec'd with " + lockHelperPathEnv + " set")
	}
	release, err := lockFileBySpin(path)
	if err != nil {
		fmt.Println("HELPER_LOCK_ERROR:" + err.Error())
		return
	}
	fmt.Println("HELPER_LOCKED")
	time.Sleep(lockHelperHoldDuration)
	release()
	fmt.Println("HELPER_RELEASED")
}

// TestLockFileBySpinExcludesASecondProcess is R73's condition (2): the
// existing TestLockFileBySpinExcludesConcurrentCallers runs 8 goroutines
// in ONE process, which proves O_CREATE|O_EXCL excludes other CALLERS but
// never starts a second OS process — the only configuration this lock
// exists for, since in-process exclusion is already l.mu (ledger.go).
// This re-execs the test binary itself (os.Executable + exec.Command with
// -test.run restricted to the helper above, following
// controller/persist_live_test.go's self-skip guard, the house's existing
// precedent for this shape) so a CHILD process takes the lock for real,
// and asserts the PARENT process cannot take it while the child holds it.
func TestLockFileBySpinExcludesASecondProcess(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating this test binary: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ledger.json.lock")

	cmd := exec.Command(exe, "-test.run=^TestLockFileBySpinHelperHoldsTheLock$")
	cmd.Env = append(os.Environ(), lockHelperPathEnv+"="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("wiring the child's stdout: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the child process: %v", err)
	}
	// cmd.Wait may only be called once; guard it so the explicit check
	// below and this safety-net cleanup (for when the test fails or
	// t.Fatals before reaching that check) don't both call it.
	wait := sync.OnceValue(cmd.Wait)
	t.Cleanup(func() {
		_ = wait()
	})

	// Wait for the child's own signal that it holds the lock, rather than
	// a fixed sleep: a sleep long enough on a slow CI runner is either
	// flaky there or needlessly slow everywhere else.
	type line struct {
		text string
		err  error
	}
	lines := make(chan line, 1)
	go func() {
		text, err := bufio.NewReader(stdout).ReadString('\n')
		lines <- line{text: text, err: err}
	}()
	select {
	case l := <-lines:
		if l.err != nil {
			t.Fatalf("reading the child's signal: %v (stderr: %s)", l.err, stderr.String())
		}
		if got := strings.TrimSpace(l.text); got != "HELPER_LOCKED" {
			t.Fatalf("child reported %q, want HELPER_LOCKED (stderr: %s)", got, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("child process did not report taking the lock within 10s")
	}

	start := time.Now()
	_, err = lockFileBySpin(path)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("lockFileBySpin succeeded in the PARENT while a CHILD PROCESS genuinely held the lock — that mutual exclusion is the entire reason this lock exists")
	}
	if elapsed < lockSpinBound-time.Second {
		t.Errorf("parent gave up after only %s, want close to the %s bound — it may have raced the child's release instead of genuinely finding the lock held throughout", elapsed, lockSpinBound)
	}

	if err := wait(); err != nil {
		t.Fatalf("child process exited with an error: %v (stderr: %s)", err, stderr.String())
	}
}

// TestLockFileBySpinStealsAStaleLockAndReportsNoError is the stale-lock
// story's own test: a lock file left behind by a holder that crashed
// before unlocking (simulated by backdating its mtime past
// lockStaleAfter, rather than actually waiting it out) must be removed
// and retried, not left to block forever.
func TestLockFileBySpinStealsAStaleLockAndReportsNoError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json.lock")
	if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
		t.Fatalf("planting the stale lock file: %v", err)
	}
	old := time.Now().Add(-(lockStaleAfter + time.Second))
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("backdating the lock file's mtime: %v", err)
	}

	release, err := lockFileBySpin(path)
	if err != nil {
		t.Fatalf("lockFileBySpin did not steal the stale lock: %v", err)
	}
	release()
}

// TestLockFileBySpinTimesOutOnAGenuinelyHeldLock is the bounded-retry
// story's own test: a lock file that is NOT stale (fresh mtime) must
// eventually report the lock as held rather than spin forever.
func TestLockFileBySpinTimesOutOnAGenuinelyHeldLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json.lock")
	release, err := lockFileBySpin(path)
	if err != nil {
		t.Fatalf("first lockFileBySpin: %v", err)
	}
	defer release()

	start := time.Now()
	_, err = lockFileBySpin(path)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a second lockFileBySpin succeeded while the first still held the lock")
	}
	if elapsed > lockSpinBound+2*time.Second {
		t.Errorf("lockFileBySpin took %s to give up, want close to the %s bound", elapsed, lockSpinBound)
	}
}

// TestLockFileBySpinDoesNotHangWhenAStaleLockCannotBeRemoved is Ruling
func TestLockIsStale(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name    string
		modTime time.Time
		want    bool
	}{
		{"fresh", now, false},
		{"just under the threshold", now.Add(-(lockStaleAfter - time.Second)), false},
		{"just over the threshold", now.Add(-(lockStaleAfter + time.Second)), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := lockIsStale(c.modTime, now); got != c.want {
				t.Errorf("lockIsStale(%v, now) = %v, want %v", c.modTime, got, c.want)
			}
		})
	}
}
