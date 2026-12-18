//go:build linux

package capmod_test

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

// gone reports whether pid no longer exists as a live process. A zombie that
// nobody has reaped yet (a grandchild re-parented to a PID 1 that does not
// wait) is dead for this purpose.
func gone(pid int) bool {
	if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
		return true
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	s := string(b)
	return strings.HasPrefix(s[strings.LastIndex(s, ")")+2:], "Z")
}

func pidFrom(t *testing.T, h *runHost) int {
	t.Helper()
	for _, l := range h.progressLines() {
		if rest, ok := strings.CutPrefix(l, "pid="); ok {
			pid, err := strconv.Atoi(rest)
			if err != nil {
				t.Fatalf("module reported pid %q", l)
			}
			return pid
		}
	}
	t.Fatalf("the module never reported its pid (progress %v), so the test cannot tell whether it was killed", h.progressLines())
	return 0
}

func waitGone(pid int) bool {
	for i := 0; i < 100; i++ {
		if gone(pid) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func TestLinuxRunLeavesNothingOnDisk(t *testing.T) {
	// A private temp dir, so "no new file" is not at the mercy of whatever else
	// the machine writes to /tmp while the test runs.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	res, err := runMode(t, "report-self", "", nil, capmod.RunOptions{Argv0: "kworker/u8:3"})
	if err != nil {
		t.Fatalf("RunModule: %v", err)
	}
	var self struct {
		Exe  string   `json:"exe"`
		Args []string `json:"args"`
	}
	if err := json.Unmarshal([]byte(res.Output), &self); err != nil {
		t.Fatalf("module report %q: %v", res.Output, err)
	}

	if !strings.HasPrefix(self.Exe, "/proc/self/fd/") && !strings.HasPrefix(self.Exe, "/memfd:") {
		t.Errorf("the module's executable is %q, not an in-memory file: it was run from disk, which is exactly what this path exists to avoid", self.Exe)
	}
	if !strings.Contains(self.Exe, "(deleted)") {
		t.Logf("note: /proc/self/exe is %q (expected a '(deleted)' memfd)", self.Exe)
	}
	if len(self.Args) != 1 || self.Args[0] != "kworker/u8:3" {
		t.Errorf("module argv = %q, want exactly [Argv0]: the process must appear under the name it was given and carry nothing else", self.Args)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		names := make([]string, len(left))
		for i, e := range left {
			names[i] = e.Name()
		}
		t.Errorf("running a module left %v in the temp directory: the module touched the target's filesystem", names)
	}
}

func TestLinuxHungModuleIsKilledAndReaped(t *testing.T) {
	h := &runHost{}
	res, err := runMode(t, "hang", "", h, capmod.RunOptions{Argv0: "stuck", Timeout: 300 * time.Millisecond})
	mustFail(t, res, err, "a hung module")
	pid := pidFrom(t, h)
	// RunModule reaped it before returning, so the pid must be gone at once,
	// not eventually: a leftover process is a leftover memfd image.
	if !gone(pid) {
		t.Errorf("module pid %d is still alive after RunModule returned: timing out without killing leaves the work running", pid)
	}
}

func TestLinuxDescendantsDoNotOutliveTheModule(t *testing.T) {
	if _, err := os.Stat("/bin/sleep"); err != nil {
		if _, err := os.Stat("/usr/bin/sleep"); err != nil {
			t.Skip("no sleep(1) on this machine to use as a grandchild")
		}
	}
	h := &runHost{}
	res, err := runMode(t, "hang-with-child", "", h, capmod.RunOptions{Argv0: "forker", Timeout: 400 * time.Millisecond})
	mustFail(t, res, err, "a hung module that started a child")
	pid := pidFrom(t, h)
	if !waitGone(pid) {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Errorf("grandchild pid %d survived the timeout: killing only the module orphans whatever it started", pid)
	}
}

func TestLinuxCancelledBeforeStartDoesNotStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := capmod.RunModule(ctx, moduleExe, capmod.Task{Command: "echo"}, &runHost{}, capmod.RunOptions{Argv0: "never-started"})
	if err == nil || !strings.Contains(err.Error(), "never-started") {
		t.Errorf("error %v: an already-cancelled run must fail naming the module", err)
	}
}

// The module's process group may only be signalled while its leader is still
// unreaped. Once reaped, the group id is free for reuse, and shells and
// services are their own group leaders: a late kill(-pgid) can hit an
// unrelated process group. The leader existing under /proc is the proof that
// the id is still ours (a zombie keeps its pid).
func TestLinuxGroupIsNeverSignalledAfterTheModuleIsReaped(t *testing.T) {
	for _, c := range []struct {
		mode string
		opts capmod.RunOptions
	}{
		{"echo", capmod.RunOptions{}},                                // the plain success path
		{"noresult", capmod.RunOptions{}},                            // exits without a result
		{"short-frame", capmod.RunOptions{}},                         // fails through demux, often after the module has exited
		{"unrecognised-frame", capmod.RunOptions{}},                  // fails through ServeHost
		{"panic", capmod.RunOptions{}},                               // crash
		{"hang", capmod.RunOptions{Timeout: 200 * time.Millisecond}}, // fails through the deadline goroutine
	} {
		var mu sync.Mutex
		var calls int
		var late []int
		restore := capmod.ObserveKillpg(func(pid, sig int) {
			if pid < 0 {
				pid = -pid
			}
			_, err := os.Stat("/proc/" + strconv.Itoa(pid))
			mu.Lock()
			defer mu.Unlock()
			calls++
			if err != nil {
				late = append(late, pid)
			}
		})
		c.opts.Argv0 = "reaper-" + c.mode
		runMode(t, c.mode, "x", nil, c.opts)
		restore()

		mu.Lock()
		n, bad := calls, late
		mu.Unlock()
		if n == 0 {
			t.Errorf("%s: the group was never swept, so a grandchild of this module could outlive it", c.mode)
		}
		if len(bad) != 0 {
			t.Errorf("%s: process group(s) %v were signalled after the leader had been reaped: the id may by then belong to an unrelated process", c.mode, bad)
		}
	}
}
