package scripts

// THE HOST-SIDE EVASION STATION, AND THE IMPLANTS `stop` LEFT BEHIND.
//
// MEASURED 2026-12-13, on the operator's own machine: two `rascal` processes
// from `bin/full-live-demo/evasion/` had been running for NINE DAYS with
// `--discovery mdns`, while `./scripts/full-live-demo.sh stop` printed
// "Evasion station stopped." and exited. The 19 fld-* containers were removed
// correctly; only the host side survived.
//
// ROOT CAUSE, and it is in `start`, not in `stop`: `evasion_station` writes
// `station.pids` with `>` without ever looking at whether the PIDs already in
// that file are still alive. A second `start` therefore orphans the first
// station's pair irrecoverably — nothing on the machine remembers them. `stop`
// then kills only what the file lists, and reports success because the FILE
// existed, not because anything died. `do_status` lists containers only, so the
// orphans were not visible there either.
//
// This is the same defect class the container teardown already fixed and wrote
// down for itself: "every `stop` reported 'demo stopped' while fld-a-pe kept
// running". That fix was an explicit list PLUS a name-filter sweep that cannot
// drift. The station gets the same treatment, anchored on its own absolute
// path — `$DEMO_DIR/evasion/` — because the machine also runs long-lived
// `operator`, `rascal-1..3`, `op-alice`, `op-bob` and `smb-*` demos that a
// bare `pkill -f rascal` would take with it.
//
// The two load-bearing guards below RUN the reaper against real processes
// instead of reading the script, because "the orphan dies" is not a claim a
// text scan can make.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stationSandbox builds a fake station tree and returns its DEMO_DIR.
//
// The fakes are shell scripts rather than compiled stubs so that the running
// process's command line CONTAINS the path — which is exactly what the reaper
// matches on, and therefore what has to be exercised.
func stationSandbox(t *testing.T) string {
	t.Helper()
	demoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(demoDir, "evasion"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(demoDir, "elsewhere"), 0o700); err != nil {
		t.Fatal(err)
	}
	return demoDir
}

// fake is a long-lived process whose argv holds its own path, with a channel
// that closes when it exits.
//
// THE CHANNEL IS THE POINT. The first version of this harness asked
// syscall.Kill(pid, 0), which succeeds for a ZOMBIE — and a child this test
// started is exactly that between the reaper's kill and the test's own Wait.
// So a correctly killed process read as "survived", and the harness accused the
// fix of the bug it had just removed.
type fake struct {
	pid  int
	done chan struct{}
}

func (f *fake) alive() bool {
	select {
	case <-f.done:
		return false
	default:
		return true
	}
}

// waitGone reports whether the process exited within d.
func (f *fake) waitGone(d time.Duration) bool {
	select {
	case <-f.done:
		return true
	case <-time.After(d):
		return false
	}
}

func spawnFake(t *testing.T, path string, args ...string) *fake {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %s: %v", path, err)
	}
	f := &fake{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(f.done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-f.done
	})
	// Let the kernel publish it, so the reaper's pgrep cannot pass by racing
	// the process into existence.
	time.Sleep(150 * time.Millisecond)
	if !f.alive() {
		t.Fatalf("fake %s exited immediately", path)
	}
	return f
}

// runReaper evaluates the script's own reap_evasion_station against demoDir.
//
// shellFunc returns the body WITHOUT its closing brace (it cuts at "\n}\n"),
// which is invisible to the strings.Contains tests around it and fatal to an
// eval — so the brace goes back on here.
func runReaper(t *testing.T, demoDir string) string {
	t.Helper()
	fn := shellFunc(t, fullLiveDemo(t), "reap_evasion_station") + "\n}"
	prog := fn + "\nDEMO_DIR='" + demoDir + "'\nreap_evasion_station\n"
	out, err := exec.Command("bash", "-c", prog).CombinedOutput()
	if err != nil {
		t.Fatalf("running reap_evasion_station: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestTheStationReaperKillsAnOrphanItWasNeverToldAbout(t *testing.T) {
	demoDir := stationSandbox(t)
	ev := filepath.Join(demoDir, "evasion")

	// The pair a `start` recorded…
	recorded := spawnFake(t, filepath.Join(ev, "controller"), "--graph")
	// …and the pair an EARLIER start left behind, which no file remembers.
	// This is the real case: nine days of an implant with mDNS discovery on.
	orphan := spawnFake(t, filepath.Join(ev, "rascal"), "--psk", "x", "--discovery", "mdns")

	if err := os.WriteFile(filepath.Join(ev, "station.pids"),
		[]byte(strconv.Itoa(recorded.pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	killed := runReaper(t, demoDir)
	if killed != "2" {
		t.Errorf("the reaper reports %q processes killed, want 2 — the count is what "+
			"stop's message depends on", killed)
	}

	// The reaper signals; it does not wait.
	if !recorded.waitGone(5 * time.Second) {
		t.Error("the recorded station process survived the reaper")
	}
	if !orphan.waitGone(5 * time.Second) {
		t.Error("THE ORPHAN SURVIVED — this is the nine-day implant: an earlier start's " +
			"process, absent from station.pids, which every stop reported as stopped")
	}
	if _, err := os.Stat(filepath.Join(ev, "station.pids")); !os.IsNotExist(err) {
		t.Error("station.pids was not removed, so the next stop will try the same dead pids")
	}
}

func TestTheStationReaperSparesTheOtherLongRunningDemos(t *testing.T) {
	// The machine this was found on was also running `operator`, `rascal-1`,
	// `rascal-2`, `rascal-3`, `op-alice`, `op-bob` and three `smb-*` demos,
	// none of them this script's. A sweep wide enough to catch the orphan must
	// still be narrow enough to leave those alone — which is why it is anchored
	// on the station's own absolute path and not on the word "rascal".
	demoDir := stationSandbox(t)
	ev := filepath.Join(demoDir, "evasion")

	mine := spawnFake(t, filepath.Join(ev, "rascal"), "--discovery", "mdns")
	// Same binary name, same arguments, different tree: another demo entirely.
	theirs := spawnFake(t, filepath.Join(demoDir, "elsewhere", "rascal"), "--discovery", "mdns")

	runReaper(t, demoDir)

	if !mine.waitGone(5 * time.Second) {
		t.Error("the reaper did not kill its own station process")
	}
	// WAITS FOR AN EXIT THAT MUST NOT HAPPEN, rather than asking "is it alive?"
	// once. The first version asked immediately after the reaper returned, so a
	// process killed microseconds earlier still read as alive — the guard could
	// not fail on a sweep widened to a bare `rascal`, which is the exact defect
	// it exists to catch. Verified by planting that widening and watching this
	// go red.
	if theirs.waitGone(2 * time.Second) {
		t.Error("THE REAPER KILLED ANOTHER DEMO'S PROCESS — the sweep is not anchored on " +
			"$DEMO_DIR/evasion/, so it reaches the long-lived demos on the same host")
	}
}

func TestStartReapsAPreviousStationInsteadOfOrphaningIt(t *testing.T) {
	// THE ROOT CAUSE. `evasion_station` ends by writing station.pids with `>`.
	// Without a reap first, the PIDs it overwrites are unrecoverable: nothing
	// else on the machine records them, so no later `stop` can ever find them.
	body := shellFunc(t, fullLiveDemo(t), "evasion_station")
	if !strings.Contains(body, "reap_evasion_station") {
		t.Error("evasion_station overwrites station.pids without reaping what was in it; " +
			"a second start orphans the first station's processes for good")
	}
	// And the reap has to come BEFORE the write, or it kills what it just started.
	reap := strings.Index(body, "reap_evasion_station")
	write := strings.Index(body, "station.pids")
	if reap >= 0 && write >= 0 && reap > write {
		t.Error("evasion_station reaps AFTER writing the new pid file, which kills the " +
			"station it was starting")
	}
}

func TestStopGoesThroughTheReaperRatherThanTheRawPidFile(t *testing.T) {
	body := shellFunc(t, fullLiveDemo(t), "do_stop")
	if !strings.Contains(body, "reap_evasion_station") {
		t.Error("do_stop still reaps the station by hand from station.pids, so an orphan " +
			"from an earlier start survives every stop")
	}
}

func TestStopDoesNotReportTheStationStoppedWhenNothingDid(t *testing.T) {
	// The old message sat inside `if [ -f station.pids ]`, so it announced
	// success because the FILE existed. The reaper reports a count; the message
	// has to depend on it, or it is decoration.
	body := shellFunc(t, fullLiveDemo(t), "do_stop")
	if strings.Contains(body, `kill $(cat "$DEMO_DIR/evasion/station.pids")`) {
		t.Error("do_stop still kills straight from the pid file")
	}
	if !strings.Contains(body, "station_killed") {
		t.Error("do_stop does not branch on how many station processes were actually " +
			"killed, so its report cannot distinguish a stop from a no-op")
	}
}

func TestStopsClosingMarkIsNotHardcodedAsAFailure(t *testing.T) {
	// `${C_RED}✗${C_RESET} demo stopped` was printed unconditionally, so a clean
	// teardown announced itself with a failure mark — and on the run that
	// uncovered all of this, something genuinely HAD survived, which the
	// operator could not tell apart from the usual red cross.
	//
	// The assertion is that a SUCCESSFUL stop is representable at all, not that
	// some string is absent: the first version of this test banned the red line
	// and went red on the new failure branch, which legitimately begins with the
	// same words.
	body := shellFunc(t, fullLiveDemo(t), "do_stop")
	if !strings.Contains(body, "C_GREEN") {
		t.Error("do_stop cannot report a clean stop: its closing mark is red whatever " +
			"happened, so a stop that left processes behind looks the same as one that did not")
	}
	if !strings.Contains(body, "C_RED") {
		t.Error("do_stop can no longer report an unclean stop at all; the point was to " +
			"distinguish the two, not to always claim success")
	}
}

func TestStatusShowsTheHostSideStationToo(t *testing.T) {
	// do_status listed containers only. That is why nine days of orphans went
	// unnoticed: there was no command that would have shown them.
	body := shellFunc(t, fullLiveDemo(t), "do_status")
	if !strings.Contains(body, "evasion") {
		t.Error("do_status reports containers only; the host-side station is invisible, " +
			"so an operator has no way to see a leftover implant")
	}
}
