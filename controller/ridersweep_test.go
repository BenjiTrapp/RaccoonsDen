package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/engagement"
)

// Finding 5 of the final review: a second start replaced the card's session id
// and left the first browser with nothing able to end it, and a controller that
// died left its profiles and browsers behind.

func TestASecondStartIsRefusedNamingTheLiveRideAndTheFirstKeepsRunning(t *testing.T) {
	newRideStack(t, "192.0.2.77", "198.51.100.1")
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	first := riderPostJSON(t, mux, "/api/rider/start", e)
	id, _ := first["session"].(string)
	if id == "" {
		t.Fatalf("the first start failed: %v", first)
	}
	defer riderEnd(id)

	second := riderPostJSON(t, mux, "/api/rider/start", e)
	msg, _ := second["error"].(string)
	if !strings.Contains(msg, id) || !strings.Contains(msg, "already running") {
		t.Errorf("a second start was not refused naming the live ride %s: %v", id, second)
	}
	if sid, _ := second["session"].(string); sid != "" {
		riderEnd(sid)
		t.Errorf("a second ride %s was started alongside %s", sid, id)
	}
	if _, ok := riderLookup(id); !ok {
		t.Error("the first ride is gone")
	}

	if !riderEnd(id) {
		t.Fatal("the first ride could not be ended")
	}
	third := riderPostJSON(t, mux, "/api/rider/start", e)
	if sid, _ := third["session"].(string); sid == "" {
		t.Errorf("a start after the ride was ended was refused: %v", third)
	} else {
		riderEnd(sid)
	}
}

func riderStaleProfile(t *testing.T, root, id string, owner int) string {
	t.Helper()
	dir := filepath.Join(root, id)
	if err := os.MkdirAll(filepath.Join(dir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "Default", "Cookies"), []byte("target cookies"), 0o600)
	if owner != 0 {
		os.WriteFile(filepath.Join(dir, riderOwnerFile), []byte(strconv.Itoa(owner)+"\n"), 0o600)
	}
	return dir
}

func TestTheSweepRemovesWhatADeadConsoleLeftAndNothingThatIsLive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh and ps")
	}
	t.Setenv(engagement.EnvRoot, t.TempDir())
	root, err := engagement.Path("acme", "rider")
	if err != nil {
		t.Fatal(err)
	}

	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()

	deadOwner := riderStaleProfile(t, root, "deadowner", gone.Process.Pid)
	otherConsole := riderStaleProfile(t, root, "otherconsole", other.Process.Pid)
	noOwner := riderStaleProfile(t, root, "noowner", 0)
	registered := riderStaleProfile(t, root, "registered", os.Getpid())
	registerForTest(t, &riderSession{ID: "registered"})
	mine := riderStaleProfile(t, root, "mineunregistered", os.Getpid())

	// An orphaned browser: a process whose command line names the profile, as
	// Chrome's does, and Chrome's SingletonLock pointing at it.
	orphanDir := riderStaleProfile(t, root, "orphan", gone.Process.Pid)
	script := filepath.Join(t.TempDir(), "fakechrome")
	os.WriteFile(script, []byte("#!/bin/sh\nwhile :; do sleep 1; done\n"), 0o700)
	orphan := exec.Command(script, "--user-data-dir="+orphanDir)
	if err := orphan.Start(); err != nil {
		t.Fatal(err)
	}
	orphanExited := make(chan struct{})
	go func() { orphan.Wait(); close(orphanExited) }()
	defer orphan.Process.Kill()
	os.Symlink(fmt.Sprintf("host-%d", orphan.Process.Pid), filepath.Join(orphanDir, "SingletonLock"))
	// A lock whose pid is alive but is not a browser on that profile (here,
	// this test): a reused pid, which must not be killed.
	reused := riderStaleProfile(t, root, "reusedpid", gone.Process.Pid)
	os.Symlink(fmt.Sprintf("host-%d", os.Getpid()), filepath.Join(reused, "SingletonLock"))

	time.Sleep(200 * time.Millisecond) // let the orphan's sh be exec'd
	report := riderSweepStale("acme")
	t.Logf("sweep:\n%s", strings.Join(report, "\n"))

	for _, d := range []string{deadOwner, noOwner, mine, orphanDir, reused} {
		if _, err := os.Stat(d); err == nil {
			t.Errorf("stale profile %s was left in place", filepath.Base(d))
		}
	}
	for _, d := range []string{otherConsole, registered} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("live profile %s was removed: %v", filepath.Base(d), err)
		}
	}
	select {
	case <-orphanExited:
	case <-time.After(5 * time.Second):
		t.Error("the orphaned browser on a stale profile was not killed")
	}
	if !strings.Contains(strings.Join(report, "\n"), fmt.Sprintf("pid %d", orphan.Process.Pid)) {
		t.Errorf("the report does not say which browser it killed: %v", report)
	}
}

func TestEveryRideProfileRecordsItsOwnerBeforeTheBrowserStarts(t *testing.T) {
	script, _ := fakeBrowserScript(t, 9222)
	profile := filepath.Join(t.TempDir(), "rider", "o")
	_, proc, exited, err := riderLaunch(script, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	proc.Kill()
	<-exited
	b, err := os.ReadFile(filepath.Join(profile, riderOwnerFile))
	if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		t.Errorf("the profile does not name this console as its owner: %q %v", b, err)
	}
}
