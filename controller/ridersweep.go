package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
)

// Session Rider, leftovers: a ride's profile holds the target's cookies and
// storage, and riderEnd deletes it — unless the controller died first. Then the
// profile, and often the Chrome using it, outlive the console with nothing able
// to end them. riderSweepStale removes them.
//
// HOW A STALE PROFILE IS TOLD FROM A LIVE ONE. riderLaunch writes the
// controller's pid into <profile>/riderOwnerFile before the browser starts. A
// profile is live, and left alone, when its session is registered in this
// process, or when its owner is another process that is still running (a second
// console on the same engagement). Anything else is stale: an owner that has
// exited, an owner that is this process but no session it knows of, or no owner
// file at all (a profile from before the file existed).
//
// A stale profile's Chrome is found from Chrome's own SingletonLock symlink
// ("host-pid") and is killed only if that pid is alive AND its command line
// carries --user-data-dir=<that profile>, so a reused pid is never killed. Where
// the command line cannot be read (Windows), the Chrome is not killed and the
// profile is left in place, said so, rather than deleted from under a browser.

const riderOwnerFile = ".rider-owner"

// riderWriteOwner records which controller process launched into profileDir.
func riderWriteOwner(profileDir string) error {
	return os.WriteFile(filepath.Join(profileDir, riderOwnerFile), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
}

// riderPidAlive says whether a process with this pid exists.
func riderPidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		// FindProcess opens the process on Windows, so success means it exists.
		return true
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// riderProfileBrowser is the pid of a Chrome still using dir, or 0. It reads
// Chrome's SingletonLock and checks that the process's command line names dir.
func riderProfileBrowser(dir string) (int, error) {
	target, err := os.Readlink(filepath.Join(dir, "SingletonLock"))
	if err != nil {
		return 0, nil
	}
	i := strings.LastIndex(target, "-")
	pid, perr := strconv.Atoi(target[i+1:])
	if i < 0 || perr != nil || !riderPidAlive(pid) {
		return 0, nil
	}
	if runtime.GOOS == "windows" {
		return 0, fmt.Errorf("pid %d may be its browser and its command line cannot be checked here", pid)
	}
	out, err := exec.Command("ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, nil
	}
	if !strings.Contains(string(out), "--user-data-dir="+dir) {
		return 0, nil // the pid was reused by something else
	}
	return pid, nil
}

// riderSweepStale removes the stale ride profiles under an engagement's rider/
// directory, killing a browser left running in one, and returns one line per
// profile it removed or left. It is called before every ride starts and once at
// controller start-up.
func riderSweepStale(eng string) []string {
	if eng == "" {
		return nil
	}
	root, err := engagement.Path(eng, "rider")
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var report []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id, dir := e.Name(), filepath.Join(root, e.Name())
		if _, live := riderLookup(id); live {
			continue
		}
		owner := 0
		if b, err := os.ReadFile(filepath.Join(dir, riderOwnerFile)); err == nil {
			owner, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		var why string
		switch {
		case owner == 0:
			why = "no owner recorded"
		case owner == os.Getpid():
			why = "this console has no such session"
		case riderPidAlive(owner):
			continue // another console's ride
		default:
			why = fmt.Sprintf("its console, pid %d, has exited", owner)
		}
		pid, err := riderProfileBrowser(dir)
		if err != nil {
			report = append(report, fmt.Sprintf("left %s: stale, but %v", id, err))
			continue
		}
		killed := ""
		if pid != 0 {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
				for i := 0; i < 50 && riderPidAlive(pid); i++ {
					time.Sleep(100 * time.Millisecond)
				}
				killed = fmt.Sprintf(", after killing its browser (pid %d)", pid)
			}
		}
		if err := os.RemoveAll(dir); err != nil {
			report = append(report, fmt.Sprintf("could not remove stale ride profile %s%s: %v", id, killed, err))
			continue
		}
		report = append(report, fmt.Sprintf("removed stale ride profile %s (%s)%s", id, why, killed))
	}
	if auditLog != nil {
		for _, r := range report {
			auditLog.Log(audit.EventExternalTool, "", "rider-sweep", "engagement="+eng+" "+r)
		}
	}
	return report
}
