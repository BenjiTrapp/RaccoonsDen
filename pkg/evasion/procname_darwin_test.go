//go:build darwin

package evasion

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const disguiseChildEnv = "RD_DISGUISE_CHILD"
const disguiseSecret = "RDDISGUISESECRET"

// TestProcnameDarwin_Integration verifies the real macOS disguise path end to
// end: it re-execs the test binary with a secret flag on argv, the child runs
// setProcessName+scrubArgv (exactly what DisguiseConfig.Apply does), and the
// parent asserts via `ps` that the secret argument disappears and the display
// name flips to the decoy. This is an on-host behavioural check (not a mocked
// assertion) — the honesty contract wants the claim proven on the platform.
func TestProcnameDarwin_Integration(t *testing.T) {
	if os.Getenv(disguiseChildEnv) != "" {
		// Child: perform the disguise then stay alive for the parent to observe.
		if err := setProcessName("syslogd"); err != nil {
			t.Fatalf("child setProcessName: %v", err)
		}
		if err := scrubArgv("syslogd"); err != nil {
			t.Fatalf("child scrubArgv: %v", err)
		}
		time.Sleep(5 * time.Second)
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Skipf("cannot resolve test binary: %v", err)
	}
	if _, err := exec.LookPath("ps"); err != nil {
		t.Skip("ps not available")
	}

	cmd := exec.Command(exe, "-test.run=TestProcnameDarwin_Integration", disguiseSecret)
	cmd.Env = append(os.Environ(), disguiseChildEnv+"=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	pid := cmd.Process.Pid

	// Sanity: before the scrub completes the secret is visible on argv. We don't
	// hard-require catching that window (the child mutates almost immediately);
	// we poll until the scrub is observable, which is the load-bearing claim.
	var last string
	scrubbed := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out, _ := exec.Command("ps", "-p", itoa(pid), "-o", "command=").Output()
		last = strings.TrimSpace(string(out))
		if last != "" && !strings.Contains(last, disguiseSecret) {
			scrubbed = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !scrubbed {
		t.Fatalf("secret argument %q was never scrubbed from ps output; last=%q", disguiseSecret, last)
	}

	// Name should now read as the decoy (both comm and command derive from argv).
	nameOut, _ := exec.Command("ps", "-p", itoa(pid), "-o", "comm=").Output()
	name := strings.TrimSpace(string(nameOut))
	if !strings.HasPrefix(name, "syslogd") {
		t.Fatalf("process name not masqueraded: got comm=%q, want prefix %q", name, "syslogd")
	}
}

// TestSetProcessName_EmptyRejected locks the guard clauses (runs in-process, no
// mutation of the live argv beyond the empty-name early return).
func TestSetProcessName_EmptyRejected(t *testing.T) {
	if err := setProcessName(""); err == nil {
		t.Error("setProcessName(\"\") should error, not silently succeed")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
