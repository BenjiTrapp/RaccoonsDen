//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// captureStdout (defined in cmdhelp_test.go) redirects os.Stdout for the
// duration of fn and returns what was written. runExternal writes its
// header/footer and the child's output straight to os.Stdout, so that is how we
// observe the end-to-end run.

// With no proxy tracked, runExternal must refuse and never spawn the child.
func TestRunExternalNoProxy(t *testing.T) {
	noteSocksStopped() // ensure port == ""
	out := captureStdout(t, func() {
		runExternal("/bin/sh", []string{"-c", "echo SHOULD_NOT_RUN"})
	})
	if strings.Contains(out, "SHOULD_NOT_RUN") {
		t.Error("child ran despite no active proxy")
	}
	if !strings.Contains(out, "No SOCKS5 proxy active") {
		t.Errorf("missing no-proxy warning; got:\n%s", out)
	}
}

// End-to-end: with a proxy tracked, the child actually runs and receives the
// injected ALL_PROXY pointing at the tracked port.
func TestRunExternalInjectsProxyEnv(t *testing.T) {
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "peer"})
	defer noteSocksStopped()

	out := captureStdout(t, func() {
		runExternal("/bin/sh", []string{"-c", "printf 'ALLPROXY=%s\\n' \"$ALL_PROXY\""})
	})
	if !strings.Contains(out, "ALLPROXY=socks5h://127.0.0.1:1080") {
		t.Errorf("child did not receive injected ALL_PROXY; got:\n%s", out)
	}
	if !strings.Contains(out, "via SOCKS5 :1080") {
		t.Errorf("missing routing header; got:\n%s", out)
	}
	if !strings.Contains(out, "done") {
		t.Errorf("missing success footer; got:\n%s", out)
	}
}

// When proxychains is on PATH, runExternal must wrap the tool with it (so
// raw-socket tools actually route through SOCKS). We put a fake proxychains4 on
// PATH that records how it was invoked and then execs the wrapped command.
func TestRunExternalWrapsWithProxychains(t *testing.T) {
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "peer"})
	defer noteSocksStopped()

	dir := t.TempDir()
	marker := dir + "/invoked"
	// Fake proxychains4: proxychains4 -f <conf> <binary> [args...]
	//   $1=-f  $2=<conf>  $3=<binary>  $4..=args
	shim := "#!/bin/sh\n" +
		"printf 'PROXYCHAINS conf=%s bin=%s\\n' \"$2\" \"$3\" > \"" + marker + "\"\n" +
		"cat \"$2\" >> \"" + marker + "\"\n" +
		"shift 2\n" +
		"exec \"$@\"\n"
	if err := os.WriteFile(dir+"/proxychains4", []byte(shim), 0o755); err != nil {
		t.Fatalf("write shim: %v", err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))

	out := captureStdout(t, func() {
		runExternal("/bin/sh", []string{"-c", "echo WRAPPED_CHILD_RAN"})
	})

	if !strings.Contains(out, "WRAPPED_CHILD_RAN") {
		t.Errorf("wrapped child did not run; got:\n%s", out)
	}
	if !strings.Contains(out, "proxychains4") {
		t.Errorf("header should name the proxychains mechanism; got:\n%s", out)
	}
	rec, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("shim was not invoked (no marker file): %v", err)
	}
	got := string(rec)
	if !strings.Contains(got, "bin=/bin/sh") {
		t.Errorf("proxychains was not asked to wrap /bin/sh; marker:\n%s", got)
	}
	if !strings.Contains(got, "socks5 127.0.0.1 1080") {
		t.Errorf("generated proxychains conf does not point at the tracked port; marker:\n%s", got)
	}
}

// A non-zero child exit is reported as "exit N", not swallowed.
func TestRunExternalReportsExitCode(t *testing.T) {
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "peer"})
	defer noteSocksStopped()

	out := captureStdout(t, func() {
		runExternal("/bin/sh", []string{"-c", "exit 3"})
	})
	if !strings.Contains(out, "exit 3") {
		t.Errorf("exit code not reported; got:\n%s", out)
	}
}

// A missing binary is reported as not-found (with an install hint), not a crash.
func TestRunExternalNotFound(t *testing.T) {
	noteSocksStarted("SOCKS5 proxy started on 127.0.0.1:1080", []string{"start", "peer"})
	defer noteSocksStopped()

	out := captureStdout(t, func() {
		runExternal("nxc", nil) // almost certainly not in PATH on the dev host
	})
	// If nxc happens to be installed, the not-found branch won't fire — only
	// assert when the tool is genuinely absent, which is the CI/dev-host case.
	if _, err := exec.LookPath("nxc"); err != nil {
		if !strings.Contains(out, "not found in PATH") {
			t.Errorf("missing not-found message; got:\n%s", out)
		}
		if !strings.Contains(out, "pipx install netexec") {
			t.Errorf("missing install hint; got:\n%s", out)
		}
	}
}
