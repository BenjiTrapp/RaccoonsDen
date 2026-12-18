package recon

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeExecutor records what the engine asked for and returns a scripted result.
type fakeExecutor struct {
	gotShell WinRMShell
	gotCmd   string
	res      ExecResult
	err      error
	calls    int
}

func (f *fakeExecutor) Run(_ context.Context, shell WinRMShell, command string) (ExecResult, error) {
	f.calls++
	f.gotShell = shell
	f.gotCmd = command
	return f.res, f.err
}

func TestNormalizeShell(t *testing.T) {
	cases := map[string]WinRMShell{
		"":           ShellCmd,
		"cmd":        ShellCmd,
		"CMD":        ShellCmd,
		"garbage":    ShellCmd,
		"powershell": ShellPowerShell,
		"PowerShell": ShellPowerShell,
		"ps":         ShellPowerShell,
		"pwsh":       ShellPowerShell,
		"  ps  ":     ShellPowerShell,
	}
	for in, want := range cases {
		if got := NormalizeShell(in); got != want {
			t.Errorf("NormalizeShell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWinRMDefaultPort(t *testing.T) {
	if p := WinRMDefaultPort(false); p != 5985 {
		t.Errorf("http default port = %d, want 5985", p)
	}
	if p := WinRMDefaultPort(true); p != 5986 {
		t.Errorf("https default port = %d, want 5986", p)
	}
}

func TestRunWinRMSuccess(t *testing.T) {
	fx := &fakeExecutor{res: ExecResult{Stdout: "corp\\admin", ExitCode: 0}}
	rep := RunWinRM(context.Background(), WinRMConfig{
		Host:    "dc01",
		Shell:   ShellCmd,
		Command: "whoami",
	}, fx)

	if !rep.Succeeded {
		t.Errorf("expected success, got %+v", rep)
	}
	if rep.ExitCode != 0 || rep.Stdout != "corp\\admin" {
		t.Errorf("unexpected result: %+v", rep)
	}
	if rep.Port != 5985 || rep.Transport != "http" {
		t.Errorf("expected default http/5985, got %s/%d", rep.Transport, rep.Port)
	}
	if rep.Error != "" {
		t.Errorf("expected no error, got %q", rep.Error)
	}
	if len(rep.RestGaps) == 0 {
		t.Error("rest-gaps must always be surfaced")
	}
	if fx.gotShell != ShellCmd || fx.gotCmd != "whoami" {
		t.Errorf("executor got shell=%q cmd=%q", fx.gotShell, fx.gotCmd)
	}
}

func TestRunWinRMDefaultsShellAndHTTPSPort(t *testing.T) {
	fx := &fakeExecutor{res: ExecResult{ExitCode: 0}}
	rep := RunWinRM(context.Background(), WinRMConfig{
		Host:    "dc01",
		HTTPS:   true,
		Command: "hostname",
	}, fx)

	if rep.Shell != string(ShellCmd) {
		t.Errorf("empty shell should default to cmd, got %q", rep.Shell)
	}
	if rep.Port != 5986 || rep.Transport != "https" {
		t.Errorf("expected https/5986, got %s/%d", rep.Transport, rep.Port)
	}
}

func TestRunWinRMNonZeroExitIsNotSuccess(t *testing.T) {
	fx := &fakeExecutor{res: ExecResult{Stderr: "not found", ExitCode: 1}}
	rep := RunWinRM(context.Background(), WinRMConfig{
		Host:    "dc01",
		Command: "bogus",
	}, fx)

	if rep.Succeeded {
		t.Error("non-zero exit code must not be reported as success")
	}
	if rep.ExitCode != 1 || rep.Stderr != "not found" {
		t.Errorf("unexpected result: %+v", rep)
	}
	if rep.Error != "" {
		t.Errorf("a clean non-zero exit is not a transport error, got %q", rep.Error)
	}
}

func TestRunWinRMTransportError(t *testing.T) {
	fx := &fakeExecutor{err: errors.New("dial tcp: connection refused")}
	rep := RunWinRM(context.Background(), WinRMConfig{
		Host:    "dc01",
		Command: "whoami",
	}, fx)

	if rep.Succeeded {
		t.Error("transport error must not be success")
	}
	if !strings.Contains(rep.Error, "connection refused") {
		t.Errorf("expected transport error surfaced, got %q", rep.Error)
	}
}

func TestRunWinRMEmptyCommandShortCircuits(t *testing.T) {
	fx := &fakeExecutor{}
	rep := RunWinRM(context.Background(), WinRMConfig{Host: "dc01", Command: "   "}, fx)

	if fx.calls != 0 {
		t.Error("empty command must not reach the executor")
	}
	if rep.Error != "empty command" || rep.Succeeded {
		t.Errorf("unexpected result: %+v", rep)
	}
}

func TestRunWMIIsRestGap(t *testing.T) {
	rep, err := RunWMI(context.Background(), WMIConfig{Host: "dc01", Command: "calc.exe"})
	if !errors.Is(err, ErrWMINotImplemented) {
		t.Errorf("expected ErrWMINotImplemented, got %v", err)
	}
	if rep.Supported {
		t.Error("WMI must report Supported=false")
	}
	if rep.Host != "dc01" || rep.Error == "" || len(rep.RestGaps) == 0 {
		t.Errorf("rest-gap report incomplete: %+v", rep)
	}
	// The gap must point operators at the supported alternative.
	joined := strings.Join(rep.RestGaps, " ")
	if !strings.Contains(strings.ToLower(joined), "winrm") {
		t.Error("WMI rest-gap should point to the WinRM alternative")
	}
}
