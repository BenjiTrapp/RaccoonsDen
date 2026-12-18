//go:build !windows

package command

import (
	"context"
	"strings"
	"testing"
)

func TestDirectExecRuns(t *testing.T) {
	out, err := DirectExec(context.Background(), []string{"echo", "raccoon den"})
	if err != nil {
		t.Fatalf("DirectExec echo: %v", err)
	}
	if strings.TrimSpace(out) != "raccoon den" {
		t.Errorf("out = %q, want %q", out, "raccoon den")
	}
}

func TestDirectExecEmptyArgv(t *testing.T) {
	if _, err := DirectExec(context.Background(), nil); err == nil {
		t.Error("empty argv should error")
	}
	if _, err := DirectExec(context.Background(), []string{""}); err == nil {
		t.Error("empty program should error")
	}
}

// TestDirectExecCapturesStderrAndExit confirms stderr is folded into the output
// and a non-zero exit surfaces as an error (parity with ShellCommand).
func TestDirectExecCapturesStderrAndExit(t *testing.T) {
	// `sh -c` here is the *target program*, not a wrapping shell the engine adds:
	// DirectExec still execs argv[0] directly (no implicit /bin/sh -c). This just
	// gives us a portable way to emit stderr and a non-zero code.
	out, err := DirectExec(context.Background(), []string{"sh", "-c", "echo oops 1>&2; exit 3"})
	if err == nil {
		t.Error("expected non-zero exit to surface as error")
	}
	if !strings.Contains(out, "oops") {
		t.Errorf("stderr should be captured, got %q", out)
	}
}

func TestDirectExecNonexistentProgram(t *testing.T) {
	out, err := DirectExec(context.Background(), []string{"/no/such/raccoon-binary-xyz"})
	if err == nil {
		t.Errorf("nonexistent program should error, got out=%q", out)
	}
}
