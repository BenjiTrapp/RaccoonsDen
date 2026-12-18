//go:build !windows

package command

import (
	"context"
	"strings"
	"testing"
)

// RunCommand is the explicit one-shot exec verb. It delegates to the platform
// ShellCommand engine, so these tests confirm the delegation and identity
// rather than re-testing the shell engine itself (covered by the shell tests).

func TestRunCommandIdentity(t *testing.T) {
	c := NewRunCommand()
	if c.Name() != "run" {
		t.Errorf("Name() = %q, want %q", c.Name(), "run")
	}
	if c.Description() == "" {
		t.Error("Description() must be non-empty")
	}
}

func TestRunCommandExecuteDelegates(t *testing.T) {
	c := NewRunCommand()
	// The executor strips the leading `run` verb, so Execute receives only the
	// remainder of the command line.
	out, err := c.Execute(context.Background(), `echo raccoon`)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if strings.TrimSpace(out) != "raccoon" {
		t.Errorf("output = %q, want %q", out, "raccoon")
	}
}

func TestRunCommandExecuteEmpty(t *testing.T) {
	// Empty args mirror ShellCommand: no shell is spawned, no error.
	out, err := c(t).Execute(context.Background(), "   ")
	if err != nil {
		t.Fatalf("Execute(empty): %v", err)
	}
	if out != "" {
		t.Errorf("empty command should yield empty output, got %q", out)
	}
}

// TestRunCommandRegistered guards the agent-side wiring: without registration,
// `run whoami` would fall through to the shell fallback and try to exec a
// program literally named "run". Registration must strip the verb.
func TestRunCommandRegistered(t *testing.T) {
	ex := NewExecutor()
	ex.Register(NewRunCommand())
	out, err := ex.Execute(context.Background(), "run echo wired")
	if err != nil {
		t.Fatalf("Execute via executor: %v", err)
	}
	if strings.TrimSpace(out) != "wired" {
		t.Errorf("output = %q, want %q (verb not stripped?)", out, "wired")
	}
}

func c(t *testing.T) *RunCommand {
	t.Helper()
	return NewRunCommand()
}
