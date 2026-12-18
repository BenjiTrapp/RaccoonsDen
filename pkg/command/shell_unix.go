//go:build !windows

package command

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const (
	// ExecTimeout is the maximum time a command can run before being killed
	ExecTimeout = 30 * time.Second
	// MaxOutputSize is the maximum bytes captured from stdout+stderr (1 MB)
	MaxOutputSize = 1 << 20
)

type ShellCommand struct{}

func NewShellCommand() *ShellCommand {
	return &ShellCommand{}
}

func (s *ShellCommand) Name() string {
	return "shell"
}

func (s *ShellCommand) Description() string {
	return "Executes raw shell commands"
}

func (s *ShellCommand) Execute(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", nil
	}

	// Create context with timeout to prevent commands running forever
	execCtx, cancel := context.WithTimeout(ctx, ExecTimeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, "/bin/sh", "-c", command)

	// New process group + kill-the-whole-group on timeout (shell AND children).
	applyProcGroup(cmd)

	// Use limited writers to cap output size
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitWriter{buf: &stdout, n: MaxOutputSize}
	cmd.Stderr = &limitWriter{buf: &stderr, n: MaxOutputSize}

	err := cmd.Run()

	// ONE assembly for all three exec paths; see execoutput.go on why it is not
	// inline here any more.
	timedOut := execCtx.Err() == context.DeadlineExceeded
	truncated := stdout.Len() >= MaxOutputSize || stderr.Len() >= MaxOutputSize
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	output := AssembleExecOutput(stdout.String(), stderr.String(), truncated, timedOut, errText)
	if timedOut {
		return output, execCtx.Err()
	}
	return output, err
}

// applyProcGroup puts cmd in its own process group and installs a cancel
// handler that kills the whole group (not just the leader) when the context
// expires, so a timed-out command reaps its children too. Shared by the shell
// fallback and the native direct-exec path.
func applyProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	// Give the process a moment to exit after being killed.
	cmd.WaitDelay = 2 * time.Second
}

// limitWriter wraps a buffer and stops writing after n bytes
type limitWriter struct {
	buf *bytes.Buffer
	n   int64
}

func (lw *limitWriter) Write(p []byte) (int, error) {
	remaining := lw.n - int64(lw.buf.Len())
	if remaining <= 0 {
		return len(p), nil // silently discard
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	return lw.buf.Write(p)
}
