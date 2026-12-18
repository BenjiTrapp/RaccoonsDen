package command

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// DirectExec runs argv DIRECTLY, without a shell interpreter — no `/bin/sh -c`
// (or `cmd.exe /C`) parent. The resulting process tree carries no shell node
// and no `sh -c "<cmdline>"` command-line artifact:
//
//	shell fallback:  rascal ── /bin/sh ── <target>
//	DirectExec:      rascal ── <target>
//
// It is the pure-Go, cgo-free equivalent of the execbof direct-exec BOF: the
// resulting tree is identical, but it needs no in-memory object loader, so it
// works on EVERY build (including the common CGO_ENABLED=0 rascal, where the
// ELF BOF loader is absent) and on every OS (including Windows, where it also
// avoids the cmd.exe parent). runbof falls back to this when the BOF loader is
// not compiled in.
//
// HONESTY: this still spawns a child process. Kernel/EDR process-creation
// telemetry (execve / Sysmon EID 1 / auditd, the rascal→target parent-PID edge)
// is UNCHANGED — this is tree-shaping, not a detection bypass. Same 30s / 1 MiB
// caps and process-group kill-on-timeout as ShellCommand. Paired detection:
// detection/sigma/direct_exec_bof.yml.
func DirectExec(ctx context.Context, argv []string) (string, error) {
	if len(argv) == 0 || argv[0] == "" {
		return "", fmt.Errorf("directexec: empty argv")
	}

	// Cap runtime so a hung child cannot pin the rascal forever.
	execCtx, cancel := context.WithTimeout(ctx, ExecTimeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, argv[0], argv[1:]...)
	// Own process group + kill-the-whole-group on timeout (unix); no-op on Windows.
	applyProcGroup(cmd)

	// Use limited writers to cap output size.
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
