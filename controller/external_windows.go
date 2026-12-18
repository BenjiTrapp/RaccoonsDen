//go:build windows

package main

import (
	"os"
	"os/exec"
)

// setChildProcAttr is a no-op on Windows: there is no POSIX process group to
// isolate. Honest limitation — see interruptChild.
func setChildProcAttr(cmd *exec.Cmd) {}

// interruptChild best-effort terminates the child on Windows. Windows has no
// per-process-group SIGINT; os.Process.Kill() maps to TerminateProcess, which
// stops the tool without giving it a graceful Ctrl+C handler. Interactive tools
// therefore die hard rather than cleaning up. This is the honest Windows
// limitation of the runner's Ctrl+C handling.
func interruptChild(p *os.Process) {
	_ = p.Kill()
}
