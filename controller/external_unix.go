//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// setChildProcAttr puts the child in its own process group so a SIGINT the
// controller receives can be forwarded to the child group (and only the child).
func setChildProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// interruptChild sends SIGINT to the child's process group (negative PID),
// letting interactive tools clean up as if the user pressed Ctrl+C on them.
func interruptChild(p *os.Process) {
	_ = syscall.Kill(-p.Pid, syscall.SIGINT)
}
