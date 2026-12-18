//go:build !windows

package rlysibling

import (
	"fmt"
	"os"
	"syscall"
)

// processExists reports whether pid is a live process. Signal 0 is the portable
// Unix probe: os.FindProcess alone answers "yes" for any integer on Unix, so a
// test built on it would pass against a PID that never existed.
func processExists(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := p.Signal(syscall.Signal(0)); err != nil {
		return fmt.Errorf("signal 0: %w", err)
	}
	return nil
}
