//go:build windows

package rlysibling

import (
	"fmt"
	"os"
)

// processExists reports whether pid is a live process. On Windows OpenProcess
// is what FindProcess does, so a missing process is a real error here — unlike
// the Unix side, where FindProcess never fails and signal 0 is the probe.
func processExists(pid int) error {
	if _, err := os.FindProcess(pid); err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	return nil
}
