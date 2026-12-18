//go:build !windows

package rlysibling

import "syscall"

// signalStop asks the sibling to stop so it can RELEASE ITS RELAY ALLOCATION on
// the way out. SIGTERM rather than SIGKILL for exactly that reason — see
// CloseGrace. The rascal's own shutdown path is what honours it.
func (h *Handle) signalStop() error {
	return h.cmd.Process.Signal(syscall.SIGTERM)
}
