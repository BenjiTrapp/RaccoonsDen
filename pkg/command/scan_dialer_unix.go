//go:build unix

package command

import "syscall"

// reusePortControl sets SO_REUSEADDR on the dialing socket so that many
// concurrent connect() calls can bind the same randomised source port to
// different destinations without EADDRINUSE.
func reusePortControl(network, address string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return serr
}
