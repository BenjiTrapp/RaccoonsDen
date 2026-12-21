//go:build unix

package command

import "syscall"

// makeThinFifo creates the named pipe used by the unix-only thin-vector
// fixture. Kept behind a build tag because syscall.Mkfifo does not exist on
// Windows.
func makeThinFifo(path string, mode uint32) error {
	return syscall.Mkfifo(path, mode)
}
