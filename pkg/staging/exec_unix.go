//go:build !linux && !windows

package staging

import (
	"os"
	"syscall"
)

// execAndCleanup on non-Linux Unix (darwin/*bsd) has no memfd equivalent that
// is portable and cheap, so it stages the payload to a 0700 temp file and
// replaces the process image with syscall.Exec.
//
// REST-GAP: the temp file is a disk artifact and it CANNOT be deleted before
// exec (it is the exec target), so the payload leaks to disk on these
// platforms. In-memory execution is a Linux-only feature (see exec_linux.go).
// The stub binary itself is still self-deleted.
//
// On success syscall.Exec replaces the current process and this does not return.
func execAndCleanup(payload []byte, argv []string) error {
	path, err := writeTempExec(payload)
	if err != nil {
		return err
	}
	_ = SelfDelete()
	return syscall.Exec(path, argv, os.Environ())
}
