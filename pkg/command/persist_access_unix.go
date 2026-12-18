//go:build !windows

package command

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// writable reports whether the current process could write to path, using
// access(2) with the process's real uid/gid. This is a permission check only —
// it opens nothing and creates nothing.
func writable(path string) bool {
	return unix.Access(path, unix.W_OK) == nil
}

// dirCreatable reports whether a not-yet-existing directory could be created,
// by walking up to the nearest existing ancestor and testing write permission
// there. Read-only: it never creates anything.
func dirCreatable(path string) bool {
	for {
		if _, err := os.Stat(path); err == nil {
			return writable(path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

// isRoot reports whether the effective uid is 0.
func isRoot() bool { return os.Geteuid() == 0 }
