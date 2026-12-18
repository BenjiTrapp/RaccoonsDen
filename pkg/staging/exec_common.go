package staging

import (
	"fmt"
	"os"
)

// SelfDelete removes the currently running stub binary. On Unix this succeeds
// even while the process runs (the inode stays live until exit). On Windows a
// running image cannot be deleted, so callers there must schedule deletion
// differently — SelfDelete will return an error and that is expected.
func SelfDelete() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return os.Remove(exe)
}

// writeTempExec writes payload to a 0700 temp file and returns its path. Used by
// the non-memfd execution paths (Unix fallback, Windows). The file is a disk
// artifact that these platforms leak — documented as a rest-gap in the package
// doc; in-memory execution is Linux-only.
func writeTempExec(payload []byte) (string, error) {
	f, err := os.CreateTemp("", ".cache-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(payload); err != nil {
		f.Close()
		os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		os.Remove(path)
		return "", fmt.Errorf("staging: chmod temp exec: %w", err)
	}
	return path, nil
}
