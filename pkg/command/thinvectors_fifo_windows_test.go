//go:build windows

package command

import "errors"

// makeThinFifo is unreachable on Windows: the thin-vector tests skip there
// because the committed mode strings are unix-only. The stub keeps the package
// tests compiling for the Windows lane.
func makeThinFifo(string, uint32) error {
	return errors.New("mkfifo is not supported on Windows")
}
