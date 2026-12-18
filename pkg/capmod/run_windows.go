//go:build windows

package capmod

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// prepareModule stages the module image in a temp file and builds the command
// that runs it. Windows has no equivalent of memfd_create, so unlike Linux this
// path DOES put the module on the target's disk. That is inherited from
// pkg/staging/exec_windows.go, which states the same limit: a temp-file exec,
// not fileless execution.
//
// The image sits in its own directory created with os.MkdirTemp, which Windows
// creates with an ACL inherited from the temp directory's parent: this code
// does NOT set an explicit DACL, so "only the current user can read it" is not
// claimed.
//
// Removal is attempted after the module has been reaped (cleanup, below) and
// its failure is REPORTED. pkg/staging documents that Windows cannot delete a
// running image; staging asks that of its own process, which never exits first.
// Here the child has been waited on, so removal often has a fair chance, but
// "often" is not "always" (a descendant the module left running, or a virus
// scanner holding the file, both defeat it), so a failure is returned as
// ErrArtifactLeft with the path rather than swallowed.
//
// Windows has no process groups in the Unix sense; kill ends the module only,
// so a descendant it started can outlive the invocation. That is a known gap,
// not fixed here (a Job Object would fix it).
//
// VERIFICATION: this file is NOT EXECUTED by this plan. It is compiled
// (GOOS=windows go vet / go test -c) and nothing more: no test has run it on a
// Windows host, so neither the exec nor the cleanup behaviour above has been
// observed.
func prepareModule(exe []byte, name string) (*preparedModule, error) {
	if !bytes.HasPrefix(exe, []byte("MZ")) {
		return nil, fmt.Errorf("the executable is not a Windows PE image (%d bytes; starts %q)", len(exe), head(exe))
	}
	dir, err := os.MkdirTemp("", "capmod-")
	if err != nil {
		return nil, fmt.Errorf("cannot create a staging directory: %w", err)
	}
	path := filepath.Join(dir, "module.exe")
	if err := os.WriteFile(path, exe, 0o700); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("cannot stage the executable at %s: %w", path, err)
	}

	cmd := exec.Command(path)
	// The process appears under the staged file's name; argv[0] only changes
	// what the module sees as its own command line.
	cmd.Args = []string{name}

	return &preparedModule{
		cmd:     cmd,
		release: func() {},
		signal: func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		},
		cleanup: func() error {
			var errs []error
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			if len(errs) == 0 {
				return nil
			}
			return fmt.Errorf("%w: %s could not be removed (Windows cannot delete an image that is still mapped or held open): %w",
				ErrArtifactLeft, path, errors.Join(errs...))
		},
	}, nil
}
