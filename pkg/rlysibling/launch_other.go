//go:build !linux

package rlysibling

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// stageImage writes the kit to a file and returns that path as the exec path.
//
// THIS IS THE OS ASYMMETRY, in full, and it is one function long. memfd_create
// is a Linux facility with no Windows or macOS equivalent that a surviving
// parent can use: Windows has no anonymous executable section mapping reachable
// through CreateProcess, and macOS has no memfd at all and additionally
// SIGKILLs an unsigned or borrowed image, so the file on disk is necessarily
// the operator's own kit. The image therefore lands on disk, the path travels
// back on the Handle so the operator can clean up, and Close removes it. The
// only way to avoid the disk touch on these two targets is to stage the kit
// through one of the existing loaders instead — which is what `rly deliver
// --kit` is for, and which this function does not pretend to do.
//
// A directory of its own, 0700, rather than a bare temp file: the file has to
// be executable, and a 0700 directory keeps it out of reach of other users on a
// multi-user host for the seconds before exec, where a 0700 file in a
// world-readable temp directory still advertises its existence and its name.
func stageImage(bin []byte, name string) (staged, error) {
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		return staged{}, fmt.Errorf("sibling: temp directory: %w", err)
	}
	if runtime.GOOS == "windows" {
		// CreateProcess needs the extension; without it the image is not
		// executable and the failure says nothing about why.
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, bin, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return staged{}, fmt.Errorf("sibling: write %s: %w", path, err)
	}
	return staged{
		execPath: path,
		onDisk:   path,
		dir:      dir,
	}, nil
}
