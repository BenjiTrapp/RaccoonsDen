//go:build darwin && !nocap_tap

package command

import (
	"fmt"
	"os"
)

// stagePreload (macOS) drops the capture dylib to a private temp file and injects
// it via DYLD_INSERT_LIBRARIES. macOS has no memfd, so this is NOT fileless — the
// artifact is written 0600 to the per-user temp dir and removed on teardown.
//
// HONESTY / best-effort: System Integrity Protection strips DYLD_INSERT_LIBRARIES
// (and the whole DYLD_* family) from protected binaries, so only self-built or
// non-protected targets are hookable. DYLD_FORCE_FLAT_NAMESPACE lets the
// interposers bind against a two-level-namespace target's TLS symbols.
func stagePreload(lib []byte, sockPath, token string, dbg bool) (env []string, files []*os.File, cleanup func(), err error) {
	tf, err := os.CreateTemp("", ".sd-*.dylib")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("intercept: stage dylib: %w", err)
	}
	path := tf.Name()
	if _, werr := tf.Write(lib); werr != nil {
		tf.Close()
		os.Remove(path)
		return nil, nil, nil, fmt.Errorf("intercept: write dylib: %w", werr)
	}
	if cerr := tf.Chmod(0o600); cerr != nil {
		tf.Close()
		os.Remove(path)
		return nil, nil, nil, fmt.Errorf("intercept: chmod dylib: %w", cerr)
	}
	tf.Close()

	env = []string{
		"DYLD_INSERT_LIBRARIES=" + path,
		"DYLD_FORCE_FLAT_NAMESPACE=1",
		"IPCR_SOCK=unix:" + sockPath,
		"IPCR_KEY=" + token,
	}
	if dbg {
		env = append(env, "IPCR_DBG=1")
	}
	return env, nil, func() { os.Remove(path) }, nil
}
