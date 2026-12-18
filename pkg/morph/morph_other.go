//go:build !unix

package morph

// ReplaceSelfAndExec is unavailable on non-unix platforms (no syscall.Exec).
// Documented rest-gap: Windows would need a spawn-new-process + exit handoff
// (and to deal with the locked, running .exe on disk), which is not
// implemented here. Verification via Prepare still works everywhere.
func ReplaceSelfAndExec(newBinary []byte) error { return ErrUnsupported }
