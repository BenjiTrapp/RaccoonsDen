//go:build !unix

package persist

// syncDir is a no-op on non-unix platforms: Sync on a directory handle
// returns ERROR_ACCESS_DENIED on Windows (FlushFileBuffers requires
// GENERIC_WRITE, which a directory handle cannot be opened with — a
// documented Windows limitation, not something this package can work
// around without reaching for raw CreateFile/FlushFileBuffers via
// syscall). Dropping the claim here rather than making it is the
// honest choice: saveLocked's temp file is still fsynced and the rename
// is still atomic on every platform; only the extra guarantee that the
// RENAME's directory entry itself survives a crash is unavailable here.
func syncDir(dir string) error { return nil }
