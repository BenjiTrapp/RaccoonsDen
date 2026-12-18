//go:build windows

package main

import "os"

// reloadSignals returns no signals on Windows: there is no SIGHUP equivalent, so
// profile hot-reload is not wired there. The profile is still honoured at
// startup; only the live re-read is a Unix-only convenience. (A future Windows
// path could watch the profile file's mtime instead.)
func reloadSignals() []os.Signal {
	return nil
}
