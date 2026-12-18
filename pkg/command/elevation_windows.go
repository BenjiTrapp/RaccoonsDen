//go:build windows

package command

import "golang.org/x/sys/windows"

// isElevated reports whether the current process token is elevated — i.e. a
// full administrator token or SYSTEM. This is a real token-elevation query
// (TokenElevation via x/sys/windows), NOT a username heuristic. A member of the
// Administrators group running under a UAC-filtered (non-elevated) token
// correctly reports false, matching what an operator can actually do right now.
func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
