//go:build !windows

package command

// isElevated reports whether this process runs with elevated privileges. On
// unix that means an effective uid of 0 (root) — a real os.Geteuid() check
// (see isRoot in persist_access_unix.go), NOT a username heuristic. The web UI
// relies on this being authoritative before it paints a node red.
func isElevated() bool { return isRoot() }
