//go:build windows

package dllhunt

// defaultWritableProbe IS DirWritableByUnprivileged (acl_windows.go) — not a
// second implementation that calls it, an alias to it. There is exactly one
// attacker-relative DACL walk in this package, and the probe seam
// (presence.go) exists so the Windows trail can be migrated to call it
// through writableProbe instead of inline, with nothing in between that
// could drift from what that walk actually measures.
var defaultWritableProbe = DirWritableByUnprivileged
