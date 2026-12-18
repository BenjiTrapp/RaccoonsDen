//go:build !linux && !windows

package evasion

// domainJoined is unimplemented on platforms other than Windows (authoritative)
// and Linux (best-effort). On macOS AD binding lives in the DirectoryService
// plists and is not reliably readable without invoking dsconfigad/dscl (a
// process-spawn IOC we decline to emit here), so we report (false, false) —
// "skipped" — and never fail closed. See RestGaps for the honest contract.
//
// Split from keying_other.go (build tag !linux) so it does not collide with the
// authoritative Windows implementation in keying_windows.go.
func domainJoined() (bool, bool) { return false, false }

// readDomainName reports no name on platforms other than Windows and Linux. On
// macOS the AD binding lives in the DirectoryService plists, and reading it
// reliably would mean spawning dsconfigad/dscl — a process-spawn IOC this tree
// declines to emit — so the honest answer is "could not tell", never "not
// joined".
func readDomainName() (name, how string, ok bool) { return "", "skipped", false }
