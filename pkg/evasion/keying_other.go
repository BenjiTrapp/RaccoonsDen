//go:build !linux

package evasion

// On non-Linux platforms these host-introspection checks are not implemented in
// portable Go. They return ok=false so Evaluate records them as "skipped:" rather
// than failing keying. Windows equivalents (GlobalMemoryStatusEx, CheckRemote-
// DebuggerPresent / PEB.BeingDebugged) are documented rest-gaps handled by BOFs.

func totalMemoryMB() (int, bool) { return 0, false }

func debuggerPresent() (bool, bool) { return false, false }
