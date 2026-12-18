//go:build !windows

package dllhunt

import "runtime"

// defaultWritableProbe off Windows is honestly Unknown, always, and says
// why rather than guessing: attacker-relative DACL evaluation
// (acl_windows.go's DirWritableByUnprivileged, windows.GetNamedSecurityInfo)
// is a Windows-only construct with no counterpart here, so nothing about a
// Windows directory's real writability is ever measured on this platform.
//
// A FIRST VERSION OF THIS FILE DID NOT EXIST: presence.go itself carried a
// "real" default built from os.Stat's portable permission bits, reasoning
// that SOME signal is better than none. Review found that reasoning
// backwards for the platform that actually matters: those bits are
// SYNTHESISED on Windows from a single read-only attribute (see
// os/types_windows.go), so the mode-bit stand-in would have answered
// "writable" for essentially every directory ON WINDOWS the moment the
// Windows trail started calling this seam instead of the real DACL walk —
// exactly design anti-goal 1, universally, on the one platform this tool
// targets. Collapsing the honest "cannot measure this" into either a
// confirmed Yes or a confirmed No is the same mistake in either direction,
// so the only correct answer off Windows is Unknown, every time, with
// evidence saying why — the identical shape pkg/recon/dylib_access_other.go
// uses for the opposite platform gap, and the identical voice
// hunt_other.go (lines 20-27) already uses for this package's own
// top-level refusal.
func defaultWritableProbe(dir string) (Writability, []string, []string) {
	return WriteUnknown, nil, []string{
		"attacker-relative writability could not be measured on " + runtime.GOOS +
			": the DACL walk this answer depends on (acl_windows.go) is Windows-only, " +
			"so nothing was evaluated for " + dir + " — read this as unknown, not as a " +
			"confirmed yes or no",
	}
}
