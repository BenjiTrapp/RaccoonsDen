//go:build !windows

package dllhunt

// Tests for defaultWritableProbe's off-Windows half (presence_writable_other.go).
// Build-tagged the same direction as that file, because its one honest
// answer — always Unknown — is specific to "there is no DACL to read on
// this platform", which is not true on Windows (presence_writable_windows.go
// aliases writableProbe to the real DACL walk there instead) and asserting
// it with no build tag would make this file fail the moment it ran on
// windows-latest in CI, the same mistake review found in presence_test.go's
// first version.

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestWritableProbeDefaultsToUnknownOffWindows pins the honest refusal: no
// directory, existing or not, reachable or not, ever reads as a confirmed
// Yes or No here, because nothing about a Windows DACL can be measured
// from this platform at all. This is the opposite-direction twin of
// pkg/recon/dylib_access_other.go's own windows-build refusal (there,
// dirWritable returns VerdictUnknown because there is no access(2) to call
// for a macOS path on a non-unix host; here, writableProbe returns
// WriteUnknown because there is no DACL to read for a Windows path on a
// non-Windows host).
func TestWritableProbeDefaultsToUnknownOffWindows(t *testing.T) {
	existing := t.TempDir()
	missing := filepath.Join(existing, "does-not-exist")

	for _, dir := range []string{existing, missing} {
		w, who, ev := writableProbe(dir)
		if w != WriteUnknown {
			t.Errorf("writableProbe(%s) = %q, want %q — there is no DACL to read on this "+
				"platform, so this must never read as a confirmed answer in either direction",
				dir, w, WriteUnknown)
		}
		if who != nil {
			t.Errorf("writableProbe(%s) named principals %v with nothing actually measured", dir, who)
		}

		// dir ITSELF IS EXCLUDED before matching. dir is t.TempDir(), which
		// embeds this function's own name
		// ("TestWritableProbeDefaultsToUnknownOffWindows") in the path —
		// lowercased, that name contains "windows" — so a bare
		// strings.Contains(joined, "windows") passed even for evidence that
		// said nothing about Windows at all, purely because the
		// INTERPOLATED PATH happened to contain the word this test was
		// trying to find in the EXPLANATION. Found by review: replacing the
		// whole explanatory clause with ": not measured, " (no mention of
		// Windows, the DACL or acl_windows.go anywhere) still reported
		// PASS; renaming this function to drop "windows" from its own name,
		// with that same gutted evidence otherwise unchanged, made it FAIL —
		// proving the match was keying off this test's identity rather than
		// the evidence's content. Stripping dir first removes that
		// coincidence structurally rather than relying on nobody noticing it.
		joined := strings.ToLower(strings.Join(ev, " "))
		joined = strings.ReplaceAll(joined, strings.ToLower(dir), "")

		// Two independent facts this evidence line exists to carry, checked
		// separately rather than folded into one substring: WHICH primitive
		// is missing (the DACL walk / acl_windows.go — naming it, not just
		// the word "windows", which a future dir value could still
		// reintroduce by coincidence even with the exclusion above), and
		// WHICH DIRECTION the result must be read in (unknown, not a
		// confirmed yes or no) — a future edit could drop either one
		// without dropping the other, and each is worth its own failure
		// message rather than one check that only says "evidence is wrong"
		// about either.
		if !strings.Contains(joined, "acl_windows.go") && !strings.Contains(joined, "dacl") {
			t.Errorf("writableProbe(%s) evidence %v does not name the missing primitive (the "+
				"DACL walk / acl_windows.go) once the directory path itself is excluded from "+
				"the match", dir, ev)
		}
		if !strings.Contains(joined, "unknown") {
			t.Errorf("writableProbe(%s) evidence %v does not say to read this as unknown "+
				"rather than as a confirmed yes or no", dir, ev)
		}
	}
}
