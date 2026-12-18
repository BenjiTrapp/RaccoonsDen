package reconcmd

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/recon"
)

// MOVED with its subject. main fixed pkg/command/dylibscan.go and added this
// test while this branch was moving the same file to pkg/reconcmd for the recon
// capability module. git followed the rename for the implementation -- both of
// main's fixes are in pkg/reconcmd/dylibscan.go, verified by diffing against
// main's copy -- but a NEW test file has no rename to follow, so it stayed in a
// package where its subject no longer exists.
//
// TestSplitFindings_ThreeWayNotTwoWay is Important 1: a finding whose
// Hijackable is VerdictUnknown must land in its own bucket, not silently
// fall into "other" alongside confirmed non-candidates — that would render
// a measurement that was never taken as a clean negative.
func TestSplitFindings_ThreeWayNotTwoWay(t *testing.T) {
	all := []recon.DylibFinding{
		{Dylib: "@rpath/libYes.dylib", Hijackable: recon.VerdictYes},
		{Dylib: "@rpath/libNo.dylib", Hijackable: recon.VerdictNo},
		{Dylib: "@rpath/libUnknown.dylib", Hijackable: recon.VerdictUnknown},
	}

	hijackable, unknown, other := splitFindings(all)

	if len(hijackable) != 1 || hijackable[0].Dylib != "@rpath/libYes.dylib" {
		t.Errorf("hijackable bucket = %+v, want exactly libYes", hijackable)
	}
	if len(unknown) != 1 || unknown[0].Dylib != "@rpath/libUnknown.dylib" {
		t.Errorf("unknown bucket = %+v, want exactly libUnknown — it must not fall into \"other\"", unknown)
	}
	if len(other) != 1 || other[0].Dylib != "@rpath/libNo.dylib" {
		t.Errorf("other bucket = %+v, want exactly libNo", other)
	}
}

// TestFormatDylibReports_UnknownIsVisibleWithoutTheAllFlag is Important 1's
// rendering half: a real `dylibscan /usr/bin/vim`-style report with no
// confirmed candidates but several Unknown findings must say so by default
// — printing only "No confirmed hijack candidates." with the unknown
// findings hidden behind "all" would be a clean bill of health rendered
// from a measurement the code itself says was never taken.
func TestFormatDylibReports_UnknownIsVisibleWithoutTheAllFlag(t *testing.T) {
	reports := []*recon.DylibReport{{
		Path: "/usr/bin/vim",
		Findings: []recon.DylibFinding{
			{
				Dylib: "@rpath/libFoo.dylib", Kind: "writability-unknown",
				SearchDir: "/usr/lib", ResolvedPath: "/usr/lib/libFoo.dylib",
				Exists: recon.PresenceAbsent, DirWritable: recon.VerdictUnknown,
				Hijackable: recon.VerdictUnknown,
			},
		},
	}}

	out := formatDylibReports(reports, false) // showAll=false — the default path

	if !strings.Contains(out, "Could not determine") {
		t.Errorf("unknown findings must be visible WITHOUT 'all', got:\n%s", out)
	}
	if !strings.Contains(out, "libFoo.dylib") {
		t.Errorf("the unknown finding's dylib name must appear without 'all', got:\n%s", out)
	}
	if !strings.Contains(out, "(1)") {
		t.Errorf("the unknown bucket must carry its own count, got:\n%s", out)
	}
}

// TestFormatDylibReports_HijackableStillShownWithoutAll pins the existing
// behaviour: confirmed hijack candidates were always shown without "all",
// and the three-way split must not have changed that.
func TestFormatDylibReports_HijackableStillShownWithoutAll(t *testing.T) {
	reports := []*recon.DylibReport{{
		Path: "/tmp/fake",
		Findings: []recon.DylibFinding{
			{
				Dylib: "@rpath/libHijack.dylib", Kind: "search-writable-missing",
				SearchDir: "/tmp/writable", ResolvedPath: "/tmp/writable/libHijack.dylib",
				Exists: recon.PresenceAbsent, DirWritable: recon.VerdictYes,
				Hijackable: recon.VerdictYes,
			},
		},
	}}

	out := formatDylibReports(reports, false)

	if !strings.Contains(out, "Hijack candidates") || !strings.Contains(out, "libHijack.dylib") {
		t.Errorf("confirmed hijack candidate must still be shown without 'all', got:\n%s", out)
	}
}

// TestFormatDylibReports_OtherStillHiddenWithoutAll pins the third bucket's
// existing behaviour: confirmed non-candidates (Hijackable == VerdictNo)
// stay behind "all", as before — only the unknown bucket's visibility
// changed.
func TestFormatDylibReports_OtherStillHiddenWithoutAll(t *testing.T) {
	reports := []*recon.DylibReport{{
		Path: "/tmp/fake",
		Findings: []recon.DylibFinding{
			{
				Dylib: "@rpath/libClean.dylib", Kind: "resolved-readonly",
				SearchDir: "/usr/lib", ResolvedPath: "/usr/lib/libClean.dylib",
				Exists: recon.PresencePresent, DirWritable: recon.VerdictNo,
				Hijackable: recon.VerdictNo,
			},
		},
	}}

	out := formatDylibReports(reports, false)
	if strings.Contains(out, "libClean.dylib") {
		t.Errorf("a confirmed non-candidate must stay hidden without 'all', got:\n%s", out)
	}
	if !strings.Contains(out, "non-candidate references hidden") {
		t.Errorf("the hidden-count line must still be present, got:\n%s", out)
	}

	outAll := formatDylibReports(reports, true)
	if !strings.Contains(outAll, "libClean.dylib") {
		t.Errorf("'all' must still reveal the confirmed non-candidate, got:\n%s", outAll)
	}
}
