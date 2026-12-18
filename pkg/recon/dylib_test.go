//go:build darwin

package recon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These exercise the dylib-hijack classification/writability logic directly (no
// Mach-O needed). They assert Unix path shapes and POSIX writability semantics
// (@loader_path/@executable_path expansion, mode-bit writability), so they are
// darwin-gated — dylib hijack recon is a macOS concept and only runs there.

func TestEvalCandidate_WeakMissingWritable_IsHijackCandidate(t *testing.T) {
	dir := t.TempDir() // writable by this process
	resolved := filepath.Join(dir, "libVictim.dylib")

	f := evalCandidate("@rpath/libVictim.dylib", true, dir, resolved)

	if f.Hijackable != VerdictYes {
		t.Fatalf("weak + missing + writable dir must be a hijack candidate, got kind=%q hijackable=%v", f.Kind, f.Hijackable)
	}
	if f.Kind != "weak-missing-writable" {
		t.Errorf("kind = %q, want weak-missing-writable", f.Kind)
	}
	if f.Exists != PresenceAbsent {
		t.Error("Exists should be absent for a not-yet-created dylib")
	}
	if f.DirWritable != VerdictYes {
		t.Error("DirWritable should be yes for a t.TempDir()")
	}
}

func TestEvalCandidate_PresentInWritableDir_NotCleanHijack(t *testing.T) {
	dir := t.TempDir()
	resolved := filepath.Join(dir, "libThere.dylib")
	if err := os.WriteFile(resolved, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := evalCandidate("@rpath/libThere.dylib", false, dir, resolved)

	if f.Hijackable == VerdictYes {
		t.Errorf("a present dylib is overwrite/tamper, not a clean hijack (kind=%q)", f.Kind)
	}
	if f.Kind != "search-writable-present" {
		t.Errorf("kind = %q, want search-writable-present", f.Kind)
	}
	if f.Exists != PresencePresent {
		t.Error("Exists should be present")
	}
}

func TestEvalCandidate_ReadOnlyDir_NotHijackable(t *testing.T) {
	// A path under a non-writable system dir (missing file, non-writable parent).
	dir := "/var/empty" // exists, not writable by a normal uid on macOS/Linux
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("%s absent on this host", dir)
	}
	resolved := filepath.Join(dir, "libNope.dylib")

	f := evalCandidate("@rpath/libNope.dylib", true, dir, resolved)

	if os.Geteuid() == 0 {
		t.Skip("running as root — every dir is writable, writability gate is not meaningful")
	}
	if f.Hijackable == VerdictYes {
		t.Errorf("a read-only search dir must not be a hijack candidate (kind=%q, DirWritable=%v)", f.Kind, f.DirWritable)
	}
}

// TestUnreadableDirectoryIsUnknownNotAbsent is Review Focus 1: a candidate
// whose search directory cannot be traversed (mode 0000) must never read as
// a confirmed absence — that would show a free plant position an operator
// cannot actually take, on a third party's host. It must come out Unknown on
// both the presence axis and Hijackable, never absent-and-takeable.
func TestUnreadableDirectoryIsUnknownNotAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root — root traverses a mode-0000 directory, so the case this test exists for cannot occur")
	}
	parent := t.TempDir()
	locked := filepath.Join(parent, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	// Restore traversal before t.TempDir()'s own cleanup tries to remove
	// parent/locked — otherwise the cleanup itself fails on this mode.
	defer os.Chmod(locked, 0o700)

	resolved := filepath.Join(locked, "libVictim.dylib")
	f := evalCandidate("@rpath/libVictim.dylib", true, locked, resolved)

	if f.Exists != PresenceUnknown {
		t.Errorf("Exists = %q, want %q — an unreadable directory must not report a confirmed absence", f.Exists, PresenceUnknown)
	}
	// locked's OWN mode (0000) denies the write, and its parent is
	// traversable, so os.Stat(locked) succeeds — this is a MEASURED no, not
	// an unresolved question. Asserting it here is what the presence-only
	// assertion above cannot catch: a dirWritable regression that collapsed
	// every non-nil unix.Access error (including this one) into Unknown
	// would not move Hijackable below (the presence clause already forces
	// Unknown regardless of writability), but it WOULD move this field, and
	// only this assertion notices.
	if f.DirWritable != VerdictNo {
		t.Errorf("DirWritable = %q, want %q — the directory's own mode denies the write and os.Stat(dir) succeeded, so this is measured, not unresolved", f.DirWritable, VerdictNo)
	}
	if f.Hijackable != VerdictUnknown {
		t.Errorf("Hijackable = %q, want %q — never absent-and-takeable when we could not look", f.Hijackable, VerdictUnknown)
	}
}

// TestExistingReadableCandidateIsPresent pins the "present" state so the
// unreadable-directory fix above cannot collapse it the other way.
func TestExistingReadableCandidateIsPresent(t *testing.T) {
	dir := t.TempDir()
	resolved := filepath.Join(dir, "libThere.dylib")
	if err := os.WriteFile(resolved, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	f := evalCandidate("@rpath/libThere.dylib", false, dir, resolved)

	if f.Exists != PresencePresent {
		t.Errorf("Exists = %q, want %q", f.Exists, PresencePresent)
	}
}

// TestMissingCandidateInAReadableDirIsAbsent pins the "absent" state: a
// readable directory that genuinely does not contain the dylib must still
// report a measured absence, not "unknown".
func TestMissingCandidateInAReadableDirIsAbsent(t *testing.T) {
	dir := t.TempDir()
	resolved := filepath.Join(dir, "libGone.dylib")

	f := evalCandidate("@rpath/libGone.dylib", false, dir, resolved)

	if f.Exists != PresenceAbsent {
		t.Errorf("Exists = %q, want %q", f.Exists, PresenceAbsent)
	}
}

// --- dirWritable: all three buckets, pinned directly -----------------------
//
// These exist because the obvious two-case split (nil → yes, everything
// else → unknown) makes VerdictNo unreachable on a real macOS host: SIP
// directories and ordinary not-mine permission denials come back as EACCES
// or EPERM, not ENOENT, and that is the overwhelming majority of what a
// real scan sees. A "three-state" field whose middle state never occurs in
// production is a two-state field wearing the vocabulary.

func TestDirWritable_YesForAWritableDir(t *testing.T) {
	dir := t.TempDir()
	if got := dirWritable(dir); got != VerdictYes {
		t.Errorf("dirWritable(%s) = %q, want %q", dir, got, VerdictYes)
	}
}

func TestDirWritable_NoWhenTheDirectoryDoesNotExist(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "does-not-exist")
	if got := dirWritable(dir); got != VerdictNo {
		t.Errorf("dirWritable(%s) = %q, want %q (ENOENT is a confirmed negative)", dir, got, VerdictNo)
	}
}

// TestDirWritable_NoWhenModeDeniesButTheDirIsStatable pins the
// disambiguation this round's fix adds: the directory itself is reachable
// (its PARENT is traversable), so a mode that denies W_OK is a MEASURED
// no, not an unresolved question — even though the raw errno (EACCES) is,
// in isolation, ambiguous between "denied" and "could not even check".
func TestDirWritable_NoWhenModeDeniesButTheDirIsStatable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root — every mode is writable, the denial this test probes cannot occur")
	}
	parent := t.TempDir()
	locked := filepath.Join(parent, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o700)

	if _, err := os.Stat(locked); err != nil {
		t.Fatalf("precondition failed: os.Stat(locked) should succeed (parent is traversable), got %v", err)
	}
	if got := dirWritable(locked); got != VerdictNo {
		t.Errorf("dirWritable(%s) = %q, want %q — mode denies the write and the directory is statable, so this is measured", locked, got, VerdictNo)
	}
}

// TestDirWritable_UnknownWhenTheDirectoryItselfCannotBeStated is the other
// half of the same disambiguation: when the path to dir cannot be resolved
// at all (a locked ANCESTOR, not dir's own mode), os.Stat(dir) fails too,
// and that is when the answer must stay Unknown.
func TestDirWritable_UnknownWhenTheDirectoryItselfCannotBeStated(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root — root traverses a mode-0000 directory, so the case this test exists for cannot occur")
	}
	parent := t.TempDir()
	locked := filepath.Join(parent, "locked")
	nested := filepath.Join(locked, "sub")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o700)

	if _, err := os.Stat(nested); err == nil {
		t.Fatalf("precondition failed: os.Stat(nested) should fail — locked's own mode (0000) blocks traversal into it")
	}
	if got := dirWritable(nested); got != VerdictUnknown {
		t.Errorf("dirWritable(%s) = %q, want %q — the path itself could not be resolved, so the question stays open", nested, got, VerdictUnknown)
	}
}

// TestHijackable_AllNineCells is the full presence×writable truth table for
// Hijackable (spec §7.5a): Yes only at (Absent, Yes); Unknown whenever
// EITHER axis is Unknown — explicitly including (Unknown, Yes), "the case
// that most tempts the opposite choice" per the spec, and (Absent, Unknown),
// which a disjunct bug could silently turn into No. Every other cell is No.
func TestHijackable_AllNineCells(t *testing.T) {
	cases := []struct {
		name     string
		presence Presence
		writable Verdict
		want     Verdict
	}{
		{"present+yes", PresencePresent, VerdictYes, VerdictNo},
		{"present+no", PresencePresent, VerdictNo, VerdictNo},
		{"present+unknown", PresencePresent, VerdictUnknown, VerdictUnknown},
		{"absent+yes", PresenceAbsent, VerdictYes, VerdictYes},
		{"absent+no", PresenceAbsent, VerdictNo, VerdictNo},
		{"absent+unknown", PresenceAbsent, VerdictUnknown, VerdictUnknown},
		{"unknown+yes", PresenceUnknown, VerdictYes, VerdictUnknown},
		{"unknown+no", PresenceUnknown, VerdictNo, VerdictUnknown},
		{"unknown+unknown", PresenceUnknown, VerdictUnknown, VerdictUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hijackable(c.presence, c.writable); got != c.want {
				t.Errorf("hijackable(%q, %q) = %q, want %q", c.presence, c.writable, got, c.want)
			}
		})
	}
}

func TestClassify_RpathFansOutPerSearchDir(t *testing.T) {
	rp1 := t.TempDir()
	rp2 := t.TempDir()

	got := classify("@rpath/libFoo.dylib", false, "/bin", []string{rp1, rp2})

	if len(got) != 2 {
		t.Fatalf("expected one finding per rpath (2), got %d", len(got))
	}
	seen := map[string]bool{}
	for _, f := range got {
		seen[f.SearchDir] = true
	}
	if !seen[rp1] || !seen[rp2] {
		t.Errorf("findings should cover both rpaths %q %q, got %+v", rp1, rp2, got)
	}
}

func TestClassify_RpathWithNoLCRpath_NotesFallback(t *testing.T) {
	got := classify("@rpath/libFoo.dylib", false, "/bin", nil)
	if len(got) != 1 || got[0].Kind != "rpath-no-search-path" {
		t.Fatalf("expected a single rpath-no-search-path finding, got %+v", got)
	}
	if got[0].Hijackable == VerdictYes {
		t.Error("no-search-path @rpath must not be marked hijackable")
	}
}

func TestExpandLoaderVars(t *testing.T) {
	bin := "/Applications/Foo.app/Contents/MacOS"
	cases := map[string]string{
		"@executable_path/../Frameworks/libX.dylib": "/Applications/Foo.app/Contents/Frameworks/libX.dylib",
		"@loader_path/libY.dylib":                   bin + "/libY.dylib",
	}
	for in, want := range cases {
		if got := expandLoaderVars(in, bin); got != want {
			t.Errorf("expandLoaderVars(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanMachO_MissingPath_ReturnsErrorReport(t *testing.T) {
	reps := ScanMachO(filepath.Join(t.TempDir(), "does-not-exist"))
	if len(reps) != 1 || reps[0].Err == "" {
		t.Fatalf("missing path should yield one report carrying an error, got %+v", reps)
	}
}

func TestScanMachO_NonMachoFile_ReportsParseError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "notmacho")
	if err := os.WriteFile(p, []byte("not a mach-o at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	reps := ScanMachO(p)
	if len(reps) != 1 || reps[0].Err == "" {
		t.Fatalf("a non-Mach-O file should report a parse error, got %+v", reps)
	}
}

// Every report must carry the load-bearing library-validation honesty caveat —
// this is a contractual invariant, not cosmetic.
func TestReport_AlwaysCarriesLibraryValidationCaveat(t *testing.T) {
	// scanOne needs a real Mach-O; on darwin scan /bin/ls, else synthesize the
	// note-appending path is covered by the darwin test. Here assert the string
	// is present in scanOne's output when a Mach-O parses.
	if _, err := os.Stat("/bin/ls"); err != nil {
		t.Skip("no /bin/ls to parse on this host (covered by darwin integration test)")
	}
	rep := scanOne("/bin/ls")
	if rep.Err != "" {
		t.Skipf("/bin/ls did not parse as Mach-O on this host: %s", rep.Err)
	}
	joined := strings.Join(rep.Notes, "\n")
	if !strings.Contains(joined, "Library-validation") {
		t.Errorf("report must always carry the library-validation caveat; notes=%q", rep.Notes)
	}
}
