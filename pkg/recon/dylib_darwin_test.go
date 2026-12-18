//go:build darwin

package recon

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Integration: scan a real system Mach-O on the host. /usr/bin/otool is a fat
// binary that links libc++/libSystem and declares an @rpath-free set — a stable
// parse target. We assert the parse works (dylibs enumerated, no error) and that
// the honesty caveats are present; we do NOT assert any specific hijack verdict
// (system binaries are SIP-protected + read-only, so candidates should be none).
func TestScanMachO_RealSystemBinary_Darwin(t *testing.T) {
	const target = "/usr/bin/otool"
	reps := ScanMachO(target)
	if len(reps) != 1 {
		t.Fatalf("expected one report for a single binary, got %d", len(reps))
	}
	rep := reps[0]
	if rep.Err != "" {
		t.Fatalf("failed to parse %s: %s", target, rep.Err)
	}
	if rep.ArchSlices < 1 {
		t.Errorf("expected >=1 arch slice, got %d", rep.ArchSlices)
	}

	joined := strings.Join(rep.Notes, "\n")
	if !strings.Contains(joined, "Library-validation") {
		t.Errorf("report must carry the library-validation caveat; notes=%q", rep.Notes)
	}

	// A SIP-protected, read-only system binary must not be reported as a clean
	// hijack candidate — its search dirs (/usr/lib, …) are not writable.
	for _, f := range rep.Findings {
		if f.Hijackable == VerdictYes {
			t.Errorf("system binary %s should have no hijack candidates, got %+v", target, f)
		}
	}
}

// Regression: LC_LOAD_WEAK_DYLIB carries the LC_REQ_DYLD bit (0x80000018, not a
// bare 0x18). /usr/bin/vim declares AppKit/CoreServices/CoreFoundation as weak
// dylibs (otool -l shows LC_LOAD_WEAK_DYLIB); the manual decode must surface
// them. If the cmd constant regresses to 0x18 this drops to zero weak findings.
func TestWeakDylibDecode_Vim_Darwin(t *testing.T) {
	reps := ScanMachO("/usr/bin/vim")
	if len(reps) != 1 || reps[0].Err != "" {
		t.Skipf("no parseable /usr/bin/vim on this host: %+v", reps)
	}
	var weak int
	for _, f := range reps[0].Findings {
		if f.Weak {
			weak++
		}
	}
	if weak == 0 {
		t.Errorf("expected LC_LOAD_WEAK_DYLIB decode to surface weak dylibs in vim, got 0 "+
			"(check the lcLoadWeakDylib LC_REQ_DYLD bit); findings=%+v", reps[0].Findings)
	}
}

// Confirm the fat-binary path and weak-dylib decode don't panic on a large,
// real binary: /usr/bin/vim (or ls) links several dylibs.
func TestScanMachO_ParsesWithoutPanic_Darwin(t *testing.T) {
	for _, p := range []string{"/bin/ls", "/usr/bin/otool", "/usr/lib/dyld"} {
		reps := ScanMachO(p)
		if len(reps) == 0 {
			t.Errorf("%s: no report returned", p)
		}
	}
}

// requireClangTool skips (not fails) when clang is unavailable: a missing
// Xcode Command Line Tools component is an environment limit, not a content
// failure — the same line pkg/command/persist_apply_dylibproxy_darwin_test.go
// draws for its own clang-built fixtures.
func requireClangTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("clang")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): clang not found on PATH: %v", err)
	}
	return p
}

// requireLipoTool is requireClangTool's twin for the fat-binary fixture.
func requireLipoTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("lipo")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): lipo not found on PATH: %v", err)
	}
	return p
}

// buildRpathFanOutFixture builds a REAL @rpath/libFoo.dylib and a host
// binary that references it (undefined symbol foo_fn, resolved by linking
// against libFoo.dylib), declaring one LC_RPATH per entry in rpaths IN THAT
// ORDER (clang/ld64 emit one -Wl,-rpath per LC_RPATH load command, in
// command-line order — confirmed on this host with `otool -l` before this
// test was written: see task-5-report.md).
//
// This replaces an earlier version of this fixture (task-5 review,
// Critical 1) that built a host binary with LC_RPATH entries but NO
// @rpath/ dylib REFERENCE at all, and fed scanOne's output back into
// classify() by hand to manufacture a fan-out — which never ran
// scanOne's own expandedRpaths through classify() the way scanOne itself
// does, so a bug that reordered expandedRpaths between collection and
// fan-out (confirmed: `sort.Strings(expandedRpaths)` right after it is
// built) went completely undetected. This fixture carries a real
// @rpath/libFoo.dylib LC_LOAD_DYLIB, so scanOne's own classify() call
// produces the fan-out findings under test — nothing is reconstructed by
// hand.
func buildRpathFanOutFixture(t *testing.T, dir string, rpaths ...string) string {
	t.Helper()
	clangPath := requireClangTool(t)

	libSrc := filepath.Join(dir, "libFoo.c")
	if err := os.WriteFile(libSrc, []byte("int foo_fn(void) { return 42; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(dir, "libFoo.dylib")
	if cmdOut, err := exec.Command(clangPath, "-dynamiclib", "-o", lib, libSrc,
		"-install_name", "@rpath/libFoo.dylib").CombinedOutput(); err != nil {
		t.Fatalf("clang -dynamiclib: %v\n%s", err, cmdOut)
	}

	hostSrc := filepath.Join(dir, "host.c")
	if err := os.WriteFile(hostSrc, []byte("int foo_fn(void);\nint main(void) { return foo_fn(); }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(dir, "host")
	args := []string{"-o", host, hostSrc, "-L", dir, "-lFoo"}
	for _, rp := range rpaths {
		args = append(args, "-Wl,-rpath,"+rp)
	}
	if cmdOut, err := exec.Command(clangPath, args...).CombinedOutput(); err != nil {
		t.Fatalf("clang %v: %v\n%s", args, err, cmdOut)
	}
	return host
}

// rpathFanOut filters rep.Findings down to the fan-out produced for a
// single @rpath/ dylib reference, in the order scanOne produced them —
// the shape a real ladder consumer would read.
func rpathFanOut(t *testing.T, rep *DylibReport, dylib string) []DylibFinding {
	t.Helper()
	var out []DylibFinding
	for _, f := range rep.Findings {
		if f.Dylib == dylib {
			out = append(out, f)
		}
	}
	return out
}

// TestRpathCandidatesFollowDeclarationOrderNotAlphabetical is Task 5's
// guard: a ladder consumer renders rep.Rpaths (and each @rpath finding's
// RpathIndex) as "the order dyld consults" — which is LC_RPATH declaration
// order, NOT alphabetical. The fixture's two rpaths are "/zzz" then "/aaa"
// — DELIBERATELY alphabetically INVERTED, so a scanOne that still sorted
// alphabetically would pass this test's naive half (both present) but fail
// the order assertion below. Without the inversion this test would pass
// against today's sort.Strings(rpaths) code and prove nothing — see the
// brief's "trap in it" section.
//
// END TO END (task-5 review, Critical 1): the fixture carries a real
// @rpath/libFoo.dylib reference, so the assertion below reads
// scanOne(bin).Findings directly — the SAME expandedRpaths slice that
// classify() consumes inside scanOne, not a copy reconstructed by the
// test. See buildRpathFanOutFixture's comment for what this closes.
func TestRpathCandidatesFollowDeclarationOrderNotAlphabetical(t *testing.T) {
	dir := t.TempDir()
	bin := buildRpathFanOutFixture(t, dir, "/zzz", "/aaa")

	// Confirm the fixture itself: `otool -l` must show /zzz before /aaa in
	// the load commands, independent of this package's own parsing — if a
	// future toolchain reordered -Wl,-rpath flags on emission, this
	// assertion (not the one below) is what would tell us, rather than the
	// test silently proving nothing.
	otoolPath, err := exec.LookPath("otool")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): otool not found on PATH: %v", err)
	}
	otoolOut, err := exec.Command(otoolPath, "-l", bin).CombinedOutput()
	if err != nil {
		t.Fatalf("otool -l %s: %v\n%s", bin, err, otoolOut)
	}
	zzzPos := strings.Index(string(otoolOut), "/zzz")
	aaaPos := strings.Index(string(otoolOut), "/aaa")
	if zzzPos < 0 || aaaPos < 0 || zzzPos >= aaaPos {
		t.Fatalf("fixture precondition failed: otool -l must show /zzz declared BEFORE /aaa (alphabetically inverted), got:\n%s", otoolOut)
	}
	// Sanity: alphabetical order of these two strings really is /aaa, /zzz
	// — if this ever stopped being true the fixture would no longer be an
	// inversion and the test below would be vacuous.
	alpha := []string{"/zzz", "/aaa"}
	sort.Strings(alpha)
	if alpha[0] != "/aaa" || alpha[1] != "/zzz" {
		t.Fatalf("fixture sanity failed: expected alphabetical order aaa,zzz; got %v", alpha)
	}

	rep := scanOne(bin)
	if rep.Err != "" {
		t.Fatalf("scanOne(%s) reported an error: %s", bin, rep.Err)
	}

	if len(rep.Rpaths) != 2 || rep.Rpaths[0] != "/zzz" || rep.Rpaths[1] != "/aaa" {
		t.Fatalf("rep.Rpaths = %v, want [/zzz /aaa] in DECLARATION order (not alphabetical [/aaa /zzz])", rep.Rpaths)
	}

	fanOut := rpathFanOut(t, rep, "@rpath/libFoo.dylib")
	if len(fanOut) != 2 {
		t.Fatalf("expected 2 fan-out findings for @rpath/libFoo.dylib, got %d: %+v", len(fanOut), rep.Findings)
	}
	if fanOut[0].SearchDir != "/zzz" || fanOut[0].RpathIndex != 0 {
		t.Errorf("fanOut[0] = %+v, want SearchDir=/zzz RpathIndex=0 (declared first, dyld consults it first)", fanOut[0])
	}
	if fanOut[1].SearchDir != "/aaa" || fanOut[1].RpathIndex != 1 {
		t.Errorf("fanOut[1] = %+v, want SearchDir=/aaa RpathIndex=1 (declared second, alphabetically first but NOT consulted first)", fanOut[1])
	}
}

// TestRpathCandidatesDeduplicateKeepingFirstSeenPosition: the same rpath
// declared twice (a real-world possibility — nothing stops a build system
// from passing -Wl,-rpath twice with the same path) must appear once, at
// its FIRST position, not its last and not duplicated. END TO END
// (task-5 review, Critical 1): asserts on scanOne(bin).Findings for a real
// @rpath/libFoo.dylib reference, not a hand-fed copy of the rpath list —
// after dedup, the index↔directory pairing holds only by construction, and
// that construction is exactly what was unguarded before this fixture.
func TestRpathCandidatesDeduplicateKeepingFirstSeenPosition(t *testing.T) {
	dir := t.TempDir()
	bin := buildRpathFanOutFixture(t, dir, "/zzz", "/aaa", "/zzz")

	rep := scanOne(bin)
	if rep.Err != "" {
		t.Fatalf("scanOne(%s) reported an error: %s", bin, rep.Err)
	}

	if len(rep.Rpaths) != 2 || rep.Rpaths[0] != "/zzz" || rep.Rpaths[1] != "/aaa" {
		t.Fatalf("rep.Rpaths = %v, want [/zzz /aaa] — a repeated rpath must de-duplicate at its FIRST-SEEN position", rep.Rpaths)
	}

	fanOut := rpathFanOut(t, rep, "@rpath/libFoo.dylib")
	if len(fanOut) != 2 {
		t.Fatalf("expected 2 fan-out findings (deduplicated) for @rpath/libFoo.dylib, got %d: %+v", len(fanOut), rep.Findings)
	}
	if fanOut[0].SearchDir != "/zzz" || fanOut[0].RpathIndex != 0 {
		t.Errorf("fanOut[0] = %+v, want SearchDir=/zzz RpathIndex=0", fanOut[0])
	}
	if fanOut[1].SearchDir != "/aaa" || fanOut[1].RpathIndex != 1 {
		t.Errorf("fanOut[1] = %+v, want SearchDir=/aaa RpathIndex=1", fanOut[1])
	}
}

// TestScanMachO_FatSlicesWithDifferentRpaths_MergesAndNotes is Important 2
// (task-5 review): the fat-slice merge rule documented in scanOne had no
// guard at all — every other fixture in this file is thin. This builds a
// REAL fat binary (via lipo -create) whose two arch slices declare
// DIFFERENT, non-overlapping LC_RPATH lists (x86_64: /only-x86, arm64:
// /only-arm), and asserts both halves of the merge decision: (1) the merge
// itself — first slice's own order primary (confirmed independently below:
// debug/macho.OpenFat returns Arches in lipo's OWN argument order, x86_64
// first here), the other slice's unique rpath appended after; and (2) the
// Important-1 honesty note — a fat binary whose slices disagree must say
// so in rep.Notes, because the merged RpathIndex is then not any single
// architecture's real search order.
func TestScanMachO_FatSlicesWithDifferentRpaths_MergesAndNotes(t *testing.T) {
	dir := t.TempDir()
	clangPath := requireClangTool(t)
	lipoPath := requireLipoTool(t)

	src := filepath.Join(dir, "fat.c")
	if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	x86 := filepath.Join(dir, "fat_x86_64")
	arm := filepath.Join(dir, "fat_arm64")
	if cmdOut, err := exec.Command(clangPath, "-arch", "x86_64", "-o", x86, src, "-Wl,-rpath,/only-x86").CombinedOutput(); err != nil {
		t.Fatalf("clang -arch x86_64: %v\n%s", err, cmdOut)
	}
	if cmdOut, err := exec.Command(clangPath, "-arch", "arm64", "-o", arm, src, "-Wl,-rpath,/only-arm").CombinedOutput(); err != nil {
		t.Fatalf("clang -arch arm64: %v\n%s", err, cmdOut)
	}
	fat := filepath.Join(dir, "fatbin")
	if cmdOut, err := exec.Command(lipoPath, "-create", "-output", fat, x86, arm).CombinedOutput(); err != nil {
		t.Fatalf("lipo -create: %v\n%s", err, cmdOut)
	}

	// Confirm the fixture itself, independent of this package's own
	// parsing: lipo -info must report both arches.
	infoOut, err := exec.Command(lipoPath, "-info", fat).CombinedOutput()
	if err != nil || !strings.Contains(string(infoOut), "x86_64") || !strings.Contains(string(infoOut), "arm64") {
		t.Fatalf("fixture precondition failed: lipo -info did not report both arches: %v\n%s", err, infoOut)
	}

	rep := scanOne(fat)
	if rep.Err != "" {
		t.Fatalf("scanOne(%s) reported an error: %s", fat, rep.Err)
	}
	if rep.ArchSlices != 2 {
		t.Fatalf("ArchSlices = %d, want 2", rep.ArchSlices)
	}
	if len(rep.Rpaths) != 2 || rep.Rpaths[0] != "/only-x86" || rep.Rpaths[1] != "/only-arm" {
		t.Fatalf("rep.Rpaths = %v, want [/only-x86 /only-arm] — first slice's own order primary, the other slice's unique rpath appended after", rep.Rpaths)
	}

	joined := strings.Join(rep.Notes, "\n")
	if !strings.Contains(joined, "LC_RPATH") || !strings.Contains(joined, "slices") {
		t.Errorf("a fat binary whose arch slices DISAGREE on LC_RPATH must carry an explicit note saying the merged order is not any single architecture's real search order; notes=%q", rep.Notes)
	}
}
