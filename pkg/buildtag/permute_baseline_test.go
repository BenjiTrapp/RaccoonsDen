package buildtag_test

import (
	"debug/pe"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/buildtag"
)

// This file pins what per-build permutation actually buys, because the obvious
// reading of the mechanism is wrong and was believed for a while.
//
// MEASURED on a 41,164,800-byte windows/amd64 rascal (-s -w -trimpath):
//
//	two builds, identical inputs                     0 bytes differ
//	two builds, different junk DATA globals          59 bytes differ (0.0001%)
//	two builds, different -X Stamp of equal length   56 bytes differ
//
// The 59 bytes are Go's own build id at file offset 0x610, and the junk data
// globals contribute nothing at all: they are unused, so the linker eliminates
// them, and their strings cannot be found in the image. `-X buildtag.Stamp` is
// likewise a no-op on its own, because the only code that reads Stamp is the
// _opaqueFalse() predicate inside the junkcode.go that InjectJunkCodeWith
// generates.
//
// So the control-flow junk is the whole mechanism, and this test is the only
// thing standing between "permutation" and 59 bytes.
//
// It is deliberately NOT skipped under -short. This tree has already shipped
// three guards that could not fail — a cached PASS hiding a forbidden import, a
// test whose name stopped matching its -run filter, and a size bound loose
// enough to let a whole capability group back in. A fourth, in the mechanism
// whose entire job is per-build uniqueness, would be worse than none. The cost
// is two cross-compiles, and pkg/bof's literal tripwire already pays the same
// price in this suite.

// minTextDivergence is the fraction of .text that two permuted builds must
// differ by.
//
// MEASURED over four runs on darwin/arm64 building windows/amd64, then halved:
//
//	73.3336%  73.2095%  72.8991%  73.0440%   of .text
//
// The spread is under 0.5 percentage points, which is itself a finding: the
// generated junk is 3-6 functions chosen at random, and the fraction barely
// moves, because once the junk shifts addresses almost everything downstream of
// it changes regardless of how much junk there was.
//
// So the floor is 35% — roughly half the measurement, with a 2x margin to the
// real value and a 350,000x margin to the unpermuted case (0.0001% of the
// image, pinned by TestStampAloneDoesNotPermute below). Every realistic
// regression collapses to that near-zero figure: the junk not generated, or
// generated and then eliminated because the _junkSink trick broke. A floor
// anywhere in this range catches those; this one also catches a PARTIAL
// elimination, which is the case a "> 0" assertion would miss.
//
// It is a FRACTION and not a byte count on purpose: the same threshold has to
// serve a Rust core roughly a quarter this size when the second plan reuses it.
const minTextDivergence = 0.35

func TestPermutedBuildsDifferInText(t *testing.T) {
	a := buildPermuted(t, "a1")
	b := buildPermuted(t, "b2")

	if len(a) != len(b) {
		t.Logf("note: images differ in length (%d vs %d) — comparing the common prefix of .text", len(a), len(b))
	}

	ta, tb := textSection(t, a), textSection(t, b)
	n := len(ta)
	if len(tb) < n {
		n = len(tb)
	}
	if n == 0 {
		t.Fatal("one of the builds has an empty .text: the comparison below would be vacuous")
	}

	diff := 0
	for i := 0; i < n; i++ {
		if ta[i] != tb[i] {
			diff++
		}
	}
	frac := float64(diff) / float64(n)
	t.Logf("permuted .text divergence: %d of %d bytes (%.4f%%); floor is %.4f%%",
		diff, n, frac*100, minTextDivergence*100)

	if frac < minTextDivergence {
		t.Errorf("two permuted builds differ in only %.4f%% of .text, under the %.4f%% floor: "+
			"the control-flow junk is not reaching the binary, so every build of this "+
			"framework shares a .text and per-build uniqueness is a hash change and nothing more",
			frac*100, minTextDivergence*100)
	}
}

// buildPermuted writes a fresh generated junkcode.go into a DISPOSABLE COPY of
// the tree, builds the agent for windows/amd64 with a matching Stamp, and
// throws the copy away.
//
// The first version wrote into the live pkg/buildtag, which a reviewer flagged:
// `go test ./...` runs packages in parallel, so another package could compile
// pkg/buildtag while the generated junk was present — poisoning its build cache
// at best, and failing any guard that reads that directory at worst. A crash
// also left the files behind. kitgen itself builds from a copy for the same
// reason, so this now matches it.
//
// The copy is a `git worktree` of HEAD, which costs no network and shares the
// global build cache, so the two builds are no slower than before.
func buildPermuted(t *testing.T, stamp string) []byte {
	t.Helper()
	root := disposableTree(t)

	// InjectJunkCodeWith writes MORE THAN ONE file: junkcode.go (the control-flow
	// junk) and, for a windows target, one zz_<tag>_windows.go per IAT-camouflage
	// partition — 37 of them in one observed run. A cleanup that removed only
	// junkcode.go left those behind and the first version of this test committed
	// them, which would have frozen one build's junk into the repository and
	// defeated the very mechanism this test exists to measure.
	dir := filepath.Join(root, "pkg", "buildtag")
	if left := generatedJunk(t, dir); len(left) > 0 {
		t.Fatalf("generated junk already present in %s (%d files, e.g. %s): refusing to "+
			"overwrite files this test did not create", dir, len(left), filepath.Base(left[0]))
	}
	t.Cleanup(func() {
		for _, f := range generatedJunk(t, dir) {
			os.Remove(f)
		}
	})

	if err := buildtag.InjectJunkCodeWith(root, "windows", buildtag.JunkOptions{Imports: buildtag.RandomImports}); err != nil {
		t.Fatalf("InjectJunkCodeWith: %v", err)
	}

	out := filepath.Join(t.TempDir(), "rascal-"+stamp+".exe")
	// The stamp is padded to a fixed width so the two builds differ in junk and
	// in stamp VALUE but never in stamp LENGTH: a length change shifts every
	// address after it and would make this test pass on layout cascade rather
	// than on the junk it is meant to measure.
	padded := fmt.Sprintf("%-64s", stamp)
	cmd := exec.Command("go", "build",
		"-trimpath",
		"-ldflags", "-s -w -X internal/sync-mesh/pkg/buildtag.Stamp="+padded,
		"-o", out, "./rascal/")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the agent with stamp %q failed: %v\n%s", stamp, err, b)
	}

	for _, f := range generatedJunk(t, dir) {
		if err := os.Remove(f); err != nil {
			t.Fatalf("removing generated junk %s: %v", f, err)
		}
	}

	blob, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading the built agent: %v", err)
	}
	return blob
}

func textSection(t *testing.T, image []byte) []byte {
	t.Helper()
	f := filepath.Join(t.TempDir(), "img.exe")
	if err := os.WriteFile(f, image, 0o600); err != nil {
		t.Fatalf("staging the image for parsing: %v", err)
	}
	pf, err := pe.Open(f)
	if err != nil {
		t.Fatalf("parsing the built image as PE: %v", err)
	}
	defer pf.Close()
	for _, s := range pf.Sections {
		if s.Name == ".text" {
			b, err := s.Data()
			if err != nil {
				t.Fatalf("reading .text: %v", err)
			}
			return b
		}
	}
	t.Fatal("the built image has no .text section")
	return nil
}

// TestStampAloneDoesNotPermute is the counterpart, and the reason the floor
// above is not simply "> 0". It pins the finding that drove this whole task: a
// build with no generated junk code differs from the next only in Go's build
// id, so a test asserting "the images differ" would pass while permutation did
// nothing.
func TestStampAloneDoesNotPermute(t *testing.T) {
	root := repoRoot(t)
	a := buildPlain(t, root, "a")
	b := buildPlain(t, root, "b")

	if len(a) != len(b) {
		t.Fatalf("plain builds differ in length (%d vs %d); the point of this test is that they are near-identical", len(a), len(b))
	}
	diff := 0
	for i := range a {
		if a[i] != b[i] {
			diff++
		}
	}
	t.Logf("unpermuted builds differ in %d of %d bytes (%.6f%%)", diff, len(a), float64(diff)/float64(len(a))*100)

	if diff == 0 {
		t.Error("two builds with different stamps are byte-identical: -X is not reaching the binary " +
			"at all, so this test proves nothing about the junk-code mechanism")
	}
	if frac := float64(diff) / float64(len(a)); frac > minTextDivergence {
		t.Errorf("builds with NO generated junk already differ in %.4f%% of the image, at or above "+
			"the %.4f%% floor used for permuted builds: the floor no longer distinguishes a "+
			"permuted build from an unpermuted one and must be re-measured",
			frac*100, minTextDivergence*100)
	}
}

func buildPlain(t *testing.T, root, stamp string) []byte {
	t.Helper()
	if left := generatedJunk(t, filepath.Join(root, "pkg", "buildtag")); len(left) > 0 {
		t.Fatalf("%d generated junk file(s) present (e.g. %s): this test measures a build "+
			"WITHOUT generated junk and would silently measure the wrong thing",
			len(left), filepath.Base(left[0]))
	}
	out := filepath.Join(t.TempDir(), "plain-"+stamp+".exe")
	cmd := exec.Command("go", "build", "-trimpath",
		"-ldflags", "-s -w -X internal/sync-mesh/pkg/buildtag.BuildID="+fmt.Sprintf("%-16s", stamp),
		"-o", out, "./rascal/")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH=amd64")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plain build %q failed: %v\n%s", stamp, err, b)
	}
	blob, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("reading the plain build: %v", err)
	}
	return blob
}

// generatedJunk lists every file InjectJunkCodeWith produces in dir: junkcode.go
// plus the per-partition zz_<tag>_<goos>.go IAT-camouflage files. Listing them
// by pattern rather than by remembering one name is the fix for the defect
// described in buildPermuted.
func generatedJunk(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, pat := range []string{"junkcode.go", "junk.go", "zz_*.go"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			t.Fatalf("globbing %s: %v", pat, err)
		}
		out = append(out, m...)
	}
	return out
}

// repoRoot walks up to the directory holding go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("no go.mod above %s: cannot find the repo root to build from", dir)
		}
		dir = parent
	}
}

// disposableTree checks HEAD out into a temporary directory and returns its
// path. Generated permutation files land there and die with it, so nothing a
// concurrent `go test ./...` compiles can see them.
func disposableTree(t *testing.T) string {
	t.Helper()
	src := repoRoot(t)
	dir := filepath.Join(t.TempDir(), "tree")

	add := exec.Command("git", "worktree", "add", "--detach", "-q", dir, "HEAD")
	add.Dir = src
	if b, err := add.CombinedOutput(); err != nil {
		t.Skipf("cannot make a disposable worktree (%v: %s); this test needs one so it never "+
			"writes generated files into the live tree", err, b)
	}
	t.Cleanup(func() {
		rm := exec.Command("git", "worktree", "remove", "--force", dir)
		rm.Dir = src
		_ = rm.Run()
	})
	return dir
}
