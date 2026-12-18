package scanengine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestDefaultBuildScoreDoesNotRegress is the CI regression guard proposed in
// docs/OBFUSCATION_PIPELINE_BLUEPRINT.md §4.
//
// §1 of docs/GO_RUNTIME_FINGERPRINTS.md measured and dated a false positive —
// an entirely vanilla, unmodified `go build` with no release flags scored
// 0.7595 (the MALWARE band) because the Go linker's default zlib-compressed
// DWARF sections were misread as packing — and NOTHING RAN THE MEASUREMENT
// AGAIN until this document was read by hand. It sat, discovered and dated,
// for weeks. This test is the thing that should have caught it on the very
// next commit: it re-runs the measurement on every CI run and fails loudly,
// with the finding list, if the DEFAULT rascal build's score moves past a
// reviewed ceiling.
//
// WHAT THE CEILING IS AND IS NOT. 0.65 is NOT a target to optimize toward —
// it is a smoke alarm. Today's measured floor for a stripped Go Windows PE is
// ~0.5618-0.6035 (GO_RUNTIME_FINGERPRINTS.md §1/§3); 0.65 gives headroom for
// ordinary noise (a new suspicious-API entry, a changed weight) while still
// catching the NEXT silent toolchain-default move well before it reaches
// 0.70 and the malware band — the exact distance the DWARF regression
// crossed unnoticed. Tightening this ceiling reflexively, rather than after
// a reviewed and understood change, teaches the team to ignore a CI failure,
// which is worse than not having the guard at all (see the blueprint's own
// §4 for this reasoning in full).
//
// WHY ./rascal AND NOT A ONE-LINE PROGRAM. The one-line proof program in
// GO_RUNTIME_FINGERPRINTS.md §1 isolates the TOOLCHAIN's contribution; this
// test guards the actual SHIPPED ARTEFACT, so a regression introduced by this
// tree's own code (a new import, a new section) is caught too, not only a
// toolchain default.
func TestDefaultBuildScoreDoesNotRegress(t *testing.T) {
	const ceiling = 0.65 // reviewed; see the doc comment above before changing it

	root := findRepoRootForTest(t)
	out := filepath.Join(t.TempDir(), "rascal-ci-guard.exe")
	cmd := exec.Command("go", "build", "-ldflags", "-s -w", "-o", out, "./rascal")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot cross-compile windows/amd64 ./rascal on this host: %v\n%s", err, o)
	}

	res, err := NewBuiltin().ScanFile(out, Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if res.Score <= ceiling {
		return
	}

	t.Logf("default rascal build scores %.4f (%s) — findings, worst first:", res.Score, res.Verdict)
	for _, f := range res.Findings {
		t.Logf("  %-32s %.2f  %s", f.ID, f.Weight, f.Desc)
	}
	t.Fatalf("default rascal build scores %.4f (%s), ceiling is %.2f — "+
		"something moved (a Go-toolchain default, a new import, a new section); "+
		"see docs/GO_RUNTIME_FINGERPRINTS.md and the finding list above, "+
		"then review whether the ceiling itself needs a deliberate, documented change",
		res.Score, res.Verdict, ceiling)
}

// findRepoRootForTest walks up from the working directory to the directory
// containing go.mod, so this test builds the real ./rascal regardless of
// which directory `go test` was invoked from.
func findRepoRootForTest(t *testing.T) string {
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
			t.Fatal("could not find repo root (no go.mod in any parent directory)")
		}
		dir = parent
	}
}
