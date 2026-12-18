package scanengine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// buildTiny cross-compiles a trivial stdlib-only Go program for goos/goarch,
// UNSTRIPPED (no -ldflags), and returns the binary bytes. Skips (not fails) if
// the toolchain cannot produce that target on this host. Deliberately
// unstripped: that is the exact, documented scenario (docs/GO_RUNTIME_FINGERPRINTS.md
// §1) where the Go linker's default zlib-compressed DWARF sections used to be
// misread as packing.
func buildTiny(t *testing.T, goos, goarch string) []byte {
	t.Helper()
	return buildTinyWith(t, goos, goarch, "")
}

// buildTinyWith is buildTiny with explicit -ldflags (e.g. "-s -w" for a
// stripped build), for tests that need both sides of that comparison.
func buildTinyWith(t *testing.T, goos, goarch, ldflags string) []byte {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	prog := "package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"hi\") }\n"
	if err := os.WriteFile(src, []byte(prog), 0644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	out := filepath.Join(dir, "bin")
	args := []string{"build", "-o", out}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	args = append(args, src)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot cross-compile %s/%s on this host: %v\n%s", goos, goarch, err, o)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}
	return b
}

// TestCompressedDWARFIsNotScoredAsPacking is the regression test for the fault
// docs/GO_RUNTIME_FINGERPRINTS.md §1 measured and named but never patched: an
// entirely vanilla, unmodified `go build` with no -ldflags carries zlib-
// compressed DWARF debug sections (.zdebug_*) at 7.9-8.0 bit/byte, which before
// this fix were indistinguishable from a packer/encryption and alone pushed the
// score into the MALWARE band (0.7595, documented). The fix must report the
// compressed debug info (for visibility) without scoring it.
func TestCompressedDWARFIsNotScoredAsPacking(t *testing.T) {
	data := buildTiny(t, "windows", "amd64")
	if d := detect(data); d.Format != "pe" {
		t.Fatalf("built binary detected as %q, want pe", d.Format)
	}
	a := analyzePE(data)

	var sawCompressedDebug, sawHighEntropyPacking bool
	for _, f := range a.findings {
		switch f.ID {
		case "pe.compressed_debug_info":
			sawCompressedDebug = true
			if f.Weight != 0 {
				t.Errorf("pe.compressed_debug_info carries weight %.2f, want 0 (informational only)", f.Weight)
			}
		case "pe.high_entropy_section":
			sawHighEntropyPacking = true
		}
	}
	if !sawCompressedDebug {
		t.Fatal("an unstripped go build has .zdebug_* sections; expected pe.compressed_debug_info, got none " +
			"(either the toolchain stopped compressing DWARF, or the fix regressed)")
	}
	if sawHighEntropyPacking {
		t.Error("pe.high_entropy_section fired on an unstripped go build: " +
			"the compressed-DWARF false positive is back — compressed debug sections must not land in the packing bucket")
	}

	// The documented consequence: before the fix this binary's SCORE landed at
	// 0.7595 (malware band) purely because of this one false positive. After
	// the fix it must not land in the malware band from debug info alone.
	b := NewBuiltin()
	res, err := b.Scan(data, Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if res.Verdict == VerdictMalware {
		for _, f := range res.Findings {
			if f.ID == "pe.high_entropy_section" {
				t.Fatalf("still landed in the malware band (score %.4f) via pe.high_entropy_section; "+
					"the exact fault this test guards against", res.Score)
			}
		}
	}
}

// TestIsDebugSectionName pins the name predicate directly: both the compressed
// and uncompressed DWARF prefixes are debug info, and an ordinary section name
// is not swept in by accident.
func TestIsDebugSectionName(t *testing.T) {
	cases := map[string]bool{
		".zdebug_info":  true,
		".zdebug_line":  true,
		".debug_info":   true,
		".debug_abbrev": true,
		".text":         false,
		".rdata":        false,
		".upx0":         false,
		"":              false,
	}
	for name, want := range cases {
		if got := isDebugSectionName(name); got != want {
			t.Errorf("isDebugSectionName(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestIncludeGoFingerprintIsOptionalAndInformational pins the contract of
// Options.IncludeGoFingerprint: unset, the field stays nil and nothing about
// the score changes; set, the field is populated for a Go binary and the
// SCORE is identical either way, because a Go-toolchain marker must never
// move Builtin's verdict (see Options.IncludeGoFingerprint's own doc comment).
func TestIncludeGoFingerprintIsOptionalAndInformational(t *testing.T) {
	data := buildTiny(t, "windows", "amd64")

	b1 := NewBuiltin()
	without, err := b1.Scan(data, Options{})
	if err != nil {
		t.Fatalf("scan without flag: %v", err)
	}
	if without.GoFingerprint != nil {
		t.Error("GoFingerprint populated without Options.IncludeGoFingerprint")
	}

	b2 := NewBuiltin()
	with, err := b2.Scan(data, Options{IncludeGoFingerprint: true})
	if err != nil {
		t.Fatalf("scan with flag: %v", err)
	}
	if with.GoFingerprint == nil {
		t.Fatal("GoFingerprint nil with Options.IncludeGoFingerprint set, on a real Go binary")
	}
	if with.GoFingerprint.Verdict != "confirmed" {
		t.Errorf("GoFingerprint.Verdict = %q, want confirmed", with.GoFingerprint.Verdict)
	}

	if with.Score != without.Score {
		t.Errorf("score changed with IncludeGoFingerprint set: %.4f vs %.4f — "+
			"a Go-toolchain marker must never move the verdict", with.Score, without.Score)
	}
	if len(with.Findings) != len(without.Findings) {
		t.Errorf("finding count changed with IncludeGoFingerprint set: %d vs %d",
			len(with.Findings), len(without.Findings))
	}
}
