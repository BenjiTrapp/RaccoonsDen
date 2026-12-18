package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeBofName(t *testing.T) {
	ok := []string{"hello", "my-bof_2", "ABC123"}
	for _, n := range ok {
		if _, err := sanitizeBofName(n); err != nil {
			t.Errorf("sanitizeBofName(%q) unexpected error: %v", n, err)
		}
	}
	bad := []string{"", "../etc", "a/b", "a b", "a.b", "a;rm", "a$x"}
	for _, n := range bad {
		if _, err := sanitizeBofName(n); err == nil {
			t.Errorf("sanitizeBofName(%q) expected error, got nil", n)
		}
	}
}

func TestZigTarget(t *testing.T) {
	cases := map[[2]string]string{
		{"windows", "x64"}:   "x86_64-windows-gnu",
		{"windows", "arm64"}: "aarch64-windows-gnu",
		{"linux", "x64"}:     "x86_64-linux-musl",
		{"linux", "arm64"}:   "aarch64-linux-musl",
	}
	for k, want := range cases {
		got, err := zigTarget(k[0], k[1])
		if err != nil || got != want {
			t.Errorf("zigTarget(%q,%q) = %q,%v want %q", k[0], k[1], got, err, want)
		}
	}
	if _, err := zigTarget("plan9", "x64"); err == nil {
		t.Error("zigTarget(plan9) expected error")
	}
}

func TestSanitizeOpsec(t *testing.T) {
	// Unknown flags are dropped; known ones survive in order.
	got := sanitizeOpsec([]string{"poly", "bogus", "all", "; rm -rf"})
	if got != "poly,all" {
		t.Errorf("sanitizeOpsec = %q want %q", got, "poly,all")
	}
	if sanitizeOpsec(nil) != "" {
		t.Error("sanitizeOpsec(nil) should be empty")
	}
}

func TestAttributionStrings(t *testing.T) {
	clean := []byte("__imp_BeaconPrintf\x00KERNEL32$VirtualAlloc\x00hello world")
	if hits := attributionStrings(clean); len(hits) != 0 {
		t.Errorf("expected clean, got hits %v", hits)
	}
	dirty := []byte("some\x00raccoons-den-marker\x00BenjiTrapp\x00RD_SECRET")
	hits := attributionStrings(dirty)
	if len(hits) != 3 {
		t.Errorf("expected 3 attribution hits, got %d: %v", len(hits), hits)
	}
	// "RD_" is case-sensitive: lowercase rd_ in a normal word must not match.
	if hits := attributionStrings([]byte("upgraded_thing")); len(hits) != 0 {
		t.Errorf("case-sensitive RD_ false positive: %v", hits)
	}
}

func TestBuiltinTemplatesReadable(t *testing.T) {
	for _, tpl := range listBuiltinTemplates() {
		got, err := readBuiltinTemplate(tpl.ID)
		if err != nil {
			t.Errorf("readBuiltinTemplate(%q): %v", tpl.ID, err)
			continue
		}
		if got.Source == "" {
			t.Errorf("template %q has empty source", tpl.ID)
		}
	}
	if _, err := readBuiltinTemplate("nope"); err == nil {
		t.Error("readBuiltinTemplate(nope) expected error")
	}
}

func TestFallbackCC(t *testing.T) {
	cases := map[[2]string]string{
		{"windows", "x64"}: "x86_64-w64-mingw32-gcc",
		{"linux", "x64"}:   "gcc",
		{"linux", "arm64"}: "aarch64-linux-gnu-gcc",
	}
	for k, want := range cases {
		got, err := fallbackCC(k[0], k[1])
		if err != nil || got != want {
			t.Errorf("fallbackCC(%q,%q) = %q,%v want %q", k[0], k[1], got, err, want)
		}
	}
	// windows/arm64 has no gcc/mingw fallback (zig only) — must error.
	if _, err := fallbackCC("windows", "arm64"); err == nil {
		t.Error("fallbackCC(windows,arm64) expected error")
	}
}

func TestCObjLabelAndSourceExt(t *testing.T) {
	if cObjLabel("windows") != "coff" {
		t.Errorf("cObjLabel(windows) = %q want coff", cObjLabel("windows"))
	}
	if cObjLabel("linux") != "elf" {
		t.Errorf("cObjLabel(linux) = %q want elf", cObjLabel("linux"))
	}
	if sourceExt(bofLangEntropia) != ".etpy" {
		t.Errorf("sourceExt(entropia) = %q want .etpy", sourceExt(bofLangEntropia))
	}
	if sourceExt(bofLangC) != ".c" {
		t.Errorf("sourceExt(c) = %q want .c", sourceExt(bofLangC))
	}
}

// TestDesignerRoundTrip exercises save → list → read against a temp HOME so the
// operator designer dir is isolated and cleaned up (leave-no-trace).
func TestDesignerRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)

	spec := bofSpec{
		Name: "roundtrip_demo", Lang: bofLangC, OS: "windows", Arch: "x64",
		Source: "void go(char* a, int l){}\n", Description: "unit round-trip", Author: "tester",
	}
	if err := saveDesignerSource(spec); err != nil {
		t.Fatalf("saveDesignerSource: %v", err)
	}

	// The source + meta must physically land under ~/.raccoons/bof-designer/<name>.
	dir := filepath.Join(bofDesignerDir(), "roundtrip_demo")
	if _, err := os.Stat(filepath.Join(dir, "source.c")); err != nil {
		t.Fatalf("expected source.c: %v", err)
	}

	found := false
	for _, m := range listDesignerBofs() {
		if m.Name == "roundtrip_demo" {
			found = true
			if m.Lang != bofLangC || m.OS != "windows" || m.Arch != "x64" {
				t.Errorf("listed meta mismatch: %+v", m)
			}
		}
	}
	if !found {
		t.Fatal("saved BOF not returned by listDesignerBofs")
	}

	src, meta, err := readDesignerSource("roundtrip_demo")
	if err != nil {
		t.Fatalf("readDesignerSource: %v", err)
	}
	if src != spec.Source {
		t.Errorf("source round-trip mismatch: got %q", src)
	}
	if meta.Author != "tester" || meta.Description != "unit round-trip" {
		t.Errorf("meta round-trip mismatch: %+v", meta)
	}

	// A bogus name must not resolve.
	if _, _, err := readDesignerSource("does_not_exist"); err == nil {
		t.Error("readDesignerSource(missing) expected error")
	}
}

// TestLintObjectAttribution verifies the pure-Go attribution scan flags a leaked
// framework token and passes a clean object.
func TestLintObjectAttribution(t *testing.T) {
	tmp := t.TempDir()

	clean := filepath.Join(tmp, "clean.bin")
	if err := os.WriteFile(clean, []byte("\x00__imp_BeaconPrintf\x00KERNEL32$VirtualAlloc\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := lintObject(clean)
	if !rep.AttributionClean {
		t.Errorf("clean object flagged: %v", rep.AttributionHits)
	}

	dirty := filepath.Join(tmp, "dirty.bin")
	if err := os.WriteFile(dirty, []byte("build by raccoons-den\x00normal"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = lintObject(dirty)
	if rep.AttributionClean || len(rep.AttributionHits) == 0 {
		t.Errorf("dirty object not flagged: %+v", rep)
	}

	// An unreadable path is reported in Note, not a panic.
	rep = lintObject(filepath.Join(tmp, "nope.bin"))
	if rep.Note == "" {
		t.Error("expected a Note for an unreadable object")
	}
}

func TestDetectToolchainSmoke(t *testing.T) {
	tc := detectBofToolchain()
	if len(tc.Targets) == 0 {
		t.Error("toolchain should advertise at least one target")
	}
	// When no C compiler is present, a Note must explain it; when entc is absent,
	// an install hint must be set. Either way the call must not panic.
	if !tc.Entc && tc.EntcHint == "" {
		t.Error("entc absent but no EntcHint")
	}
}
