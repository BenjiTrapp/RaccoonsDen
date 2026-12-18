package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestClassifyLoadCheck exercises the external-symbol classifier without needing a
// real compiled object: it buckets __imp_-stripped externals into Beacon API /
// MODULE$Func / other and computes the compatibility verdict per-OS.
func TestClassifyLoadCheck(t *testing.T) {
	rep := bofLoadCheck{
		Format:     "coff",
		Machine:    "x64",
		EntryFound: true,
		OtherExternals: []string{
			"__imp_BeaconPrintf",          // Beacon API (imp-prefixed)
			"BeaconDataParse",             // Beacon API (bare)
			"__imp_KERNEL32$VirtualAlloc", // MODULE$Func
			"ADVAPI32$GetUserNameA",       // MODULE$Func (bare)
			"memcpy",                      // unresolved libc
		},
	}
	classifyLoadCheck(&rep, "windows", "x64")

	if !contains(rep.BeaconAPI, "BeaconPrintf") || !contains(rep.BeaconAPI, "BeaconDataParse") {
		t.Errorf("Beacon API not classified: %v", rep.BeaconAPI)
	}
	if !contains(rep.DynamicImports, "KERNEL32$VirtualAlloc") || !contains(rep.DynamicImports, "ADVAPI32$GetUserNameA") {
		t.Errorf("dynamic imports not classified: %v", rep.DynamicImports)
	}
	if !contains(rep.OtherExternals, "memcpy") {
		t.Errorf("memcpy should be unresolved: %v", rep.OtherExternals)
	}
	// On Windows an unresolved external makes the object incompatible.
	if rep.Compatible {
		t.Errorf("windows object with unresolved memcpy should be incompatible")
	}
	if len(rep.Warnings) == 0 {
		t.Errorf("expected a warning about the unresolved external")
	}
}

// TestClassifyLoadCheckLinuxTolerant confirms Linux treats unknown externals as
// informational (the ELF loader resolves libc via the host), so a memcpy alone
// does not fail the check.
func TestClassifyLoadCheckLinuxTolerant(t *testing.T) {
	rep := bofLoadCheck{Format: "elf", Machine: "x64", EntryFound: true,
		OtherExternals: []string{"memcpy"}}
	classifyLoadCheck(&rep, "linux", "x64")
	if !rep.Compatible {
		t.Errorf("linux object with only libc externals should be compatible; warnings=%v", rep.Warnings)
	}
}

// TestClassifyLoadCheckArchMismatch flags a machine/arch mismatch.
func TestClassifyLoadCheckArchMismatch(t *testing.T) {
	rep := bofLoadCheck{Format: "coff", Machine: "arm64", EntryFound: true}
	classifyLoadCheck(&rep, "windows", "x64")
	if rep.ArchMatch || rep.Compatible {
		t.Errorf("arm64 object requested as x64 should mismatch")
	}
}

// TestClassifyLoadCheckNoEntry flags a missing go() entry point.
func TestClassifyLoadCheckNoEntry(t *testing.T) {
	rep := bofLoadCheck{Format: "coff", Machine: "x64", EntryFound: false}
	classifyLoadCheck(&rep, "windows", "x64")
	if rep.Compatible {
		t.Errorf("object without go() should be incompatible")
	}
}

// TestLoadCheckRealObject compiles a tiny BOF with zig (if present) and confirms
// the parser finds the go() entry, the right machine, and the Beacon externals.
func TestLoadCheckRealObject(t *testing.T) {
	zig, err := exec.LookPath("zig")
	if err != nil {
		t.Skip("zig not present; skipping real-object load-check")
	}
	dir := t.TempDir()
	// Minimal BOF: declares Beacon externals + a MODULE$Func import.
	src := `
typedef unsigned long DWORD;
__declspec(dllimport) void BeaconPrintf(int type, const char *fmt, ...);
__declspec(dllimport) int KERNEL32$GetComputerNameA(char *buf, DWORD *len);
void go(char *args, int len) {
    char h[64]; DWORD n = 64;
    KERNEL32$GetComputerNameA(h, &n);
    BeaconPrintf(0, "host %s", h);
}
`
	srcPath := filepath.Join(dir, "t.c")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "t.o")
	args := append([]string{"cc", "-target", "x86_64-windows-gnu", "-o", obj, srcPath}, cFlags...)
	cmd := exec.Command(zig, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("zig compile failed: %v\n%s", err, out)
	}

	rep := loadCheckObject(obj, "windows", "x64")
	if rep.Format != "coff" {
		t.Fatalf("expected coff, got %q (note: %s)", rep.Format, rep.Note)
	}
	if rep.Machine != "x64" {
		t.Errorf("expected machine x64, got %q", rep.Machine)
	}
	if !rep.EntryFound {
		t.Errorf("go() entry not found; externals=%v", rep.OtherExternals)
	}
	if !contains(rep.BeaconAPI, "BeaconPrintf") {
		t.Errorf("BeaconPrintf not classified as Beacon API: beacon=%v other=%v", rep.BeaconAPI, rep.OtherExternals)
	}
	if !contains(rep.DynamicImports, "KERNEL32$GetComputerNameA") {
		t.Errorf("KERNEL32$GetComputerNameA not classified as dynamic import: %v", rep.DynamicImports)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
