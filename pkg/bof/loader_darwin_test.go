//go:build darwin && cgo

package bof

import (
	"debug/macho"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A minimal BOF-shaped translation unit: a defined `go` entry plus an undefined
// external (BeaconPrintf) so the object carries both symbol classes and an
// external relocation for the parser/loader to chew on.
const tinyBOFSource = `
extern void BeaconPrintf(int type, const char *fmt, ...);
void go(char *args, int alen) {
    (void)args; (void)alen;
    BeaconPrintf(0, "hello from bof");
}
`

// compileTinyBOF builds an arm64 Mach-O relocatable object with the host clang,
// skipping the test if no toolchain is present (e.g. CI without Xcode CLT).
func compileTinyBOF(t *testing.T) []byte {
	t.Helper()
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("clang not available; skipping real-object parser test")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "tiny.c")
	obj := filepath.Join(dir, "tiny.o")
	if err := os.WriteFile(src, []byte(tinyBOFSource), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(clang, "-arch", "arm64", "-c", "-o", obj, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("clang could not compile the tiny BOF (%v): %s", err, out)
	}
	data, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseMachOObj_RealClangObject_Darwin(t *testing.T) {
	obj, err := ParseMachOObj(compileTinyBOF(t))
	if err != nil {
		t.Fatalf("ParseMachOObj on a real clang .o failed: %v", err)
	}
	if obj.Cpu != macho.CpuArm64 {
		t.Errorf("cpu = %v, want arm64", obj.Cpu)
	}
	if len(obj.Sections) == 0 {
		t.Fatal("no sections parsed")
	}

	// __text must be present, hold bytes, and be flagged executable.
	var text *MachOSection
	for i := range obj.Sections {
		if obj.Sections[i].Name == "__text" {
			text = &obj.Sections[i]
		}
	}
	if text == nil {
		t.Fatal("__text section not found")
	}
	if !text.Exec() {
		t.Error("__text not flagged executable")
	}
	if len(text.Data) == 0 {
		t.Error("__text carries no bytes")
	}
	if len(text.Relocs) == 0 {
		t.Error("__text carries no relocations (expected a BeaconPrintf call reloc)")
	}

	// Both symbol classes must be represented: a defined `_go` entry and the
	// undefined external `_BeaconPrintf`.
	var sawEntry, sawExtern bool
	for i := range obj.Symbols {
		s := &obj.Symbols[i]
		if s.Name == "_go" && SymIsDefined(s) {
			sawEntry = true
		}
		if s.Name == "_BeaconPrintf" && SymIsUndefinedExternal(s) {
			sawExtern = true
		}
	}
	if !sawEntry {
		t.Error("defined `_go` entry symbol not found")
	}
	if !sawExtern {
		t.Error("undefined external `_BeaconPrintf` not found")
	}
}

// TestJITAvailable_DoesNotCrash_Darwin asserts the capability probe returns
// cleanly (it must NEVER execute from JIT memory — see jit_darwin.go). It makes
// no claim about the boolean: an entitled build returns true, an unsigned test
// binary returns false with a reason. Both are acceptable; a crash is not.
func TestJITAvailable_DoesNotCrash_Darwin(t *testing.T) {
	ok, reason := jitAvailable()
	if !ok && reason == "" {
		t.Error("jitAvailable returned false without an explanatory reason")
	}
	t.Logf("jitAvailable = %v (%s)", ok, reason)
}

// TestRun_EndToEnd_Darwin exercises the whole loader on a host where MAP_JIT is
// permitted (any build WITHOUT hardened runtime — including a plain `go test`
// binary, which is unsigned/ad-hoc-signed). It asserts the two honesty-relevant
// outcomes:
//
//   - JIT permitted → the BOF runs end-to-end: section mapping, symbol
//     resolution, GOT/veneers, relocation patching, jit_write_protect, the entry
//     call, and the BeaconPrintf callback must all work and surface the output.
//     This is the execute-verification the earlier pessimistic scope assumed was
//     impossible on this host; it is possible precisely because the entitlement
//     wall only applies under hardened runtime.
//   - JIT denied (hardened-runtime build lacking com.apple.security.cs.allow-jit)
//     → Run must return a clean load-phase error so runbof falls back to
//     DirectExec. It must NEVER fault either way.
func TestRun_EndToEnd_Darwin(t *testing.T) {
	obj := compileTinyBOF(t)
	res := Run(obj, "go", nil)
	if ok, _ := jitAvailable(); !ok {
		if res.Err == nil {
			t.Error("expected a clean error when JIT is unavailable, got nil")
		} else {
			t.Logf("degraded cleanly: %v", res.Err)
		}
		return
	}
	// JIT permitted: demand the verified end-to-end result.
	if res.Err != nil {
		t.Fatalf("JIT available but Run failed: %v", res.Err)
	}
	if res.Output != "hello from bof" {
		t.Errorf("BOF output = %q, want %q", res.Output, "hello from bof")
	}
}
