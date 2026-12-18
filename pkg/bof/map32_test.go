package bof

// Guards for the low-address mapping.
//
// WHY THESE ARE SOURCE CHECKS AND NOT BEHAVIOUR CHECKS, which is unusual enough
// to need saying: the behaviour cannot be observed where this test runs.
//
//   - On arm64 there is nothing to observe — MAP_32BIT does not exist and the
//     relocation it exists for (R_X86_64_32, an absolute 32-bit address) does
//     not occur in aarch64 objects.
//   - Under qemu-user emulation, which is how an x86-64 binary runs on an
//     Apple-silicon host, MAP_32BIT is silently IGNORED. Measured with a
//     three-line probe: an anonymous mapping, an anonymous mapping with
//     MAP_32BIT and a memfd mapping with MAP_32BIT all landed at
//     0x40_4747_5000 — above 4 GiB, with the flag value correct (0x40).
//
// So the only thing that can be asserted away from a real x86-64 Linux host is
// that the loader ASKS, and that it falls back rather than failing closed. The
// behaviour itself is verified by CI, which runs on real x86-64 — and the four
// BOF end-to-end tests that were red are the verification.

import (
	"os"
	"strings"
	"testing"
)

func loaderLinuxSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("loader_linux.go")
	if err != nil {
		t.Fatalf("cannot read loader_linux.go: %v", err)
	}
	return string(b)
}

// Both mapping paths must ask for a low address BEFORE falling back, because an
// object with an absolute 32-bit relocation cannot run from a high mapping at
// all.
func TestMapExecRegionAsksForALowAddressOnBothPaths(t *testing.T) {
	src := loaderLinuxSource(t)
	fn := src[strings.Index(src, "func mapExecRegion(size int)"):]
	end := strings.Index(fn, "\n// cleanupMappings")
	if end > 0 {
		fn = fn[:end]
	}
	if !strings.Contains(fn, "mapLowFlag") {
		t.Fatal("mapExecRegion never asks for a low mapping — an object with an absolute 32-bit " +
			"relocation cannot load from a high one")
	}
	// Twice: once for the memfd path, once for the anonymous fallback. One of
	// the two would leave half the cases broken depending on kernel support.
	if n := strings.Count(fn, "mapLowFlag"); n < 3 {
		t.Errorf("mapLowFlag appears %d times in mapExecRegion; both the memfd and the anonymous "+
			"path need a low attempt plus its guard", n)
	}
	// AND IT MUST FALL BACK. The 2 GiB window is shared and can be exhausted;
	// failing closed there would refuse objects that do not need a low address.
	if strings.Count(fn, "unix.Mmap(") < 4 {
		t.Errorf("only %d mmap calls — each path needs a low attempt and an unconstrained fallback",
			strings.Count(fn, "unix.Mmap("))
	}
}

// The per-arch constant must exist for every linux arch this builds for, or the
// package stops compiling somewhere nobody is looking.
func TestTheLowMappingFlagIsDefinedPerArch(t *testing.T) {
	for _, f := range []string{"map32_linux_amd64.go", "map32_linux_other.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s is missing: %v", f, err)
		}
		s := string(b)
		if !strings.Contains(s, "mapLowFlag") {
			t.Errorf("%s does not define mapLowFlag", f)
		}
		if !strings.Contains(s, "//go:build linux") {
			t.Errorf("%s has no linux build constraint", f)
		}
	}
	// The non-amd64 one must be zero: asking for a flag that does not exist
	// would be a compile error on arm64, and pretending it does would be worse.
	b, _ := os.ReadFile("map32_linux_other.go")
	if !strings.Contains(string(b), "mapLowFlag = 0") {
		t.Error("the non-amd64 constant is not 0, so a low mapping would be requested where " +
			"MAP_32BIT does not exist")
	}
}
