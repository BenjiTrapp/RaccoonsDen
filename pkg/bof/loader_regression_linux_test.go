//go:build linux && cgo

package bof

// Regressions for two loader defects that made the in-memory BOF path look like
// it worked and then quietly did nothing — or took the implant with it. They
// touch Linux-only internals (cleanupMappings, mapExecRegion,
// resolveBeaconSymbol), so they live behind the same build tag as the loader.

import "testing"

// A BOF with an unresolvable symbol used to clean its mappings explicitly AND
// again from the deferred cleanup. The second pass wrote zeroes into unmapped
// pages → SIGSEGV, which is fatal in Go: one bad symbol killed the whole implant
// and the operator never saw the error that caused it.
//
// The guard `len(m.mem) == 0` was always in cleanupMappings, but the loop ranged
// over VALUES so nothing ever set a length to zero.
func TestCleanupMappingsIsIdempotent(t *testing.T) {
	if !LoaderActive {
		t.Skip("no in-memory loader in this build (needs Linux + cgo)")
	}
	mem, fd, err := mapExecRegion(4096)
	if err != nil {
		t.Fatalf("mapping a region: %v", err)
	}
	maps := []mapping{{mem: mem, size: 4096, fd: fd, exec: false}}

	cleanupMappings(maps)
	if len(maps[0].mem) != 0 {
		t.Fatal("cleanupMappings did not clear the entry it freed, so a second call " +
			"would write into freed pages — that is the SIGSEGV this test is about")
	}
	// The whole point: calling it again must be a no-op, not a fault.
	cleanupMappings(maps)
	cleanupMappings(maps)
}

// The loader stripped one leading underscore from every undefined symbol before
// resolving it — a Mach-O convention. ELF has no such prefix, so "__errno_location"
// became "_errno_location", dlsym failed, and the loader reported `unresolved
// symbol`. errno is referenced by anything that checks a failed syscall, so most
// of the BusyBOF set did nothing at all.
func TestGlibcDoubleUnderscoreSymbolsResolve(t *testing.T) {
	if !LoaderActive {
		t.Skip("no in-memory loader in this build (needs Linux + cgo)")
	}
	for _, sym := range []string{"__errno_location", "memcpy", "strlen"} {
		if got := resolveBeaconSymbol(sym); got == 0 {
			t.Errorf("resolveBeaconSymbol(%q) = 0; a libc symbol the BOFs reference "+
				"must resolve, or every tool that touches it fails", sym)
		}
	}
	// The stripped form must still work, for objects from a toolchain that does
	// prefix — the fallback, not the first guess.
	if resolveBeaconSymbol("_memcpy") == 0 {
		t.Error("the underscore-stripped fallback stopped working")
	}
}
