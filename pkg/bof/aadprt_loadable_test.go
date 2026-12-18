package bof

// IS THE ENTRA PRT-COOKIE BOF LOADABLE BY THIS LOADER?
//
// That is the whole question behind "can KingOfTheNOPs/aad_prt_bof be adapted",
// and it is answerable on this machine without a Windows host: a BOF is
// loadable exactly when every UNDEFINED symbol in its object file can be
// resolved by resolveImport's two rules —
//
//   __imp_Beacon*        -> the loader's own Beacon API table
//   __imp_<LIB>$<Func>   -> LoadLibraryA("<LIB>") + GetProcAddress("Func")
//
// plus the four Win32 functions the loader exposes by name. ANYTHING ELSE is a
// bare external the loader returns 0 for, and an object with one of those does
// not misbehave at runtime — it fails to load at all.
//
// THE FAILURE THIS CATCHES IS THE ONE THIS PROJECT HAS ALREADY HAD ONCE.
// bof-src/rdpinput grew a 5 KB stack frame, clang emitted a ___chkstk_ms
// stack-probe call, and the object became unloadable. The symbol is bare; no
// amount of correct C above it helps. A compiler flag prevents it and a test
// is what notices when the flag is dropped.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// aadprtObject is the built object, beside its source.
const aadprtObject = "../../bof-src/aadprt/aadprt.coff.x64.o"

func loadAADPRT(t *testing.T) *COFF {
	t.Helper()
	data, err := os.ReadFile(aadprtObject)
	if err != nil {
		t.Skipf("the object is not built (%v); run bof-src/aadprt/build.sh", err)
	}
	c, err := Parse(data)
	if err != nil {
		t.Fatalf("the object does not parse as COFF: %v", err)
	}
	return c
}

// undefinedSymbols returns the externals the loader will have to resolve.
// SectionNumber 0 with storage class EXTERNAL is COFF's way of saying
// "undefined": defined symbols point at a section.
func undefinedSymbols(c *COFF) []string {
	var out []string
	for i := range c.Symbols {
		s := &c.Symbols[i]
		if s.SectionNumber != 0 || s.StorageClass != 2 /* IMAGE_SYM_CLASS_EXTERNAL */ {
			continue
		}
		name := c.SymbolName(s)
		if name == "" {
			continue
		}
		out = append(out, name)
	}
	return out
}

func TestTheEntraPRTBOFIsLoadableByThisLoader(t *testing.T) {
	c := loadAADPRT(t)

	// The loader maps ONE object and calls go(char*, int). Without that symbol
	// there is nothing to call.
	var hasGo bool
	for i := range c.Symbols {
		if c.SymbolName(&c.Symbols[i]) == "go" {
			hasGo = true
		}
	}
	if !hasGo {
		t.Error("the object exports no `go` symbol, so the loader has no entry point")
	}

	// Exactly the rules resolveImport implements.
	exposedByName := map[string]bool{
		"LoadLibraryA": true, "GetProcAddress": true,
		"GetModuleHandleA": true, "FreeLibrary": true,
	}
	beaconAPI := map[string]bool{}
	for _, n := range []string{
		"BeaconDataParse", "BeaconDataExtract", "BeaconDataInt", "BeaconDataShort",
		"BeaconDataLength", "BeaconPrintf", "BeaconOutput", "BeaconIsAdmin",
		"BeaconFormatAlloc", "BeaconFormatAppend", "BeaconFormatFree",
		"BeaconFormatInt", "BeaconFormatPrintf", "BeaconFormatReset",
		"BeaconFormatToString", "BeaconUseToken", "BeaconRevertToken",
		"BeaconGetSpawnTo", "BeaconInjectProcess", "BeaconCleanupProcess",
	} {
		beaconAPI[n] = true
	}

	var unresolvable []string
	var libs = map[string]bool{}
	for _, sym := range undefinedSymbols(c) {
		// __C_specific_handler has its own case in resolveImport.
		if sym == "__C_specific_handler" {
			continue
		}
		if !strings.HasPrefix(sym, "__imp_") {
			unresolvable = append(unresolvable, sym)
			continue
		}
		fn := strings.TrimPrefix(sym, "__imp_")
		if beaconAPI[fn] || exposedByName[fn] {
			continue
		}
		parts := strings.SplitN(fn, "$", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			unresolvable = append(unresolvable, sym)
			continue
		}
		libs[parts[0]] = true
	}

	if len(unresolvable) > 0 {
		t.Errorf("%d symbol(s) this loader cannot resolve, so the object would fail to "+
			"load entirely rather than misbehave: %v", len(unresolvable), unresolvable)
	}

	// THE LIBRARIES IT NEEDS MUST BE ONES A WINDOWS HOST HAS. ole32 is a system
	// DLL present on every Windows install; a dependency on something shipped
	// with a product would make the BOF fail on most hosts for a reason the
	// operator cannot see from the error.
	for lib := range libs {
		switch strings.ToUpper(lib) {
		case "OLE32", "KERNEL32", "ADVAPI32", "MSVCRT", "USER32", "NTDLL":
		default:
			t.Errorf("the object imports from %q, which is not a DLL every Windows "+
				"host has", lib)
		}
	}
	// It must genuinely need ole32 — that is where the whole capability lives.
	var needsOle bool
	for lib := range libs {
		if strings.EqualFold(lib, "OLE32") {
			needsOle = true
		}
	}
	if !needsOle {
		t.Error("the object does not import from ole32; the PRT cookie comes from a " +
			"COM object and nothing else")
	}
	t.Logf("undefined symbols: %d, libraries: %v", len(undefinedSymbols(c)), keysOfBool(libs))
}

// A BARE STACK PROBE MAKES AN OBJECT UNLOADABLE.
//
// ___chkstk_ms / __chkstk is emitted by clang for stack frames over 4 KB. It is
// not an __imp_ symbol, so resolveImport returns 0 for it and the object never
// loads. Measured once on bof-src/rdpinput; the build script passes
// -mno-stack-arg-probe and this test is what notices if that is dropped or if
// a buffer grows past the threshold.
func TestTheEntraPRTBOFHasNoStackProbe(t *testing.T) {
	c := loadAADPRT(t)
	for _, sym := range undefinedSymbols(c) {
		low := strings.ToLower(sym)
		if strings.Contains(low, "chkstk") || strings.Contains(low, "stack_chk") {
			t.Errorf("the object references %q — a bare symbol this loader cannot "+
				"resolve, so the object would not load at all. Either a buffer grew "+
				"past 4 KB or -mno-stack-arg-probe / -fno-stack-protector was dropped "+
				"from bof-src/aadprt/build.sh.", sym)
		}
	}
}

// THE OBJECT HAS TO BE SMALL ENOUGH TO CARRY. Every BOF embedded in the rascal
// is weight in every implant; a COM call that fits in four kilobytes is the
// whole argument for reimplementing it rather than wrapping a tool.
func TestTheEntraPRTBOFStaysSmall(t *testing.T) {
	st, err := os.Stat(aadprtObject)
	if err != nil {
		t.Skipf("not built: %v", err)
	}
	const limit = 16 * 1024
	if st.Size() > limit {
		t.Errorf("the object is %d bytes, over the %d-byte limit. It is one COM call; "+
			"if it has grown that much, something was pulled in that does not belong "+
			"in it.", st.Size(), limit)
	}
	t.Logf("%s is %d bytes", filepath.Base(aadprtObject), st.Size())
}

func keysOfBool(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
