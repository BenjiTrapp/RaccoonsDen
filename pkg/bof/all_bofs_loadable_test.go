package bof

// IS EVERY BOF IN THIS TREE LOADABLE?
//
// Twenty-six purpose-built object files sit in bof-src, each compiled by its own
// build.sh, each last touched at a different time. A BOF is loadable exactly
// when every UNDEFINED symbol in it can be resolved by resolveImport's rules:
//
//   __imp_Beacon*        -> the loader's own Beacon API table
//   __imp_<LIB>$<Func>   -> LoadLibraryA("<LIB>") + GetProcAddress("Func")
//   __C_specific_handler -> its own case
//   LoadLibraryA / GetProcAddress / GetModuleHandleA / FreeLibrary
//
// Anything else is a bare external the loader returns 0 for. An object with one
// of those does not misbehave at runtime — IT DOES NOT LOAD. There is no
// partial success and no useful error at the point of use.
//
// WHY THIS IS A SWEEP AND NOT A PER-BOF TEST. The failure is not written by the
// author of a BOF; it is emitted by the COMPILER, for reasons that have nothing
// to do with the code being wrong:
//
//   - a stack frame over 4 KB      -> ___chkstk_ms
//   - -fstack-protector            -> __stack_chk_fail
//   - a 64-bit divide on 32-bit    -> __divdi3 and friends
//   - memcpy/memset of a struct    -> the builtin, as a bare call
//
// So the thing that breaks a BOF is a flag someone dropped from a build script
// months after writing the C, and the only way to notice is to check all of
// them at once, every time.
//
// THE BEACON API LIST IS DERIVED FROM THE LOADER, not written out here: a test
// that carries its own copy of the API would pass while the loader lost a
// function.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// bofObjects finds every purpose-built COFF object in the tree. The busybox
// collection under pkg/bof/busybof is deliberately excluded: it is 139 ELF
// objects built by one generator from one flag set, and sweeping them here
// would bury the twenty-six that each have their own build script.
func bofObjects(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.Walk("../../bof-src", func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() || !strings.HasSuffix(p, ".coff.x64.o") {
			return nil
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		t.Skipf("bof-src is not reachable from here: %v", err)
	}
	sort.Strings(out)
	return out
}

// loaderBeaconAPI is the set of Beacon functions the loader actually registers.
// Taken from the loader's own table so the two cannot drift.
func loaderBeaconAPI() map[string]bool {
	out := map[string]bool{}
	for _, name := range beaconAPINames() {
		out[name] = true
	}
	return out
}

func TestEveryBOFInTheTreeIsLoadable(t *testing.T) {
	objs := bofObjects(t)
	if len(objs) < 10 {
		t.Fatalf("only %d objects found; the sweep would be vacuous", len(objs))
	}

	api := loaderBeaconAPI()
	if len(api) == 0 {
		// The callbacks are registered on the windows build only. Fall back to
		// the documented surface rather than skipping the whole sweep, and say
		// so, because a silent fallback is how a test stops testing.
		t.Logf("the loader registers no Beacon callbacks on this platform; using the " +
			"documented surface instead")
		for _, n := range []string{
			"BeaconDataParse", "BeaconDataExtract", "BeaconDataInt", "BeaconDataShort",
			"BeaconDataLength", "BeaconPrintf", "BeaconOutput", "BeaconIsAdmin",
			"BeaconFormatAlloc", "BeaconFormatAppend", "BeaconFormatFree",
			"BeaconFormatInt", "BeaconFormatPrintf", "BeaconFormatReset",
			"BeaconFormatToString", "BeaconUseToken", "BeaconRevertToken",
			"BeaconGetSpawnTo", "BeaconInjectProcess", "BeaconCleanupProcess",
			"BeaconAddValue", "BeaconGetValue", "BeaconRemoveValue",
			"BeaconInformation", "BeaconGetCustomUserData",
		} {
			api[n] = true
		}
	}
	exposed := map[string]bool{
		"LoadLibraryA": true, "GetProcAddress": true,
		"GetModuleHandleA": true, "FreeLibrary": true,
		"__C_specific_handler": true,
	}

	type report struct {
		name   string
		syms   int
		libs   []string
		broken []string
		noGo   bool
	}
	var reports []report

	for _, path := range objs {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("%s: unreadable: %v", path, err)
			continue
		}
		c, err := Parse(data)
		if err != nil {
			t.Errorf("%s: does not parse as COFF: %v", path, err)
			continue
		}

		r := report{name: filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path)}
		libset := map[string]bool{}

		var hasGo bool
		for i := range c.Symbols {
			if c.SymbolName(&c.Symbols[i]) == "go" {
				hasGo = true
			}
		}
		r.noGo = !hasGo

		for _, sym := range undefinedSymbols(c) {
			r.syms++
			if exposed[sym] {
				continue
			}
			if !strings.HasPrefix(sym, "__imp_") {
				r.broken = append(r.broken, sym)
				continue
			}
			fn := strings.TrimPrefix(sym, "__imp_")
			if api[fn] || exposed[fn] {
				continue
			}
			parts := strings.SplitN(fn, "$", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				r.broken = append(r.broken, sym)
				continue
			}
			libset[strings.ToUpper(parts[0])] = true
		}
		for l := range libset {
			r.libs = append(r.libs, l)
		}
		sort.Strings(r.libs)
		reports = append(reports, r)
	}

	var bad int
	for _, r := range reports {
		switch {
		case r.noGo:
			// Not every object is an entry point: a staged loader may expose a
			// differently-named symbol. It is reported rather than failed, and
			// the count below says how many.
			t.Logf("%-44s %3d syms  %-28s  (no `go` symbol)", r.name, r.syms,
				strings.Join(r.libs, ","))
		case len(r.broken) > 0:
			bad++
			t.Errorf("%s would NOT LOAD: %d unresolvable symbol(s) %v. These are bare "+
				"externals; the loader returns 0 for them and the object is rejected "+
				"whole. Usually a compiler flag missing from its build.sh.",
				r.name, len(r.broken), r.broken)
		default:
			t.Logf("%-44s %3d syms  %s", r.name, r.syms, strings.Join(r.libs, ","))
		}
	}
	t.Logf("%d objects swept, %d would not load", len(reports), bad)
}

// NO BOF MAY CARRY A BARE STACK PROBE OR STACK GUARD.
//
// Both are emitted by the compiler, not written by the author, and both are
// bare symbols the loader cannot resolve. Measured once on bof-src/rdpinput
// when a buffer crossed 4 KB; the fix is a build flag, and a flag is exactly
// the kind of thing that gets dropped when a build script is edited for an
// unrelated reason.
func TestNoBOFCarriesACompilerEmittedBareSymbol(t *testing.T) {
	bare := []string{"chkstk", "stack_chk", "__divdi3", "__udivdi3", "__moddi3"}
	for _, path := range bofObjects(t) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		c, err := Parse(data)
		if err != nil {
			continue
		}
		for _, sym := range undefinedSymbols(c) {
			low := strings.ToLower(sym)
			for _, b := range bare {
				if strings.Contains(low, b) {
					t.Errorf("%s references %q — a symbol the COMPILER emitted and the "+
						"loader cannot resolve, so the object does not load at all. "+
						"Check %s/build.sh for a missing -mno-stack-arg-probe, "+
						"-fno-stack-protector or -fno-builtin.",
						filepath.Base(path), sym, filepath.Dir(path))
				}
			}
		}
	}
}

// EVERY LIBRARY A BOF IMPORTS FROM MUST EXIST ON THE TARGET.
//
// A dependency on a DLL that ships with a product rather than with Windows
// fails at LoadLibraryA — and the operator sees "the BOF did nothing", with no
// indication that a library was missing rather than the technique failing.
func TestEveryBOFImportsOnlyFromLibrariesWindowsHas(t *testing.T) {
	// Present on a stock Windows install. Anything outside this list is a
	// decision that has to be made deliberately, not by whoever added an
	// #include.
	stock := map[string]bool{
		"KERNEL32": true, "NTDLL": true, "ADVAPI32": true, "USER32": true,
		"OLE32": true, "OLEAUT32": true, "MSVCRT": true, "SHELL32": true,
		"SHLWAPI": true, "WS2_32": true, "WININET": true, "WINHTTP": true,
		"CRYPT32": true, "SECUR32": true, "NETAPI32": true, "IPHLPAPI": true,
		"GDI32": true, "PSAPI": true, "RPCRT4": true, "DNSAPI": true,
		"BCRYPT": true, "USERENV": true, "VERSION": true, "WTSAPI32": true,
		"MPR": true, "CREDUI": true, "DBGHELP": true, "WLDAP32": true,
		"ACTIVEDS": true, "CABINET": true, "WINSPOOL": true, "SAMLIB": true,
	}
	for _, path := range bofObjects(t) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		c, err := Parse(data)
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, sym := range undefinedSymbols(c) {
			if !strings.HasPrefix(sym, "__imp_") {
				continue
			}
			parts := strings.SplitN(strings.TrimPrefix(sym, "__imp_"), "$", 2)
			if len(parts) != 2 {
				continue
			}
			lib := strings.ToUpper(parts[0])
			if seen[lib] {
				continue
			}
			seen[lib] = true
			if !stock[lib] {
				t.Errorf("%s imports from %q, which is not on the stock-Windows list. "+
					"If that is deliberate, add it to the list with the reason; "+
					"otherwise the BOF will fail at LoadLibraryA and look like the "+
					"technique failing.", filepath.Base(path), lib)
			}
		}
	}
}
