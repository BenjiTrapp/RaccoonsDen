package sleepmaskbof

import (
	"encoding/base64"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

func TestObjectWindows(t *testing.T) {
	for _, arch := range []string{"x64", "amd64", "x86_64", ""} {
		obj, err := Object("windows", arch)
		if err != nil {
			t.Fatalf("Object(windows,%q): %v", arch, err)
		}
		if len(obj) == 0 {
			t.Fatalf("Object(windows,%q): empty object", arch)
		}
		// The embedded artifact must be a parseable COFF with the `go` entry the
		// loader looks for.
		coff, perr := bof.Parse(obj)
		if perr != nil {
			t.Fatalf("Object(windows,%q) is not a valid COFF: %v", arch, perr)
		}
		if coff == nil {
			t.Fatalf("Object(windows,%q): nil COFF", arch)
		}
	}
}

func TestObjectNonWindowsIsRestGap(t *testing.T) {
	for _, os := range []string{"linux", "darwin", "freebsd"} {
		if _, err := Object(os, "x64"); err == nil {
			t.Fatalf("Object(%q) must be an honest rest-gap (Windows-only), got nil error", os)
		}
	}
}

func TestObjectUnsupportedArch(t *testing.T) {
	if _, err := Object("windows", "arm64"); err == nil {
		t.Fatal("Windows arm64 should error (x64-only BOF)")
	}
}

// TestBuildPayloadArgContract validates that BuildPayload packs exactly what the
// C BOF's go() reads (bof-src/sleepmask/sleepmask.c): sleepMs(int), size(int),
// base(string) — read back through the SAME parser the loader hands the BOF.
func TestBuildPayloadArgContract(t *testing.T) {
	payload, err := BuildPayload("windows", "x64", "0xdead0000", 8192, 2500)
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	parts := strings.Fields(payload)
	if len(parts) != 4 || parts[0] != "bof" || parts[2] != "go" {
		t.Fatalf("payload shape = %q, want `bof <obj> go <args>`", payload)
	}
	rawArgs, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		t.Fatalf("decode args: %v", err)
	}
	// PackArgs frames the whole blob with a leading total-length int32; the BOF's
	// BeaconDataParse (and NewDataParser) consumes that prefix internally.
	parser := bof.NewDataParser(rawArgs)
	if got := parser.Int(); got != 2500 {
		t.Errorf("sleepMs = %d, want 2500", got)
	}
	if got := parser.Int(); got != 8192 {
		t.Errorf("size = %d, want 8192", got)
	}
	base, _ := parser.Extract()
	if got := strings.TrimRight(string(base), "\x00"); got != "0xdead0000" {
		t.Errorf("base = %q, want 0xdead0000", got)
	}
}

func TestBuildPayloadSelfTestDefaults(t *testing.T) {
	// Empty base + zero size/ms is the self-test invocation; it must still build
	// and default the sleep to a non-zero value.
	payload, err := BuildPayload("windows", "x64", "", 0, 0)
	if err != nil {
		t.Fatalf("BuildPayload self-test: %v", err)
	}
	parts := strings.Fields(payload)
	rawArgs, _ := base64.StdEncoding.DecodeString(parts[3])
	parser := bof.NewDataParser(rawArgs)
	if got := parser.Int(); got != 1000 {
		t.Errorf("default sleepMs = %d, want 1000", got)
	}
}

func TestBuildPayloadNonWindows(t *testing.T) {
	if _, err := BuildPayload("linux", "x64", "", 0, 1000); err == nil {
		t.Fatal("BuildPayload on linux must error (Windows-only BOF)")
	}
}

// TestBuildPayloadRegionMode covers the operator-supplied-region form (non-empty
// base + positive size) — the real masking use, distinct from the self-test.
func TestBuildPayloadRegionMode(t *testing.T) {
	payload, err := BuildPayload("windows", "x64", "0x7ff612340000", 65536, 5000)
	if err != nil {
		t.Fatalf("BuildPayload region: %v", err)
	}
	parts := strings.Fields(payload)
	rawArgs, _ := base64.StdEncoding.DecodeString(parts[3])
	p := bof.NewDataParser(rawArgs)
	if got := p.Int(); got != 5000 {
		t.Errorf("sleepMs = %d, want 5000", got)
	}
	if got := p.Int(); got != 65536 {
		t.Errorf("size = %d, want 65536", got)
	}
	base, _ := p.Extract()
	if got := strings.TrimRight(string(base), "\x00"); got != "0x7ff612340000" {
		t.Errorf("base = %q, want 0x7ff612340000", got)
	}
}

// TestBuildPayloadClampsNegativeSize verifies a negative size is clamped to 0
// (which the BOF then treats as self-test) rather than packed as a bogus int.
func TestBuildPayloadClampsNegativeSize(t *testing.T) {
	payload, err := BuildPayload("windows", "x64", "", -1, 500)
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	parts := strings.Fields(payload)
	rawArgs, _ := base64.StdEncoding.DecodeString(parts[3])
	p := bof.NewDataParser(rawArgs)
	if got := p.Int(); got != 500 {
		t.Errorf("sleepMs = %d, want 500", got)
	}
	if got := p.Int(); got != 0 {
		t.Errorf("clamped size = %d, want 0", got)
	}
}

// TestObjectOSAlias confirms the "win" OS alias resolves like "windows".
func TestObjectOSAlias(t *testing.T) {
	obj, err := Object("win", "amd64")
	if err != nil {
		t.Fatalf("Object(win,amd64): %v", err)
	}
	if len(obj) == 0 {
		t.Fatal("Object(win,amd64): empty object")
	}
}

// allowedImports is the exact set of undefined-external symbols the sleep-mask
// BOF is permitted to import: the Beacon API subset plus the documented
// KERNEL32$/ADVAPI32$ Win32 calls. Any deviation (a new import, or — critically —
// a CRT/runtime symbol like memcpy/__chkstk pulled in by an innocent-looking
// source edit) breaks this test, automating the README's "symbol hygiene — clean"
// claim so it can't silently rot.
var allowedImports = map[string]bool{
	"__imp_BeaconDataParse":                true,
	"__imp_BeaconDataInt":                  true,
	"__imp_BeaconDataExtract":              true,
	"__imp_BeaconPrintf":                   true,
	"__imp_KERNEL32$GetCurrentThreadId":    true,
	"__imp_KERNEL32$VirtualAlloc":          true,
	"__imp_KERNEL32$VirtualProtect":        true,
	"__imp_KERNEL32$VirtualFree":           true,
	"__imp_KERNEL32$GetLastError":          true,
	"__imp_KERNEL32$GetTickCount":          true,
	"__imp_KERNEL32$CreateEventA":          true,
	"__imp_KERNEL32$CreateTimerQueue":      true,
	"__imp_KERNEL32$CreateTimerQueueTimer": true,
	"__imp_KERNEL32$WaitForSingleObject":   true,
	"__imp_KERNEL32$DeleteTimerQueueEx":    true,
	"__imp_KERNEL32$CloseHandle":           true,
	"__imp_KERNEL32$Sleep":                 true,
	"__imp_KERNEL32$SetEvent":              true,
	"__imp_ADVAPI32$SystemFunction032":     true,
}

// TestSymbolHygiene parses the embedded COFF and asserts (1) it targets x86-64,
// (2) every undefined-external import is in the allowlist above — no CRT/runtime
// leakage — and (3) `go` is the defined entry the loader dispatches to. This is a
// structural regression gate that runs offline on any host (it does not execute
// the BOF).
func TestSymbolHygiene(t *testing.T) {
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object: %v", err)
	}
	c, err := bof.Parse(obj)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.Header.Machine != bof.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("machine = 0x%x, want AMD64 (0x8664)", c.Header.Machine)
	}

	// Patterns that indicate a CRT/compiler-runtime dependency crept in. A
	// freestanding BOF must have none of these — the loader can't resolve them.
	crtLeak := []string{"memcpy", "memset", "memmove", "chkstk", "alloca",
		"_mingw", "__mingw", "strlen", "strcpy", "__stack_chk", "___chkstk", "msvcrt"}

	var gotImports []string
	sawGo := false
	for i := range c.Symbols {
		s := &c.Symbols[i]
		name := c.SymbolName(s)
		lower := strings.ToLower(name)
		for _, bad := range crtLeak {
			if strings.Contains(lower, bad) {
				t.Errorf("CRT/runtime symbol leaked into BOF: %q (freestanding build broke)", name)
			}
		}
		switch {
		case s.SectionNumber == 0 && s.IsExternal(): // undefined external = import
			gotImports = append(gotImports, name)
			if !allowedImports[name] {
				t.Errorf("unexpected import %q — not in the allowlisted Beacon/Win32 ABI surface", name)
			}
		case s.IsDefined() && s.IsExternal() && name == "go":
			sawGo = true
		}
	}
	if !sawGo {
		t.Error("no defined external `go` entry — the loader dispatches to `go`; build is broken")
	}
	// Every allowlisted import must actually be present (catches an import being
	// dropped, e.g. a masking API silently removed).
	present := make(map[string]bool, len(gotImports))
	for _, n := range gotImports {
		present[n] = true
	}
	for want := range allowedImports {
		if !present[want] {
			t.Errorf("expected import %q is missing from the object", want)
		}
	}
}
