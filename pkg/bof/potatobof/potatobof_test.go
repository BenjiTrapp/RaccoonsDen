package potatobof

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
// C BOF's go() reads (bof-src/potato/potato.c): mode(string), pipe(string),
// cmd(string), timeout(int) — read back through the SAME parser the loader hands
// the BOF.
func TestBuildPayloadArgContract(t *testing.T) {
	payload, err := BuildPayload("windows", "x64", ModeImpersonate, "rd_evil", "cmd.exe /c whoami", 45)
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
	mode, _ := parser.Extract()
	if got := strings.TrimRight(string(mode), "\x00"); got != ModeImpersonate {
		t.Errorf("mode = %q, want %q", got, ModeImpersonate)
	}
	pipe, _ := parser.Extract()
	if got := strings.TrimRight(string(pipe), "\x00"); got != "rd_evil" {
		t.Errorf("pipe = %q, want rd_evil", got)
	}
	cmd, _ := parser.Extract()
	if got := strings.TrimRight(string(cmd), "\x00"); got != "cmd.exe /c whoami" {
		t.Errorf("cmd = %q, want `cmd.exe /c whoami`", got)
	}
	if got := parser.Int(); got != 45 {
		t.Errorf("timeout = %d, want 45", got)
	}
}

func TestBuildPayloadSelfTest(t *testing.T) {
	payload, err := BuildPayload("windows", "x64", ModeSelfTest, "", "", 0)
	if err != nil {
		t.Fatalf("BuildPayload selftest: %v", err)
	}
	parts := strings.Fields(payload)
	rawArgs, _ := base64.StdEncoding.DecodeString(parts[3])
	p := bof.NewDataParser(rawArgs)
	mode, _ := p.Extract()
	if got := strings.TrimRight(string(mode), "\x00"); got != ModeSelfTest {
		t.Errorf("mode = %q, want %q", got, ModeSelfTest)
	}
}

func TestBuildPayloadUnknownMode(t *testing.T) {
	if _, err := BuildPayload("windows", "x64", "godpotato", "", "", 0); err == nil {
		t.Fatal("unknown mode must error — this BOF implements only selftest/impersonate")
	}
}

func TestBuildPayloadNonWindows(t *testing.T) {
	if _, err := BuildPayload("linux", "x64", ModeSelfTest, "", "", 0); err == nil {
		t.Fatal("BuildPayload on linux must error (Windows-only BOF)")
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

// allowedImports is the exact set of undefined-external symbols the Potato BOF
// is permitted to import: the Beacon API subset plus the documented
// KERNEL32$/ADVAPI32$ Win32 calls. Any deviation (a new import, or — critically —
// a CRT/runtime symbol like memcpy/__chkstk pulled in by an innocent-looking
// source edit) breaks this test, automating the README's "symbol hygiene — clean"
// claim so it can't silently rot.
var allowedImports = map[string]bool{
	"__imp_ADVAPI32$ConvertSidToStringSidW":     true,
	"__imp_ADVAPI32$CreateProcessWithTokenW":    true,
	"__imp_ADVAPI32$DuplicateTokenEx":           true,
	"__imp_ADVAPI32$GetTokenInformation":        true,
	"__imp_ADVAPI32$ImpersonateNamedPipeClient": true,
	"__imp_ADVAPI32$LookupAccountSidW":          true,
	"__imp_ADVAPI32$OpenThreadToken":            true,
	"__imp_ADVAPI32$RevertToSelf":               true,
	"__imp_BeaconDataExtract":                   true,
	"__imp_BeaconDataInt":                       true,
	"__imp_BeaconDataParse":                     true,
	"__imp_BeaconOutput":                        true,
	"__imp_BeaconPrintf":                        true,
	"__imp_KERNEL32$CancelIo":                   true,
	"__imp_KERNEL32$CloseHandle":                true,
	"__imp_KERNEL32$ConnectNamedPipe":           true,
	"__imp_KERNEL32$CreateEventW":               true,
	"__imp_KERNEL32$CreateFileW":                true,
	"__imp_KERNEL32$CreateNamedPipeW":           true,
	"__imp_KERNEL32$CreatePipe":                 true,
	"__imp_KERNEL32$CreateThread":               true,
	"__imp_KERNEL32$DisconnectNamedPipe":        true,
	"__imp_KERNEL32$GetCurrentThread":           true,
	"__imp_KERNEL32$GetCurrentThreadId":         true,
	"__imp_KERNEL32$GetExitCodeProcess":         true,
	"__imp_KERNEL32$GetLastError":               true,
	"__imp_KERNEL32$GetTickCount":               true,
	"__imp_KERNEL32$LocalFree":                  true,
	"__imp_KERNEL32$MultiByteToWideChar":        true,
	"__imp_KERNEL32$PeekNamedPipe":              true,
	"__imp_KERNEL32$ReadFile":                   true,
	"__imp_KERNEL32$SetHandleInformation":       true,
	"__imp_KERNEL32$Sleep":                      true,
	"__imp_KERNEL32$WaitForSingleObject":        true,
	"__imp_KERNEL32$WideCharToMultiByte":        true,
	"__imp_KERNEL32$WriteFile":                  true,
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
	// dropped, e.g. an impersonation API silently removed).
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
