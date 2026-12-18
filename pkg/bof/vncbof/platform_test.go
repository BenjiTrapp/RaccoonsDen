package vncbof

// Tests for which platform gets which object, and for the one that gets none.
//
// The bug these exist for was a chain of three silent substitutions. A macOS
// peer reports "darwin/arm64". The console's vncViewerOsToken matched that on
// "arm64" and returned "linux-arm64"; the controller's vncbofOSArch turned any
// unrecognised token into ("linux", "x64"); and Object() happily returned a
// Linux ELF. So the operator saw a plausible "arm64" selection, launched, and
// got this back from the peer — verified on a real Apple Silicon host:
//
//	parse Mach-O object: parse Mach-O: invalid magic number in record at byte 0x0
//
// That reads as a loader defect. The feature is simply absent: bof-src/vncserver
// has vnc_linux.c and vnc_windows.c and no vnc_darwin.c, so there is no Mach-O
// object and none can be produced at run time.

import (
	"bytes"
	"debug/elf"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
)

// macOS must be refused BY NAME, and the refusal has to explain itself: an
// operator who reads it should learn that the feature does not exist rather than
// suspect their peer.
func TestMacOSIsRefusedByNameWithAnExplanation(t *testing.T) {
	for _, os := range []string{"darwin", "macos", "mac", "osx"} {
		obj, err := Object(os, "arm64")
		if err == nil {
			t.Errorf("Object(%q) returned %d bytes; there is no Mach-O VNC object, so "+
				"anything returned here is the wrong platform's object", os, len(obj))
			continue
		}
		msg := err.Error()
		for _, want := range []string{"macOS", "no in-memory VNC-server BOF", "VNC Connect"} {
			if !strings.Contains(msg, want) {
				t.Errorf("Object(%q) said %q, want it to mention %q — the message has to "+
					"name the platform, say the object does not exist, and point at the "+
					"alternative", os, msg, want)
			}
		}
	}
	// x64 macOS too: the arch must not rescue it.
	if _, err := Object("darwin", "x64"); err == nil {
		t.Error("Object(darwin, x64) was accepted")
	}
}

// AND THE OBJECT HANDED OUT MUST MATCH THE PLATFORM ASKED FOR. This is the
// assertion that would have caught the original bug at its last link: whatever
// upstream decided, Object must never return an ELF for a non-Linux request.
func TestEachPlatformGetsItsOwnContainer(t *testing.T) {
	cases := []struct {
		os, arch string
		magic    []byte
		what     string
	}{
		{"linux", "x64", []byte{0x7f, 'E', 'L', 'F'}, "ELF"},
		{"linux", "arm64", []byte{0x7f, 'E', 'L', 'F'}, "ELF"},
		{"", "x64", []byte{0x7f, 'E', 'L', 'F'}, "ELF"}, // empty = linux
		{"windows", "x64", []byte{0x64, 0x86}, "COFF (x86-64)"},
	}
	for _, c := range cases {
		obj, err := Object(c.os, c.arch)
		if err != nil {
			t.Errorf("Object(%q,%q): %v", c.os, c.arch, err)
			continue
		}
		if !bytes.HasPrefix(obj, c.magic) {
			t.Errorf("Object(%q,%q) does not start with %s magic %x (got %x)",
				c.os, c.arch, c.what, c.magic, obj[:min(4, len(obj))])
		}
	}

	// The two Linux objects must be for the architecture requested, not merely
	// both ELF — an arm64 peer handed the x64 object fails just as obscurely.
	for _, c := range []struct {
		arch string
		want elf.Machine
	}{{"arm64", elf.EM_AARCH64}, {"aarch64", elf.EM_AARCH64}, {"x64", elf.EM_X86_64}, {"amd64", elf.EM_X86_64}} {
		obj, err := Object("linux", c.arch)
		if err != nil {
			t.Fatalf("Object(linux,%q): %v", c.arch, err)
		}
		f, err := elf.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("Object(linux,%q) is not a parseable ELF: %v", c.arch, err)
		}
		if f.Machine != c.want {
			t.Errorf("Object(linux,%q) is for %v, want %v", c.arch, f.Machine, c.want)
		}
		f.Close()
	}
}

// An unknown OS must be refused rather than quietly served the Linux object.
// The refusal must repeat the platform it was given, so a typo is visible.
func TestAnUnknownOSIsRefusedAndQuoted(t *testing.T) {
	for _, os := range []string{"freebsd", "solaris", "plan9", "LINUX", "Windows"} {
		_, err := Object(os, "x64")
		if err == nil {
			t.Errorf("Object(%q) was accepted; an unrecognised platform must not be "+
				"served another platform's object", os)
			continue
		}
		if !strings.Contains(err.Error(), os) {
			t.Errorf("Object(%q) said %q without naming what it refused", os, err)
		}
	}
}

// BuildPayload must refuse for the same platforms rather than emitting a
// dispatchable command: the payload is what actually reaches the peer.
func TestBuildPayloadRefusesWhatObjectRefuses(t *testing.T) {
	if _, err := BuildPayload("darwin", "arm64", "connect", "10.0.0.1", 5500); err == nil {
		t.Fatal("BuildPayload produced a dispatchable command for macOS; this is the " +
			"step that actually sent an ELF object to a Mac")
	}
	cmd, err := BuildPayload("linux", "arm64", "connect", "10.0.0.1", 5500)
	if err != nil {
		t.Fatalf("linux/arm64: %v", err)
	}
	if !strings.HasPrefix(cmd, "bof ") || !strings.Contains(cmd, " go ") {
		t.Errorf("payload %q is not a `bof <obj> go <args>` command", cmd[:min(40, len(cmd))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// NOTHING THE LOADER CANNOT RESOLVE. The loader resolves Beacon API names,
// LIB$Func imports (Windows) and dlsym-able names (Linux) — and nothing else.
// A compiler-runtime helper in the undefined list is an object that fails to
// load ON THE TARGET, where the operator reads the error, not in CI.
//
// This is not hypothetical. The input BOF added in the same series put an
// undefined ___chkstk_ms in its symbol table merely by declaring a 5 KB array on
// the stack: past one page, the compiler inserts a probe call. It was caught by
// reading the symbol table by hand, which is a thing one does once and then
// forgets — so it is a test here. The Hextile encoder's scratch is heap
// allocated for exactly this reason.
func TestObjectsNeedNothingTheLoaderCannotResolve(t *testing.T) {
	// Windows: every undefined symbol must be an __imp_ reference to the Beacon
	// API or to a LIB$Func the loader can LoadLibrary/GetProcAddress.
	obj, err := Object("windows", "x64")
	if err != nil {
		t.Fatalf("Object(windows,x64): %v", err)
	}
	c, err := bof.Parse(obj)
	if err != nil {
		t.Fatalf("the embedded COFF does not parse: %v", err)
	}
	var strays []string
	for i := range c.Symbols {
		s := &c.Symbols[i]
		name := c.SymbolName(s)
		if s.SectionNumber != 0 || !s.IsExternal() || name == "" {
			continue
		}
		if strings.HasPrefix(name, "__imp_Beacon") || strings.Contains(name, "$") {
			continue
		}
		strays = append(strays, name)
	}
	if len(strays) > 0 {
		t.Errorf("COFF: undefined symbols that are neither Beacon API nor LIB$Func: "+
			"%v — the object would fail to load on the target", strays)
	}

	// Linux: undefined names go to the Beacon table, then dlsym(RTLD_DEFAULT),
	// so libc is fine. A COMPILER-RUNTIME helper is not: it lives in libgcc or
	// compiler-rt, which the rascal does not carry.
	for _, arch := range []string{"x64", "arm64"} {
		obj, err := Object("linux", arch)
		if err != nil {
			t.Fatalf("Object(linux,%s): %v", arch, err)
		}
		f, err := elf.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("linux/%s object does not parse as ELF: %v", arch, err)
		}
		syms, err := f.Symbols()
		if err != nil {
			t.Fatalf("linux/%s symbol table: %v", arch, err)
		}
		var runtimeHelpers []string
		for _, s := range syms {
			if s.Section != elf.SHN_UNDEF || s.Name == "" {
				continue
			}
			// Beacon API and plain libc names are resolvable. Anything that
			// looks like a compiler helper is not.
			if strings.HasPrefix(s.Name, "Beacon") {
				continue
			}
			if strings.HasPrefix(s.Name, "__") || strings.Contains(s.Name, "chkstk") {
				runtimeHelpers = append(runtimeHelpers, s.Name)
			}
		}
		if len(runtimeHelpers) > 0 {
			t.Errorf("linux/%s: undefined compiler-runtime symbols %v — the rascal "+
				"carries no libgcc or compiler-rt to resolve them against",
				arch, runtimeHelpers)
		}
	}
}
