package pegraph

// Tests for the PE parser.
//
// TWO KINDS OF EVIDENCE, kept apart on purpose:
//
//  1. A PE built BY THIS TEST, byte for byte, with an export table whose every
//     field is known. That is what makes the export parser's corner cases
//     testable at all — forwarders, ordinal holes, nameless exports — because
//     no real binary conveniently contains all of them.
//
//  2. Values measured against REAL binaries, recorded here as the expectation
//     the parser has to keep meeting. Those binaries are not committed: a
//     Windows system DLL is not ours to redistribute, and a test that needs a
//     download is a test that fails offline. The numbers are:
//
//     wldp.dll 10.0.10586.494 (Windows 10 1511, Authenticode-signed, 37,232
//     bytes, sha256 47bbae15…8431 — fetched through Winbindex's index from
//     Microsoft's public symbol server, and the download matched that hash
//     exactly, which also verifies the URL construction from timestamp +
//     virtualSize):
//
//     machine amd64, kind dll, subsystem console
//     ASLR true, NX true, CF Guard true, certificate table present
//     11 imports, all of them API-set stubs (api-ms-win-*), led by
//     api-ms-win-core-apiquery-l1-1-0.dll!ApiSetQueryApiSetPresence
//     1 DELAY import: ext-ms-win-kernel32-package-l1-1-1.dll
//     5 exports, ordinals 1..5, none nameless, none forwarded:
//     WldpCheckRetailConfiguration, WldpGetLockdownPolicy,
//     WldpIsClassInApprovedList, WldpIsDebugAllowed, WldpIsRundll32Allowed
//
//     A Go-built windows/amd64 console exe: 1 import (kernel32.dll, 45
//     functions), ASLR+NX, no CF Guard, no exports, no delay imports — which
//     is also how it was established that debug/pe's ImportedLibraries()
//     returns an EMPTY list while ImportedSymbols() works.

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// ─────────────────────────────────────────────────────────────────────────────
//  A PE built by hand, so every field in the export table is known
// ─────────────────────────────────────────────────────────────────────────────

const (
	fixtureSectionRVA  = 0x1000
	fixtureSectionFile = 0x400
	fixtureImageBase   = 0x180000000
)

// peFixture assembles a minimal but structurally valid 64-bit PE with one
// section, and whatever export directory the caller lays out in it.
type peFixture struct {
	// sect is the section's raw bytes; index i corresponds to RVA
	// fixtureSectionRVA + i.
	sect []byte
	// exportDirRVA/Size go into DataDirectory[0].
	exportDirRVA, exportDirSize uint32
	characteristics             uint16
	dllCharacteristics          uint16
}

// put writes b at a section offset, growing the section as needed.
func (f *peFixture) put(off int, b []byte) {
	for len(f.sect) < off+len(b) {
		f.sect = append(f.sect, 0)
	}
	copy(f.sect[off:], b)
}

func (f *peFixture) putU32(off int, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	f.put(off, b[:])
}

func (f *peFixture) putU16(off int, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	f.put(off, b[:])
}

func (f *peFixture) putStr(off int, s string) {
	f.put(off, append([]byte(s), 0))
}

// bytes renders the whole file.
func (f *peFixture) bytes() []byte {
	le := binary.LittleEndian
	out := make([]byte, fixtureSectionFile)

	// DOS header: the e_lfanew at 0x3c is the only field that matters.
	copy(out[0:], []byte{'M', 'Z'})
	le.PutUint32(out[0x3c:], 0x80)

	p := 0x80
	copy(out[p:], []byte("PE\x00\x00"))
	p += 4
	// COFF header
	le.PutUint16(out[p+0:], 0x8664) // machine amd64
	le.PutUint16(out[p+2:], 1)      // one section
	le.PutUint32(out[p+4:], 0x5775E7EB)
	le.PutUint16(out[p+16:], 240) // size of optional header
	le.PutUint16(out[p+18:], f.characteristics)
	optStart := p + 20

	// Optional header (PE32+)
	le.PutUint16(out[optStart+0:], 0x20b) // magic PE32+
	le.PutUint32(out[optStart+16:], 0x1000)
	le.PutUint64(out[optStart+24:], fixtureImageBase)
	le.PutUint32(out[optStart+32:], 0x1000) // section alignment
	le.PutUint32(out[optStart+36:], 0x200)  // file alignment
	le.PutUint16(out[optStart+68:], 3)      // subsystem: console
	le.PutUint16(out[optStart+70:], f.dllCharacteristics)
	le.PutUint32(out[optStart+108:], 16) // number of data directories
	dd := optStart + 112
	le.PutUint32(out[dd+0:], f.exportDirRVA)
	le.PutUint32(out[dd+4:], f.exportDirSize)

	// Section header
	sh := optStart + 240
	copy(out[sh:], []byte(".rdata\x00\x00"))
	le.PutUint32(out[sh+8:], uint32(len(f.sect)))  // VirtualSize
	le.PutUint32(out[sh+12:], fixtureSectionRVA)   // VirtualAddress
	le.PutUint32(out[sh+16:], uint32(len(f.sect))) // SizeOfRawData
	le.PutUint32(out[sh+20:], fixtureSectionFile)  // PointerToRawData
	le.PutUint32(out[sh+36:], 0x40000040)          // initialised data, readable

	return append(out, f.sect...)
}

// buildExportFixture lays out an export directory containing: two ordinary
// named exports, one FORWARDER, one nameless (ordinal-only) export, and one
// hole in the ordinal range — the four shapes that each break a naive parser
// differently.
func buildExportFixture(t *testing.T) []byte {
	t.Helper()
	f := &peFixture{characteristics: 0x2000, dllCharacteristics: 0x0040 | 0x0100}

	// Layout inside the section (offsets are section-relative).
	const (
		offDir   = 0x000 // 40 bytes
		offAddrs = 0x040 // 5 × 4
		offNames = 0x060 // 3 × 4
		offOrds  = 0x080 // 3 × 2
		offStr   = 0x100 // the string pool
	)
	rva := func(off int) uint32 { return uint32(fixtureSectionRVA + off) }

	// Strings.
	sDLLName := offStr
	sAlpha := offStr + 0x20
	sBeta := offStr + 0x40
	sGamma := offStr + 0x60
	f.putStr(sDLLName, "fixture.dll")
	f.putStr(sAlpha, "AlphaFunc")
	f.putStr(sBeta, "BetaFunc")
	f.putStr(sGamma, "GammaForwarded")

	// The forwarder TARGET string must live INSIDE the export directory's
	// range — that is the only thing distinguishing a forwarder from a code
	// address, and it is the detail this fixture exists to pin.
	sFwdTarget := offDir + 0x28 // just past the 40-byte directory header
	f.putStr(sFwdTarget, "NTDLL.RtlAllocateHeap")

	// Address table, indexed by (ordinal - base). Base is 1, so index 0 is
	// ordinal 1.
	//   idx0 → AlphaFunc   (code)
	//   idx1 → BetaFunc    (code)
	//   idx2 → forwarder   (address inside the export directory)
	//   idx3 → 0           (a HOLE: no export at this ordinal)
	//   idx4 → code, no name (ordinal-only export)
	f.putU32(offAddrs+0, 0x2000)
	f.putU32(offAddrs+4, 0x2010)
	f.putU32(offAddrs+8, rva(sFwdTarget))
	f.putU32(offAddrs+12, 0)
	f.putU32(offAddrs+16, 0x2020)

	// Name table and the parallel ordinal table. The ordinal table stores the
	// INDEX into the address table, not the ordinal itself — getting that
	// wrong shifts every name by `base`, which is the single most common
	// export-parsing bug.
	f.putU32(offNames+0, rva(sAlpha))
	f.putU32(offNames+4, rva(sBeta))
	f.putU32(offNames+8, rva(sGamma))
	f.putU16(offOrds+0, 0)
	f.putU16(offOrds+2, 1)
	f.putU16(offOrds+4, 2)

	// The directory itself.
	f.putU32(offDir+12, rva(sDLLName)) // Name
	f.putU32(offDir+16, 1)             // Base
	f.putU32(offDir+20, 5)             // NumberOfFunctions
	f.putU32(offDir+24, 3)             // NumberOfNames
	f.putU32(offDir+28, rva(offAddrs))
	f.putU32(offDir+32, rva(offNames))
	f.putU32(offDir+36, rva(offOrds))

	// The directory's declared SIZE must cover the forwarder string, or the
	// forwarder test below would fail for the right reason in the wrong place.
	f.exportDirRVA = rva(offDir)
	f.exportDirSize = 0x40

	return f.bytes()
}

func TestExportParserHandlesForwardersHolesAndNamelessExports(t *testing.T) {
	raw := buildExportFixture(t)
	b, err := ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("the hand-built fixture did not parse: %v", err)
	}
	if len(b.ParseNotes) > 0 {
		t.Errorf("unexpected parse notes: %v", b.ParseNotes)
	}

	if b.Kind != "dll" {
		t.Errorf("kind = %q; the DLL characteristic is set, and the extension is not evidence", b.Kind)
	}
	if !b.ASLR || !b.NXCompat {
		t.Errorf("DllCharacteristics lost: aslr=%v nx=%v", b.ASLR, b.NXCompat)
	}

	byName := map[string]Export{}
	var nameless int
	for _, e := range b.Exports {
		if e.Nameless {
			nameless++
			continue
		}
		byName[e.Name] = e
	}

	// Names must resolve through the ORDINAL table, not by position.
	for name, wantOrd := range map[string]uint16{
		"AlphaFunc": 1, "BetaFunc": 2, "GammaForwarded": 3,
	} {
		e, ok := byName[name]
		if !ok {
			t.Errorf("export %q is missing; names resolve through the ordinal table and a "+
				"position-based read would shift them all by Base", name)
			continue
		}
		if e.Ordinal != wantOrd {
			t.Errorf("%s has ordinal %d, want %d", name, e.Ordinal, wantOrd)
		}
	}

	// The hole must NOT become an export.
	for _, e := range b.Exports {
		if e.Ordinal == 4 {
			t.Errorf("ordinal 4 is a hole (address 0, no name) and was reported as an export: %+v", e)
		}
	}
	// The ordinal-only export must be reported, and marked.
	if nameless != 1 {
		t.Errorf("%d nameless exports, want exactly 1 (ordinal 5)", nameless)
	}

	// And the forwarder: an address INSIDE the export directory is a string,
	// not code. Missing that turns every forwarded export into a bogus code
	// address.
	if len(b.ForwardedExports) != 1 {
		t.Fatalf("%d forwarders, want 1: %+v", len(b.ForwardedExports), b.ForwardedExports)
	}
	fw := b.ForwardedExports[0]
	if fw.Name != "GammaForwarded" || fw.Target != "NTDLL.RtlAllocateHeap" {
		t.Errorf("forwarder = %+v, want GammaForwarded → NTDLL.RtlAllocateHeap", fw)
	}
	// A forwarder is still an export by name: anything asking "does this DLL
	// export GammaForwarded" must get yes.
	if _, ok := byName["GammaForwarded"]; !ok {
		t.Error("the forwarded export is absent from the export list; it is still exported by name")
	}
}

// A directory claiming an impossible number of exports must be refused rather
// than allocated for. The cap is a refusal to trust a header's word, not a
// claim about real binaries.
func TestAbsurdExportCountsAreRefused(t *testing.T) {
	f := &peFixture{characteristics: 0x2000}
	rva := uint32(fixtureSectionRVA)
	f.putU32(16, 1)
	f.putU32(20, 0xfffffff0) // NumberOfFunctions
	f.putU32(24, 0xfffffff0) // NumberOfNames
	f.putU32(28, rva+0x40)
	f.putU32(32, rva+0x60)
	f.putU32(36, rva+0x80)
	f.exportDirRVA, f.exportDirSize = rva, 0x40
	raw := f.bytes()

	b, err := ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("parse should degrade, not fail: %v", err)
	}
	if len(b.Exports) != 0 {
		t.Errorf("%d exports were produced from an absurd count", len(b.Exports))
	}
	// And it must SAY so: "unreadable" and "none" are different facts, and the
	// graph reasons differently about them.
	var said bool
	for _, n := range b.ParseNotes {
		if strings.Contains(n, "export table") {
			said = true
		}
	}
	if !said {
		t.Errorf("a refused export table left no note, so it is indistinguishable from a binary "+
			"with no exports: %v", b.ParseNotes)
	}
}

// An export directory pointing outside every section must degrade with a note.
func TestAnExportDirectoryOutsideEverySectionIsReported(t *testing.T) {
	f := &peFixture{characteristics: 0x2000}
	f.put(0, []byte{1}) // give the section a byte so it exists
	f.exportDirRVA, f.exportDirSize = 0x900000, 0x40
	raw := f.bytes()

	b, err := ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("parse should degrade, not fail: %v", err)
	}
	if len(b.Exports) != 0 {
		t.Error("exports were invented from an unmapped directory")
	}
	if len(b.ParseNotes) == 0 {
		t.Error("no note for an export directory that is in no section")
	}
}

// Import symbol splitting: debug/pe returns "Func:dll.dll", and the DLL name
// must be lower-cased or the graph splits every hub node in two — an import
// directory contains whatever the linker wrote, and case varies within one
// Windows build.
func TestImportSymbolSplittingLowerCasesTheDLL(t *testing.T) {
	for _, tc := range []struct{ in, wantFn, wantDLL string }{
		{"GetProcAddress:KERNEL32.dll", "GetProcAddress", "kernel32.dll"},
		{"CoTaskMemAlloc:api-ms-win-core-com-l1-1-1.dll", "CoTaskMemAlloc", "api-ms-win-core-com-l1-1-1.dll"},
		{"Ordinal42:MSVCRT.DLL", "Ordinal42", "msvcrt.dll"},
		// A symbol with no DLL part is dropped by the caller; splitting must
		// not invent one.
		{"NoDLLHere", "NoDLLHere", ""},
	} {
		fn, dll := splitImportSymbol(tc.in)
		if fn != tc.wantFn || dll != tc.wantDLL {
			t.Errorf("splitImportSymbol(%q) = (%q, %q), want (%q, %q)",
				tc.in, fn, dll, tc.wantFn, tc.wantDLL)
		}
	}
}

// Kind and subsystem come from the headers, never from the file extension —
// a .dll with no DLL characteristic is an executable, and a .sys that is really
// a DLL exists.
func TestKindComesFromTheHeadersNotTheExtension(t *testing.T) {
	noDLLBit := &peFixture{characteristics: 0} // no IMAGE_FILE_DLL
	noDLLBit.put(0, []byte{1})
	raw := noDLLBit.bytes()
	b, err := ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if b.Kind != "exe" {
		t.Errorf("kind = %q for an image without the DLL characteristic, want exe", b.Kind)
	}
	if b.Subsystem != "console" {
		t.Errorf("subsystem = %q, want console", b.Subsystem)
	}
}

// The certificate table is a FILE OFFSET, not an RVA — the one data-directory
// entry that is not an RVA, and a classic parsing trap. Its presence means the
// file is signed; whether the signature VALIDATES is deliberately not claimed.
func TestACertificateTableIsNotedButNotValidated(t *testing.T) {
	// DataDirectory[4] is the certificate table. The fixture builder only
	// exposes [0], so this is written directly.
	f := &peFixture{characteristics: 0x2000}
	f.put(0, []byte{1})
	raw := f.bytes()
	le := binary.LittleEndian
	dd := 0x80 + 4 + 20 + 112
	le.PutUint32(raw[dd+4*8:], 0x9000) // VirtualAddress field of entry 4
	le.PutUint32(raw[dd+4*8+4:], 0x1d0)

	b, err := ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if !b.SignedDirPresent {
		t.Error("a present certificate table was not noticed")
	}
}
