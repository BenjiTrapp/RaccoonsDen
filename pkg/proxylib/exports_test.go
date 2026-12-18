package proxylib

// Fixtures: pegraph.Parse reads real files from disk, so these tests need
// genuine PE bytes on disk rather than an in-memory stand-in. The builder
// below is the smallest PE debug/pe and pegraph's own hand-rolled export
// and delay-import parsers will accept. It mirrors pkg/pegraph/pe_test.go's
// own fixture, which cannot be reused directly because its builder type is
// unexported — and this package has a different directory shape to build
// (exports here, imports and delay-imports there) anyway.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fixtureSectionRVA  = 0x1000
	fixtureSectionFile = 0x400
	fixtureImageBase   = 0x180000000
)

// peFixture assembles a minimal but structurally valid 64-bit PE with one
// section and whatever export/import/delay-import directories the caller
// lays out in it.
type peFixture struct {
	sect                        []byte
	exportDirRVA, exportDirSize uint32
	importDirRVA, importDirSize uint32
	delayDirRVA, delayDirSize   uint32
}

func (f *peFixture) put(off int, b []byte) {
	for len(f.sect) < off+len(b) {
		f.sect = append(f.sect, 0)
	}
	copy(f.sect[off:], b)
}

func (f *peFixture) putU16(off int, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	f.put(off, b[:])
}

func (f *peFixture) putU32(off int, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	f.put(off, b[:])
}

func (f *peFixture) putU64(off int, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	f.put(off, b[:])
}

func (f *peFixture) putStr(off int, s string) {
	f.put(off, append([]byte(s), 0))
}

func (f *peFixture) rva(off int) uint32 { return uint32(fixtureSectionRVA + off) }

func (f *peFixture) bytes() []byte {
	le := binary.LittleEndian
	out := make([]byte, fixtureSectionFile)

	// DOS header: only e_lfanew at 0x3c matters.
	copy(out[0:], []byte{'M', 'Z'})
	le.PutUint32(out[0x3c:], 0x80)

	p := 0x80
	copy(out[p:], []byte("PE\x00\x00"))
	p += 4
	le.PutUint16(out[p+0:], 0x8664)  // machine amd64
	le.PutUint16(out[p+2:], 1)       // one section
	le.PutUint16(out[p+16:], 240)    // size of optional header
	le.PutUint16(out[p+18:], 0x2000) // characteristics: DLL
	optStart := p + 20

	le.PutUint16(out[optStart+0:], 0x20b) // magic PE32+
	le.PutUint32(out[optStart+16:], 0x1000)
	le.PutUint64(out[optStart+24:], fixtureImageBase)
	le.PutUint32(out[optStart+32:], 0x1000) // section alignment
	le.PutUint32(out[optStart+36:], 0x200)  // file alignment
	le.PutUint16(out[optStart+68:], 3)      // subsystem: console
	le.PutUint32(out[optStart+108:], 16)    // number of data directories
	dd := optStart + 112
	le.PutUint32(out[dd+0*8:], f.exportDirRVA)
	le.PutUint32(out[dd+0*8+4:], f.exportDirSize)
	le.PutUint32(out[dd+1*8:], f.importDirRVA)
	le.PutUint32(out[dd+1*8+4:], f.importDirSize)
	le.PutUint32(out[dd+13*8:], f.delayDirRVA)
	le.PutUint32(out[dd+13*8+4:], f.delayDirSize)

	sh := optStart + 240
	copy(out[sh:], []byte(".rdata\x00\x00"))
	le.PutUint32(out[sh+8:], uint32(len(f.sect)))  // VirtualSize
	le.PutUint32(out[sh+12:], fixtureSectionRVA)   // VirtualAddress
	le.PutUint32(out[sh+16:], uint32(len(f.sect))) // SizeOfRawData
	le.PutUint32(out[sh+20:], fixtureSectionFile)  // PointerToRawData
	le.PutUint32(out[sh+36:], 0x40000040)          // initialised data, readable

	return append(out, f.sect...)
}

func writeFixture(t *testing.T, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write fixture %s: %v", name, err)
	}
	return path
}

// ── export directory fixtures (the "genuine library" side) ─────────────

type exportEntry struct {
	name     string
	nameless bool
}

// buildExportFixture lays out an export directory with one entry per e,
// ordinals starting at base — named entries resolve through the name/
// ordinal tables exactly as pkg/pegraph requires, and a nameless entry
// (address set, no name) is reachable only by ordinal.
func buildExportFixture(base uint32, entries []exportEntry) []byte {
	f := &peFixture{}
	const (
		offAddrs = 0x040
		offNames = 0x0c0
		offOrds  = 0x140
		offStr   = 0x200
	)
	var numNames uint32
	strOff := offStr
	for i, e := range entries {
		// A code address well outside the export directory's own range
		// ([fixtureSectionRVA, fixtureSectionRVA+0x40)), so it is never
		// mistaken for a forwarder string.
		f.putU32(offAddrs+i*4, 0x3000+uint32(i)*0x10)
		if !e.nameless {
			nameOff := strOff
			f.putStr(nameOff, e.name)
			strOff += 0x20
			f.putU32(offNames+int(numNames)*4, f.rva(nameOff))
			f.putU16(offOrds+int(numNames)*2, uint16(i)) // index into the address table
			numNames++
		}
	}
	f.putU32(0+16, base)                 // Base
	f.putU32(0+20, uint32(len(entries))) // NumberOfFunctions
	f.putU32(0+24, numNames)             // NumberOfNames
	f.putU32(0+28, f.rva(offAddrs))
	f.putU32(0+32, f.rva(offNames))
	f.putU32(0+36, f.rva(offOrds))
	f.exportDirRVA = f.rva(0)
	f.exportDirSize = 0x40
	return f.bytes()
}

// buildNoExportsFixture is a PE with no export directory at all — distinct
// from one with an empty export list, which pegraph cannot produce anyway;
// this is the shape a genuine library with zero exports actually has.
func buildNoExportsFixture() []byte {
	f := &peFixture{}
	f.put(0, []byte{0}) // give the section a byte so it exists
	return f.bytes()
}

// ── import-table fixtures (the "host binary" side) ──────────────────────

// buildImportFixture lays out one ordinary (non-delay) import descriptor
// for dll, naming each of functionNames. This exercises debug/pe's own
// IMAGE_IMPORT_DESCRIPTOR walk, which is what pegraph's Binary.Imports
// comes from.
func buildImportFixture(dll string, functionNames []string) []byte {
	f := &peFixture{}
	const (
		offIDT     = 0x000 // one descriptor (20 bytes) + a zero terminator
		offThunks  = 0x040
		offStrings = 0x100
	)
	strOff := offStrings
	sDLL := strOff
	f.putStr(sDLL, dll)
	strOff += 0x20

	for i, name := range functionNames {
		hintName := strOff
		f.putU16(hintName, 0) // hint, unused by the parser
		f.putStr(hintName+2, name)
		f.putU64(offThunks+i*8, uint64(f.rva(hintName)))
		strOff += 0x20
	}

	f.putU32(offIDT+0, f.rva(offThunks))  // OriginalFirstThunk
	f.putU32(offIDT+12, f.rva(sDLL))      // Name
	f.putU32(offIDT+16, f.rva(offThunks)) // FirstThunk

	f.importDirRVA = f.rva(offIDT)
	f.importDirSize = 40
	return f.bytes()
}

// buildDelayImportOrdinalFixture lays out one delay-import descriptor for
// dll whose single thunk entry is an ORDINAL, not a name — the shape
// pegraph's readThunkNames renders as "#<ordinal>" rather than dropping,
// which is the whole reason pegraph.Import.Functions documents that form.
func buildDelayImportOrdinalFixture(dll string, ordinal uint16) []byte {
	f := &peFixture{}
	const (
		offDIDT   = 0x000 // one descriptor (32 bytes) + a zero terminator
		offThunks = 0x080
		offStr    = 0x100
	)
	sDLL := offStr
	f.putStr(sDLL, dll)

	const ordinalFlag64 = uint64(1) << 63
	f.putU64(offThunks, ordinalFlag64|uint64(ordinal))

	f.putU32(offDIDT+0, 1)                 // attrs: bit 0 set — RVA-based
	f.putU32(offDIDT+4, f.rva(sDLL))       // Name RVA
	f.putU32(offDIDT+16, f.rva(offThunks)) // name table RVA (the thunk array)

	f.delayDirRVA = f.rva(offDIDT)
	f.delayDirSize = 64
	return f.bytes()
}

// buildHostImportingBothStaticallyAndByDelay builds a host binary that
// imports dll through BOTH tables at once, in the same file — e.g. two
// linked libraries that each pull in the same DLL, one of them statically
// and the other delay-loaded. Each table asks for a different function, so
// a correct reader must union them rather than let one shadow the other.
func buildHostImportingBothStaticallyAndByDelay(dll, staticFn string, delayOrdinal uint16) []byte {
	f := &peFixture{}

	// The static import: dll!staticFn, laid out exactly as
	// buildImportFixture does.
	const (
		offIDT     = 0x000
		offThunks  = 0x040
		offStrings = 0x100
	)
	sDLL := offStrings
	f.putStr(sDLL, dll)
	hintName := offStrings + 0x20
	f.putU16(hintName, 0)
	f.putStr(hintName+2, staticFn)
	f.putU64(offThunks, uint64(f.rva(hintName)))
	f.putU32(offIDT+0, f.rva(offThunks))
	f.putU32(offIDT+12, f.rva(sDLL))
	f.putU32(offIDT+16, f.rva(offThunks))
	f.importDirRVA = f.rva(offIDT)
	f.importDirSize = 40

	// The delay import: dll!#<delayOrdinal>, laid out exactly as
	// buildDelayImportOrdinalFixture does, but shifted well past the
	// static import's region so neither parser's walk wanders into the
	// other's bytes.
	const (
		offDIDT        = 0x200
		offDelayThunks = 0x280
		offDelayStr    = 0x300
	)
	sDelayDLL := offDelayStr
	f.putStr(sDelayDLL, dll)
	const ordinalFlag64 = uint64(1) << 63
	f.putU64(offDelayThunks, ordinalFlag64|uint64(delayOrdinal))
	f.putU32(offDIDT+0, 1)
	f.putU32(offDIDT+4, f.rva(sDelayDLL))
	f.putU32(offDIDT+16, f.rva(offDelayThunks))
	f.delayDirRVA = f.rva(offDIDT)
	f.delayDirSize = 64

	return f.bytes()
}

// buildUnreadableExportsFixture declares an export directory (size > 0,
// so pegraph attempts to parse it) whose RVA lands outside every section —
// the same shape as pkg/pegraph/pe_test.go's own
// TestAnExportDirectoryOutsideEverySectionIsReported. pegraph cannot read
// it, notes "export table: …" in ParseNotes, and leaves Exports empty —
// which must NOT read as "this library exports nothing."
func buildUnreadableExportsFixture() []byte {
	f := &peFixture{}
	f.put(0, []byte{0}) // give the section a byte so it exists
	f.exportDirRVA, f.exportDirSize = 0x900000, 0x40
	return f.bytes()
}

// buildUnreadableImportsFixture declares one import descriptor whose
// OriginalFirstThunk points far outside the section's actual bytes.
// debug/pe's own thunk walk returns "original first thunk doesn't fit
// within data seek", which pegraph notes as "import table: …" rather than
// swallowing into an empty Imports list — which must NOT read as "this
// host does not import anything." The DLL name is deliberately never
// written: the seek check fails before pegraph would ever read it.
func buildUnreadableImportsFixture() []byte {
	f := &peFixture{}
	const offIDT = 0x000
	f.putU32(offIDT+0, f.rva(0)+0x900000) // OriginalFirstThunk: unreachable
	// FirstThunk at +16 is not read by this error path; it exists only to
	// extend the section to a full 20-byte IMAGE_IMPORT_DESCRIPTOR. Without
	// it the section is 4 bytes long, debug/pe's directory loop (which
	// requires len(d) >= 20 per entry) sees zero entries rather than one
	// unreachable one, and the whole point of this fixture — a descriptor
	// that exists but cannot be walked — is lost.
	f.putU32(offIDT+16, 0)
	f.importDirRVA = f.rva(offIDT)
	f.importDirSize = 40
	return f.bytes()
}

// ── the tests ─────────────────────────────────────────────────────────

func TestForwardModeReadsExportsFromTheGenuineLibrary(t *testing.T) {
	raw := buildExportFixture(1, []exportEntry{{name: "AlphaFunc"}, {name: "BetaFunc"}})
	path := writeFixture(t, "genuine.dll", raw)

	got, err := ExportsToSatisfy(Request{Mode: ModeForward, Genuine: path})
	if err != nil {
		t.Fatalf("ExportsToSatisfy: %v", err)
	}
	want := map[string]WantedExport{
		"AlphaFunc": {Name: "AlphaFunc", Ordinal: 1},
		"BetaFunc":  {Name: "BetaFunc", Ordinal: 2},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d exports, want %d: %+v", len(got), len(want), got)
	}
	for _, e := range got {
		w, ok := want[e.Name]
		if !ok {
			t.Errorf("unexpected export %+v", e)
			continue
		}
		if e != w {
			t.Errorf("export %q = %+v, want %+v", e.Name, e, w)
		}
	}
}

func TestForwardModeKeepsAnOrdinalOnlyExportsOrdinal(t *testing.T) {
	// base=10 so the nameless export's ordinal (11) cannot be confused with
	// its position in the entries slice (1) or its count (2).
	raw := buildExportFixture(10, []exportEntry{{name: "Keep"}, {nameless: true}})
	path := writeFixture(t, "genuine.dll", raw)

	got, err := ExportsToSatisfy(Request{Mode: ModeForward, Genuine: path})
	if err != nil {
		t.Fatalf("ExportsToSatisfy: %v", err)
	}
	var found bool
	for _, e := range got {
		if e.Nameless {
			found = true
			if e.Ordinal != 11 {
				t.Errorf("nameless export ordinal = %d, want 11 (base 10 + index 1)", e.Ordinal)
			}
			if e.Name != "" {
				t.Errorf("nameless export has Name = %q, want empty", e.Name)
			}
		}
	}
	if !found {
		t.Errorf("the ordinal-only export was dropped entirely: %+v", got)
	}
}

func TestForwardModeWithNoExportsIsANamedFailure(t *testing.T) {
	path := writeFixture(t, "genuine.dll", buildNoExportsFixture())

	got, err := ExportsToSatisfy(Request{Mode: ModeForward, Genuine: path})
	if err == nil {
		t.Fatalf("expected an error for a genuine library with no exports, got %+v", got)
	}
	if got != nil {
		t.Errorf("exports returned alongside the error: %+v", got)
	}
}

func TestStubModeReadsExportsFromTheHostBinarysImportTable(t *testing.T) {
	raw := buildImportFixture("proxytarget.dll", []string{"Bar", "Baz"})
	path := writeFixture(t, "host.exe", raw)

	// Mixed case on purpose: the match must be case-insensitive.
	got, err := ExportsToSatisfy(Request{Mode: ModeStub, HostBinary: path, ProxyName: "PROXYTARGET.dll"})
	if err != nil {
		t.Fatalf("ExportsToSatisfy: %v", err)
	}
	want := map[string]bool{"Bar": true, "Baz": true}
	if len(got) != len(want) {
		t.Fatalf("got %d wanted exports, want %d: %+v", len(got), len(want), got)
	}
	for _, e := range got {
		if !want[e.Name] || e.Nameless {
			t.Errorf("unexpected wanted export %+v", e)
		}
	}
}

func TestStubModeParsesAnOrdinalOnlyImportIntoNamelessAndItsOrdinal(t *testing.T) {
	raw := buildDelayImportOrdinalFixture("proxytarget.dll", 5)
	path := writeFixture(t, "host.exe", raw)

	got, err := ExportsToSatisfy(Request{Mode: ModeStub, HostBinary: path, ProxyName: "proxytarget.dll"})
	if err != nil {
		t.Fatalf("ExportsToSatisfy: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d wanted exports, want 1: %+v", len(got), got)
	}
	want := WantedExport{Ordinal: 5, Nameless: true}
	if got[0] != want {
		t.Errorf("got %+v, want %+v — the ordinal-only import's \"#5\" rendering was not parsed back "+
			"into its ordinal", got[0], want)
	}
}

func TestStubModeWithNoImportOfTheTargetNameIsANamedFailure(t *testing.T) {
	raw := buildImportFixture("other.dll", []string{"Whatever"})
	path := writeFixture(t, "host.exe", raw)

	got, err := ExportsToSatisfy(Request{Mode: ModeStub, HostBinary: path, ProxyName: "proxytarget.dll"})
	if err == nil {
		t.Fatalf("expected an error: the host binary does not import proxytarget.dll at all, got %+v", got)
	}
	if got != nil {
		t.Errorf("exports returned alongside the error: %+v", got)
	}
}

// The two empty cases must read differently: a genuine library with zero
// exports and a host binary that never imports the target name are
// different failures, and collapsing their error text would make them
// indistinguishable to anyone debugging a failed build.
func TestForwardAndStubEmptyFailuresReadDifferently(t *testing.T) {
	_, forwardErr := ExportsToSatisfy(Request{Mode: ModeForward, Genuine: writeFixture(t, "genuine.dll", buildNoExportsFixture())})
	_, stubErr := ExportsToSatisfy(Request{
		Mode:       ModeStub,
		HostBinary: writeFixture(t, "host.exe", buildImportFixture("other.dll", []string{"Whatever"})),
		ProxyName:  "proxytarget.dll",
	})
	if forwardErr == nil || stubErr == nil {
		t.Fatalf("expected both to fail: forward=%v stub=%v", forwardErr, stubErr)
	}
	if forwardErr.Error() == stubErr.Error() {
		t.Errorf("ModeForward's and ModeStub's empty-case errors read identically: %q", forwardErr.Error())
	}
}

// Finding 1 (review round): Imports and DelayImports must be UNIONED, not
// have one fall back to the other only when the first has no entry. A host
// can link two libraries that both pull in the same DLL — one statically,
// one delay-loaded — each then asking for a different function. A
// fallback would silently drop the delay-imported name whenever the
// static table already had an entry for the DLL.
func TestStubModeUnionsStaticAndDelayImportsOfTheSameDLL(t *testing.T) {
	raw := buildHostImportingBothStaticallyAndByDelay("proxytarget.dll", "Bar", 7)
	path := writeFixture(t, "host.exe", raw)

	got, err := ExportsToSatisfy(Request{Mode: ModeStub, HostBinary: path, ProxyName: "proxytarget.dll"})
	if err != nil {
		t.Fatalf("ExportsToSatisfy: %v", err)
	}
	var haveStaticBar, haveDelayOrdinal7 bool
	for _, e := range got {
		switch {
		case e.Name == "Bar" && !e.Nameless:
			haveStaticBar = true
		case e.Nameless && e.Ordinal == 7:
			haveDelayOrdinal7 = true
		}
	}
	if !haveStaticBar {
		t.Errorf("the statically-imported name Bar is missing from %+v — DelayImports having an "+
			"entry must not shadow the static table", got)
	}
	if !haveDelayOrdinal7 {
		t.Errorf("the delay-imported ordinal 7 is missing from %+v — once the static table had an "+
			"entry for the DLL, DelayImports was never even consulted (the fallback bug this test "+
			"guards against)", got)
	}
}

// Finding 2 (review round): pegraph.Parse does not error on a corrupt
// export directory — it records a ParseNote and leaves Exports empty, so
// "unreadable" and "genuinely has no exports" must not collapse into the
// same error text.
func TestForwardModeDistinguishesUnreadableExportsFromNoExports(t *testing.T) {
	_, readablyEmptyErr := ExportsToSatisfy(Request{
		Mode:    ModeForward,
		Genuine: writeFixture(t, "genuine.dll", buildNoExportsFixture()),
	})
	_, unreadableErr := ExportsToSatisfy(Request{
		Mode:    ModeForward,
		Genuine: writeFixture(t, "genuine.dll", buildUnreadableExportsFixture()),
	})
	if readablyEmptyErr == nil || unreadableErr == nil {
		t.Fatalf("expected both to fail: readablyEmpty=%v unreadable=%v", readablyEmptyErr, unreadableErr)
	}
	if !strings.Contains(readablyEmptyErr.Error(), "exports nothing") {
		t.Errorf("readably-empty error = %q, want it to say the library exports nothing",
			readablyEmptyErr.Error())
	}
	if strings.Contains(unreadableErr.Error(), "exports nothing") {
		t.Errorf("unreadable error = %q — claims the library \"exports nothing\" about a directory "+
			"that was never successfully read", unreadableErr.Error())
	}
	if !strings.Contains(unreadableErr.Error(), "could not read") {
		t.Errorf("unreadable error = %q, want it to say the export table could not be read",
			unreadableErr.Error())
	}
}

// Same distinction, ModeStub side: "the host does not import this name"
// and "the host's import table could not be read" must not collapse.
func TestStubModeDistinguishesUnreadableImportsFromNoMatchingImport(t *testing.T) {
	_, noMatchErr := ExportsToSatisfy(Request{
		Mode:       ModeStub,
		HostBinary: writeFixture(t, "host.exe", buildImportFixture("other.dll", []string{"Whatever"})),
		ProxyName:  "proxytarget.dll",
	})
	_, unreadableErr := ExportsToSatisfy(Request{
		Mode:       ModeStub,
		HostBinary: writeFixture(t, "host.exe", buildUnreadableImportsFixture()),
		ProxyName:  "proxytarget.dll",
	})
	if noMatchErr == nil || unreadableErr == nil {
		t.Fatalf("expected both to fail: noMatch=%v unreadable=%v", noMatchErr, unreadableErr)
	}
	if !strings.Contains(noMatchErr.Error(), "does not import") {
		t.Errorf("no-match error = %q, want it to say the host does not import the name",
			noMatchErr.Error())
	}
	if strings.Contains(unreadableErr.Error(), "does not import") {
		t.Errorf("unreadable error = %q — claims the host \"does not import\" a table that was "+
			"never successfully read", unreadableErr.Error())
	}
	if !strings.Contains(unreadableErr.Error(), "could not read") {
		t.Errorf("unreadable error = %q, want it to say the import table could not be read",
			unreadableErr.Error())
	}
}
