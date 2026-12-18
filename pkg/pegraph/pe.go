// Package pegraph builds and queries the import/export dependency graph of
// Windows PE binaries, and answers the attack-surface questions that graph
// makes possible.
//
// THREE SOURCES OF DATA, because they answer different questions:
//
//	the target    the rascal collects import/export tables from the PEs that
//	              are actually on the victim — System32 AND third-party
//	              software. This is the one that matters operationally: a
//	              generic System32 graph is the same everywhere, while the
//	              useful sideload candidates live in whatever the organisation
//	              installed.
//	the operator  files supplied locally, parsed in the console. Offline, no
//	              implant, and the way to study a build before touching it.
//	Microsoft     binaries fetched through Winbindex's index from the public
//	              symbol server. Reproducible per Windows build — and egress to
//	              Microsoft that is attributable to whoever runs it, which is
//	              why it is never automatic.
//
// WHAT WINBINDEX DOES AND DOES NOT GIVE US, measured rather than assumed: its
// index carries per-hash file metadata only — md5/sha1/sha256, size, version,
// description, machineType, signingStatus, timestamp — plus which Windows
// versions and KB updates each hash appeared in (956 distinct hashes for
// kernel32.dll alone). It carries NO import or export data whatsoever. So the
// graph has to be parsed here, and Winbindex is the enrichment: given a binary,
// which builds is this exact hash present in, was it signed there, and which
// update introduced it.
//
// PE PARSING IS DONE BY HAND where Go's debug/pe cannot help, and the division
// is measured:
//
//	ImportedSymbols()    works, and returns "Symbol:dll.dll" strings
//	ImportedLibraries()  returns an EMPTY list — effectively unimplemented in
//	                     the standard library, so the DLL set is derived from
//	                     the symbol strings instead
//	exports              not provided at all; parsed here from DataDirectory[0]
//	delay imports        not provided at all; parsed here from DataDirectory[13]
package pegraph

import (
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Binary is everything this package reads out of one PE.
type Binary struct {
	// Name is the file name as it will be referenced by other binaries'
	// import tables, lower-cased — an import directory writes whatever the
	// linker put there, and "KERNEL32.dll" and "kernel32.dll" are the same
	// file. Keeping the case would split every hub node in the graph.
	Name string `json:"name"`
	// Path is where it was found, when that is known.
	Path string `json:"path,omitempty"`
	// Machine is the PE machine type ("amd64", "386", "arm64").
	Machine string `json:"machine,omitempty"`
	// Kind is "exe", "dll" or "sys", decided by the PE characteristics and the
	// subsystem rather than by the file extension — a .dll with no DLL
	// characteristic is an executable, and an extension is not evidence.
	Kind string `json:"kind,omitempty"`
	// Subsystem distinguishes a console binary from a GUI one, which matters
	// for proxy execution: a GUI subsystem binary launched from a console
	// shows no window.
	Subsystem string `json:"subsystem,omitempty"`

	Imports      []Import `json:"imports,omitempty"`
	DelayImports []Import `json:"delay_imports,omitempty"`
	Exports      []Export `json:"exports,omitempty"`

	// ForwardedExports are exports that resolve to another DLL entirely. They
	// are the reason an import graph is not a call graph: ntdll forwards
	// hundreds of names, so an import of kernel32!X may execute in ntdll.
	ForwardedExports []Forward `json:"forwarded_exports,omitempty"`

	// Flags read from the PE that change how it can be abused.
	ASLR             bool `json:"aslr,omitempty"`            // DYNAMIC_BASE
	NXCompat         bool `json:"nx,omitempty"`              // NX_COMPAT
	CFGuard          bool `json:"cf_guard,omitempty"`        // GUARD_CF
	HighEntropyVA    bool `json:"high_entropy_va,omitempty"` // 64-bit ASLR
	SignedDirPresent bool `json:"has_signature,omitempty"`   // a certificate table exists
	// Size and Timestamp come straight from the file and the header, so a
	// collected report can be matched against Winbindex without re-reading
	// the binary.
	Size      int64  `json:"size,omitempty"`
	Timestamp uint32 `json:"timestamp,omitempty"`
	SHA256    string `json:"sha256,omitempty"`

	// ExportCount is how many exports the directory held, set when a
	// collection tier dropped the list. Same reason as Import.FunctionCount:
	// a trimmed report must not read as an empty one.
	ExportCount int `json:"export_count,omitempty"`

	// ParseNotes records what could not be read and why. A binary whose
	// export directory is unreadable must not look like a binary with no
	// exports.
	ParseNotes []string `json:"parse_notes,omitempty"`
}

// Exported returns how many names this image offers, whether or not the list
// itself was carried.
func (b *Binary) Exported() int {
	if b.ExportCount > 0 {
		return b.ExportCount
	}
	return len(b.Exports)
}

// Import is one DLL an image depends on, with the names it takes from it.
type Import struct {
	DLL string `json:"dll"`
	// Functions are the imported names. An ordinal-only import has no name, so
	// it appears as "#<ordinal>" — which is itself worth seeing, because
	// ordinal imports break when the exporting DLL is rebuilt and are a strong
	// hint of a private or legacy dependency.
	Functions []string `json:"functions,omitempty"`
	// FunctionCount is how many names the import directory actually held. It
	// is set when a collection tier DROPPED some of them, so "3 functions
	// carried, 212 bound" stays distinguishable from "binds 3 functions" —
	// otherwise a trimmed report silently understates a dependency.
	FunctionCount int `json:"function_count,omitempty"`
}

// Bound returns how many names this import really binds, whether or not the
// names themselves were carried.
func (i Import) Bound() int {
	if i.FunctionCount > 0 {
		return i.FunctionCount
	}
	return len(i.Functions)
}

// Export is one name an image offers.
type Export struct {
	Name    string `json:"name,omitempty"`
	Ordinal uint16 `json:"ordinal"`
	// Nameless is true for an export reachable only by ordinal.
	Nameless bool `json:"nameless,omitempty"`
}

// Forward is an export that resolves elsewhere.
type Forward struct {
	Name string `json:"name"`
	// Target is the raw forwarder string, "NTDLL.RtlAllocateHeap" style.
	Target string `json:"target"`
}

// Parse reads one PE from disk.
func Parse(path string) (*Binary, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	b, err := ParseReader(f, st.Size())
	if err != nil {
		return nil, err
	}
	// The hash is computed here and not in ParseReader, because it is the ONLY
	// thing that identifies a file rather than a name — Winbindex indexes
	// hundreds of revisions per file name, and matching by name or even by
	// (timestamp, size) is measurably ambiguous. Without this, the enrichment
	// can never reach its exact rung.
	if _, serr := f.Seek(0, io.SeekStart); serr == nil {
		h := sha256.New()
		if _, cerr := io.Copy(h, f); cerr == nil {
			b.SHA256 = hex.EncodeToString(h.Sum(nil))
		} else {
			b.ParseNotes = append(b.ParseNotes, "sha256 could not be computed: "+cerr.Error())
		}
	}
	b.Path = path
	if b.Name == "" {
		b.Name = strings.ToLower(baseName(path))
	}
	b.Size = st.Size()
	return b, nil
}

// ParseReader reads a PE from a ReaderAt.
func ParseReader(r io.ReaderAt, size int64) (*Binary, error) {
	pf, err := pe.NewFile(r)
	if err != nil {
		return nil, fmt.Errorf("not a PE: %w", err)
	}
	defer pf.Close()

	b := &Binary{Size: size}
	b.Machine = machineName(pf.Machine)
	b.Timestamp = pf.FileHeader.TimeDateStamp

	// Kind from the characteristics, not the extension.
	const imageFileDLL = 0x2000
	if pf.FileHeader.Characteristics&imageFileDLL != 0 {
		b.Kind = "dll"
	} else {
		b.Kind = "exe"
	}

	var dirs []pe.DataDirectory
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dirs = oh.DataDirectory[:]
		b.Subsystem = subsystemName(oh.Subsystem)
		b.ASLR = oh.DllCharacteristics&0x0040 != 0
		b.NXCompat = oh.DllCharacteristics&0x0100 != 0
		b.CFGuard = oh.DllCharacteristics&0x4000 != 0
		b.HighEntropyVA = oh.DllCharacteristics&0x0020 != 0
	case *pe.OptionalHeader32:
		dirs = oh.DataDirectory[:]
		b.Subsystem = subsystemName(oh.Subsystem)
		b.ASLR = oh.DllCharacteristics&0x0040 != 0
		b.NXCompat = oh.DllCharacteristics&0x0100 != 0
		b.CFGuard = oh.DllCharacteristics&0x4000 != 0
	default:
		b.ParseNotes = append(b.ParseNotes, "no optional header: the data directories, and with "+
			"them the exports and delay imports, could not be located")
	}
	// A native driver has the native subsystem; the extension is again not
	// evidence, and a .sys that is really a DLL exists.
	if b.Subsystem == "native" && b.Kind == "dll" {
		b.Kind = "sys"
	}

	if len(dirs) > 4 && dirs[4].Size > 0 {
		// The certificate table is a FILE OFFSET, not an RVA — the one entry
		// in the table that is not an RVA, which is a classic parsing trap.
		// Its presence means the file is Authenticode-signed; whether the
		// signature is VALID cannot be decided without the certificate chain
		// and is deliberately not claimed here.
		b.SignedDirPresent = true
	}

	// ── imports ─────────────────────────────────────────────────────────
	//
	// debug/pe's ImportedSymbols() works and returns "Func:dll" strings;
	// ImportedLibraries() returns an empty slice (measured), so the DLL set is
	// derived from the symbols.
	syms, serr := pf.ImportedSymbols()
	if serr != nil {
		b.ParseNotes = append(b.ParseNotes, "import table: "+serr.Error())
	}
	byDLL := map[string][]string{}
	for _, s := range syms {
		fn, dll := splitImportSymbol(s)
		if dll == "" {
			continue
		}
		byDLL[dll] = append(byDLL[dll], fn)
	}
	for dll, fns := range byDLL {
		sort.Strings(fns)
		b.Imports = append(b.Imports, Import{DLL: dll, Functions: dedupStrings(fns)})
	}
	sort.Slice(b.Imports, func(i, j int) bool { return b.Imports[i].DLL < b.Imports[j].DLL })

	// ── delay imports ───────────────────────────────────────────────────
	if len(dirs) > 13 && dirs[13].Size > 0 {
		di, derr := parseDelayImports(pf, dirs[13])
		if derr != nil {
			b.ParseNotes = append(b.ParseNotes, "delay-import table: "+derr.Error())
		}
		b.DelayImports = di
	}

	// ── exports ─────────────────────────────────────────────────────────
	if len(dirs) > 0 && dirs[0].Size > 0 {
		ex, fw, eerr := parseExports(pf, dirs[0])
		if eerr != nil {
			// A note, not a silent empty list: "unreadable" and "none" are
			// different facts and the graph reasons differently about them.
			b.ParseNotes = append(b.ParseNotes, "export table: "+eerr.Error())
		}
		b.Exports = ex
		b.ForwardedExports = fw
	}

	return b, nil
}

// splitImportSymbol splits debug/pe's "Func:dll.dll" form. The DLL name is
// lower-cased because an import directory contains whatever the linker wrote
// and case varies even within one Windows build.
func splitImportSymbol(s string) (fn, dll string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.ToLower(s[i+1:])
}

// sectionForRVA finds the section containing an RVA and returns its data plus
// the offset into it.
func sectionForRVA(pf *pe.File, rva uint32) ([]byte, uint32, error) {
	for _, s := range pf.Sections {
		// VirtualSize can exceed the raw size (a BSS-like tail). Using the
		// larger of the two for the containment test and the smaller for the
		// read is what keeps a directory that sits in the padding readable
		// without running off the end of the file.
		span := s.VirtualSize
		if s.Size > span {
			span = s.Size
		}
		if rva < s.VirtualAddress || rva >= s.VirtualAddress+span {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, 0, err
		}
		off := rva - s.VirtualAddress
		if off >= uint32(len(data)) {
			return nil, 0, fmt.Errorf("RVA 0x%x falls in section %q's virtual padding, which has "+
				"no bytes on disk", rva, s.Name)
		}
		return data, off, nil
	}
	return nil, 0, fmt.Errorf("RVA 0x%x is in no section", rva)
}

// cstringAt reads a NUL-terminated string at an RVA.
func cstringAt(pf *pe.File, rva uint32) (string, error) {
	data, off, err := sectionForRVA(pf, rva)
	if err != nil {
		return "", err
	}
	end := off
	for end < uint32(len(data)) && data[end] != 0 {
		end++
	}
	// A string with no terminator inside the section is a malformed or
	// deliberately truncated file; returning what there is plus an error lets
	// the caller record it instead of discarding the whole table.
	if end >= uint32(len(data)) {
		return string(data[off:end]), errors.New("unterminated string")
	}
	return string(data[off:end]), nil
}

// parseExports reads the export directory.
//
// Written by hand because debug/pe does not expose exports at all. The layout
// is IMAGE_EXPORT_DIRECTORY followed by three parallel arrays, and the one
// detail that trips every implementation is that the NAME array and the
// ORDINAL array are indexed together while the ADDRESS array is indexed by
// (ordinal - Base) — so a name must be resolved through its ordinal, never by
// position in the address array.
func parseExports(pf *pe.File, dir pe.DataDirectory) ([]Export, []Forward, error) {
	data, off, err := sectionForRVA(pf, dir.VirtualAddress)
	if err != nil {
		return nil, nil, err
	}
	if uint32(len(data))-off < 40 {
		return nil, nil, errors.New("export directory is truncated")
	}
	d := data[off:]
	le := binary.LittleEndian
	var (
		base         = le.Uint32(d[16:])
		numFunctions = le.Uint32(d[20:])
		numNames     = le.Uint32(d[24:])
		addrTableRVA = le.Uint32(d[28:])
		nameTableRVA = le.Uint32(d[32:])
		ordTableRVA  = le.Uint32(d[36:])
	)

	// A hostile or corrupt file can claim millions of exports. The cap is a
	// refusal to allocate on a header's word, not a judgement about real
	// binaries — the largest export table in Windows is in the low thousands.
	const maxExports = 1 << 20
	if numFunctions > maxExports || numNames > maxExports {
		return nil, nil, fmt.Errorf("export directory claims %d functions / %d names, which is "+
			"beyond anything real", numFunctions, numNames)
	}

	exportRangeStart, exportRangeEnd := dir.VirtualAddress, dir.VirtualAddress+dir.Size

	// Addresses first, indexed by ordinal-base.
	addrs := make([]uint32, 0, numFunctions)
	if numFunctions > 0 {
		adata, aoff, aerr := sectionForRVA(pf, addrTableRVA)
		if aerr != nil {
			return nil, nil, fmt.Errorf("address table: %w", aerr)
		}
		for i := uint32(0); i < numFunctions; i++ {
			p := aoff + i*4
			if p+4 > uint32(len(adata)) {
				break
			}
			addrs = append(addrs, le.Uint32(adata[p:]))
		}
	}

	// Then the name/ordinal pairs.
	nameOf := map[uint16]string{}
	var unterminated int
	if numNames > 0 {
		ndata, noff, nerr := sectionForRVA(pf, nameTableRVA)
		if nerr != nil {
			return nil, nil, fmt.Errorf("name table: %w", nerr)
		}
		odata, ooff, oerr := sectionForRVA(pf, ordTableRVA)
		if oerr != nil {
			return nil, nil, fmt.Errorf("ordinal table: %w", oerr)
		}
		for i := uint32(0); i < numNames; i++ {
			np, op := noff+i*4, ooff+i*2
			if np+4 > uint32(len(ndata)) || op+2 > uint32(len(odata)) {
				break
			}
			nameRVA := le.Uint32(ndata[np:])
			ord := le.Uint16(odata[op:])
			s, serr := cstringAt(pf, nameRVA)
			if serr != nil {
				unterminated++
			}
			if s != "" {
				nameOf[ord] = s
			}
		}
	}

	var exports []Export
	var forwards []Forward
	for i, a := range addrs {
		ord := uint16(base + uint32(i))
		name := nameOf[uint16(i)] // the ordinal table stores the index, base-relative
		e := Export{Name: name, Ordinal: ord, Nameless: name == ""}
		// An address INSIDE the export directory is not code: it is a
		// forwarder string. This is the only way to tell the two apart, and
		// missing it turns every forwarded export into a bogus code address.
		if a >= exportRangeStart && a < exportRangeEnd {
			if target, terr := cstringAt(pf, a); terr == nil && target != "" {
				forwards = append(forwards, Forward{Name: name, Target: target})
				// It is still an export by name; recording it in both places
				// is deliberate, because a consumer asking "does this DLL
				// export X" must get yes.
			}
		}
		// Ordinal slots with address 0 are holes in the table, not exports.
		if a == 0 && name == "" {
			continue
		}
		exports = append(exports, e)
	}
	sort.Slice(exports, func(i, j int) bool {
		if exports[i].Name != exports[j].Name {
			return exports[i].Name < exports[j].Name
		}
		return exports[i].Ordinal < exports[j].Ordinal
	})
	sort.Slice(forwards, func(i, j int) bool { return forwards[i].Name < forwards[j].Name })

	if unterminated > 0 {
		return exports, forwards, fmt.Errorf("%d export name(s) were not NUL-terminated inside "+
			"their section", unterminated)
	}
	return exports, forwards, nil
}

// parseDelayImports reads the delay-load directory.
//
// Delay imports matter more than ordinary ones for this tool's purpose: the DLL
// is loaded by name at FIRST CALL, through the normal search order, long after
// the loader has finished. So a delay-imported DLL that is absent from the
// image's directory is a sideload opportunity that a static import would not
// give — and nothing in debug/pe exposes them.
func parseDelayImports(pf *pe.File, dir pe.DataDirectory) ([]Import, error) {
	data, off, err := sectionForRVA(pf, dir.VirtualAddress)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	var out []Import
	const entrySize = 32

	for i := uint32(0); ; i++ {
		p := off + i*entrySize
		if p+entrySize > uint32(len(data)) {
			break
		}
		d := data[p : p+entrySize]
		attrs := le.Uint32(d[0:])
		nameRVA := le.Uint32(d[4:])
		nameTableRVA := le.Uint32(d[16:])
		if nameRVA == 0 && nameTableRVA == 0 {
			break // the terminating all-zero descriptor
		}
		// Bit 0 of the attributes says the addresses in this descriptor are
		// RVAs. Older linkers emitted absolute virtual addresses instead,
		// which cannot be resolved without the image base — those are
		// reported as a DLL with no function list rather than guessed at.
		rvaBased := attrs&1 != 0

		dll, derr := cstringAt(pf, nameRVA)
		if derr != nil || dll == "" {
			continue
		}
		imp := Import{DLL: strings.ToLower(dll)}
		if rvaBased && nameTableRVA != 0 {
			imp.Functions = readThunkNames(pf, nameTableRVA)
		}
		out = append(out, imp)
		if i > 4096 {
			return out, errors.New("delay-import table did not terminate")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DLL < out[j].DLL })
	return out, nil
}

// readThunkNames walks an import-name-table and returns the names, rendering an
// ordinal-only entry as "#<n>" so it is visible rather than dropped.
func readThunkNames(pf *pe.File, rva uint32) []string {
	data, off, err := sectionForRVA(pf, rva)
	if err != nil {
		return nil
	}
	le := binary.LittleEndian
	is64 := false
	if _, ok := pf.OptionalHeader.(*pe.OptionalHeader64); ok {
		is64 = true
	}
	var names []string
	for i := uint32(0); ; i++ {
		var entry uint64
		if is64 {
			p := off + i*8
			if p+8 > uint32(len(data)) {
				break
			}
			entry = le.Uint64(data[p:])
		} else {
			p := off + i*4
			if p+4 > uint32(len(data)) {
				break
			}
			entry = uint64(le.Uint32(data[p:]))
		}
		if entry == 0 {
			break
		}
		// The top bit marks an import by ordinal; the rest is the ordinal.
		ordinalFlag := uint64(1) << 63
		if !is64 {
			ordinalFlag = uint64(1) << 31
		}
		if entry&ordinalFlag != 0 {
			names = append(names, fmt.Sprintf("#%d", entry&0xffff))
			continue
		}
		// Otherwise it is an RVA to a hint/name structure: 2 bytes of hint,
		// then the NUL-terminated name.
		if s, serr := cstringAt(pf, uint32(entry)+2); serr == nil && s != "" {
			names = append(names, s)
		}
		if i > 1<<16 {
			break
		}
	}
	sort.Strings(names)
	return dedupStrings(names)
}

func machineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "386"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm"
	}
	return fmt.Sprintf("0x%x", m)
}

func subsystemName(s uint16) string {
	switch s {
	case 1:
		return "native"
	case 2:
		return "gui"
	case 3:
		return "console"
	case 9:
		return "wince"
	case 16:
		return "boot"
	}
	return fmt.Sprintf("subsystem-%d", s)
}

func dedupStrings(in []string) []string {
	if len(in) < 2 {
		return in
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
