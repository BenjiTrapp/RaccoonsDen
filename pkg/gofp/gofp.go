// Package gofp names the Go-toolchain fingerprints in a binary.
//
// It answers one question — "was this file built by the Go toolchain, and which
// of the runtime's constants can be read out of it?" — and it is a REPORTING
// package, not a detector and not a scanner. It names markers and counts them;
// it does not score them and it does not decide maliciousness. pkg/scanengine's
// built-in engine is the one that scores, and it does not look for these markers
// at all (see docs/GO_RUNTIME_FINGERPRINTS.md) — DELIBERATELY: a Go-toolchain
// constant (the import table, the buildinfo blob, gopclntab) is present in every
// Go binary ever built, this one included, so scoring it would flag the Go
// toolchain itself rather than a payload. This package exists so a caller that
// wants to SEE that fact (a build pipeline reporting what still looks like Go,
// after whatever obfuscation ran) has a library to call instead of shelling out
// to cmd/gofp, which is now a thin CLI wrapper around this package.
//
// Why it exists: the Go runtime leaves a CONSTANT import table and a set of
// identifiable constants in every Windows binary it links (48 kernel32 imports in
// every build, `\xff Go buildinf:`, `runtime.` symbols, the gopclntab magic, a
// godebug URL). Those are what a static classifier reads, and they are a property
// of the toolchain, not of the payload. This package is the reproducible inventory
// behind §2 of that document, so a claim about "hiding the Go fingerprint" can be
// checked rather than believed.
//
// Honesty contract:
//   - It does not unpack, emulate, or decompile anything. It reads documented
//     container structures (PE/ELF/Mach-O via the standard library) and does
//     literal byte searches for the toolchain's own marker strings.
//   - A marker count is a count of a byte pattern, not of "functions" or
//     "symbols": `runtime.` 2433 times means the byte sequence occurs 2433
//     times, nothing more. Presence is the signal; the number is evidence of
//     size, not of structure.
//   - The Go version string is a best-effort regex, not a build-info parse: the
//     build-info blob stores its strings behind link-time pointers, so following
//     them from a static file is not reliable. Absence of a version string is not
//     evidence of absence.
//   - It reads hostile input. Run it on a disposable host, like the scanners.
package gofp

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// marker is one Go-toolchain constant to look for, with a note explaining what
// its presence means. Notes are the point: a bare count teaches nothing.
type marker struct {
	ID    string
	Pat   []byte
	Note  string
	Solid bool // true = presence alone confirms a Go build
}

// markers are ordered most-decisive first. The magic values are the toolchain's
// own, not guesses: the build-info prefix is emitted by the linker
// (cmd/link/internal/ld/data.go), and the gopclntab magics are the two versions
// in the wild (0xFFFFFFF1 is Go >= 1.20, 0xFFFFFFFB is older).
var markers = []marker{
	{ID: "buildinfo-magic", Pat: []byte("\xff Go buildinf:"), Solid: true,
		Note: "the linker's build-info blob; present in every Go binary since 1.13"},
	{ID: "pclntab-magic-f1", Pat: []byte{0xf1, 0xff, 0xff, 0xff}, Solid: true,
		Note: "gopclntab (PC->line/function table), Go >= 1.20 layout"},
	{ID: "pclntab-magic-fb", Pat: []byte{0xfb, 0xff, 0xff, 0xff}, Solid: true,
		Note: "gopclntab, pre-1.20 layout"},
	{ID: "gopclntab-name", Pat: []byte("gopclntab"),
		Note: "section name for the PC->line table (ELF .gopclntab, Mach-O __gopclntab)"},
	{ID: "build-id-string", Pat: []byte("Go build ID:"),
		Note: "the build ID as text; the linker also stores it in the header"},
	{ID: "buildversion", Pat: []byte("runtime.buildVersion"),
		Note: "symbol for the Go version string (present when not stripped)"},
	{ID: "runtime-symbol", Pat: []byte("runtime."),
		Note: "runtime symbol names; count falls sharply under garble -tiny"},
	{ID: "go-version", Pat: []byte("go1."),
		Note: "a Go version string literal (weak on its own; also matches module paths)"},
	{ID: "goroutine-string", Pat: []byte("goroutine "),
		Note: "panic/backtrace text; garble -tiny removes many of these"},
	{ID: "moduledata", Pat: []byte("firstmoduledata"),
		Note: "the runtime's module-data symbol"},
	{ID: "godebug-url", Pat: []byte("go.dev/doc/godebug"),
		Note: "a URL the toolchain bakes into every binary; also trips string/URL scanners"},
	{ID: "modinfo-path", Pat: []byte("mod\t"),
		Note: "module record inside the build-info blob (module path follows)"},
}

var goVersionRe = regexp.MustCompile(`go1\.[0-9]{1,2}(\.[0-9]{1,2})?`)

// Finding is one marker's result.
type Finding struct {
	Marker string `json:"marker"`
	Count  int    `json:"count"`
	Solid  bool   `json:"confirms_go"`
	Note   string `json:"note"`
}

// Section is one section/section-header row.
type Section struct {
	Name string `json:"name"`
	Size uint64 `json:"size"`
}

// Report is everything gofp could read out of one file.
type Report struct {
	Path    string `json:"path"`
	Format  string `json:"format"` // pe | elf | macho | unknown
	Bytes   int64  `json:"bytes"`
	Machine string `json:"machine,omitempty"`

	// PE/ELF header fields that are themselves Go fingerprints.
	TimeDateStamp      uint32 `json:"timestamp,omitempty"`
	TimestampPlausible bool   `json:"timestamp_plausible,omitempty"`
	CheckSum           uint32 `json:"checksum,omitempty"`
	LinkerVersion      string `json:"linker_version,omitempty"`
	DebugDirSize       uint32 `json:"debug_dir_size,omitempty"`
	PDBPath            string `json:"pdb_path,omitempty"`

	Sections      []Section `json:"sections,omitempty"`
	Imports       []string  `json:"imports,omitempty"`
	ImportCount   int       `json:"import_count"`
	UniformKernel bool      `json:"uniform_kernel32_imports,omitempty"`

	GoVersion string    `json:"go_version,omitempty"`
	Findings  []Finding `json:"findings"`
	Verdict   string    `json:"verdict"` // confirmed | likely | no-go-markers
	Notes     []string  `json:"notes,omitempty"`
}

// Inspect reads one file and reports its Go fingerprints.
func Inspect(path string) (Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	return InspectBytes(path, data), nil
}

// InspectBytes is Inspect for a buffer already in memory, so a caller that has
// already read the file (a build pipeline, pkg/scanengine) does not read it
// twice. path is stamped onto the report but never opened.
func InspectBytes(path string, data []byte) Report {
	rep := Report{Path: path, Bytes: int64(len(data))}
	switch {
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		rep.Format = "pe"
		inspectPE(&rep, data)
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		rep.Format = "elf"
		inspectELF(&rep, data)
	case len(data) >= 4 && isMachO(data[:4]):
		rep.Format = "macho"
		inspectMachO(&rep, data)
	default:
		rep.Format = "unknown"
	}
	rep.Findings, rep.GoVersion = scanMarkers(data)
	rep.Verdict = verdict(rep.Findings)
	if rep.Verdict != "confirmed" {
		rep.Notes = append(rep.Notes,
			"no decisive Go marker; an obfuscated or non-Go build can look like this")
	}
	return rep
}

// MarkerInfo is the public form of one marker this package can look for, for a
// caller that wants to show the ones that were NOT found (cmd/gofp's -all).
type MarkerInfo struct {
	ID   string
	Note string
}

// AllMarkerIDs returns every marker this package knows about, in lookup order.
func AllMarkerIDs() []MarkerInfo {
	out := make([]MarkerInfo, len(markers))
	for i, m := range markers {
		out[i] = MarkerInfo{ID: m.ID, Note: m.Note}
	}
	return out
}

func isMachO(m []byte) bool {
	v := binary.BigEndian.Uint32(m)
	switch v {
	case 0xfeedface, 0xfeedfacf, 0xcafebabe:
		return true
	}
	l := binary.LittleEndian.Uint32(m)
	return l == 0xfeedface || l == 0xfeedfacf
}

func inspectPE(rep *Report, data []byte) {
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		rep.Notes = append(rep.Notes, "PE header unreadable: "+err.Error())
		return
	}
	rep.Machine = "machine=" + fmt.Sprintf("0x%04X", f.FileHeader.Machine)
	rep.TimeDateStamp = f.FileHeader.TimeDateStamp
	rep.TimestampPlausible = f.FileHeader.TimeDateStamp > 0 && f.FileHeader.TimeDateStamp < 0xF0000000
	if oh, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok {
		rep.CheckSum = oh.CheckSum
		rep.LinkerVersion = fmt.Sprintf("%d.%d", oh.MajorLinkerVersion, oh.MinorLinkerVersion)
		rep.DebugDirSize = oh.DataDirectory[6].Size
		if oh.DataDirectory[6].Size > 0 {
			rep.PDBPath = pePDBPath(f, data, oh.DataDirectory[6].VirtualAddress, oh.DataDirectory[6].Size)
		}
	}
	for _, s := range f.Sections {
		rep.Sections = append(rep.Sections, Section{Name: s.Name, Size: uint64(s.Size)})
	}
	syms, _ := f.ImportedSymbols()
	rep.ImportCount = len(syms)
	kernel := 0
	for _, s := range syms {
		_, lib, ok := strings.Cut(s, ":")
		if ok {
			rep.Imports = append(rep.Imports, s)
			if strings.EqualFold(lib, "kernel32.dll") {
				kernel++
			}
		}
	}
	rep.UniformKernel = rep.ImportCount > 0 && kernel == rep.ImportCount
}

// pePDBPath reads the CodeView entry of the debug directory, if present. An
// ordinary MSVC build carries a path to the developer's .pdb here; a Go build
// with -s -w carries no debug directory at all. Best-effort: any malformed
// offset yields "".
func pePDBPath(f *pe.File, data []byte, rva, size uint32) string {
	off, ok := rvaToOffset(f, rva)
	if !ok || int(off)+int(size) > len(data) {
		return ""
	}
	// IMAGE_DEBUG_DIRECTORY is 28 bytes: Characteristics(4) TimeDateStamp(4)
	// Major(2) Minor(2) Type(4) SizeOfData(4) AddressOfRawData(4) PointerToRawData(4)
	for e := 0; e+28 <= int(size); e += 28 {
		d := data[off+uint32(e):]
		typ := binary.LittleEndian.Uint32(d[12:])
		if typ != 2 { // IMAGE_DEBUG_TYPE_CODEVIEW
			continue
		}
		ptr := binary.LittleEndian.Uint32(d[24:])
		if int(ptr)+24 > len(data) {
			continue
		}
		cv := data[ptr:]
		if !bytes.Equal(cv[:4], []byte("RSDS")) {
			continue
		}
		// RSDS GUID(16) age(4) path(NUL-terminated)
		if len(cv) < 24 {
			continue
		}
		s := bytes.IndexByte(cv[24:], 0)
		if s < 0 {
			continue
		}
		return string(cv[24 : 24+s])
	}
	return ""
}

func rvaToOffset(f *pe.File, rva uint32) (uint32, bool) {
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			return rva - s.VirtualAddress + s.Offset, true
		}
	}
	return 0, false
}

func inspectELF(rep *Report, data []byte) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		rep.Notes = append(rep.Notes, "ELF header unreadable: "+err.Error())
		return
	}
	rep.Machine = "machine=" + f.Machine.String()
	for _, s := range f.Sections {
		rep.Sections = append(rep.Sections, Section{Name: s.Name, Size: s.Size})
	}
	syms, _ := f.ImportedSymbols()
	rep.ImportCount = len(syms)
	libs, _ := f.ImportedLibraries()
	rep.Imports = append(rep.Imports, libs...)
}

func inspectMachO(rep *Report, data []byte) {
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		rep.Notes = append(rep.Notes, "Mach-O header unreadable: "+err.Error())
		return
	}
	rep.Machine = fmt.Sprintf("cputype=%d", f.Cpu)
	for _, s := range f.Sections {
		rep.Sections = append(rep.Sections, Section{Name: s.Seg + "," + s.Name, Size: s.Size})
	}
}

// scanMarkers counts every marker and extracts a best-effort Go version.
func scanMarkers(data []byte) ([]Finding, string) {
	var out []Finding
	for _, m := range markers {
		if n := bytes.Count(data, m.Pat); n > 0 {
			out = append(out, Finding{Marker: m.ID, Count: n, Solid: m.Solid, Note: m.Note})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Solid != out[j].Solid {
			return out[i].Solid
		}
		return out[i].Count > out[j].Count
	})
	var ver string
	if m := goVersionRe.Find(data); m != nil {
		ver = string(m)
	}
	return out, ver
}

// verdict names the strongest thing the markers support. "confirmed" needs a
// marker the toolchain always emits; "likely" needs the runtime/version pair,
// which a hand-rolled binary could coincidentally contain.
func verdict(findings []Finding) string {
	solid, ids := false, map[string]int{}
	for _, f := range findings {
		ids[f.Marker] = f.Count
		solid = solid || f.Solid
	}
	if solid {
		return "confirmed"
	}
	if ids["runtime-symbol"] > 0 && ids["go-version"] > 0 {
		return "likely"
	}
	if ids["goroutine-string"] > 0 || ids["godebug-url"] > 0 {
		return "likely"
	}
	return "no-go-markers"
}
