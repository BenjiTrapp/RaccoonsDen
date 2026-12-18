package main

// Static "will-it-load" check for a compiled BOF object — the always-local half of
// the Designer's Test feature (no peer, no detonation). It parses the compiled
// COFF/ELF object and answers the questions that most often decide whether a BOF
// loads at all:
//
//   - is the go() entry point actually present and defined?
//   - does the object's machine match the requested arch?
//   - do all undefined externals resolve against what the loader provides —
//     the Beacon API and MODULE$Func dynamic imports (KERNEL32$…, ADVAPI32$…)?
//
// It runs NO code, so it proves nothing about runtime behaviour (that needs a real
// detonation on a peer). But it catches the common load-time breakers — a missing
// go, a wrong-arch build, or a stray libc external (memcpy/memset) that the COFF
// loader can't satisfy — without leaving the operator host. Pure-Go; COFF is parsed
// by hand (no stdlib parser for raw .o), ELF via debug/elf.

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// bofLoadCheck is the static load-check report (surfaced next to the OPSEC lint).
type bofLoadCheck struct {
	Format         string   `json:"format"`     // coff | elf | unknown
	Machine        string   `json:"machine"`    // x64 | arm64 | 0x…
	ArchMatch      bool     `json:"archMatch"`  // machine matches the requested arch
	EntryFound     bool     `json:"entryFound"` // a defined `go` symbol exists
	Entry          string   `json:"entry,omitempty"`
	BeaconAPI      []string `json:"beaconApi,omitempty"`      // resolved Beacon* externals
	DynamicImports []string `json:"dynamicImports,omitempty"` // MODULE$Func externals
	OtherExternals []string `json:"otherExternals,omitempty"` // everything else undefined
	Warnings       []string `json:"warnings,omitempty"`
	Compatible     bool     `json:"compatible"` // entry + arch (+ no unresolved on COFF)
	Note           string   `json:"note,omitempty"`
}

// beaconAPIAllowlist is the Beacon API surface the loaders implement (CLAUDE.md
// "Beacon API" list + toWideChar). Undefined externals matching these are resolvable.
var beaconAPIAllowlist = map[string]bool{
	"BeaconPrintf": true, "BeaconOutput": true,
	"BeaconDataParse": true, "BeaconDataInt": true, "BeaconDataShort": true,
	"BeaconDataLength": true, "BeaconDataExtract": true,
	"BeaconFormatAlloc": true, "BeaconFormatReset": true, "BeaconFormatFree": true,
	"BeaconFormatAppend": true, "BeaconFormatPrintf": true, "BeaconFormatToString": true,
	"BeaconFormatInt": true,
	"BeaconIsAdmin":   true, "BeaconUseToken": true, "BeaconRevertToken": true,
	"BeaconGetSpawnTo": true, "BeaconInjectProcess": true, "toWideChar": true,
}

// dynamicImportRe matches the MODULE$Func dynamic-function-resolution convention.
var dynamicImportRe = regexp.MustCompile(`^[A-Za-z0-9_]+\$[A-Za-z0-9_@]+$`)

// loadCheckObject parses obj at path and reports whether it should load for the
// requested (goos, arch). Never returns an error — parse failures land in Note.
func loadCheckObject(path, goos, arch string) bofLoadCheck {
	rep := bofLoadCheck{Format: "unknown"}
	data, err := os.ReadFile(path)
	if err != nil {
		rep.Note = "could not read object: " + err.Error()
		return rep
	}
	switch {
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		parseELFLoadCheck(data, &rep)
	case len(data) >= 20: // assume COFF object (raw .o has no magic; validate machine)
		parseCOFFLoadCheck(data, &rep)
	default:
		rep.Note = "object too small to classify"
		return rep
	}
	classifyLoadCheck(&rep, goos, arch)
	return rep
}

// parseCOFFLoadCheck walks the COFF symbol table for the entry + undefined externals.
func parseCOFFLoadCheck(d []byte, rep *bofLoadCheck) {
	machine := binary.LittleEndian.Uint16(d[0:2])
	switch machine {
	case 0x8664:
		rep.Format, rep.Machine = "coff", "x64"
	case 0xAA64:
		rep.Format, rep.Machine = "coff", "arm64"
	default:
		// Not a recognised COFF machine — likely not a COFF object at all.
		rep.Note = fmt.Sprintf("unrecognised object (machine 0x%04x)", machine)
		return
	}
	symPtr := binary.LittleEndian.Uint32(d[8:12])
	nSyms := binary.LittleEndian.Uint32(d[12:16])
	if symPtr == 0 || nSyms == 0 {
		rep.Note = "no symbol table"
		return
	}
	const symSize = 18
	end := int(symPtr) + int(nSyms)*symSize
	if end > len(d) || end < 0 {
		rep.Note = "symbol table out of range"
		return
	}
	strTab := d[end:] // string table follows the symbol table
	var externals []string
	for i := 0; i < int(nSyms); i++ {
		off := int(symPtr) + i*symSize
		rec := d[off : off+symSize]
		name := coffSymName(rec[0:8], strTab)
		value := binary.LittleEndian.Uint32(rec[8:12])
		sectNum := int16(binary.LittleEndian.Uint16(rec[12:14]))
		storage := rec[16]
		aux := int(rec[17])
		i += aux // skip aux records

		if storage != 2 { // IMAGE_SYM_CLASS_EXTERNAL only
			continue
		}
		if sectNum == 0 { // IMAGE_SYM_UNDEFINED
			if value == 0 && name != "" { // value!=0 → common (BSS) symbol, loader allocates
				externals = append(externals, name)
			}
			continue
		}
		// Defined external in a section — candidate entry point.
		if name == "go" {
			rep.EntryFound, rep.Entry = true, "go"
		}
	}
	rep.OtherExternals = externals // classified below
}

// coffSymName decodes an 8-byte COFF symbol name field (inline, or a string-table
// offset when the first four bytes are zero).
func coffSymName(field, strTab []byte) string {
	if binary.LittleEndian.Uint32(field[0:4]) == 0 {
		off := int(binary.LittleEndian.Uint32(field[4:8]))
		if off < 0 || off >= len(strTab) {
			return ""
		}
		s := strTab[off:]
		if z := indexZero(s); z >= 0 {
			return string(s[:z])
		}
		return string(s)
	}
	return strings.TrimRight(string(field), "\x00")
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

// parseELFLoadCheck reads the symbol table of a relocatable ELF object.
func parseELFLoadCheck(d []byte, rep *bofLoadCheck) {
	f, err := elf.NewFile(bytes.NewReader(d))
	if err != nil {
		rep.Note = "ELF parse: " + err.Error()
		return
	}
	defer f.Close()
	rep.Format = "elf"
	switch f.Machine {
	case elf.EM_X86_64:
		rep.Machine = "x64"
	case elf.EM_AARCH64:
		rep.Machine = "arm64"
	default:
		rep.Machine = fmt.Sprintf("0x%x", uint16(f.Machine))
	}
	syms, err := f.Symbols()
	if err != nil {
		rep.Note = "no symbol table: " + err.Error()
		return
	}
	var externals []string
	for _, s := range syms {
		if s.Name == "" {
			continue
		}
		if s.Section == elf.SHN_UNDEF {
			externals = append(externals, s.Name)
			continue
		}
		if s.Name == "go" && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			rep.EntryFound, rep.Entry = true, "go"
		}
	}
	rep.OtherExternals = externals
}

// classifyLoadCheck buckets the collected undefined externals and computes the
// compatibility verdict for (goos, arch).
func classifyLoadCheck(rep *bofLoadCheck, goos, arch string) {
	rep.ArchMatch = (arch == "" || rep.Machine == arch)

	var other []string
	seen := map[string]bool{}
	for _, ext := range rep.OtherExternals {
		if seen[ext] {
			continue
		}
		seen[ext] = true
		base := strings.TrimPrefix(ext, "__imp_")
		switch {
		case dynamicImportRe.MatchString(base):
			rep.DynamicImports = append(rep.DynamicImports, base)
		case beaconAPIAllowlist[base]:
			rep.BeaconAPI = append(rep.BeaconAPI, base)
		default:
			other = append(other, ext)
		}
	}
	sort.Strings(rep.BeaconAPI)
	sort.Strings(rep.DynamicImports)
	sort.Strings(other)
	rep.OtherExternals = other

	if !rep.EntryFound {
		rep.Warnings = append(rep.Warnings, "no defined go() entry point — the loader has nothing to call")
	}
	if !rep.ArchMatch {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("object machine %s does not match requested arch %s", rep.Machine, arch))
	}
	// On Windows COFF, an unrecognised external cannot be resolved (the loader only
	// provides the Beacon API + MODULE$Func imports). On Linux the loader can satisfy
	// libc externals via the host, so treat those as informational.
	if len(other) > 0 {
		if goos == "windows" {
			rep.Warnings = append(rep.Warnings,
				fmt.Sprintf("%d external(s) the COFF loader can't resolve (not Beacon API, not MODULE$Func): %s — declare them as MODULE$Func imports or avoid libc",
					len(other), strings.Join(other, ", ")))
		}
	}

	rep.Compatible = rep.EntryFound && rep.ArchMatch
	if goos == "windows" && len(other) > 0 {
		rep.Compatible = false
	}
	if rep.Note == "" {
		if rep.Compatible {
			rep.Note = "static check passed — object defines go(), matches arch, and all externals resolve. This does NOT prove runtime behaviour; detonate on a peer to test for real."
		} else {
			rep.Note = "static check found load-time issues (see warnings). Runtime behaviour is still unproven."
		}
	}
}
