package scanengine

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"fmt"
	"sort"
	"strings"
)

// ELF and Mach-O passes. Lighter than the PE pass because the analyses that
// matter for a loader's triage (a suspicious import table) are far less
// standardised here, and inventing an API-name heuristic per platform would be
// noise dressed as signal. What is asserted is structural and cheap: does it
// parse, is it stripped, is anything high-entropy. Anything beyond that is left
// to the PE pass, where a payload on the target platforms actually lives.

// elfSuspiciousSymbols categorizes dynamic-symbol imports the same way PE's
// suspiciousAPIs does (see pe_analysis.go) — coarse categories, one weight
// each, the finding names which symbols fired. Deliberately a SHORT list: the
// package comment above is right that most libc symbols are noise dressed as
// signal (mmap, dlopen and execve are used by huge amounts of ordinary
// software), so only symbols that are both rare in everyday dynamically-linked
// userland binaries AND load-bearing for process injection / anti-debug are
// included, and at lower weights than their PE counterparts to reflect that
// this table has far less real-world tuning behind it than the PE one.
var elfSuspiciousSymbols = map[string]string{
	"ptrace":            "injection",
	"process_vm_readv":  "injection",
	"process_vm_writev": "injection",
	"memfd_create":      "injection",
	"personality":       "antidebug", // often used to disable ASLR (ADDR_NO_RANDOMIZE)
	"prctl":             "antidebug", // PR_SET_DUMPABLE / PR_SET_PTRACER / anti-ptrace tricks
}

var elfCategoryWeight = map[string]float64{
	"injection": 1.5,
	"antidebug": 0.4,
}

// analyzeELF reads a native ELF and reports structural findings; an unparseable
// ELF (truncated, or an archive .a that shares the magic) is reported as such.
func analyzeELF(data []byte) []Finding {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return []Finding{{"elf.unparseable", "ELF signature but headers do not parse", 0.5}}
	}
	defer f.Close()
	return elfFindings(f)
}

func elfFindings(f *elf.File) []Finding {
	var findings []Finding
	hasSymtab := false
	var packedSections, debugSections []string
	for _, s := range f.Sections {
		switch s.Name {
		case ".symtab", ".dynsym":
			hasSymtab = true
		}
		if s.Type == elf.SHT_PROGBITS {
			if d, err := s.Data(); err == nil && len(d) >= 256 {
				if e := shannonEntropy(d); e >= 7.5 {
					entry := fmt.Sprintf("%s (%.2f)", s.Name, e)
					if isDebugSectionName(strings.ToLower(s.Name)) {
						// Same measured false positive as the PE path (see
						// isDebugSectionName): DWARF debug sections are
						// zlib-compressed by default and read as high entropy
						// without being packed or encrypted.
						debugSections = append(debugSections, entry)
					} else {
						packedSections = append(packedSections, entry)
					}
				}
			}
		}
	}
	if len(packedSections) > 0 {
		findings = append(findings, Finding{"elf.high_entropy_section",
			"section(s) >= 7.5 bits/byte (compressed, encrypted, or packed): " + strings.Join(packedSections, ", "), 1.5})
	}
	if len(debugSections) > 0 {
		findings = append(findings, Finding{"elf.compressed_debug_info",
			"zlib-compressed DWARF debug section(s), standard unmodified linker output, not packing: " +
				strings.Join(debugSections, ", "), 0.0})
	}
	if !hasSymtab {
		findings = append(findings, Finding{"elf.stripped",
			"no symbol or dynamic-symbol table (stripped; common for release binaries, so weak)", 0.3})
	}

	// --- dynamic-symbol imports (meaningful on a dynamically linked ELF; a
	// static Go build with CGO_ENABLED=0 has none of these, which is itself
	// consistent — there is nothing to resolve at runtime) ---
	syms, _ := f.ImportedSymbols()
	suspicious := elfSuspiciousImports(syms)
	if cats := elfCategorizeSymbols(suspicious); len(cats) > 0 {
		for _, c := range cats {
			findings = append(findings, Finding{"elf.imports." + c,
				"dynamic-symbol imports in category " + c + ": " + strings.Join(elfSymbolsInCategory(suspicious, c), ", "),
				elfCategoryWeight[c]})
		}
	}

	// --- W+X PT_LOAD segments: a loadable segment that is both writable and
	// executable at once, which a modern toolchain's default linker script does
	// not produce (W^X), and which a packer/self-modifying loader needs. ---
	var wx []string
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if p.Flags&elf.PF_W != 0 && p.Flags&elf.PF_X != 0 {
			wx = append(wx, fmt.Sprintf("offset=0x%x", p.Off))
		}
	}
	if len(wx) > 0 {
		findings = append(findings, Finding{"elf.writable_executable_segment",
			"PT_LOAD segment is both writable and executable: " + strings.Join(wx, ", "), 2.0})
	}

	return findings
}

// elfSuspiciousImports returns the sorted, deduplicated dynamic symbols that
// appear in elfSuspiciousSymbols, out of the symbols an ELF's dynamic table
// says it imports. Takes the already-extracted slice (rather than *elf.File)
// so the categorisation logic is testable with synthetic data, without
// constructing a real ELF just to exercise the lookup table.
func elfSuspiciousImports(syms []elf.ImportedSymbol) []string {
	if len(syms) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range syms {
		name := strings.ToLower(s.Name)
		if _, ok := elfSuspiciousSymbols[name]; ok && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func elfCategorizeSymbols(syms []string) []string {
	set := map[string]bool{}
	for _, s := range syms {
		if c, ok := elfSuspiciousSymbols[s]; ok {
			set[c] = true
		}
	}
	var cats []string
	for c := range set {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	return cats
}

func elfSymbolsInCategory(syms []string, cat string) []string {
	var out []string
	for _, s := range syms {
		if elfSuspiciousSymbols[s] == cat {
			out = append(out, s)
		}
	}
	return out
}

// analyzeMachO reads a thin Mach-O; a fat container is reported as such and its
// slices are not walked (a fat binary's slices are separate images and walking
// them would need offsets the detection deliberately does not chase).
func analyzeMachO(data []byte, isFat bool) []Finding {
	if isFat {
		return []Finding{{"macho.fat", "Mach-O universal (fat) container; slices not analysed", 0.0}}
	}
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return []Finding{{"macho.unparseable", "Mach-O signature but headers do not parse", 0.5}}
	}
	defer f.Close()
	var findings []Finding
	if f.Symtab == nil && f.Dysymtab == nil {
		findings = append(findings, Finding{"macho.stripped", "no symbol table", 0.3})
	}
	var packedSections, debugSections []string
	for _, s := range f.Sections {
		d, err := s.Data()
		if err != nil || len(d) < 256 {
			continue
		}
		e := shannonEntropy(d)
		if e < 7.5 {
			continue
		}
		entry := fmt.Sprintf("%s,%s (%.2f)", s.Seg, s.Name, e)
		// Mach-O's DWARF sections live under the "__DWARF" segment
		// ("__debug_info", "__debug_line", ...) — same zlib-compressed debug
		// info, same measured false positive as the PE/ELF paths.
		if s.Seg == "__DWARF" {
			debugSections = append(debugSections, entry)
		} else {
			packedSections = append(packedSections, entry)
		}
	}
	if len(packedSections) > 0 {
		findings = append(findings, Finding{"macho.high_entropy_section",
			"section(s) >= 7.5 bits/byte: " + strings.Join(packedSections, ", "), 1.5})
	}
	if len(debugSections) > 0 {
		findings = append(findings, Finding{"macho.compressed_debug_info",
			"DWARF debug section(s) under __DWARF, not packing: " + strings.Join(debugSections, ", "), 0.0})
	}
	return findings
}
