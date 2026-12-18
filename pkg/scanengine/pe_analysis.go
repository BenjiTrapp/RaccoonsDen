package scanengine

import (
	"bytes"
	"debug/pe"
	"fmt"
	"math"
	"sort"
	"strings"
)

// PE analysis for Builtin. Everything here is a heuristic read out of the
// documented PE structures via the standard library; nothing is decompiled and
// nothing is unpacked. The point is triage: which files look like the kind a
// packer or a loader would emit, and WHY — each observation is a named Finding
// with a weight, so a caller can see and re-weigh it.
//
// Entropy and import heuristics are famously noisy on their own (a compressed
// installer looks packed); they are scored together rather than singly, which is
// why the weights are small and the verdict is a band, not a single flag.

// Suspicious-API categories. Membership is a judgement call, so the categories
// are coarse and each carries ONE weight; the finding names the APIs that fired
// rather than only the category, so a reader can argue with it.
var suspiciousAPIs = map[string]string{
	// Process injection / memory manipulation.
	"virtualallocex": "injection", "writeprocessmemory": "injection",
	"createremotethread": "injection", "ntcreatethreadex": "injection",
	"rtlcreateuserthread": "injection", "queueuserapc": "injection",
	"setthreadcontext": "injection", "ntunmapviewofsection": "injection",
	"ntmapviewofsection": "injection", "zwmapviewofsection": "injection",
	"virtualprotect": "injection", "virtualprotectex": "injection",
	"ntprotectvirtualmemory": "injection", "flushinstructioncache": "injection",
	"createdecompressionservice": "injection",

	// Anti-debug / anti-analysis timing.
	"isdebuggerpresent": "antidebug", "checkremotedebuggerpresent": "antidebug",
	"ntqueryinformationprocess": "antidebug", "ntsetinformationthread": "antidebug",
	"outputdebugstringa": "antidebug", "outputdebugstringw": "antidebug",
	"queryperformancecounter": "antidebug", "gettickcount": "antidebug",
	"gettickcount64": "antidebug", "setunhandledexceptionfilter": "antidebug",

	// Dynamic resolution / loading, common in loaders and shellcode stages.
	"loadlibrarya": "dynresolve", "loadlibraryw": "dynresolve",
	"getprocaddress": "dynresolve", "ldrloaddll": "dynresolve",
	"ldrgetprocedureaddress": "dynresolve",

	// Networking / download.
	"internetopena": "network", "internetopenw": "network",
	"internetconnecta": "network", "internetconnectw": "network",
	"httpsendrequesta": "network", "httpsendrequestw": "network",
	"winhttpopen": "network", "winhttpconnect": "network",
	"wsastartup": "network", "wsasocketa": "network", "socket": "network",
	"connect": "network", "urlmoniker": "network", "urldownloadtofilea": "network",
	"urldownloadtofilew": "network",

	// Persistence / registry / services.
	"regsetvalueexa": "persistence", "regsetvalueexw": "persistence",
	"regcreatekeyexa": "persistence", "regcreatekeyexw": "persistence",
	"createservicea": "persistence", "createservicew": "persistence",
	"setwindowshookexa": "persistence", "setwindowshookexw": "persistence",

	// Credential access.
	"credreada": "credential", "credreadw": "credential",
	"lsaenumeratelogonsessions": "credential", "samicrypt": "credential",
	"cryptunprotectdata": "credential", "minidumpwritedump": "credential",
}

// Category weights. Injection and credential access are the strongest single
// signals; dynresolve and anti-debug are weak because ordinary software uses
// them; network alone is very weak.
var apiCategoryWeight = map[string]float64{
	"injection":   2.0,
	"credential":  2.0,
	"persistence": 1.2,
	"antidebug":   0.8,
	"dynresolve":  0.4,
	"network":     0.6,
}

// Known packer/protector section names. Whether a section is named "UPX0" is
// strong evidence on its own, so it is a distinct finding rather than folded
// into entropy.
var packerSections = []string{
	"upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".packed",
	"mpress1", "mpress2", ".petite", ".themida", ".vmp0", ".vmp1", "pebundle",
	".enigma1", ".enigma2", ".ccg", ".spack", ".nsp0", ".nsp1", ".boom",
}

// peAnalysis is the raw result of looking at a PE, before scoring.
type peAnalysis struct {
	findings       []Finding
	suspiciousAPIs []string
	imphash        string
	isDotNET       bool
	entryRVA       uint32
}

const (
	scnMemExecute = 0x20000000
	scnMemWrite   = 0x80000000
)

func analyzePE(data []byte) peAnalysis {
	var a peAnalysis
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		// The magic said PE but the structure would not open: that mismatch is
		// itself worth a small finding rather than silence.
		a.findings = append(a.findings, Finding{"pe.unparseable",
			"file starts with a PE signature but its headers do not parse", 0.5})
		return a
	}
	defer f.Close()

	var entry uint32
	var checksum uint32
	var numSections uint16
	var dirs []pe.DataDirectory

	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		entry = oh.AddressOfEntryPoint
		checksum = oh.CheckSum
		dirs = oh.DataDirectory[:]
	case *pe.OptionalHeader32:
		entry = oh.AddressOfEntryPoint
		checksum = oh.CheckSum
		dirs = oh.DataDirectory[:]
	}
	a.entryRVA = entry
	numSections = f.FileHeader.NumberOfSections

	// --- sections: entropy, permissions, names ---
	var packedSections, debugSections, wxSections []string
	entryInSection := false
	for _, s := range f.Sections {
		name := strings.ToLower(strings.TrimRight(s.Name, "\x00"))
		data, derr := s.Data()
		if derr == nil && len(data) > 0 {
			if e := shannonEntropy(data); e >= 7.2 {
				entry := fmt.Sprintf("%s (%.2f)", name, e)
				if isDebugSectionName(name) {
					// The Go (and GNU ld) linker zlib-compresses DWARF debug
					// sections by default, which reads as 7.9-8.0 bit/byte —
					// indistinguishable from packing/encryption by entropy
					// alone. A measured, documented false positive: an entirely
					// unmodified `go build` with no -ldflags lands in the
					// malware band on this heuristic (docs/GO_RUNTIME_FINGERPRINTS.md
					// §1). Compressed debug info is named and reported for
					// visibility but does NOT contribute to the score — it is
					// standard, unmodified linker output, not a packer.
					debugSections = append(debugSections, entry)
				} else {
					packedSections = append(packedSections, entry)
				}
			}
		}
		if s.Characteristics&scnMemExecute != 0 && s.Characteristics&scnMemWrite != 0 {
			wxSections = append(wxSections, name)
		}
		if entry >= s.VirtualAddress && entry < s.VirtualAddress+s.VirtualSize {
			entryInSection = true
		}
		if isPackerName(name) {
			a.findings = append(a.findings, Finding{"pe.packer_section",
				fmt.Sprintf("section named %q matches a known packer/protector", name), 1.5})
		}
	}
	if len(packedSections) > 0 {
		a.findings = append(a.findings, Finding{"pe.high_entropy_section",
			"section entropy >= 7.2 (compressed or encrypted): " + strings.Join(packedSections, ", "), 2.0})
	}
	if len(debugSections) > 0 {
		a.findings = append(a.findings, Finding{"pe.compressed_debug_info",
			"zlib-compressed DWARF debug section(s), standard unmodified linker output, not packing: " +
				strings.Join(debugSections, ", "), 0.0})
	}
	if len(wxSections) > 0 {
		a.findings = append(a.findings, Finding{"pe.writable_executable_section",
			"section is both writable and executable: " + strings.Join(wxSections, ", "), 2.0})
	}
	if !entryInSection && entry != 0 {
		a.findings = append(a.findings, Finding{"pe.entrypoint_outside_sections",
			fmt.Sprintf("address of entry point 0x%x is not inside any section", entry), 2.5})
	}

	// --- imports: order (for imphash) and suspicious APIs ---
	a.imphash, a.suspiciousAPIs = importSignals(f)
	if cats := categorizeAPIs(a.suspiciousAPIs); len(cats) > 0 {
		for _, c := range cats {
			a.findings = append(a.findings, Finding{"imports." + c,
				"imports in category " + c + ": " + strings.Join(apisInCategory(a.suspiciousAPIs, c), ", "),
				apiCategoryWeight[c]})
		}
	}

	// --- overlay: bytes appended after the last section ---
	if overlay := overlaySize(f, int64(len(data))); overlay > 0 {
		pct := overlay * 100 / int64(len(data)+1)
		if overlay > 512*1024 || pct > 10 {
			a.findings = append(a.findings, Finding{"pe.overlay",
				fmt.Sprintf("%d bytes (%d%%) of data appended after the last section", overlay, pct), 0.5})
		}
	}

	// --- misc structure ---
	if numSections == 0 || numSections > 96 {
		a.findings = append(a.findings, Finding{"pe.section_count",
			fmt.Sprintf("unusual number of sections (%d)", numSections), 0.4})
	}
	if checksum == 0 {
		a.findings = append(a.findings, Finding{"pe.no_checksum",
			"optional-header checksum is zero (set by the linker for a normal build)", 0.2})
	}
	if hasDirectory(dirs, pe.IMAGE_DIRECTORY_ENTRY_TLS) {
		a.findings = append(a.findings, Finding{"pe.tls_callbacks",
			"image carries TLS callbacks (run before the entry point)", 0.5})
	}
	if hasDirectory(dirs, pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
		a.isDotNET = true
	}
	if t := f.FileHeader.TimeDateStamp; t == 0 || t > 0xF0000000 {
		a.findings = append(a.findings, Finding{"pe.timestamp",
			fmt.Sprintf("implausible PE timestamp (0x%08x)", t), 0.3})
	}
	return a
}

// importSignals returns the imphash and the sorted, deduplicated set of imported
// function names that appear in the suspicious table.
//
// Each entry from debug/pe's ImportedSymbols is "function:library" (that order —
// the standard library builds it as fn+":"+dll). Entries are in import-descriptor
// order, library by library, which is the order imphash needs. Ordinal imports
// are DROPPED by debug/pe, so an imphash computed here can differ from a toolkit
// that resolves ordinals; that limitation is stated rather than hidden.
func importSignals(f *pe.File) (string, []string) {
	syms, err := f.ImportedSymbols()
	if err != nil || len(syms) == 0 {
		return "", nil
	}
	var impstrs []string
	seen := map[string]bool{}
	var suspicious []string
	for _, s := range syms {
		fn, lib, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		impstrs = append(impstrs, normalizeLib(lib)+"."+normalizeFn(fn))
		fl := strings.ToLower(strings.TrimRight(fn, "\x00"))
		if _, isSusp := suspiciousAPIs[fl]; isSusp && !seen[fl] {
			seen[fl] = true
			suspicious = append(suspicious, fl)
		}
	}
	imphash := ""
	if len(impstrs) > 0 {
		imphash = hashAll([]byte(strings.Join(impstrs, ","))).MD5
	}
	sort.Strings(suspicious)
	return imphash, suspicious
}

// normalizeLib lowercases a library name and drops the extension, matching the
// documented imphash construction.
func normalizeLib(s string) string {
	s = strings.ToLower(strings.TrimRight(s, "\x00"))
	for _, ext := range []string{".dll", ".ocx", ".sys", ".drv"} {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

// normalizeFn lowercases a function name; an ordinal import ("#12") becomes
// "ord12" so the imphash is stable across linkers that name ordinals differently.
func normalizeFn(s string) string {
	s = strings.ToLower(strings.TrimRight(s, "\x00"))
	if strings.HasPrefix(s, "#") {
		return "ord" + strings.TrimPrefix(s, "#")
	}
	return s
}

func categorizeAPIs(apis []string) []string {
	set := map[string]bool{}
	for _, a := range apis {
		if c, ok := suspiciousAPIs[a]; ok {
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

func apisInCategory(apis []string, cat string) []string {
	var out []string
	for _, a := range apis {
		if suspiciousAPIs[a] == cat {
			out = append(out, a)
		}
	}
	return out
}

func overlaySize(f *pe.File, fileSize int64) int64 {
	var end int64
	for _, s := range f.Sections {
		if e := int64(s.Offset) + int64(s.Size); e > end {
			end = e
		}
	}
	if end <= 0 || end >= fileSize {
		return 0
	}
	return fileSize - end
}

func hasDirectory(dirs []pe.DataDirectory, idx int) bool {
	return idx < len(dirs) && dirs[idx].VirtualAddress != 0 && dirs[idx].Size != 0
}

func isPackerName(name string) bool {
	for _, p := range packerSections {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if name == p {
			return true
		}
	}
	return false
}

// isDebugSectionName reports whether name is a DWARF debug section, compressed
// or not. The Go linker (and GNU ld with --compress-debug-sections) zlib-
// compresses these by default, which is why they carry the ".z" prefix on both
// PE and ELF; an uncompressed ".debug_*" is kept in the same bucket because it
// is the identical section under a build that did not compress it, and
// treating one but not the other as debug info would be an arbitrary line.
func isDebugSectionName(name string) bool {
	return strings.HasPrefix(name, ".zdebug_") || strings.HasPrefix(name, ".debug_")
}

// shannonEntropy is the per-byte Shannon entropy in bits, 0..8. 8 means every
// byte value is equally likely (encrypted/compressed); below ~6 is normal code
// and data.
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		e -= p * math.Log2(p)
	}
	return e
}
