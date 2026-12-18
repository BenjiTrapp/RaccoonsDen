package recon

import (
	"debug/macho"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// mac-8 — Mach-O dylib-sideload / hijack scanner.
//
// This is read-only situational awareness: it parses a Mach-O binary (fat-aware)
// with the pure-Go debug/macho package (no cgo, no otool/codesign shell-out for
// the parse) and reports load commands that an attacker could abuse to get an
// attacker-controlled dylib loaded — the macOS analogue of DLL search-order
// hijacking:
//
//   - Weak dylibs (LC_LOAD_WEAK_DYLIB) whose file is MISSING: dyld tolerates the
//     absence and continues, so planting a dylib at the resolved path gets it
//     loaded ("dylib hijacking", Patrick Wardle's classic).
//   - @rpath/… loads where an rpath search directory is user-WRITABLE: a planted
//     dylib in that directory can be loaded (especially if absent there, or if
//     the writable rpath precedes the real one in search order).
//   - @loader_path/@executable_path-relative loads whose directory is writable
//     and where the dylib is missing.
//
// HONEST, LOAD-BEARING CAVEAT (surfaced in every report, never omitted): this
// scanner does NOT decode the code-signing flags. On modern macOS a binary with
// the hardened runtime + Library Validation (the default for notarized apps),
// lacking the com.apple.security.cs.disable-library-validation entitlement, will
// REJECT a planted dylib that is not signed by the same Team ID. So a "hijackable"
// finding here is a *candidate pending a Library-Validation check*, not a
// guaranteed win. Confirm with:  codesign -dv --entitlements - <path>

const (
	// LC_LOAD_WEAK_DYLIB carries the LC_REQ_DYLD bit (0x80000000) — the on-disk
	// cmd value is (0x18 | LC_REQ_DYLD), NOT a bare 0x18. debug/macho leaves it
	// as a generic LoadBytes (only LC_LOAD_DYLIB 0xc becomes *macho.Dylib), so we
	// match the full value here to decode the weak-dylib install name ourselves.
	lcLoadWeakDylib = 0x80000018 // LC_LOAD_WEAK_DYLIB | LC_REQ_DYLD
	lcCodeSignature = 0x1d       // LC_CODE_SIGNATURE (no LC_REQ_DYLD bit)
)

// Presence is a THREE-state answer to "is the dylib at this search
// position", and the third state is the point. "unknown" means the
// directory could not be read (permission denied, a broken mount, a
// transient I/O error) — reporting that as "absent" would show a free
// position an operator cannot actually confirm, and reporting it as
// "present" would invent a block that is not there. Either collapse hides
// or fabricates a hijack candidate.
//
// pkg/dllhunt declares the identical vocabulary for the Windows side of
// this same picture, and pkg/command's TestPresenceVocabulariesAreIdentical
// guards the two from drifting apart.
type Presence string

const (
	PresencePresent Presence = "present"
	PresenceAbsent  Presence = "absent"
	PresenceUnknown Presence = "unknown"
)

// Presences enumerates every valid Presence value.
func Presences() []Presence {
	return []Presence{PresencePresent, PresenceAbsent, PresenceUnknown}
}

// Verdict is a THREE-state answer to a yes/no question about this host —
// writability, and anything derived from it. "unknown" means the question
// could not be settled (a directory this process could not even probe, an
// access(2) call that failed for a reason other than the position simply not
// existing). pkg/dllhunt.Writability is the identical vocabulary ("yes" /
// "no" / "unknown") for the Windows side of this same question; it is
// mirrored here as its own type, rather than imported, because this task
// does not otherwise give pkg/recon a dependency on pkg/dllhunt and nothing
// before this needed one.
type Verdict string

const (
	VerdictYes     Verdict = "yes"
	VerdictNo      Verdict = "no"
	VerdictUnknown Verdict = "unknown"
)

// Verdicts enumerates every valid Verdict value. pkg/command's
// TestVerdictVocabulariesAreIdentical (mirroring Task 3's
// TestPresenceVocabulariesAreIdentical) guards this against drifting away
// from pkg/dllhunt.Writabilities().
func Verdicts() []Verdict {
	return []Verdict{VerdictYes, VerdictNo, VerdictUnknown}
}

// DylibFinding is one abusable (or noteworthy) dylib reference.
//
// COMPATIBILITY DECISION (spec §7.4): Exists, DirWritable and Hijackable are
// a REPLACEMENT, not an addition — the Go field keeps its name and its JSON
// key, but its type and its wire value both change. An additive approach
// (new three-state fields beside these, left as-is) was rejected: the whole
// point of this change is that the boolean reading of these three fields IS
// the bug (anti-goal 1 — an unreadable directory renders as a free gap), so
// shipping a second, correct set of fields while these kept lying would
// leave every consumer who does not migrate still reading the collapse this
// fix exists to remove. A replacement is also the SAFER failure shape for an
// old consumer: unmarshalling a JSON string ("unknown") into a Go bool field
// is a hard decode error, loud and immediate — not the silently narrowed
// read the compatibility note warns against. A consumer that does not update
// finds out immediately, rather than quietly misreading "unknown" as false.
type DylibFinding struct {
	Dylib        string `json:"dylib"`         // install name as referenced (e.g. @rpath/libFoo.dylib)
	Weak         bool   `json:"weak"`          // LC_LOAD_WEAK_DYLIB
	Kind         string `json:"kind"`          // classification (see below)
	SearchDir    string `json:"search_dir"`    // directory considered (resolved rpath / loader-relative dir)
	ResolvedPath string `json:"resolved_path"` // where the dylib would load from

	// DirWritable is whether SearchDir is writable by this process. THREE
	// STATE (replaces a bool — see the type's compatibility decision above):
	// Unknown means writability could not be determined, never collapsed
	// into "no".
	DirWritable Verdict `json:"dir_writable"`

	// Exists is whether ResolvedPath already exists. THREE STATE (replaces
	// a bool): Unknown means presence could not be determined (the
	// directory could not be traversed, a transient I/O error) — never
	// collapsed into "absent", which would show a free plant position that
	// is not actually confirmed free.
	Exists Presence `json:"exists"`

	// Hijackable is whether this is a candidate plant position (PENDING a
	// library-validation check). THREE STATE (replaces a bool): it is Yes
	// only when DirWritable is a measured Yes AND Exists is a measured
	// Absent; an Unknown on either axis makes Hijackable Unknown — never No,
	// and never Yes. With Exists and DirWritable both three-valued,
	// Hijackable could not stay boolean without re-collapsing them one layer
	// up, which is the same anti-goal this whole change exists to close.
	Hijackable Verdict `json:"hijackable"`

	// RpathIndex is this finding's position in LC_RPATH DECLARATION order —
	// 0 is the first rpath dyld consults, matching the index of SearchDir
	// within DylibReport.Rpaths. It is -1 for every finding that did not
	// come from an @rpath/ fan-out (absolute install names, @loader_path/
	// @executable_path-relative loads, bare names, and the
	// rpath-no-search-path fallback) — none of those has a ladder position.
	//
	// CAVEAT, carried from scanOne's fat-slice merge decision: for a FAT
	// binary whose arch slices declare DIFFERENT LC_RPATH lists, this is a
	// position in the MERGED list, which is NOT a sequence any single
	// architecture's dyld actually follows — check DylibReport.Notes for an
	// explicit warning when that is the case (set whenever the slices
	// disagree), or re-scan a thinned (lipo -thin) binary for an
	// architecture-exact ladder.
	//
	// EXPOSED AS AN EXPLICIT FIELD rather than relying on Findings' slice
	// order: Findings interleaves fan-out from MULTIPLE @rpath/ dylib
	// references (sorted by dylib name, not by rpath), so the ladder order
	// for any one reference is only a contiguous sub-run of the slice, not
	// the slice itself — and a JSON consumer that re-serialises, filters,
	// or re-sorts the array (entirely reasonable things to do to a finding
	// list) would silently lose that implicit ordering with no way to
	// recover it. An explicit index survives all of that intact.
	RpathIndex int `json:"rpath_index"`

	Note string `json:"note,omitempty"`
}

// DylibReport is the scan of a single Mach-O file (arch slices merged).
type DylibReport struct {
	Path             string         `json:"path"`
	ArchSlices       int            `json:"arch_slices"`            // Mach-O slices scanned (fat → >1)
	SignaturePresent bool           `json:"code_signature_present"` // LC_CODE_SIGNATURE seen
	Rpaths           []string       `json:"rpaths"`
	Findings         []DylibFinding `json:"findings"`
	Notes            []string       `json:"notes"`
	Err              string         `json:"error,omitempty"`
}

// dirWritable is provided per-platform (unix: access(W_OK), three-state;
// elsewhere: always Unknown — see dylib_access_other.go for why).

// ScanMachO scans a Mach-O file, or — when given a directory or an .app bundle —
// the Mach-O executables under its Contents/MacOS. Returns one report per binary.
func ScanMachO(path string) []*DylibReport {
	fi, err := os.Stat(path)
	if err != nil {
		return []*DylibReport{{Path: path, Err: err.Error()}}
	}
	if fi.IsDir() {
		return scanBundle(path)
	}
	return []*DylibReport{scanOne(path)}
}

func scanBundle(dir string) []*DylibReport {
	macOSDir := filepath.Join(dir, "Contents", "MacOS")
	entries, err := os.ReadDir(macOSDir)
	if err != nil {
		return []*DylibReport{{
			Path:  dir,
			Notes: []string{"directory has no Contents/MacOS — pass a Mach-O file path directly, or an .app bundle root"},
			Err:   err.Error(),
		}}
	}
	var reports []*DylibReport
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		reports = append(reports, scanOne(filepath.Join(macOSDir, e.Name())))
	}
	if len(reports) == 0 {
		return []*DylibReport{{Path: dir, Notes: []string{"Contents/MacOS contained no regular files"}}}
	}
	return reports
}

// scanOne parses a single Mach-O file (one binary, every arch slice it
// contains) into a DylibReport.
//
// RPATH ORDER (Task 5, spec "the ladder's order is the loader's order"):
// LC_RPATH entries are collected in DECLARATION order, not sorted — dyld
// consults @rpath/ search directories in the order the binary declares
// them, and a consumer drawing a hijack "ladder" (which search position
// precedes the real one, and is therefore takeable) from an alphabetised
// list would draw a sequence dyld does not follow. De-duplication keeps the
// FIRST-SEEN position: a repeated LC_RPATH is one search position, not two,
// and its position is where dyld first encounters it, not its last mention.
//
// FAT-SLICE MERGE DECISION: a fat binary's arch slices MAY each declare a
// different LC_RPATH list, and dyld only ever loads ONE slice per process
// (the one matching the running architecture) — so there is no single
// "true" merged order across slices in general, and this function does not
// pretend otherwise. The choice made here: rpaths are collected in
// first-seen order across slices IN THE ORDER openMachoSlices RETURNS THEM
// (fat-header arch order for a fat file; the one slice for a thin one) — so
// the FIRST slice's own declared order is primary, and any rpath that
// appears ONLY in a later slice is appended after it, in that later
// slice's own order. This was chosen over (a) picking only the slice
// matching runtime.GOARCH and silently dropping the rest, which would make
// a scan run on one host architecture hide rpaths that ARE live on
// another, and (b) alphabetical, which is today's bug. An operator who
// needs the exact, single-architecture ladder should thin the binary first
// (lipo -thin) and re-scan; this merged view is deliberately labelled as a
// merge, not a per-arch answer.
func scanOne(path string) *DylibReport {
	rep := &DylibReport{Path: path}

	files, err := openMachoSlices(path)
	if err != nil {
		rep.Err = err.Error()
		return rep
	}
	rep.ArchSlices = len(files)

	binaryDir := filepath.Dir(path)

	var rpaths []string
	seenRpath := map[string]bool{}
	// perSliceRpaths holds each arch slice's OWN declared LC_RPATH list
	// (order preserved), used only to detect disagreement between slices
	// below — see the fat-slice merge decision above and the Notes entry
	// this drives.
	var perSliceRpaths [][]string
	type ref struct {
		name string
		weak bool
	}
	refSet := map[string]ref{} // key name|weak

	for _, f := range files {
		var sliceRpaths []string
		for _, l := range f.Loads {
			switch t := l.(type) {
			case *macho.Rpath:
				sliceRpaths = append(sliceRpaths, t.Path)
				if !seenRpath[t.Path] {
					seenRpath[t.Path] = true
					rpaths = append(rpaths, t.Path)
				}
			case *macho.Dylib:
				refSet[t.Name+"|0"] = ref{name: t.Name, weak: false}
			case macho.LoadBytes:
				raw := t.Raw()
				if len(raw) < 4 {
					continue
				}
				switch f.ByteOrder.Uint32(raw[0:4]) {
				case lcCodeSignature:
					rep.SignaturePresent = true
				case lcLoadWeakDylib:
					if name, ok := parseDylibName(f, raw); ok {
						refSet[name+"|1"] = ref{name: name, weak: true}
					}
				}
			}
		}
		perSliceRpaths = append(perSliceRpaths, sliceRpaths)
		f.Close()
	}

	rep.Rpaths = rpaths

	// Expand rpaths (resolve @loader_path/@executable_path to the binary's dir).
	// Declaration order (and the dedup above) is preserved — this is a 1:1
	// positional map over rpaths, not a re-collection.
	expandedRpaths := make([]string, 0, len(rpaths))
	for _, r := range rpaths {
		expandedRpaths = append(expandedRpaths, expandLoaderVars(r, binaryDir))
	}

	refs := make([]ref, 0, len(refSet))
	for _, v := range refSet {
		refs = append(refs, v)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].name < refs[j].name })

	for _, rf := range refs {
		rep.Findings = append(rep.Findings, classify(rf.name, rf.weak, binaryDir, expandedRpaths)...)
	}

	rep.Notes = append(rep.Notes,
		"Library-validation / hardened-runtime status is NOT decoded here. A hardened, LV-enabled target (default for notarized apps) will REJECT a planted dylib not signed by the same Team ID — confirm with: codesign -dv --entitlements - "+path,
		"Writable-directory checks reflect THIS process's effective permissions on this host.",
	)
	if rep.SignaturePresent {
		rep.Notes = append(rep.Notes, "Binary carries a code signature (LC_CODE_SIGNATURE) — assume Library Validation may apply until the entitlements are checked.")
	} else {
		rep.Notes = append(rep.Notes, "No LC_CODE_SIGNATURE seen — unsigned/ad-hoc binaries are the least likely to enforce Library Validation (best hijack candidates), but Gatekeeper may block them from launching at all.")
	}
	if slicesDisagreeOnRpaths(perSliceRpaths) {
		rep.Notes = append(rep.Notes, "Arch slices declare DIFFERENT LC_RPATH lists — the merged Rpaths/RpathIndex order shown (first-seen across slices, first slice's own order primary) is NOT the real search order for every architecture: dyld loads only ONE slice per launch, matched to the host architecture. Re-scan a thinned binary (lipo -thin) for an architecture-exact ladder.")
	}
	return rep
}

// slicesDisagreeOnRpaths reports whether more than one arch slice declares a
// non-empty LC_RPATH list and those lists are not identical, ORDER
// INCLUDED, to the first non-empty one seen. This is the condition under
// which scanOne's merged Rpaths/RpathIndex no longer describes any SINGLE
// slice's real dyld search order, so the caller appends an explicit Notes
// warning rather than letting RpathIndex imply a certainty it does not
// have — anti-goal 1's shape ("an unmeasured thing must never read as a
// confirmed one"), applied to ordering rather than presence/writability.
func slicesDisagreeOnRpaths(perSlice [][]string) bool {
	var first []string
	haveFirst := false
	for _, s := range perSlice {
		if len(s) == 0 {
			continue
		}
		if !haveFirst {
			first = s
			haveFirst = true
			continue
		}
		if !stringSlicesEqual(first, s) {
			return true
		}
	}
	return false
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// classify produces findings for a single dylib reference. @rpath refs produce
// one finding per rpath search directory, each one carrying its position in
// expandedRpaths (LC_RPATH declaration order — see scanOne) as RpathIndex.
func classify(name string, weak bool, binaryDir string, expandedRpaths []string) []DylibFinding {
	switch {
	case strings.HasPrefix(name, "@rpath/"):
		rest := strings.TrimPrefix(name, "@rpath/")
		var out []DylibFinding
		if len(expandedRpaths) == 0 {
			out = append(out, mkFinding(name, weak, "rpath-no-search-path", "", "",
				"references @rpath but the binary declares no LC_RPATH — dyld fallback paths apply (DYLD_FALLBACK_LIBRARY_PATH, /usr/local/lib, /usr/lib)"))
			return out
		}
		for i, rp := range expandedRpaths {
			resolved := filepath.Join(rp, rest)
			f := evalCandidate(name, weak, rp, resolved)
			f.RpathIndex = i
			out = append(out, f)
		}
		return out
	case strings.HasPrefix(name, "@loader_path/") || strings.HasPrefix(name, "@executable_path/"):
		resolved := expandLoaderVars(name, binaryDir)
		return []DylibFinding{evalCandidate(name, weak, filepath.Dir(resolved), resolved)}
	case strings.HasPrefix(name, "/"):
		// Absolute install name — resolve as-is. Writable+present = tamper risk;
		// weak+missing+writable-dir = plantable.
		return []DylibFinding{evalCandidate(name, weak, filepath.Dir(name), name)}
	default:
		// Bare leaf name (rare for modern Mach-O) — dyld search is ambiguous.
		f := mkFinding(name, weak, "bare-name-ambiguous", "", "",
			"non-path install name; dyld search order (DYLD_*_PATH, fallback dirs) governs resolution — not modelled here")
		return []DylibFinding{f}
	}
}

func evalCandidate(name string, weak bool, searchDir, resolved string) DylibFinding {
	f := mkFinding(name, weak, "", searchDir, resolved, "")
	f.Exists = fileExists(resolved)
	if searchDir == "" {
		// Nothing to probe — preserves the original guard's behaviour (no
		// search directory means there is no writability question at all).
		f.DirWritable = VerdictNo
	} else {
		f.DirWritable = dirWritable(searchDir)
	}
	f.Hijackable = hijackable(f.Exists, f.DirWritable)
	f.Kind, f.Note = classifyCandidate(weak, f.Exists, f.DirWritable)
	return f
}

// hijackable decides DylibFinding.Hijackable from a candidate's measured
// presence and writability (spec §7.5a). It is Yes ONLY when writability is
// a measured Yes AND presence is a measured Absent. An Unknown on EITHER
// axis makes the result Unknown — never No, and never Yes — because
// reporting a confirmed negative or a confirmed positive from a measurement
// that was never actually taken is exactly anti-goal 1: an unreadable
// directory must never render as a free gap, in either direction.
func hijackable(presence Presence, writable Verdict) Verdict {
	switch {
	case presence == PresenceUnknown || writable == VerdictUnknown:
		return VerdictUnknown
	case writable == VerdictYes && presence == PresenceAbsent:
		return VerdictYes
	default:
		return VerdictNo
	}
}

// classifyCandidate names the Kind and writes the operator-facing Note for
// a candidate, from its measured presence and writability. A weak dylib
// only gets the "weak-missing-*" treatment when presence is a MEASURED
// absence: dyld's weak-dylib tolerance is a fact about a confirmed-missing
// file, and when presence itself is unknown there is nothing yet to call
// "missing" — such a reference falls through to the same classification a
// non-weak reference would get.
func classifyCandidate(weak bool, presence Presence, writable Verdict) (kind, note string) {
	if weak && presence == PresenceAbsent {
		switch writable {
		case VerdictYes:
			return "weak-missing-writable",
				"weak dylib is absent and its directory is writable — dyld tolerates the absence, so a planted dylib loads (classic dylib hijack)"
		case VerdictNo:
			return "weak-missing-readonly", "weak dylib absent but directory not writable by this process"
		default:
			return "weak-missing-writability-unknown",
				"weak dylib is absent, but whether its directory is writable could not be determined — treat as unknown, not as a clean hijack"
		}
	}

	switch {
	case presence == PresenceUnknown && writable == VerdictUnknown:
		return "fully-unknown", "neither the dylib's presence nor its search directory's writability could be determined"
	case presence == PresenceUnknown:
		return "presence-unknown", "whether the dylib already exists at this position could not be determined (directory unreadable, or a transient I/O error) — never read as a confirmed absence"
	case writable == VerdictUnknown:
		return "writability-unknown", "whether this search directory is writable could not be determined"
	case writable == VerdictYes && presence == PresenceAbsent:
		return "search-writable-missing",
			"dylib absent in a writable search directory — a planted copy may be loaded (verify it precedes the real one in search order)"
	case writable == VerdictYes && presence == PresencePresent:
		return "search-writable-present", "dylib present but its directory is writable — overwrite/tamper risk (not a clean hijack)"
	case writable == VerdictNo && presence == PresencePresent:
		return "resolved-readonly", ""
	default: // writable == VerdictNo && presence == PresenceAbsent
		return "search-readonly-missing", ""
	}
}

func mkFinding(name string, weak bool, kind, searchDir, resolved, note string) DylibFinding {
	return DylibFinding{
		Dylib: name, Weak: weak, Kind: kind, SearchDir: searchDir, ResolvedPath: resolved, Note: note,
		// Honest defaults for findings that never go through evalCandidate
		// (rpath-no-search-path, bare-name-ambiguous): nothing was probed,
		// so "unknown" is the truthful value, not the zero value of an
		// un-probed string.
		Exists:      PresenceUnknown,
		DirWritable: VerdictUnknown,
		Hijackable:  VerdictUnknown,
		RpathIndex:  -1,
	}
}

// expandLoaderVars replaces @loader_path/@executable_path with the binary's
// directory. (For a top-level executable the two are equivalent; we scan the
// binary itself, so loader_path == its own directory.)
func expandLoaderVars(p, binaryDir string) string {
	p = strings.ReplaceAll(p, "@executable_path", binaryDir)
	p = strings.ReplaceAll(p, "@loader_path", binaryDir)
	return filepath.Clean(p)
}

func parseDylibName(f *macho.File, raw []byte) (string, bool) {
	if len(raw) < 12 {
		return "", false
	}
	off := f.ByteOrder.Uint32(raw[8:12])
	if int(off) >= len(raw) {
		return "", false
	}
	name := raw[off:]
	if i := indexZero(name); i >= 0 {
		name = name[:i]
	}
	return string(name), true
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

// fileExists reports the presence of p, THREE-STATE (mirrors
// statPathOutcome's shape in persist_apply_dylibproxy_darwin.go): err == nil
// is a measured Present, os.IsNotExist is a measured Absent, and every OTHER
// error — permission denied on a path component this process cannot
// traverse, a transient I/O error, anything else — is Unknown. Collapsing
// that last bucket into Absent is exactly anti-goal 1: it would show a free
// plant position an operator cannot actually confirm.
func fileExists(p string) Presence {
	_, err := os.Stat(p)
	switch {
	case err == nil:
		return PresencePresent
	case os.IsNotExist(err):
		return PresenceAbsent
	default:
		return PresenceUnknown
	}
}

// openMachoSlices returns every arch slice (fat → all; thin → one).
func openMachoSlices(path string) ([]*macho.File, error) {
	if ff, err := macho.OpenFat(path); err == nil {
		out := make([]*macho.File, 0, len(ff.Arches))
		for _, a := range ff.Arches {
			out = append(out, a.File)
		}
		// Keep the FatFile handle from being GC-closed by returning slices that
		// reference it; the caller Close()s each *macho.File.
		return out, nil
	}
	f, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	return []*macho.File{f}, nil
}
