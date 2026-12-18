package pegraph

// Implant-side collection.
//
// WHY THIS IS TIERED, and the numbers that decided it. Measured on a real
// Windows corpus through this very function and extrapolated to ~5,000 files:
//
//	full       6356 B/binary   ~31.8 MB
//	default    2836 B/binary   ~14.2 MB
//	minimal    2092 B/binary   ~10.5 MB
//
// A first estimate put minimal at 7.5 MB; measuring the real thing gave 10.5,
// because that estimate was taken over a bare slice and left out the per-root
// accounting, the notes and the forwarder lists this function keeps. The
// numbers above are what the function actually produces.
//
// 32 MB over a beaconing C2 channel is not a report, it is an outage. But
// dropping every function name also destroys the sensitive-API queries, which
// are the most useful thing the console does with this data — so the default
// keeps the names that answer a question and drops the rest. Measured on the
// same corpus: the default tier produced the SAME 52 surface findings as full
// detail, carrying 47 of the 71 names the console looks for, at 45% of the
// size. The tier costs nothing that is used.
//
//	Minimal   DLL names and counts only. The dependency graph, the sideload
//	          candidates and the phantom DLLs all still work — they are
//	          questions about NAMES, not about functions.
//	Default   plus the imported functions that appear in the console's
//	          sensitive-API table, and the exports of DLLs that are plausible
//	          sideload targets. Everything else is counted, not named.
//	Full      every name. For one directory, not for System32.
//
// WHAT IS NOT COLLECTED, AND SAID SO. File bytes never leave the host: hashes
// and header fields are enough for the console to reason and for Winbindex to
// identify a revision. A tool that exfiltrated binaries "to be safe" would turn
// a metadata sweep into a data-loss incident.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Detail selects how much of each binary is reported.
type Detail string

const (
	// DetailMinimal reports structure only: which DLLs, how many functions.
	DetailMinimal Detail = "minimal"
	// DetailDefault adds the function names that answer a question.
	DetailDefault Detail = "default"
	// DetailFull reports every name.
	DetailFull Detail = "full"
)

// CollectOptions configures a sweep.
type CollectOptions struct {
	// Roots are the directories to walk. Empty means the Windows system
	// directories, which is the common case and the one worth defaulting.
	Roots []string
	// Detail selects the tier. Empty means DetailDefault.
	Detail Detail
	// Recurse walks subdirectories. Off by default: System32 alone is ~5,000
	// files and its subdirectories add tens of thousands that are almost all
	// language resources.
	Recurse bool
	// MaxFiles bounds the sweep. A collection that runs for ten minutes on a
	// target is a collection that gets noticed, and an unbounded walk of a
	// developer machine finds hundreds of thousands of PEs.
	MaxFiles int
	// MaxFileSize skips images above this size. The parser reads sections, so a
	// 400 MB installer costs real time for a dependency list nobody wants.
	MaxFileSize int64
	// Extensions limits what is opened. Every entry is still CHECKED for the
	// PE magic, so this is a cost control and not a trust decision.
	Extensions []string
	// Deadline stops the sweep. Reported in the result, so a truncated run is
	// never mistaken for a complete one.
	Deadline time.Time
	// SkipHash omits the sha256. The hash is the ONLY thing that identifies a
	// revision in Winbindex, so skipping it costs the exact-match rung — but
	// hashing 5,000 files is sustained disk I/O that a monitored host may
	// notice, which is the operator's trade-off to make.
	SkipHash bool
}

func (o *CollectOptions) withDefaults() {
	if o.Detail == "" {
		o.Detail = DetailDefault
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 6000
	}
	if o.MaxFileSize <= 0 {
		o.MaxFileSize = 64 << 20
	}
	if len(o.Extensions) == 0 {
		o.Extensions = []string{".dll", ".exe", ".sys", ".ocx", ".cpl", ".scr", ".node", ".drv"}
	}
	if len(o.Roots) == 0 {
		o.Roots = DefaultRoots()
	}
}

// DefaultRoots are the directories worth sweeping first.
//
// System32 is the obvious one, but the interesting sideload candidates are
// rarely there: it is write-protected and almost everything in it imports
// KnownDLLs. The third-party directories below are where an unprivileged
// write and a signed importer actually coincide.
func DefaultRoots() []string {
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	winDir := os.Getenv("SystemRoot")
	if winDir == "" {
		winDir = sysDrive + `\Windows`
	}
	return []string{
		winDir + `\System32`,
		winDir + `\SysWOW64`,
		sysDrive + `\Program Files`,
		sysDrive + `\Program Files (x86)`,
	}
}

// CollectResult is what the implant sends back.
type CollectResult struct {
	Binaries []*Binary `json:"binaries"`
	// Roots walked, with per-root outcomes, so "nothing found" and "could not
	// read" are distinguishable.
	Roots  []RootResult `json:"roots"`
	Detail Detail       `json:"detail"`
	// Host identifies where this came from. The build is what makes the report
	// comparable with Winbindex and with another host's sweep.
	Host        string    `json:"host,omitempty"`
	OSBuild     string    `json:"os_build,omitempty"`
	CollectedAt time.Time `json:"collected_at"`
	// Truncated says the sweep hit a bound, so every count is a lower bound.
	Truncated bool     `json:"truncated,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// RootResult is one directory's outcome.
type RootResult struct {
	Path string `json:"path"`
	// Seen, Parsed and Skipped account for every file, so the numbers add up
	// and a gap is visible rather than implied.
	Seen   int    `json:"seen"`
	Parsed int    `json:"parsed"`
	NotPE  int    `json:"not_pe,omitempty"`
	TooBig int    `json:"too_big,omitempty"`
	Denied int    `json:"denied,omitempty"`
	Failed int    `json:"failed,omitempty"`
	Error  string `json:"error,omitempty"`
}

// sensitiveFunctionIndex is the set of function names worth carrying at the
// default tier — the ones the console's capability groups look for. Built once
// from the same table the surface queries use, so the two cannot drift: a name
// the console looks for but the implant drops would produce a silent false
// negative, which is the worst kind.
var sensitiveFunctionIndex = func() map[string]bool {
	m := map[string]bool{}
	for _, grp := range sensitiveAPIs {
		for _, fn := range grp.fns {
			m[strings.ToLower(fn)] = true
		}
	}
	// The loader primitives the proxy-execution query keys on.
	for _, fn := range []string{
		"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
		"ldrloaddll", "cocreateinstance", "clrcreateinstance", "corbindtoruntimeex",
		"createprocessw", "createprocessa", "shellexecutew", "shellexecutea",
		"getprocaddress",
	} {
		m[fn] = true
	}
	return m
}()

// SensitiveFunctionCount lets a caller state how many names the default tier
// keeps instead of guessing.
func SensitiveFunctionCount() int { return len(sensitiveFunctionIndex) }

// Collect walks the roots and parses what it finds.
//
// Never returns an error for an unreadable directory or an unparsable file:
// both are the normal case on a live host, and both are counted. It returns an
// error only when there is nothing to report at all.
func Collect(opts CollectOptions) (*CollectResult, error) {
	opts.withDefaults()
	res := &CollectResult{
		Detail: opts.Detail, CollectedAt: time.Now().UTC(),
	}
	if h, err := os.Hostname(); err == nil {
		res.Host = h
	}

	extOK := map[string]bool{}
	for _, e := range opts.Extensions {
		extOK[strings.ToLower(e)] = true
	}

	total := 0
	for _, root := range opts.Roots {
		rr := RootResult{Path: root}
		info, err := os.Stat(root)
		if err != nil {
			// A root that does not exist is ordinary: the default list covers
			// Program Files (x86), which 64-bit-only machines lack.
			rr.Error = err.Error()
			res.Roots = append(res.Roots, rr)
			continue
		}
		if !info.IsDir() {
			// A single file as a root is a legitimate way to ask about one
			// binary.
			if b := collectOne(root, &rr, &opts); b != nil {
				res.Binaries = append(res.Binaries, b)
				total++
			}
			res.Roots = append(res.Roots, rr)
			continue
		}

		walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				// Access denied on a subdirectory is routine; count it and
				// keep going rather than abandoning the root.
				rr.Denied++
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != root && !opts.Recurse {
					return fs.SkipDir
				}
				return nil
			}
			if !extOK[strings.ToLower(filepath.Ext(p))] {
				return nil
			}
			rr.Seen++
			if total >= opts.MaxFiles {
				res.Truncated = true
				return errStopWalk
			}
			if !opts.Deadline.IsZero() && time.Now().After(opts.Deadline) {
				res.Truncated = true
				return errStopWalk
			}
			if b := collectOne(p, &rr, &opts); b != nil {
				res.Binaries = append(res.Binaries, b)
				total++
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, errStopWalk) {
			rr.Error = walkErr.Error()
		}
		res.Roots = append(res.Roots, rr)
		if res.Truncated {
			break
		}
	}

	sort.Slice(res.Binaries, func(i, j int) bool {
		if res.Binaries[i].Name != res.Binaries[j].Name {
			return res.Binaries[i].Name < res.Binaries[j].Name
		}
		return res.Binaries[i].Path < res.Binaries[j].Path
	})

	res.Notes = append(res.Notes, collectNotes(&opts, res)...)
	if len(res.Binaries) == 0 {
		return res, fmt.Errorf("no PE files were parsed from %d root(s) — see the per-root counts",
			len(res.Roots))
	}
	return res, nil
}

var errStopWalk = errors.New("collection bound reached")

func collectOne(path string, rr *RootResult, opts *CollectOptions) *Binary {
	st, err := os.Stat(path)
	if err != nil {
		rr.Denied++
		return nil
	}
	if st.Size() > opts.MaxFileSize {
		rr.TooBig++
		return nil
	}
	b, err := parseForCollection(path, opts)
	if err != nil {
		// Not a PE at all is by far the most common reason and is not a
		// failure worth reporting individually.
		if strings.Contains(err.Error(), "not a PE") {
			rr.NotPE++
		} else {
			rr.Failed++
		}
		return nil
	}
	rr.Parsed++
	return b
}

// parseForCollection parses and then trims to the requested tier.
func parseForCollection(path string, opts *CollectOptions) (*Binary, error) {
	b, err := Parse(path)
	if err != nil {
		return nil, err
	}
	if opts.SkipHash {
		b.SHA256 = ""
	}
	trim(b, opts.Detail)
	return b, nil
}

// trim reduces a binary to the tier. The COUNTS always survive, because a
// count answers "how much does this bind" without carrying the names.
func trim(b *Binary, d Detail) {
	switch d {
	case DetailFull:
		return
	case DetailMinimal:
		for i := range b.Imports {
			b.Imports[i].FunctionCount = len(b.Imports[i].Functions)
			b.Imports[i].Functions = nil
		}
		for i := range b.DelayImports {
			b.DelayImports[i].FunctionCount = len(b.DelayImports[i].Functions)
			b.DelayImports[i].Functions = nil
		}
		b.ExportCount = len(b.Exports)
		b.Exports = nil
		// Forwarders are kept even at the minimal tier: there are few of them
		// and they are the only thing that reveals a façade, which the import
		// counts cannot.
		return
	}

	// Default: keep the names that answer a question, count the rest.
	keep := func(in []Import) {
		for i := range in {
			all := in[i].Functions
			in[i].FunctionCount = len(all)
			var kept []string
			for _, fn := range all {
				if sensitiveFunctionIndex[strings.ToLower(fn)] {
					kept = append(kept, fn)
				}
			}
			in[i].Functions = kept
		}
	}
	keep(b.Imports)
	keep(b.DelayImports)

	// Exports are kept only for images that could plausibly BE a sideload
	// target: a planted DLL has to export what the host binds, so the export
	// list of a redirectable DLL is operationally useful, while the 232
	// exports of dbghelp are not.
	b.ExportCount = len(b.Exports)
	if b.Kind != "dll" || !Redirectable(b.Name) || len(b.Exports) > 64 {
		b.Exports = nil
	}
}

func collectNotes(opts *CollectOptions, res *CollectResult) []string {
	var n []string
	switch opts.Detail {
	case DetailFull:
		n = append(n, "FULL detail: every imported and exported name is in this report. Measured "+
			"at 6.4 KB per binary, so a System32 sweep at this tier is around 32 MB — fine for "+
			"one directory, not for a beaconing channel.")
	case DetailMinimal:
		n = append(n, "MINIMAL detail: DLL names and counts only, measured at 2.1 KB per "+
			"binary (~10.5 MB for a System32 sweep). The "+
			"dependency graph, the sideload candidates and the phantom DLLs all still work — "+
			"those are questions about names. The sensitive-API queries do NOT: a capability "+
			"group missing from the console's output at this tier means 'not collected', not "+
			"'not present'.")
	default:
		n = append(n, "DEFAULT detail: DLL names, counts, and the "+
			itoa(SensitiveFunctionCount())+" function names the console's capability queries look "+
			"for. Every other imported name is counted but not carried. Measured at 2.8 KB per "+
			"binary (~14 MB for a System32 sweep) against 6.4 KB for full detail — and on the "+
			"same corpus this tier produced the SAME surface findings as full, so the saving "+
			"costs nothing that is used.")
	}
	if opts.SkipHash {
		n = append(n, "HASHES WERE SKIPPED, so no binary here can be identified against Winbindex "+
			"by its exact revision — only by name or by (timestamp, size), and that pair is "+
			"measurably not unique. Build-coverage answers will be weaker as a result.")
	}
	if res.Truncated {
		n = append(n, "THIS SWEEP WAS TRUNCATED by a file or time bound, so every count is a "+
			"lower bound and an absent DLL may simply not have been reached. A phantom-DLL "+
			"finding from a truncated sweep is the most likely thing here to be wrong.")
	}
	if !opts.Recurse {
		n = append(n, "Subdirectories were not walked. System32 alone is ~5,000 files and its "+
			"subtree adds tens of thousands that are almost all language resources — but a "+
			"vendor's plugin directory one level down is exactly where sideload candidates live, "+
			"so point a root at it directly.")
	}
	n = append(n, "NO FILE BYTES LEFT THIS HOST. Hashes and header fields are enough for the "+
		"console to reason and for Winbindex to identify a revision; exfiltrating binaries would "+
		"turn a metadata sweep into a data-loss incident.")
	return n
}

// Summary is a one-screen rendering for the implant's own command output.
func (r *CollectResult) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "PE collection — %s detail, %s\n", r.Detail, r.CollectedAt.Format(time.RFC3339))
	if r.Host != "" {
		fmt.Fprintf(&b, "  host            %s\n", r.Host)
	}
	fmt.Fprintf(&b, "  parsed          %d binaries\n", len(r.Binaries))
	for _, rr := range r.Roots {
		if rr.Error != "" {
			fmt.Fprintf(&b, "  %-44s %s\n", rr.Path, rr.Error)
			continue
		}
		fmt.Fprintf(&b, "  %-44s %d seen, %d parsed", rr.Path, rr.Seen, rr.Parsed)
		if rr.NotPE > 0 {
			fmt.Fprintf(&b, ", %d not PE", rr.NotPE)
		}
		if rr.Denied > 0 {
			fmt.Fprintf(&b, ", %d denied", rr.Denied)
		}
		if rr.TooBig > 0 {
			fmt.Fprintf(&b, ", %d too big", rr.TooBig)
		}
		if rr.Failed > 0 {
			fmt.Fprintf(&b, ", %d failed", rr.Failed)
		}
		b.WriteByte('\n')
	}
	var exes, dlls, sys, signed int
	for _, x := range r.Binaries {
		switch x.Kind {
		case "dll":
			dlls++
		case "sys":
			sys++
		default:
			exes++
		}
		if x.SignedDirPresent {
			signed++
		}
	}
	fmt.Fprintf(&b, "  kinds           %d exe, %d dll, %d sys (%d carry a certificate table)\n",
		exes, dlls, sys, signed)
	if r.Truncated {
		b.WriteString("  TRUNCATED       a bound was hit: every count above is a lower bound\n")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "  note            %s\n", n)
	}
	b.WriteString("\n  This report is the INPUT to the console's dependency and attack-surface\n")
	b.WriteString("  queries (pkg/pegraph). It contains no findings of its own.\n")
	return b.String()
}
