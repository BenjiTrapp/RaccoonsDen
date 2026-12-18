// Command scanengine runs files and directories through a static scanner and
// reports what it says.
//
// TWO ENGINES, ONE OUTPUT. -builtin uses this tree's OWN scanner (pkg/scanengine's
// Builtin): pure Go, runs anywhere, needs no third-party binary, and explains its
// score with named findings. -engine <dll> uses an operator-supplied vendor DLL:
// a third-party, licensed binary you provide by path, shipped by nobody here and
// named by nobody here. With neither flag the built-in scanner is used, because it
// always works. Both print the same table or JSON, so a file can be scanned both
// ways and compared — but they are different detectors, and the output says which
// one answered (engine.source).
//
// WHERE IT SITS. cmd/aiscore asks one vendor engine one question about a named
// file: its score and its verdict, for a before/after measurement. This is that
// engine driven as a SCANNER — a whole directory walked, archives unpacked, the
// full set of result fields — and, alongside it, this tree's own scanner so the
// same job can be done with no licensed binary in the process at all.
//
// SAFETY. A vendor engine is unverified native code handed your own artefacts;
// its parsers are the attack surface. The built-in scanner is pure Go and parses
// hostile input too, so the same caution applies: run either on a disposable
// host, with no credentials and no engagement data in the process.
//
//	scanengine -builtin -dir ./build                          # this tree's scanner
//	scanengine -engine <engine.dll> -file a.exe -json         # a vendor engine
//	scanengine -builtin -rules ours.yar -dir ./payloads       # with our rules
//	scanengine -engine <engine.dll> -list-exports             # the DLL's API surface
//	scanengine -builtin -before raw.exe -after conformed.exe  # stage scorecard (§3 of
//	                                                            docs/GO_RUNTIME_FINGERPRINTS.md, automated)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/scanengine"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if err == errUsage {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "scanengine: %v\n", err)
		os.Exit(1)
	}
}

var errUsage = fmt.Errorf("usage")

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func run(args []string) error {
	fs_ := flag.NewFlagSet("scanengine", flag.ContinueOnError)
	fs_.SetOutput(os.Stderr)
	fs_.Usage = func() { usage(fs_) }

	var files, dirs multiFlag
	useBuiltin := fs_.Bool("builtin", false, "use this tree's own scanner (no third-party binary; the default)")
	enginePath := fs_.String("engine", "", "path to an operator-supplied vendor engine (Windows DLL); mutually exclusive with -builtin")
	asJSON := fs_.Bool("json", false, "emit JSON instead of a table")
	fs_.Var(&files, "file", "a file to scan (repeatable; globs allowed)")
	fs_.Var(&dirs, "dir", "a directory to walk and scan recursively (repeatable)")

	configPath := fs_.String("config", "", "path to a vendor-engine init configuration (default: probe; ignored by -builtin)")
	rulesPath := fs_.String("rules", "", "path to custom rules (YARA subset for -builtin, YARA for a vendor engine)")
	yaraPath := fs_.String("yara", "", "alias of -rules")
	scanEverything := fs_.Bool("scan-everything", false, "ask a vendor engine to scan types it would skip")
	noArchives := fs_.Bool("no-archives", false, "do not unpack and scan archive members")
	depth := fs_.Int("depth", -1, "max archive recursion depth (engine default 2)")
	threshold := fs_.Int("threshold", -1, "vendor-engine early-stop threshold (engine default 3)")

	showTelemetry := fs_.Bool("telemetry", false, "print the engine's own telemetry after scanning")
	showInfo := fs_.Bool("info", false, "print the engine's self-reports and exit")
	listExports := fs_.Bool("list-exports", false, "list a vendor engine's exports and the ones this tool drives, then exit")
	showFindings := fs_.Bool("findings", false, "print each result's named findings under the table")
	goFingerprint := fs_.Bool("go-fingerprint", false, "attach a pkg/gofp Go-toolchain-marker report (-builtin only; informational, never scored)")

	before := fs_.String("before", "", "compare mode: scan this file as the BEFORE side of a stage (needs -after)")
	after := fs_.String("after", "", "compare mode: scan this file as the AFTER side of a stage (needs -before)")

	exts := fs_.String("ext", "", "comma-separated extension filter for -dir walks, e.g. .exe,.dll")
	maxSize := fs_.Int64("max-size", 0xFFFFFFFF, "skip files larger than this many bytes (vendor engine limit is 4 GiB)")
	features := fs_.Bool("features", false, "also copy the raw feature vector into the JSON output (vendor engine only)")
	captureData := fs_.Bool("capture-file-data", false, "also copy the engine's parsed view of the file")

	if err := fs_.Parse(args); err != nil {
		return errUsage
	}

	// -list-exports reads a PE without loading it, so it needs a DLL path and
	// nothing else; it works on a host that cannot run the engine at all.
	if *listExports {
		if *enginePath == "" {
			return fmt.Errorf("-list-exports needs -engine <path to a PE>")
		}
		return listExportsTo(*enginePath)
	}

	if *useBuiltin && *enginePath != "" {
		return fmt.Errorf("-builtin and -engine are mutually exclusive")
	}

	eng, err := openScanner(*enginePath, *configPath)
	if err != nil {
		return err
	}
	defer eng.Close()

	if *showInfo {
		printInfo(eng)
		return nil
	}

	rules := firstNonEmpty(*rulesPath, *yaraPath)
	if rules != "" {
		src, err := os.ReadFile(rules)
		if err != nil {
			return fmt.Errorf("read rules: %w", err)
		}
		if err := eng.SetCustomYARARules(src); err != nil {
			return fmt.Errorf("install rules: %w", err)
		}
	}

	opts := scanengine.Options{CaptureFileData: *captureData, IncludeGoFingerprint: *goFingerprint}
	if *scanEverything {
		v := true
		opts.ScanEverything = &v
	}
	if *noArchives {
		v := false
		opts.ScanArchives = &v
	}
	if *depth >= 0 {
		v := uint32(*depth)
		opts.MaxScanDepth = &v
	}
	if *threshold >= 0 {
		v := uint32(*threshold)
		opts.StopScanThreshold = &v
	}

	// Compare mode: two scans of the SAME engine config, diffed by finding ID.
	// This is docs/GO_RUNTIME_FINGERPRINTS.md §3's table, made reproducible on
	// demand instead of transcribed by hand once and left to go stale.
	if *before != "" || *after != "" {
		if *before == "" || *after == "" {
			return fmt.Errorf("-before and -after must both be set")
		}
		return runCompare(eng, *before, *after, opts, *asJSON)
	}

	targets, err := collect(files, dirs, splitExts(*exts))
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		usage(fs_)
		return errUsage
	}

	var results []scanengine.Result
	for _, path := range targets {
		info, statErr := os.Stat(path)
		if statErr == nil && info.Size() > *maxSize {
			continue
		}
		res, err := eng.ScanFile(path, opts)
		if err != nil {
			res.Bytes = int(sizeOrZero(info))
			res.ScanResult = scanengine.CodeFailed
			fmt.Fprintf(os.Stderr, "scanengine: %s: %v\n", path, err)
		}
		res = withFile(res, path)
		if !*features {
			res.Features = nil
		}
		if !*captureData {
			res.FileData = nil
		}
		results = append(results, res)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		out := struct {
			Engine  scanengine.EngineInfo `json:"engine"`
			Results []scanengine.Result   `json:"results"`
		}{eng.Info(), results}
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		printInfo(eng)
		printTable(results, *showFindings)
	}

	if *showTelemetry {
		t, err := eng.Telemetry()
		if err != nil {
			fmt.Fprintf(os.Stderr, "scanengine: telemetry: %v\n", err)
		} else {
			fmt.Printf("\nengine telemetry:\n%s\n", t)
		}
	}
	return nil
}

// runCompare drives -before/-after: scan both with the given engine and
// options, diff the results with scanengine.CompareResults, and print a
// scorecard. It is the CLI surface for the same comparison a build pipeline
// would make in-process (see controller/buildapi.go's Detection Challenge).
func runCompare(eng scanengine.Scanner, beforePath, afterPath string, opts scanengine.Options, asJSON bool) error {
	before, err := eng.ScanFile(beforePath, opts)
	if err != nil {
		return fmt.Errorf("scan -before %s: %w", beforePath, err)
	}
	before = withFile(before, beforePath)
	after, err := eng.ScanFile(afterPath, opts)
	if err != nil {
		return fmt.Errorf("scan -after %s: %w", afterPath, err)
	}
	after = withFile(after, afterPath)

	d := scanengine.CompareResults(before, after)

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	}

	fmt.Printf("before: %-40s score %.4f  %s\n", filepath.Base(beforePath), before.Score, before.Verdict)
	fmt.Printf("after:  %-40s score %.4f  %s\n", filepath.Base(afterPath), after.Score, after.Verdict)
	sign := ""
	if d.ScoreDelta > 0 {
		sign = "+"
	}
	fmt.Printf("delta:  %s%.4f", sign, d.ScoreDelta)
	if d.VerdictChanged {
		fmt.Printf("  (verdict changed: %s -> %s)", before.Verdict, after.Verdict)
	}
	fmt.Println()
	fmt.Println()

	if len(d.Removed) == 0 && len(d.Added) == 0 && len(d.Changed) == 0 {
		fmt.Println("no findings changed between the two scans")
		return nil
	}
	for _, f := range d.Removed {
		fmt.Printf("  - %-32s (%.2f)  %s\n", f.ID, f.Weight, f.Desc)
	}
	for _, f := range d.Added {
		fmt.Printf("  + %-32s (%.2f)  %s\n", f.ID, f.Weight, f.Desc)
	}
	for _, c := range d.Changed {
		fmt.Printf("  ~ %-32s %.2f -> %.2f\n", c.ID, c.BeforeWeight, c.AfterWeight)
	}
	return nil
}

func listExportsTo(path string) error {
	exports, err := scanengine.Exports(path)
	if err != nil {
		return err
	}
	fmt.Printf("engine: %s\n%d exports (%d driven by this tool):\n\n", path, len(exports), countBound(exports))
	fmt.Printf("  %-34s %10s  %s\n", "export", "rva", "driven")
	for _, x := range exports {
		mark := "-"
		if x.Bound {
			mark = "yes"
		}
		fmt.Printf("  %-34s 0x%08x  %s\n", x.Name, x.RVA, mark)
	}
	return nil
}

// withFile stamps the scanned path onto a result and, recursively, onto its
// archive children, so every row in a flattened report can name its source file.
func withFile(r scanengine.Result, path string) scanengine.Result {
	r.File = path
	for i := range r.Children {
		r.Children[i] = withFile(r.Children[i], path)
	}
	return r
}

// openScanner picks and opens a Scanner. With -engine it is the vendor DLL
// binding; otherwise it is this tree's own scanner, which needs nothing.
func openScanner(enginePath, configPath string) (scanengine.Scanner, error) {
	if enginePath == "" {
		return scanengine.NewBuiltin(), nil
	}
	if configPath == "" {
		e, err := scanengine.Open(enginePath)
		if err != nil {
			return nil, err
		}
		return e, nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	e, err := scanengine.OpenWithConfig(enginePath, &scanengine.Config{Label: configPath, Data: data})
	if err != nil {
		return nil, err
	}
	return e, nil
}

func collect(files, dirs []string, exts []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if !seen[abs] {
			seen[abs] = true
			out = append(out, p)
		}
	}
	for _, f := range files {
		if strings.ContainsAny(f, "*?[") {
			m, _ := filepath.Glob(f)
			for _, hit := range m {
				add(hit)
			}
			continue
		}
		add(f)
	}
	for _, d := range dirs {
		err := filepath.WalkDir(d, func(path string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil // an unreadable entry is skipped, not fatal
			}
			if e.IsDir() {
				return nil
			}
			if len(exts) > 0 && !hasExt(path, exts) {
				return nil
			}
			add(path)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", d, err)
		}
	}
	return out, nil
}

func splitExts(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, e := range strings.Split(s, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out = append(out, strings.ToLower(e))
	}
	return out
}

func hasExt(path string, exts []string) bool {
	got := strings.ToLower(filepath.Ext(path))
	for _, e := range exts {
		if got == e {
			return true
		}
	}
	return false
}

func countBound(xs []scanengine.Export) int {
	n := 0
	for _, x := range xs {
		if x.Bound {
			n++
		}
	}
	return n
}

func sizeOrZero(info os.FileInfo) int64 {
	if info == nil {
		return 0
	}
	return info.Size()
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func printInfo(e scanengine.Scanner) {
	i := e.Info()
	fmt.Printf("engine: source=%s api=%s version=%s\n", dash(i.Source), dash(i.APIVersion), dash(i.Version))
	if i.Hash != "" {
		fmt.Printf("hash:   %s\n", i.Hash)
	}
	fmt.Printf("path:   %s\n", i.Path)
	fmt.Printf("init:   %s\n", dash(i.InitConfig))
	if m, err := e.MaxFeatures(); err == nil && m > 0 {
		fmt.Printf("max feature count: %d\n", m)
	}
	fmt.Println()
}

// printTable prints one row per scanned buffer. Archive members are flattened
// under their container, indented, so a malicious member is visible without
// reading the JSON tree.
func printTable(results []scanengine.Result, findings bool) {
	fmt.Printf("  %-38s %9s %8s  %-10s %-8s %s\n",
		"file", "bytes", "score", "verdict", "format", "sha256")
	for _, r := range results {
		printRow(r, "", findings)
	}
	fmt.Println()
	fmt.Printf("verdict bands: <%.2f benign, >=%.2f suspicious, >=%.2f malware\n",
		scanengine.SuspiciousThreshold, scanengine.SuspiciousThreshold, scanengine.MalwareThreshold)
}

func printRow(r scanengine.Result, indent string, findings bool) {
	label := indent + filepath.Base(r.File)
	if r.PathInArchive != "" {
		label = indent + "└ " + r.PathInArchive
	}
	if r.ScanResult != scanengine.CodeOK {
		fmt.Printf("  %-38s %9s %8s  %-10s %-8s %s\n",
			trunc(label, 38), humanSize(r.Bytes), "-", "ERROR", dash(r.Format), r.ScanResult.String())
	} else {
		sha := r.SHA256
		if len(sha) > 16 {
			sha = sha[:16]
		}
		fmt.Printf("  %-38s %9s %8.4f  %-10s %-8s %s\n",
			trunc(label, 38), humanSize(r.Bytes), r.Score, r.Verdict.String(), dash(r.Format), sha)
	}
	if findings {
		for _, f := range r.Findings {
			fmt.Printf("  %-38s   %s%s (%.2f) %s\n", "", indent, f.ID, f.Weight, f.Desc)
		}
	}
	for _, c := range r.Children {
		printRow(c, indent+"  ", findings)
	}
}

func usage(fs_ *flag.FlagSet) {
	fmt.Fprintf(os.Stderr, "usage: scanengine [-builtin | -engine <engine.dll>] [-file <path>...] [-dir <path>...] [options]\n\n")
	fs_.PrintDefaults()
	fmt.Fprintf(os.Stderr, "\nWith no engine flag, this tree's own scanner runs. A vendor engine is\n")
	fmt.Fprintf(os.Stderr, "supplied by YOU: none ships with this tree, and this tool names none. It\n")
	fmt.Fprintf(os.Stderr, "prints whichever engine answered, at runtime. A score is not a detection.\n")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// trunc keeps the TAIL of a long label, because the tail identifies the file; it
// counts runes so a UTF-8 path is not cut mid-character and the ellipsis is one
// column.
func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-(n-1):])
}

func humanSize(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d", n)
	}
}
