package scanengine

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"sync"

	"internal/sync-mesh/pkg/gofp"
)

// Builtin is this tree's own static scanner. It is the counterpart to *Engine:
// where *Engine forwards to a third-party DLL, Builtin reads the file itself and
// returns an EXPLAINED score. It runs on every host and needs no native binary.
//
// What it is not: an oracle. It is a set of named heuristics, each with a weight,
// summed into a saturating score and banded by ScoreToVerdict. Every point is
// attributable to a Finding, so a disagreement is a weight to change, not a
// black box to distrust. Its verdicts and the vendor engine's are different
// opinions and are not to be averaged.
type Builtin struct {
	mu       sync.Mutex
	rules    *ruleSet
	scans    int
	matched  int
	children int // archive members scanned
}

// NewBuiltin returns a ready scanner with no custom rules installed.
func NewBuiltin() *Builtin { return &Builtin{} }

// Builtin is one of the two things a Scanner can be; the assertion keeps the CLI
// honest if a method is ever dropped.
var _ Scanner = (*Builtin)(nil)

// Score scale: raw weights are summed and mapped to 0..1 by 1-exp(-sum/scale).
// Chosen so a lone strong signal (an injection import, weight 2.0) lands at ~0.39
// (suspicious) and it takes a cluster to reach the malware band (see
// ScoreToVerdict). It is policy, and it is one constant.
const scoreScale = 4.0

// Archive limits for the built-in unpacker. Named so a caller reading a "hit the
// limit" finding knows the bound.
const (
	maxArchiveEntries = 4096
	maxExtractTotal   = 512 << 20 // total bytes decompressed across one archive
)

func (b *Builtin) Info() EngineInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	return EngineInfo{
		Source:     "builtin",
		Path:       "(in-process)",
		APIVersion: "builtin-1",
		Version:    "scanengine builtin heuristics",
		InitConfig: fmt.Sprintf("custom_rules=%d", b.rules.count()),
	}
}

// MaxFeatures is meaningless for Builtin (it has no fixed feature vector), so it
// answers 0. It is on the Scanner interface only because *Engine has it.
func (b *Builtin) MaxFeatures() (uint32, error) { return 0, nil }

// SetCustomYARARules compiles the supported rule subset and installs it,
// replacing any previous set. A compile error leaves the previous set in place.
func (b *Builtin) SetCustomYARARules(rules []byte) error {
	rs, err := CompileRules(rules)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.rules = rs
	b.mu.Unlock()
	return nil
}

// Telemetry returns a short self-report in the same spirit as the vendor engine's
// telemetry buffer, so the CLI's -telemetry has something to print for either.
func (b *Builtin) Telemetry() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf("builtin scanner: scans=%d archive_members=%d rules=%d rule_hits=%d\n",
		b.scans, b.children, b.rules.count(), b.matched), nil
}

// Close is a no-op; Builtin holds no native resources.
func (b *Builtin) Close() error { return nil }

// ScanFile reads a file and scans it.
func (b *Builtin) ScanFile(path string, opts Options) (Result, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Result{}, err
	}
	return b.Scan(raw, opts)
}

// Scan analyses one buffer. Archive members are scanned recursively and attached
// as Children; the returned Score/Verdict are the aggregate.
func (b *Builtin) Scan(data []byte, opts Options) (Result, error) {
	if len(data) == 0 {
		return Result{Format: "empty"}, nil
	}
	res := b.scan(data, opts, 0)
	b.mu.Lock()
	b.scans++
	b.matched += len(res.Findings)
	b.mu.Unlock()
	return res, nil
}

// builtinDefaults mirrors the vendor engine's dfi_init_scan_arguments defaults so
// the two engines start from the same policy: archives on, depth 2, 100 MiB per
// member.
const defaultMaxArchiveEntry = 100 << 20

func resolveOpts(o Options) (scanArchives bool, depth uint32, maxEntry uint64) {
	scanArchives = true
	if o.ScanArchives != nil {
		scanArchives = *o.ScanArchives
	}
	depth = 2
	if o.MaxScanDepth != nil {
		depth = *o.MaxScanDepth
	}
	entry := uint64(defaultMaxArchiveEntry)
	if o.MaxArchiveEntrySize != nil {
		entry = *o.MaxArchiveEntrySize
	}
	return scanArchives, depth, entry
}

// scan is the recursive core. depth is the archive nesting level, 0 for the file
// the caller handed in.
func (b *Builtin) scan(data []byte, opts Options, depth uint32) Result {
	det := detect(data)
	res := Result{
		Bytes:     len(data),
		Format:    det.Format,
		FileType:  uint32(det.Type),
		IsArchive: det.IsArchive,
		Depth:     depth,
	}

	h := hashAll(data)
	res.MD5, res.SHA1, res.SHA256 = h.MD5, h.SHA1, h.SHA256
	res.FuzzyHash = FuzzyHash(data)

	var findings []Finding
	switch det.Type {
	case TypePE:
		a := analyzePE(data)
		findings = append(findings, a.findings...)
		res.SuspiciousAPIs = a.suspiciousAPIs
		res.Imphash = a.imphash
		res.FinalFileType = res.FileType
	case TypeELF:
		findings = append(findings, analyzeELF(data)...)
		res.FinalFileType = res.FileType
	case TypeMachO:
		findings = append(findings, analyzeMachO(data, det.Format == "macho-fat")...)
		res.FinalFileType = res.FileType
	case TypeOLE:
		findings = append(findings, analyzeOLE(data)...)
		res.FinalFileType = res.FileType
	default:
		res.FinalFileType = res.FileType
	}

	// Go-toolchain fingerprint, informational only (see Options.IncludeGoFingerprint).
	// Deliberately computed OUTSIDE the switch above and never touches findings
	// or Score. pkg/gofp does its own format sniffing rather than reusing
	// det.Type, so it is called unconditionally and simply reports "unknown"
	// for anything that is not a PE/ELF/Mach-O — cheaper than threading a
	// second type system through this function for one optional field.
	if opts.IncludeGoFingerprint {
		fp := gofp.InspectBytes("", data)
		res.GoFingerprint = &fp
	}

	// Strings and indicators run on every type. They add only small weights on
	// their own — a benign installer carries URLs — but they populate the report
	// and let the rule engine see the wide strings too.
	ascii, wide := extractStrings(data)
	ind := extractIndicators(ascii, wide)
	if !ind.empty() {
		res.IndicatorSet = &ind
		findings = append(findings, indicatorFindings(ind)...)
	}

	// Custom rules see the raw bytes.
	b.mu.Lock()
	rules := b.rules
	b.mu.Unlock()
	if rules != nil {
		findings = append(findings, rules.Match(data)...)
	}

	// Recursive archive members.
	scanArchives, maxDepth, maxEntry := resolveOpts(opts)
	if det.IsArchive && scanArchives && depth < maxDepth {
		children, cfindings := b.scanArchive(data, det.Type, opts, depth, maxEntry)
		res.Children = children
		findings = append(findings, cfindings...)
	}

	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Weight > findings[j].Weight })
	res.Findings = findings

	res.Score = scoreOf(findings)
	improveFromChildren(&res)
	res.VerdictRaw = uint32(res.Verdict)
	return res
}

// improveFromChildren lifts the parent's score/verdict to the worst child, so a
// benign-looking container holding a malicious member is reported as malicious.
func improveFromChildren(res *Result) {
	for i := range res.Children {
		c := &res.Children[i]
		if c.Score > res.Score {
			res.Score = c.Score
		}
	}
	res.Verdict = ScoreToVerdict(res.Score)
}

// scoreOf sums finding weights and maps to 0..1. Negative weights (a rule can use
// them to whitelist) are allowed and clamp the sum at 0.
func scoreOf(findings []Finding) float64 {
	sum := 0.0
	for _, f := range findings {
		sum += f.Weight
	}
	if sum <= 0 {
		return 0
	}
	return 1 - math.Exp(-sum/scoreScale)
}

// indicatorFindings turns presence of indicators into small, named findings.
func indicatorFindings(in Indicators) []Finding {
	var out []Finding
	if len(in.URLs) > 0 {
		out = append(out, Finding{"strings.urls",
			fmt.Sprintf("%d URL(s), first: %s", len(in.URLs), in.URLs[0]), 0.4})
	}
	if len(in.RegistryKeys) > 0 {
		out = append(out, Finding{"strings.registry_keys",
			fmt.Sprintf("%d registry reference(s), first: %s", len(in.RegistryKeys), in.RegistryKeys[0]), 0.3})
	}
	if len(in.IPs) > 0 {
		out = append(out, Finding{"strings.ip_addresses",
			fmt.Sprintf("%d IP address(es), first: %s", len(in.IPs), in.IPs[0]), 0.3})
	}
	return out
}

// --- archive unpacking ------------------------------------------------------

type archiveMember struct {
	name string
	data []byte
}

// scanArchive unpacks one level and recurses into each member. Limits (entry
// count, per-entry size, total bytes) are enforced here and a member that trips
// one is skipped with a note, never silently.
func (b *Builtin) scanArchive(data []byte, ft FileType, opts Options, depth uint32, maxEntry uint64) ([]Result, []Finding) {
	members, notes, err := unpack(data, ft, maxEntry)
	findings := notes
	if err != nil {
		findings = append(findings, Finding{"archive.unreadable",
			"archive could not be unpacked: " + err.Error(), 0.3})
		return nil, findings
	}
	var children []Result
	total := 0
	for i, m := range members {
		if i >= maxArchiveEntries {
			findings = append(findings, Finding{"archive.too_many_entries",
				fmt.Sprintf("stopped after %d members", maxArchiveEntries), 0.2})
			break
		}
		total += len(m.data)
		if total > maxExtractTotal {
			findings = append(findings, Finding{"archive.size_limit",
				"stopped decompressing past the total-size limit", 0.2})
			break
		}
		child := b.scan(m.data, opts, depth+1)
		child.PathInArchive = m.name
		b.mu.Lock()
		b.children++
		b.mu.Unlock()
		children = append(children, child)
	}
	return children, findings
}

func unpack(data []byte, ft FileType, maxEntry uint64) (members []archiveMember, notes []Finding, err error) {
	switch ft {
	case TypeZip, TypeOOXML, TypeJAR, TypeAPK:
		return unpackZip(data, maxEntry)
	case TypeGzip:
		return unpackStream("gzip", data, maxEntry)
	case TypeBzip2:
		return unpackStream("bzip2", data, maxEntry)
	case TypeTar:
		return unpackTar(data, maxEntry)
	default:
		// xz and other recognised-but-unhandled containers are not unpacked; the
		// caller still gets the container's own scan.
		return nil, nil, nil
	}
}

func unpackZip(data []byte, maxEntry uint64) ([]archiveMember, []Finding, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, nil, err
	}
	var members []archiveMember
	var notes []Finding
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if uint64(f.UncompressedSize64) > maxEntry {
			notes = append(notes, Finding{"archive.entry_too_large",
				fmt.Sprintf("member %q is %d bytes, over the per-entry limit", f.Name, f.UncompressedSize64), 0.1})
			continue
		}
		rc, err := f.Open()
		if err != nil {
			// A member this scanner cannot even open must not disappear from the
			// report. In particular, Go's own zip reader refuses to open an entry
			// whose declared UncompressedSize64 does not match what the deflate
			// stream actually produces — a one-byte lie is enough — while real
			// unzip/7-Zip/Explorer extract the SAME bytes without complaint. That
			// made a container holding a flagged payload score a clean 0.0 with
			// zero findings; it must now say a member went unread instead of
			// going quiet.
			notes = append(notes, Finding{"archive.entry_unreadable",
				fmt.Sprintf("member %q could not be opened: %s", f.Name, err), 0.3})
			continue
		}
		content, err := io.ReadAll(io.LimitReader(rc, int64(maxEntry)+1))
		rc.Close()
		if err != nil {
			notes = append(notes, Finding{"archive.entry_unreadable",
				fmt.Sprintf("member %q could not be read: %s", f.Name, err), 0.3})
			continue
		}
		members = append(members, archiveMember{name: f.Name, data: content})
	}
	return members, notes, nil
}

// unpackStream handles the single-member compressors (gzip, bzip2): the whole
// payload is one blob and is scanned as one member.
func unpackStream(kind string, data []byte, maxEntry uint64) ([]archiveMember, []Finding, error) {
	var r io.Reader
	switch kind {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, nil, err
		}
		defer gr.Close()
		r = gr
	case "bzip2":
		r = bzip2.NewReader(bytes.NewReader(data))
	default:
		return nil, nil, fmt.Errorf("no decompressor for %s", kind)
	}
	content, err := io.ReadAll(io.LimitReader(r, int64(maxEntry)+1))
	if err != nil {
		return nil, nil, err
	}
	var notes []Finding
	if uint64(len(content)) > maxEntry {
		content = content[:maxEntry]
		notes = append(notes, Finding{"archive.entry_too_large",
			kind + " stream exceeded the per-entry limit", 0.1})
	}
	return []archiveMember{{name: kind + ":data", data: content}}, notes, nil
}

func unpackTar(data []byte, maxEntry uint64) ([]archiveMember, []Finding, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var members []archiveMember
	var notes []Finding
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A tar that stops mid-stream is reported, not just truncated silently:
			// a crafted header can end the stream exactly before the member a
			// caller would want to see, the same shape as the zip entry_unreadable
			// case above.
			notes = append(notes, Finding{"archive.truncated",
				"tar stream ended before its declared end: " + err.Error(), 0.3})
			return members, notes, nil
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if uint64(hdr.Size) > maxEntry {
			notes = append(notes, Finding{"archive.entry_too_large",
				fmt.Sprintf("member %q is %d bytes, over the per-entry limit", hdr.Name, hdr.Size), 0.1})
			continue
		}
		content, err := io.ReadAll(io.LimitReader(tr, int64(maxEntry)+1))
		if err != nil {
			notes = append(notes, Finding{"archive.entry_unreadable",
				fmt.Sprintf("member %q could not be read: %s", hdr.Name, err), 0.3})
			continue
		}
		members = append(members, archiveMember{name: hdr.Name, data: content})
	}
	return members, notes, nil
}
