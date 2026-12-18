// Package scanengine drives a static scanner over files and directories.
//
// TWO ENGINES, ONE SHAPE. A caller asks a Scanner to score a buffer; two
// implementations answer it:
//
//	– *Engine   binds a THIRD-PARTY, LICENSED vendor DLL supplied by the operator
//	  as a path. Nothing here ships it, names it, or reproduces it; it self-reports
//	  its version so a measurement is attributable. It only runs on Windows.
//	– *Builtin  is THIS TREE'S OWN scanner: a pure-Go static analyser (PE / ELF /
//	  Mach-O structure, imports, entropy, strings and indicators, recursive
//	  archives, Office/OLE macros, and a small rule engine). It runs everywhere,
//	  needs no third-party binary, and returns an EXPLAINED score — every point it
//	  adds is a named Finding, not an opaque number.
//
// The two share Options, Result and Verdict, so cmd/scanengine prints one schema
// whichever it drove and the two can be compared on the same file. They are NOT
// the same detector and are not presented as one: Builtin is this repository's
// heuristics, the DLL is the vendor's model, and EngineInfo.Source says which
// answered. Where the vendor engine treats file types 9..15 and 22 as archives,
// Builtin has its own file-type table and its own predicate; neither is assumed
// to be the other.
//
// WHAT THIS IS. cmd/aiscore was built to ask one question once: "what does this
// engine score this file, before and after a mutation?" It binds a vendor DLL's C
// API, reads a score and a verdict, and prints them for a measurement. *Engine is
// the same binding GENERALISED: loaded once, every file worth scanning goes
// through it — directories, an archive the engine unpacks itself, a precomputed
// feature vector, custom YARA rules — with the whole exported surface available
// to a caller instead of the two getters aiscore needed.
//
// THE CONSTRAINT *Engine WORKS UNDER, unchanged, because it is the point:
//
//	– THE DETECTOR IS THIRD-PARTY, LICENSED, AND NOT IN THIS TREE. It is supplied
//	  by the operator as a path. No such engine ships here and none is named here;
//	  Open() prints the engine's OWN self-reported version strings so a run is
//	  attributable at runtime without this repository identifying anything.
//	– A SCORE IS NOT A DETECTION. What a deployed agent does with one depends
//	  on policy this package cannot see. This is true of Builtin too: its verdict
//	  is a threshold on its own weighted findings, useful for triage, not an
//	  oracle.
//
// WHY THE ABI HERE IS TRUSTWORTHY. cmd/aiscore recovered the calling convention
// for its five functions by trial against the real allocator — and was rewarded
// with STATUS_HEAP_CORRUPTION once when it passed a pointer-to-a-pointer. This
// package does not guess the other twenty-eight. Every signature below was read
// out of the binary itself: each export in this family is a small thunk, and the
// thunk's own machine code states its argument shape (which of rcx/rdx/r8 it
// dereferences, how many words it writes to the out-parameters). The two facts a
// caller would otherwise have to guess — that dfi_get_telemetry takes a caller
// buffer *and* its size, and that dfi_is_archive calls file types 9..15 and 22
// archives — are recorded where they are used, because they were measured rather
// than assumed.
//
// WHAT IS DELIBERATELY NOT CLAIMED. The engine's internal enums for file type
// and the meanings of its non-zero error codes 3 and 5 are NOT documented by the
// engine and are NOT invented here. Where a value is surfaced raw, its comment
// says so.
//
// THREADING AND LIFETIME. The callback trampolines a Windows process can create
// are a fixed, one-shot resource (see pkg/bof/peloader_windows.go), so they are
// created ONCE for the process and every scan shares them. That makes scans
// serial: the trampoline has no engine identity to route on, so one scan runs at
// a time, process-wide. The engine's own init/cleanup are process-global too, so
// open ONE engine per process.
//
// SAFETY. An engine is unverified native code handed your own artefacts. Run it
// on a disposable host, with no credentials and no engagement data in the
// process, and remove it afterwards. The engine's parsers are the attack
// surface: it opens archives, Office documents, PDFs and executables on your
// behalf.
package scanengine

import (
	"fmt"
	"runtime"
	"strconv"

	"internal/sync-mesh/pkg/gofp"
)

// DFIErrorCode is the engine's return code. Only the first three values are
// documented by behaviour that this tree has exercised; 3, 4 and 5 come from the
// engine's internal return-code mapper and their meanings are NOT known, so they
// are named neutrally rather than guessed at.
//
// Derivation, for anyone re-reading the binary: the thunks return 1 when the
// engine's initialised flag is clear, 2 on a null out-parameter (and from
// dfi_get_telemetry when the caller's buffer is too small), and otherwise pass
// an internal code through a mapper that turns 0 into 0, 0xce into 3, 0xd0 into
// 5, and every other non-zero code into 4.
type DFIErrorCode int32

const (
	CodeOK              DFIErrorCode = 0 // success
	CodeNotInitialized  DFIErrorCode = 1 // dfi_init has not been called
	CodeInvalidArgument DFIErrorCode = 2 // a required pointer was null, or a buffer was too small
	CodeUnmapped3       DFIErrorCode = 3 // internal 0xce; meaning undocumented
	CodeFailed          DFIErrorCode = 4 // any other internal failure
	CodeUnmapped5       DFIErrorCode = 5 // internal 0xd0; meaning undocumented
)

func (c DFIErrorCode) String() string {
	switch c {
	case CodeOK:
		return "ok"
	case CodeNotInitialized:
		return "not-initialized"
	case CodeInvalidArgument:
		return "invalid-argument"
	case CodeUnmapped3:
		return "error-3"
	case CodeFailed:
		return "failed"
	case CodeUnmapped5:
		return "error-5"
	default:
		return fmt.Sprintf("error-%d", int32(c))
	}
}

// Verdict is the engine's own verdict label for a file. The three named values
// are the ones the engine maps to the strings "benign", "suspicious" and
// "malware" in its telemetry; the enum is not published, so anything else is
// surfaced as "unknown(N)" rather than folded into one of them.
type Verdict uint32

const (
	VerdictBenign     Verdict = 0
	VerdictSuspicious Verdict = 1
	VerdictMalware    Verdict = 2
)

func (v Verdict) String() string {
	switch v {
	case VerdictBenign:
		return "benign"
	case VerdictSuspicious:
		return "suspicious"
	case VerdictMalware:
		return "malware"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(v))
	}
}

// MarshalJSON encodes the verdict as its label, so a JSON consumer gets
// "suspicious" rather than a bare 1 whose meaning lives in this file. The
// numeric value is still available alongside as Result.VerdictRaw.
func (v Verdict) MarshalJSON() ([]byte, error) { return []byte(strconv.Quote(v.String())), nil }

// IsArchiveFileType reports whether the vendor engine treats a file type as an
// archive.
//
// The predicate is the engine's own: dfi_is_archive returns true when the type
// is in [9,15] or is 22. It is reproduced here as a pure function so the rule is
// testable off Windows and so a caller can interpret a raw file type without
// another call into the engine. The NAMES of those types are not in the binary,
// so none are asserted.
//
// This speaks for *Engine only. Builtin has its own file-type table (see
// filetype.go) and sets Result.IsArchive from it; the two numberings are not
// interchangeable, which is why Result.Format carries the portable label.
func IsArchiveFileType(fileType uint32) bool {
	return (fileType >= 9 && fileType <= 15) || fileType == 22
}

// Score thresholds. A Scanner's score runs 0..1 with higher worse, and the
// verdict is a band on it. The numbers are this package's policy, not the
// vendor engine's: the DLL picks its own verdict internally and reports it, so
// ScoreToVerdict is only consulted by Builtin. They are constants with names
// rather than literals at the call site because a caller tuning triage needs to
// see the one place to tune.
const (
	// SuspiciousThreshold is the score at or above which a file reads as
	// suspicious; below it, benign.
	SuspiciousThreshold = 0.35
	// MalwareThreshold is the score at or above which a file reads as malware.
	MalwareThreshold = 0.70
)

// ScoreToVerdict bands a score. Applied to Builtin's explained score; the vendor
// engine supplies its own verdict and this is not applied to it.
func ScoreToVerdict(score float64) Verdict {
	switch {
	case score >= MalwareThreshold:
		return VerdictMalware
	case score >= SuspiciousThreshold:
		return VerdictSuspicious
	default:
		return VerdictBenign
	}
}

// Finding is one reason a Builtin score moved, with the weight it contributed.
// It is what makes Builtin's number auditable in a way the vendor model's is
// not: a caller can read the list, disagree with a weight, and see that turning
// one off changes the score by exactly that much. The vendor engine reports no
// findings and leaves this empty.
type Finding struct {
	ID     string  `json:"id"`     // short stable key, e.g. "pe.high_entropy_section"
	Desc   string  `json:"desc"`   // human sentence, safe to print
	Weight float64 `json:"weight"` // contribution to the raw score, higher worse
}

// Scanner is the one surface cmd/scanengine drives. Both *Engine (the vendor DLL
// binding, Windows) and *Builtin (this tree's own scanner, every host) satisfy
// it, which is what lets the CLI print one schema for either and compare them.
//
// MaxFeatures and SetCustomYARARules are on the interface because the vendor
// engine exposes them; Builtin answers MaxFeatures with 0 (it has no fixed
// feature-vector width) and parses SetCustomYARARules as its own rule subset.
type Scanner interface {
	Info() EngineInfo
	Scan(data []byte, opts Options) (Result, error)
	ScanFile(path string, opts Options) (Result, error)
	MaxFeatures() (uint32, error)
	SetCustomYARARules(rules []byte) error
	Telemetry() (string, error)
	Close() error
}

// Options are the scan-argument knobs. Every field is a pointer or a slice so
// that "unset" is distinguishable from "set to the zero value": an unset field
// keeps the engine's own default, which dfi_init_scan_arguments establishes
// (archives on, scan depth 2, stop threshold 3, 100 MiB max archive entry,
// scan-everything off). Sending a zero value where the engine wanted a default
// is exactly how a scan silently stops unpacking archives.
type Options struct {
	// ScanArchives unpacks and scans archive members. Engine default: true.
	ScanArchives *bool
	// ScanEverything asks the engine to scan file types it would otherwise
	// skip. Engine default: false.
	ScanEverything *bool
	// MaxScanDepth limits archive recursion. Engine default: 2.
	MaxScanDepth *uint32
	// StopScanThreshold is the engine's early-stop threshold. Engine default: 3.
	StopScanThreshold *uint32
	// MaxArchiveEntrySize is the largest archive member the engine will unpack,
	// in bytes. Engine default: 0x6400000 (100 MiB).
	MaxArchiveEntrySize *uint64

	// Features supplies a precomputed feature vector, and FeatureCount its
	// element count. If FeatureCount is 0 and Features is non-empty, len(Features)
	// is used. The engine reports feature counts, not byte lengths, and does not
	// document the element width — so a caller supplying a vector must know its
	// own shape; this package does not convert.
	Features     []byte
	FeatureCount uint32
	// Indicators is a string buffer of threat indicators the engine feeds to its
	// own YARA rules (the engine's telemetry calls this the static-indicators
	// buffer).
	Indicators string
	// MacroContent is document macro source handed to the engine for scoring.
	MacroContent string

	// CaptureFileData copies the engine's post-parse view of the file (after it
	// has unpacked or decoded it) into Result.FileData. Off by default: that
	// buffer can be large, and the caller usually wants the verdict, not the
	// decoded copy.
	CaptureFileData bool

	// IncludeGoFingerprint asks Builtin to attach a pkg/gofp report to the
	// result (Result.GoFingerprint). Off by default and NEVER consulted by
	// Builtin's own score: a Go-toolchain marker (the import table, the
	// buildinfo blob, gopclntab) is present in every Go binary ever built,
	// malicious or not, so scoring it would flag the toolchain rather than a
	// payload (docs/GO_RUNTIME_FINGERPRINTS.md). It exists so a build pipeline
	// that wants to SEE "does this still look like Go after whatever
	// obfuscation ran" can ask for it without a second tool invocation. Only
	// consulted by *Builtin; the vendor *Engine does not have it.
	IncludeGoFingerprint bool
}

// Result is everything the engine will tell a caller about one scanned buffer.
type Result struct {
	// File is the path the caller scanned, stamped on by the caller (the engine
	// is handed bytes and never sees a name). It is here rather than in a
	// parallel slice so a JSON consumer reads name and verdict from one object.
	File string `json:"file"`

	// Bytes is the size of the buffer that was scanned, not of the file on disk
	// (they are equal because Scan is handed file bytes, but an archive member
	// scanned by the engine is reported through PathInArchive instead).
	Bytes int `json:"bytes"`

	Score      float64 `json:"score"`      // the engine's own score; higher is worse
	Verdict    Verdict `json:"verdict"`    // labelled form (see MarshalJSON)
	VerdictRaw uint32  `json:"verdictRaw"` // the raw enum, in case it is unknown to this package

	FileType      uint32 `json:"fileType"`
	FinalFileType uint32 `json:"finalFileType"`
	IsArchive     bool   `json:"isArchive"`
	Depth         uint32 `json:"depth"`

	// Format is the portable file-type label ("pe", "elf", "macho", "zip",
	// "ooxml", "ole", "pdf", "script", "text", "unknown", ...). Builtin sets it;
	// the vendor engine does not (it has no such string), so it is empty for an
	// *Engine result. FileType above stays the engine's own numbering and the two
	// are not interchangeable — Format is what a human or a JSON consumer should
	// read when it is present.
	Format string `json:"format,omitempty"`

	// Findings are the named reasons behind Builtin's score. Empty for *Engine,
	// which reports a number without saying which inputs moved it.
	Findings []Finding `json:"findings,omitempty"`

	// IndicatorSet is the structured indicators Builtin pulled from the buffer's
	// strings (URLs, IPs, domains, registry keys, paths). The vendor engine returns
	// its indicators as one opaque string in Result.Indicators; this is the typed
	// form and is nil for an *Engine result.
	IndicatorSet *Indicators `json:"indicatorSet,omitempty"`

	// Children are sub-results: the members of an archive Builtin unpacked, each a
	// full Result with PathInArchive set. Recursive, bounded by MaxScanDepth. The
	// parent's Score/Verdict are the aggregate (the worst member, or the
	// container's own findings, whichever is higher).
	Children []Result `json:"children,omitempty"`

	FeatureCount  uint32 `json:"featureCount"`
	Features      []byte `json:"-"` // raw; see Options.Features for the element-width caveat
	Indicators    string `json:"indicators,omitempty"`
	MacroContent  string `json:"macroContent,omitempty"`
	PathInArchive string `json:"pathInArchive,omitempty"`

	FileSize uint32 `json:"fileSize"` // engine's post-parse size
	FileData []byte `json:"-"`        // only when Options.CaptureFileData

	SHA1   string `json:"sha1,omitempty"`
	SHA256 string `json:"sha256,omitempty"`

	// GoFingerprint is set only when Options.IncludeGoFingerprint was true and
	// the format is one pkg/gofp understands (pe/elf/macho). It is PURELY
	// INFORMATIONAL: see Options.IncludeGoFingerprint for why it never
	// contributes to Score. nil for *Engine and for Builtin without the option.
	GoFingerprint *gofp.Report `json:"goFingerprint,omitempty"`

	// Identity and heuristic detail Builtin fills; the vendor engine sets none of
	// these (it returns only SHA1/SHA256), so they are empty for an *Engine.
	MD5            string   `json:"md5,omitempty"`
	Imphash        string   `json:"imphash,omitempty"`
	FuzzyHash      string   `json:"fuzzyHash,omitempty"`
	SuspiciousAPIs []string `json:"suspiciousApis,omitempty"`

	ScanResult  DFIErrorCode `json:"scanResult"`            // dfi_scan's return code
	ScanErrCode DFIErrorCode `json:"scanErrCode,omitempty"` // onErr callback's code, if it fired
}

// VerdictName is the labelled verdict, for a caller that wants it as a string
// without touching the Verdict type.
func (r Result) VerdictName() string { return r.Verdict.String() }

// ErrUnsupported is returned by every engine entry point on a host whose
// dynamic loader cannot open the engine (anything that is not Windows). It is a
// distinct sentinel so a caller can tell "this build cannot do it" from "the
// engine said no".
type ErrUnsupported struct{ GOOS string }

func (e ErrUnsupported) Error() string {
	return fmt.Sprintf("scanengine binds a Windows DLL and only runs on Windows; this build targets %s", e.GOOS)
}

func unsupported() error { return ErrUnsupported{GOOS: runtime.GOOS} }

// Config is one candidate configuration for dfi_init, or an explicit one. Data
// is handed to the engine verbatim; its format is undocumented, which is why
// Open probes rather than asserting a shape.
type Config struct {
	Label string
	Data  []byte
}

// DefaultConfigs is the probe order Open uses when the caller does not supply a
// configuration. It is the same three cmd/aiscore tried, in the same order: an
// absent config, then an empty JSON object, then an empty string. The empty JSON
// object is the one a JSON-configured engine accepts in practice; the others are
// kept because "the engine accepts nothing" and "the engine accepts this" are
// different facts and the probe reports which happened.
var DefaultConfigs = []Config{
	{"nil config", nil},
	{"empty JSON object", []byte("{}")},
	{"empty string", []byte{}},
}

// EngineInfo is the engine's self-description plus the configuration that was
// accepted. For *Engine everything here came from the engine and names no
// product. For *Builtin it is this package's own self-description.
type EngineInfo struct {
	// Source says which engine answered: "dll" for the vendor binding, "builtin"
	// for this tree's own scanner. A run's numbers must be attributable to one or
	// the other, and they are not comparable as if they were the same detector.
	Source     string `json:"source"`
	Path       string `json:"path"`
	APIVersion string `json:"engineApiVersion"`
	Version    string `json:"engineVersion"`
	Hash       string `json:"engineHash"`
	InitConfig string `json:"initConfig"`
}
