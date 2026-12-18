package dllhunt

// Tests for everything in this package that is portable, which is deliberately
// most of the load-bearing logic:
//
//   - the probe DLL's STRUCTURE, parsed back with debug/pe. The probe exists to
//     ask the real Windows loader a question; a malformed probe turns the one
//     check that settles a candidate into "inconclusive" for a reason that has
//     nothing to do with the search order. Emitting PE bytes needs no Windows,
//     so this is testable on whatever host the suite runs on — the same trick
//     pkg/pegraph's tests use.
//   - the HijackLibs snapshot decoding and the direction of its influence. A
//     match must RAISE confidence and a non-match must mean nothing; a dataset
//     that could lower a severity would turn its own incompleteness into a
//     false clean verdict.
//   - the severity model, including the static-only cap, which is the whole
//     tier gate.

import (
	"bytes"
	"context"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
//  The probe DLL
// ─────────────────────────────────────────────────────────────────────────────

func TestProbeDLLIsAValidInertPE(t *testing.T) {
	for _, tc := range []struct {
		name    string
		machine uint16
		want    uint16
	}{
		{"amd64", probeMachineAMD64, pe.IMAGE_FILE_MACHINE_AMD64},
		{"i386", probeMachineI386, pe.IMAGE_FILE_MACHINE_I386},
		{"arm64", probeMachineARM64, pe.IMAGE_FILE_MACHINE_ARM64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := buildProbeDLL(tc.machine)
			f, err := pe.NewFile(bytes.NewReader(body))
			if err != nil {
				t.Fatalf("debug/pe cannot parse the probe: %v — the Windows loader would "+
					"reject it too, and every --verify-load verdict would be inconclusive "+
					"for the wrong reason", err)
			}
			defer f.Close()

			if f.Machine != tc.want {
				t.Errorf("machine = 0x%x, want 0x%x", f.Machine, tc.want)
			}
			// IMAGE_FILE_DLL. Without it the loader will not treat the file as
			// a library at all.
			const imageFileDLL = 0x2000
			if f.Characteristics&imageFileDLL == 0 {
				t.Error("the probe is not marked IMAGE_FILE_DLL")
			}
			if len(f.Sections) != 1 || f.Sections[0].Name != ".text" {
				t.Fatalf("sections = %+v, want exactly one .text", f.Sections)
			}

			// INERT: no entry point, so the loader calls no DllMain.
			var entry uint32
			switch oh := f.OptionalHeader.(type) {
			case *pe.OptionalHeader64:
				entry = oh.AddressOfEntryPoint
				if oh.SectionAlignment != probeSectionAlign || oh.FileAlignment != probeFileAlign {
					t.Errorf("alignments = %d/%d", oh.SectionAlignment, oh.FileAlignment)
				}
				if oh.SizeOfImage == 0 || oh.SizeOfHeaders == 0 {
					t.Error("SizeOfImage/SizeOfHeaders must be non-zero or mapping fails")
				}
			case *pe.OptionalHeader32:
				entry = oh.AddressOfEntryPoint
				if oh.SectionAlignment != probeSectionAlign || oh.FileAlignment != probeFileAlign {
					t.Errorf("alignments = %d/%d", oh.SectionAlignment, oh.FileAlignment)
				}
			default:
				t.Fatalf("unexpected optional header %T", oh)
			}
			if entry != 0 {
				t.Errorf("AddressOfEntryPoint = 0x%x, want 0 — a probe with an entry point is a "+
					"probe that RUNS, and this must never execute anything", entry)
			}

			// No imports and no exports: nothing to resolve, nothing to call.
			if syms, err := f.ImportedSymbols(); err == nil && len(syms) > 0 {
				t.Errorf("the probe imports %d symbols; it must import nothing", len(syms))
			}
			if f.Section(".edata") != nil {
				t.Error("the probe has an export section")
			}

			// Small, because it is assembled on the implant and written to a
			// victim directory. A probe that is a megabyte is a probe that gets
			// noticed.
			if len(body) > 4096 {
				t.Errorf("probe is %d bytes; it should stay ~1.5 KB", len(body))
			}
		})
	}
}

func TestProbeMachineFollowsTheHost(t *testing.T) {
	// The probe must match the bitness of the process that will map it, or the
	// loader rejects the image and the verdict is inconclusive.
	cases := map[string]uint16{
		"amd64": probeMachineAMD64,
		"386":   probeMachineI386,
		"arm64": probeMachineARM64,
	}
	for arch, want := range cases {
		if got := probeMachineForHost(arch); got != want {
			t.Errorf("probeMachineForHost(%q) = 0x%x, want 0x%x", arch, got, want)
		}
	}
	// An unknown GOARCH must fall back to the overwhelmingly common one rather
	// than to zero, which would be an invalid PE.
	if got := probeMachineForHost("riscv64"); got != probeMachineAMD64 {
		t.Errorf("unknown arch fell back to 0x%x", got)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The HijackLibs snapshot
// ─────────────────────────────────────────────────────────────────────────────

func TestHijackLibsSnapshotDecodes(t *testing.T) {
	if err := HijackLibsErr(); err != nil {
		t.Fatalf("the embedded snapshot does not decode: %v", err)
	}
	n := HijackLibsCount()
	if n < 500 {
		t.Fatalf("snapshot holds %d entries; the published set is ~600, so this looks truncated", n)
	}
	// Spot-check a well-known entry. Chosen because it is a Microsoft-adjacent
	// name that has been documented for years, so a refresh should not drop it.
	e, ok := HijackLibsLookup("libcurl.dll")
	if !ok {
		t.Fatal("libcurl.dll is not in the snapshot — either the dataset changed shape or the " +
			"parser is dropping rows")
	}
	if len(e.Types) == 0 {
		t.Error("the entry carries no hijack type")
	}
	if !strings.HasPrefix(e.URL, "https://hijacklibs.net/entries/") {
		t.Errorf("entry URL %q is not a citable HijackLibs page", e.URL)
	}
}

func TestHijackLibsLookupIsCaseAndPathTolerant(t *testing.T) {
	// An import directory writes whatever the linker put there, and a finding
	// may carry a full path. Both must resolve to the same entry.
	want, ok := HijackLibsLookup("libcurl.dll")
	if !ok {
		t.Skip("snapshot shape changed; covered by TestHijackLibsSnapshotDecodes")
	}
	for _, in := range []string{
		"LIBCURL.DLL", "  LibCurl.dll  ", `C:\Program Files\App\libcurl.dll`, "/tmp/libcurl.dll",
	} {
		got, ok := HijackLibsLookup(in)
		if !ok || got.DLL != want.DLL {
			t.Errorf("HijackLibsLookup(%q) did not resolve to %s", in, want.DLL)
		}
	}
}

func TestHijackLibsIndexesExecutablesToo(t *testing.T) {
	// The executable index is what lets a host binary be interesting BEFORE its
	// imports are parsed. If it is empty the reverse lookup silently does
	// nothing.
	var found int
	for _, exe := range []string{"onedrive.exe", "teams.exe", "fineReader.exe"} {
		if len(HijackLibsForExecutable(exe)) > 0 {
			found++
		}
	}
	if found == 0 {
		t.Error("no executable resolved through the HijackLibs executable index; either the " +
			"VulnerableExecutables column was dropped in a refresh or the index is not built")
	}
}

// The direction of the dataset's influence is a correctness property, not a
// preference: a snapshot that could LOWER a severity would turn its own
// incompleteness into a false clean verdict.
func TestHijackLibsMatchRaisesAndNeverLowers(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindSideload, Severity: SevLow, DLL: "libcurl.dll", Binary: "app.exe"},
		{Kind: KindSideload, Severity: SevHigh, DLL: "definitely-not-in-the-dataset-xyz.dll", Binary: "app.exe"},
	}}
	before := []Severity{rep.Findings[0].Severity, rep.Findings[1].Severity}
	correlate(rep)

	if sevRank(rep.Findings[0].Severity) <= sevRank(before[0]) {
		t.Errorf("a documented DLL did not raise severity (%s -> %s)",
			before[0], rep.Findings[0].Severity)
	}
	if rep.Findings[0].HijackLibs == nil {
		t.Error("the citation was not attached, so the report has no reference to quote")
	}
	if rep.Findings[1].Severity != before[1] {
		t.Errorf("an UNdocumented DLL changed severity (%s -> %s). A non-match must mean "+
			"nothing at all", before[1], rep.Findings[1].Severity)
	}
	if rep.HijackLibsEntries == 0 {
		t.Error("the report does not state the size of the correlation set, so a match count " +
			"has no denominator")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The severity model and the tier gate
// ─────────────────────────────────────────────────────────────────────────────

// This is the test that decides whether the tool is honest: a finding resting on
// header parsing alone must not reach the top of the scale, however clean it
// looks. Only a proof signal lifts the cap.
func timeZero() time.Time { return time.Now() }

func TestStaticOnlyFindingsAreCappedBelowHigh(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindPhantom, Severity: SevCritical, DLL: "nothing-documented-here.dll",
			Binary: "svc.exe", Writable: WriteYes},
		{Kind: KindPhantom, Severity: SevCritical, DLL: "nothing-documented-here.dll",
			Binary: "other.exe", Writable: WriteYes, Verified: true,
			Loader: VerdictWin},
	}}
	finalize(rep, Options{MaxFindings: 10}, timeZero())

	var static, verified *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Verified {
			verified = &rep.Findings[i]
		} else {
			static = &rep.Findings[i]
		}
	}
	if static == nil || verified == nil {
		t.Fatalf("expected one static and one verified finding, got %+v", rep.Findings)
	}
	if sevRank(static.Severity) > sevRank(SevMedium) {
		t.Errorf("a static-only finding reached %s. Header parsing alone must not present as "+
			"high-confidence — that is how a report comes to claim an attack path nobody checked",
			static.Severity)
	}
	if verified.Severity != SevCritical {
		t.Errorf("a loader-verified finding was capped to %s; a proof signal is exactly what "+
			"lifts the cap", verified.Severity)
	}
	// And the verified one must sort first, because it is what to act on.
	if !rep.Findings[0].Verified {
		t.Error("the verified finding does not sort first")
	}
}

func TestStaticOnlyCountsACitationAsAProofSignal(t *testing.T) {
	f := Finding{Kind: KindSideload, DLL: "libcurl.dll"}
	if !f.StaticOnly() {
		t.Fatal("a finding with no citation and no verification is static-only by definition")
	}
	if e, ok := HijackLibsLookup("libcurl.dll"); ok {
		f.HijackLibs = e
		if f.StaticOnly() {
			t.Error("a HijackLibs citation is independent of our own parsing, so it is a proof " +
				"signal and the finding is no longer static-only")
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Round 3 — the indeterminacy ceiling has to bind through correlate too,
//  not only in analyzeBinary (Review: measured through the REAL
//  correlate+finalize pipeline with a cited DLL, version.dll, which the
//  embedded HijackLibs snapshot actually carries).
// ─────────────────────────────────────────────────────────────────────────────

// TestIndeterminacyCeilingBindsAfterCorrelatesCitationRaiseNotOnlyInAnalyzeBinary
// reproduces the review's own measured table: analyzeBinary's own
// MaxSeverity cap runs and returns BEFORE correlate(rep) is ever called
// (Hunt(): hunt() -> correlate(rep) -> finalize(rep, ...)), so a
// HijackLibs citation's `f.Severity = raise(f.Severity)` can push an
// indeterminate finding's Severity back past the ceiling analyzeBinary
// already applied once. finalize()'s own StaticOnly() cap cannot catch
// this either: StaticOnly() is false the moment HijackLibs != nil, which
// is exactly what a citation makes true. This drives the two inputs
// through the REAL correlate+finalize pipeline (not a hand-rolled
// simulation of its arithmetic) and checks the review's own table:
// confirmed findings may still reach the top tier when cited;
// indeterminate ones must not, cited or not.
func TestIndeterminacyCeilingBindsAfterCorrelatesCitationRaiseNotOnlyInAnalyzeBinary(t *testing.T) {
	cases := []struct {
		name       string
		confidence Confidence
		severity   Severity // the value analyzeBinary's own cap already produced
		cited      bool
		want       Severity
	}{
		{"confirmed phantom, no citation", ConfidenceConfirmed, SevCritical, false, SevMedium},
		{"confirmed phantom, cited", ConfidenceConfirmed, SevCritical, true, SevCritical},
		{"indeterminate (unknown side), no citation", ConfidenceIndeterminate, SevMedium, false, SevMedium},
		{"indeterminate (unknown side), cited", ConfidenceIndeterminate, SevMedium, true, SevMedium},
		{"indeterminate (unknown trail), no citation", ConfidenceIndeterminate, SevMedium, false, SevMedium},
		{"indeterminate (unknown trail), cited", ConfidenceIndeterminate, SevMedium, true, SevMedium},
	}
	for _, tc := range cases {
		dll := "definitely-not-in-the-dataset-xyz.dll"
		if tc.cited {
			dll = "version.dll" // present in the embedded HijackLibs snapshot
		}
		rep := &Report{Findings: []Finding{
			{Kind: KindSearchOrder, Severity: tc.severity, DLL: dll, Binary: "x.exe",
				Confidence: tc.confidence},
		}}
		correlate(rep)
		finalize(rep, Options{MaxFindings: 10}, timeZero())
		if got := rep.Findings[0].Severity; got != tc.want {
			t.Errorf("%s: severity after correlate+finalize = %q, want %q",
				tc.name, got, tc.want)
		}
	}
}

// TestConfidenceNotApplicableFindingsAreNeverCappedByTheIndeterminacyRule
// is the companion regression: a Kind with no side-by-side/search-order
// axis at all (AppInit, EnvPath, …) leaves Confidence at its zero value,
// ConfidenceNotApplicable, and the new cap must never touch it — it is
// not "indeterminate", it simply does not have the axis. Verified: true
// is used here specifically to isolate this from the pre-existing
// StaticOnly() cap, which would otherwise also cap an unverified,
// uncited finding regardless of this change.
func TestConfidenceNotApplicableFindingsAreNeverCappedByTheIndeterminacyRule(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindAppCert, Severity: SevHigh, Verified: true},
	}}
	correlate(rep)
	finalize(rep, Options{MaxFindings: 10}, timeZero())
	if rep.Findings[0].Confidence != ConfidenceNotApplicable {
		t.Fatalf("fixture Confidence = %q, want the zero value — this test is about to assert "+
			"the wrong thing if the zero value ever changes", rep.Findings[0].Confidence)
	}
	if rep.Findings[0].Severity != SevHigh {
		t.Errorf("a ConfidenceNotApplicable finding's severity = %q, want SevHigh unchanged — "+
			"the indeterminacy cap must only apply to ConfidenceIndeterminate, never to a Kind "+
			"with no such axis at all", rep.Findings[0].Severity)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Review Important, round 3 — Confidence is three-state, not a bool
//  defaulting to the wrong state.
// ─────────────────────────────────────────────────────────────────────────────

// TestConfidenceFieldOmitsFromJSONWhenNotApplicableButSerialisesOtherwise
// gives Confidence the same JSON treatment SidePresence already has:
// the not-applicable zero value must not even appear on the wire for a
// Kind with no such axis, and a real value — confirmed or indeterminate
// — must always appear when it applies.
func TestConfidenceFieldOmitsFromJSONWhenNotApplicableButSerialisesOtherwise(t *testing.T) {
	na := Finding{Kind: KindAppInit}
	b, err := json.Marshal(na)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"confidence"`) {
		t.Errorf("a ConfidenceNotApplicable finding's JSON carries a \"confidence\" key: %s", b)
	}

	indet := Finding{Kind: KindSearchOrder, Confidence: ConfidenceIndeterminate}
	b2, err := json.Marshal(indet)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b2), `"confidence":"indeterminate"`) {
		t.Errorf("an indeterminate finding's JSON does not carry its confidence: %s", b2)
	}

	conf := Finding{Kind: KindPhantom, Confidence: ConfidenceConfirmed}
	b3, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b3), `"confidence":"confirmed"`) {
		t.Errorf("a confirmed finding's JSON does not carry its confidence: %s", b3)
	}
}

// TestConfidenceOfMapsTheHijackVerdictBoolCorrectly pins confidenceOf's
// own, deliberately small, mapping — hijackVerdict.Confident has no
// "not applicable" case to represent (classifyHijack is only ever called
// for a DLL-import classification, where the axis always applies), so
// this is a plain two-value map with no third branch to get wrong.
func TestConfidenceOfMapsTheHijackVerdictBoolCorrectly(t *testing.T) {
	if got := confidenceOf(true); got != ConfidenceConfirmed {
		t.Errorf("confidenceOf(true) = %q, want %q", got, ConfidenceConfirmed)
	}
	if got := confidenceOf(false); got != ConfidenceIndeterminate {
		t.Errorf("confidenceOf(false) = %q, want %q", got, ConfidenceIndeterminate)
	}
}

// TestReportStringMarksIndeterminateFindingsDistinctlyFromConfirmedOnes
// closes the text-report half of Review's "the only distinguisher,
// Confident, is not printed by Report.String() at all": in the common,
// default static path (no --verify-load, no citation) a confirmed and an
// indeterminate finding render the SAME severity (both capped to
// SevMedium) — this is correct per the project's existing static-claim
// philosophy, not a bug to fix — but the reader needs some way to tell
// them apart in the text a human actually reads, not only in the JSON a
// machine does.
func TestReportStringMarksIndeterminateFindingsDistinctlyFromConfirmedOnes(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindSearchOrder, Severity: SevMedium, Title: "indeterminate finding marker",
			DLL: "a.dll", Binary: "x.exe", Confidence: ConfidenceIndeterminate},
		{Kind: KindPhantom, Severity: SevMedium, Title: "confirmed finding marker",
			DLL: "b.dll", Binary: "y.exe", Confidence: ConfidenceConfirmed},
	}}
	finalize(rep, Options{MaxFindings: 10}, timeZero())
	s := rep.String()

	var indetLine, confirmedLine string
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "indeterminate finding marker") {
			indetLine = line
		}
		if strings.Contains(line, "confirmed finding marker") {
			confirmedLine = line
		}
	}
	if indetLine == "" || confirmedLine == "" {
		t.Fatalf("could not find both findings' lines in:\n%s", s)
	}
	if !strings.HasPrefix(strings.TrimSpace(indetLine), "?") {
		t.Errorf("indeterminate finding's line %q does not start with the ? mark", indetLine)
	}
	if strings.HasPrefix(strings.TrimSpace(confirmedLine), "?") {
		t.Errorf("confirmed finding's line %q wrongly carries the ? mark meant for "+
			"indeterminate findings", confirmedLine)
	}
	if !strings.Contains(s, "INDETERMINATE") {
		t.Error("the legend does not explain the ? mark")
	}
}

func TestLPEOnlyKeepsOnlyUnprivilegedWritablePositions(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindPhantom, Severity: SevHigh, DLL: "a.dll", Binary: "x.exe", Writable: WriteYes},
		{Kind: KindPhantom, Severity: SevHigh, DLL: "b.dll", Binary: "y.exe", Writable: WriteNo},
		{Kind: KindPhantom, Severity: SevHigh, DLL: "c.dll", Binary: "z.exe", Writable: WriteUnknown},
	}}
	finalize(rep, Options{MaxFindings: 10, LPEOnly: true}, timeZero())
	if len(rep.Findings) != 1 || rep.Findings[0].DLL != "a.dll" {
		t.Fatalf("--lpe-only kept %+v; it must keep exactly the positions an unprivileged "+
			"principal can write", rep.Findings)
	}
	// WriteUnknown must be dropped by --lpe-only and NOT treated as writable:
	// inventing a finding is worse than missing one in a mode whose whole
	// purpose is that every survivor is real.
}

func TestSummaryNeverClaimsCleanOnAnEmptyEnumeration(t *testing.T) {
	// A report with no findings must not read as "the host is fine".
	rep := &Report{}
	finalize(rep, Options{MaxFindings: 10}, timeZero())
	if !strings.Contains(rep.Summary, "enumerated") {
		t.Errorf("summary %q does not scope itself to what was enumerated", rep.Summary)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The non-Windows path
// ─────────────────────────────────────────────────────────────────────────────

func TestNonWindowsRefusesRatherThanLookingClean(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this is the honest-refusal path for everything that is not Windows")
	}
	rep := Hunt(context.Background(), Options{})
	if len(rep.Findings) != 0 {
		t.Errorf("the non-Windows build produced %d findings", len(rep.Findings))
	}
	if len(rep.Gaps) == 0 {
		t.Fatal("an empty report with no gaps reads as a clean host, which is the one thing " +
			"this must never say")
	}
	joined := strings.ToLower(strings.Join(rep.Gaps, " ") + " " + rep.Summary)
	for _, must := range []string{"windows-only", "unknown"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the refusal does not say %q: %q", must, joined)
		}
	}
	// And it must point at the tools that DO cover this host.
	for _, tool := range []string{"dylibscan", "privesc"} {
		if !strings.Contains(joined, tool) {
			t.Errorf("the refusal does not name %s as the equivalent for this platform", tool)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  TriggerDirectories — the exported seam Task 8 of the dll-proxy plan added
//  for persist's own scan (pkg/command/persist_apply_dllproxy_windows.go),
//  which needs the trigger-derived directory set without a hijack
//  classification. See TriggerDirectories' own doc comment (hunt_windows.go)
//  for why it is exported when the rest of collectTriggers is not.
// ─────────────────────────────────────────────────────────────────────────────

// TestTriggerDirectoriesReturnsTheParentOfATargetWithNoMatchingTrigger pins
// the exported wrapper against a REAL, deterministic trigger rather than a
// mock of one: Options.Target, when it matches no real service/task/run-key
// on the host, falls back to analysing the named file directly
// (collectTriggers' own "--target works on a binary nothing autostarts"
// behaviour, documented in pkg/command/dllhunt.go's own --target flag) —
// which is exactly the seam that makes this deterministic without writing
// to the registry or creating a real scheduled task.
func TestTriggerDirectoriesReturnsTheParentOfATargetWithNoMatchingTrigger(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("trigger enumeration is Windows-only")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "nothing-autostarts-this.exe")
	if err := os.WriteFile(bin, []byte("not a real binary, just a name on disk"), 0644); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}

	dirs, _ := TriggerDirectories(Options{Target: bin})
	if len(dirs) != 1 || dirs[0] != dir {
		t.Fatalf("dirs = %v, want exactly [%s]", dirs, dir)
	}
}

// TestTriggerDirectoriesOnNonWindowsRefusesRatherThanLookingClean is
// TestNonWindowsRefusesRatherThanLookingClean's own counterpart for this
// function: an empty directory slice with no gap would read to a caller as
// "enumerated, found nothing", which on a platform that cannot enumerate at
// all is exactly the "no findings" vs "cannot run here" conflation this
// package already refuses to make for Hunt itself.
func TestTriggerDirectoriesOnNonWindowsRefusesRatherThanLookingClean(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this is the honest-refusal path for everything that is not Windows")
	}
	dirs, gaps := TriggerDirectories(Options{})
	if len(dirs) != 0 {
		t.Errorf("got %d directories on a platform this cannot enumerate", len(dirs))
	}
	if len(gaps) == 0 {
		t.Fatal("an empty result with no gaps reads as nothing-to-find, which is the one thing " +
			"this must never say")
	}
	joined := strings.ToLower(strings.Join(gaps, " "))
	if !strings.Contains(joined, "windows-only") {
		t.Errorf("gaps do not say windows-only: %q", joined)
	}
}

// The rest-gaps text is where this package states what it does not do. Each
// entry corresponds to a real decision in the code, so losing one means the
// report started overclaiming.
func TestRestGapsNameEveryStructuralLimit(t *testing.T) {
	joined := strings.ToLower(strings.Join(staticGapsForTest(), " "))
	for frag, why := range map[string]string{
		"no execution confirmation": "that nothing is ever loaded and run to prove a hijack",
		"autoelevate":               "that UAC-bypass discovery is not implemented",
		"loadlibrary":               "that runtime loads are invisible to an import parse",
		"dacl":                      "that writability is a DACL verdict and not a write test",
		"sxs":                       "that manifest resolution is not parsed",
		"unquoted":                  "that the unquoted-path vector is deliberately elsewhere",
		"point-in-time":             "that the HijackLibs snapshot can be stale",
		"per-user path":             "that the search-order trail only reads the machine PATH",
		"setdlldirectory":           "that a process's own runtime search redirect is unobserved",
		".local":                    "that .local/DevOverrideEnable redirection is not in the trail",
		"knowndlls short-circuit":   "that a name resolved via KnownDLLs never reaches the trail",
		"current directory":         "that the current directory is named and not drawn (spec §7.3a)",
		"error_bad_netpath":         "that an unreachable UNC PATH entry reads as a confirmed absent",
	} {
		if !strings.Contains(joined, frag) {
			t.Errorf("the rest-gaps no longer mention %q — it is how the report states %s", frag, why)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The Windows search-order trail (Task 7) — portable, through Task 6's seam
// ─────────────────────────────────────────────────────────────────────────────
//
// hunt_windows.go's resolveInSearchOrder is `//go:build windows` and this
// console is darwin, so that function itself cannot be called, let alone
// watched failing, from here. searchTrail is the PORTABLE half pre-flight
// ruling F1 requires: it takes the ordered directory list (which
// resolveInSearchOrder still builds, windows-side) and walks it through
// statProbe (presence.go's seam, substituted below exactly the way
// TestProbeSeamCanBeSubstituted proves it can be) and a WRITABLE FUNCTION
// PASSED IN BY THE CALLER — not the package-level writableProbe var — so
// this is the decision logic Tasks 7 and 8 lean on, exercised with a
// scripted fake and no real filesystem, no real Windows host, and (after
// review found the package var left no way to assert what directory was
// actually asked about) no mutation of shared package state either.

// TestSearchTrailRecordsEveryDirectoryInOrderIncludingMisses drives the walk
// through a scripted absent -> unknown -> present sequence and pins three
// things at once: a MISS does not stop the walk (the whole defect
// resolveInSearchOrder shipped with — it returned only the first hit and
// discarded everything else), the steps stay in ascending, loader-consulted
// order, and the unknown step is recorded as neither absent nor present —
// three states, never two, Review Focus 1 at the data layer.
func TestSearchTrailRecordsEveryDirectoryInOrderIncludingMisses(t *testing.T) {
	origStat := statProbe
	t.Cleanup(func() { statProbe = origStat })

	script := []Presence{PresenceAbsent, PresenceUnknown, PresencePresent}
	var calls int
	statProbe = func(path string) (Presence, error) {
		p := script[calls]
		calls++
		if p == PresenceUnknown {
			return p, errors.New("scripted: this directory could not be read")
		}
		return p, nil
	}
	writable := func(string) (Writability, []string, []string) { return WriteNo, nil, nil }

	dirs := []string{`C:\first`, `C:\second`, `C:\third`}
	trail, resolved := searchTrail("evil.dll", dirs, writable)

	if len(trail) != 3 {
		t.Fatalf("trail has %d steps, want 3 — a miss must not be discarded", len(trail))
	}
	for i, step := range trail {
		if step.Index != i {
			t.Errorf("step %d has Index %d, want the ascending position %d", i, step.Index, i)
		}
		if step.Dir != dirs[i] {
			t.Errorf("step %d Dir = %q, want %q — the walk reordered the loader's own list", i, step.Dir, dirs[i])
		}
	}
	wantPresence := []Presence{PresenceAbsent, PresenceUnknown, PresencePresent}
	for i, want := range wantPresence {
		if trail[i].Presence != want {
			t.Errorf("step %d Presence = %q, want %q", i, trail[i].Presence, want)
		}
	}
	// The unknown step is the whole point of the three-state vocabulary: it
	// must land in neither neighbouring bucket.
	if trail[1].Presence == PresenceAbsent || trail[1].Presence == PresencePresent {
		t.Errorf("the unknown step collapsed into %q — that is the exact defect this trail "+
			"exists to prevent: a free gap nobody confirmed, or a block that is not there",
			trail[1].Presence)
	}
	if trail[1].Note == "" {
		t.Error("the unknown step's Note is empty — the reason the look failed was dropped " +
			"instead of carried into the trail")
	}
	wantResolved := filepath.Join(dirs[2], "evil.dll")
	if resolved != wantResolved {
		t.Errorf("resolved = %q, want %q — the first PRESENT directory in the walk", resolved, wantResolved)
	}
}

// TestSearchTrailSkipsBlankDirectoriesWithoutGappingTheIndex pins the
// empty-string guard in searchTrail. Review corrected the ORIGINAL version
// of this comment: splitPath (hunt_windows.go) already filters a blank
// entry on its own and can never hand one back, so it was never the real
// source of one. The actual mechanism is dllSearchDirs' own %WINDIR%
// element: when that environment variable is unset, `os.Getenv("WINDIR")`
// returns "", which would be the THIRD directory in the list verbatim, AND
// would silently make the first two elements RELATIVE
// (filepath.Join("", "System32") == "System32") instead of real absolute
// paths. dllSearchDirs now refuses that case entirely (see
// orderedSearchDirs, paths.go, and TestOrderedSearchDirsFollowsTheRealLoaderOrder)
// rather than emit a list with a blank and two relative entries — so
// nothing in THIS package currently produces a blank entry at all. The
// guard below stays anyway: searchTrail is a general portable function and
// a FUTURE caller (or a test, as here) handing it a blank entry directly
// must not have it silently consume a rung of the Index sequence.
func TestSearchTrailSkipsBlankDirectoriesWithoutGappingTheIndex(t *testing.T) {
	origStat := statProbe
	t.Cleanup(func() { statProbe = origStat })
	statProbe = func(string) (Presence, error) { return PresenceAbsent, nil }
	writable := func(string) (Writability, []string, []string) { return WriteNo, nil, nil }

	trail, _ := searchTrail("evil.dll", []string{`C:\a`, "", `C:\b`}, writable)
	if len(trail) != 2 {
		t.Fatalf("trail has %d steps, want 2 — the blank entry must be skipped, not stepped", len(trail))
	}
	if trail[0].Index != 0 || trail[1].Index != 1 {
		t.Errorf("indices = [%d %d], want [0 1] — skipping a blank directory must not gap the index",
			trail[0].Index, trail[1].Index)
	}
}

// TestSearchTrailResolvedIsTheFirstPresentNotTheLast closes IMPORTANT 2 from
// review: the original test scripted exactly one PresencePresent, so
// first-wins and last-wins read identically and the reviewer showed the
// first-wins guard could be deleted with the whole suite staying green.
// "Search order" means nothing if the EARLIER position does not win.
func TestSearchTrailResolvedIsTheFirstPresentNotTheLast(t *testing.T) {
	origStat := statProbe
	t.Cleanup(func() { statProbe = origStat })

	script := []Presence{PresencePresent, PresencePresent}
	var calls int
	statProbe = func(string) (Presence, error) {
		p := script[calls]
		calls++
		return p, nil
	}
	writable := func(string) (Writability, []string, []string) { return WriteNo, nil, nil }

	dirs := []string{`C:\first`, `C:\second`}
	_, resolved := searchTrail("evil.dll", dirs, writable)

	want := filepath.Join(dirs[0], "evil.dll")
	if resolved != want {
		t.Errorf("resolved = %q, want %q — the FIRST present directory must win, not the last",
			resolved, want)
	}
}

// TestSearchTrailRecordsWritabilityPerDirectoryNotPerFile closes IMPORTANT 1
// from review: the original tests scripted a single constant writability
// result for every step, so three falsifications all left the suite green —
// hard-coding Writable: WriteUnknown and discarding the probe entirely,
// asking the probe about the JOINED FILE PATH (filepath.Join(dir, dll))
// instead of the bare directory, and never calling the writable function at
// all. This scripts THREE DIFFERENT writability answers, one per directory,
// including WriteUnknown — the state most tempting to skip — and asserts
// both the per-step result AND the exact argument the fake received.
func TestSearchTrailRecordsWritabilityPerDirectoryNotPerFile(t *testing.T) {
	origStat := statProbe
	t.Cleanup(func() { statProbe = origStat })
	statProbe = func(string) (Presence, error) { return PresenceAbsent, nil }

	dirs := []string{`C:\a`, `C:\b`, `C:\c`}
	writeFor := map[string]Writability{
		dirs[0]: WriteYes,
		dirs[1]: WriteNo,
		dirs[2]: WriteUnknown,
	}
	var gotArgs []string
	writable := func(dir string) (Writability, []string, []string) {
		gotArgs = append(gotArgs, dir)
		return writeFor[dir], nil, nil
	}

	trail, _ := searchTrail("evil.dll", dirs, writable)
	if len(trail) != 3 {
		t.Fatalf("trail has %d steps, want 3", len(trail))
	}
	for i, d := range dirs {
		if trail[i].Writable != writeFor[d] {
			t.Errorf("step %d (%s) Writable = %q, want %q — the three-state writability axis "+
				"is not actually threaded through", i, d, trail[i].Writable, writeFor[d])
		}
	}
	if fmt.Sprint(gotArgs) != fmt.Sprint(dirs) {
		t.Errorf("the writable function was asked about %v, want %v — it must be asked about "+
			"the bare DIRECTORY, never the joined file path", gotArgs, dirs)
	}
}

// TestSearchTrailFlagsADirectoryCollisionAsUnknownNotPresent is CRITICAL 1
// from review, and the sharpest finding in this plan so far: the first
// draft dropped resolveInSearchOrder's old `!st.IsDir()` filter, and a
// directory sharing the DLL's name needs only FILE_ADD_SUBDIRECTORY to
// create — which acl_windows.go already counts as attacker-writable — so an
// unprivileged principal could plant a colliding directory in a writable
// machine-PATH entry and have this tool report the position as occupied by
// "the real library", suppressing a genuinely takeable finding host-wide.
// Neither Present nor Absent is honest once a directory occupies the
// position: PresenceUnknown is the only answer that makes no false claim,
// and resolved must stay "" — a directory is never the loader's real
// resolution.
func TestSearchTrailFlagsADirectoryCollisionAsUnknownNotPresent(t *testing.T) {
	origStat, origDir := statProbe, dirProbe
	t.Cleanup(func() {
		statProbe = origStat
		dirProbe = origDir
	})

	// The stat succeeds (something is there) and dirProbe says that
	// something is a directory — the exact pair the old `!st.IsDir()`
	// filter used to catch and the first draft of searchTrail dropped.
	statProbe = func(string) (Presence, error) { return PresencePresent, nil }
	dirProbe = func(string) bool { return true }
	writable := func(string) (Writability, []string, []string) { return WriteYes, nil, nil }

	dirs := []string{`C:\writable-path-entry`}
	trail, resolved := searchTrail("foo.dll", dirs, writable)

	if len(trail) != 1 {
		t.Fatalf("trail has %d steps, want 1", len(trail))
	}
	if trail[0].Presence != PresenceUnknown {
		t.Errorf("a directory collision was reported as %q, want %q — a directory is not the "+
			"genuine library (not Present) and a file cannot be created over it either "+
			"(not a takeable Absent)", trail[0].Presence, PresenceUnknown)
	}
	if trail[0].Note == "" {
		t.Error("the directory-collision step carries no explanation in Note")
	}
	if resolved != "" {
		t.Errorf("resolved = %q, want \"\" — a directory must never be reported as the "+
			"loader's resolution", resolved)
	}
}

// TestDirProbeDefaultsToRealFilesystem pins dirProbe's REAL default
// (realDirProbe, presence.go) before anything substitutes it, the same
// discipline TestProbeSeamDefaultsToRealFilesystem applies to statProbe: a
// directory, a file, and a path that does not exist at all must read as
// true, false, false respectively.
// ─────────────────────────────────────────────────────────────────────────────
//  Task 8 — classifyHijack: the Kind/Severity decision, portable so it can be
//  watched failing here even though hunt_windows.go's analyzeBinary (the only
//  caller) is `//go:build windows` and cannot be run from this console.
// ─────────────────────────────────────────────────────────────────────────────
//
// Pre-flight ruling F1, applied to Task 8 the same way it was applied to
// Task 7: the DECISION — not just the probe — lives in a portable function
// (classifyHijack, dllhunt.go), and the windows call site becomes a thin
// wrapper that gathers the two measurements (the side-by-side SearchStep and
// the full search-order trail) and hands them here.
//
// ROUND 2: classifyHijack now returns a hijackVerdict struct (Kind,
// Severity, MaxSeverity, Confident, Why, Evidence, Requires) instead of
// five positional values — review's own review added two more facts
// (MaxSeverity, Confident) a plain tuple would have made easy to pass in
// the wrong order at the one call site.

// TestUnreadableSideBySideIsNotReportedAsAnUnclaimedPhantom is this task's
// own Step 1 test, named exactly as the brief specifies. Before this task,
// `present := sidePresence == PresencePresent` sent an Unknown side-by-side
// probe down the exact same branch as a measured Absent one, and — when the
// rest of the search order also could not be read — all the way out as
// KindPhantom/SevHigh, "the name is simply unclaimed", about a directory
// this scan never actually managed to look at. Review Focus 1 at its most
// consequential site: row 0 of the ladder.
func TestUnreadableSideBySideIsNotReportedAsAnUnclaimedPhantom(t *testing.T) {
	side := SearchStep{
		Dir: `C:\app`, Presence: PresenceUnknown, Reason: UnknownReasonLookFailed,
		Note: "scripted: access is denied",
	}
	// Even when the REST of the search order confirms absence everywhere
	// else, an unreadable side-by-side probe must never become a confident
	// phantom — Phantom's own claim is about THIS directory too, and an
	// unreadable stat establishes nothing about it either way.
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceAbsent},
		{Index: 1, Dir: `C:\Windows`, Presence: PresenceAbsent},
	}

	v := classifyHijack(side, trail, "evil.dll", `C:\app`)

	if v.Kind == KindPhantom {
		t.Errorf("kind = %q, want anything but KindPhantom — an unreadable side-by-side probe "+
			"must not be reported as an unclaimed phantom", v.Kind)
	}
	if v.Kind == KindSideload {
		t.Errorf("kind = %q, want anything but KindSideload — an unreadable side-by-side probe "+
			"has not confirmed the real file is already there either", v.Kind)
	}
	if v.Severity == SevHigh {
		t.Errorf("severity = %q, want below high — nothing was confirmed here", v.Severity)
	}
	if v.Confident {
		t.Error("Confident = true for an unreadable side-by-side probe — this is exactly the " +
			"case Confident exists to flag false")
	}
	if v.MaxSeverity == SevCritical {
		t.Errorf("MaxSeverity = %q (unrestricted) for an indeterminate classification — want a "+
			"cap at or below SevMedium", v.MaxSeverity)
	}
	low := strings.ToLower(v.Evidence)
	if strings.Contains(low, "simply unclaimed") || strings.Contains(low, "nothing has to be shadowed") {
		t.Errorf("evidence %q claims the name is unclaimed, which an unreadable probe cannot "+
			"establish", v.Evidence)
	}
	if !strings.Contains(low, "unknown") {
		t.Errorf("evidence %q does not say the look failed / is unknown", v.Evidence)
	}
	if v.Requires == "" {
		t.Error("an unreadable side-by-side probe leaves something unproven — Requires should " +
			"say so, not stay silent")
	}
}

// TestAnAllUnknownTrailIsNotAConfidentPhantom is job 2: the SECOND two-state
// collapse Task 7's review carried forward into this task's inbox.
// resolveInSearchOrder's `""`-means-nowhere fed the identical
// KindPhantom/SevHigh branch from the OTHER side — a trail that is entirely
// Unknown also resolves to "", and reading that like a trail that was walked
// in full and found nothing is §8.1's defect restated. Side here IS confirmed
// Absent (the one half this test is not exercising), so the only honest
// signal left is the trail itself.
func TestAnAllUnknownTrailIsNotAConfidentPhantom(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceUnknown, Note: "scripted: denied"},
		{Index: 1, Dir: `C:\Windows`, Presence: PresenceUnknown, Note: "scripted: denied"},
	}

	v := classifyHijack(side, trail, "evil.dll", `C:\app`)

	if v.Kind == KindPhantom {
		t.Errorf("kind = %q, want anything but KindPhantom — nothing in the search order could "+
			"actually be read, so nothing was confirmed absent", v.Kind)
	}
	if v.Severity == SevHigh {
		t.Errorf("severity = %q, want below high", v.Severity)
	}
	if v.Confident {
		t.Error("Confident = true for a trail that is entirely Unknown")
	}
	joined := strings.ToLower(v.Why + " " + v.Evidence)
	if strings.Contains(joined, "simply unclaimed") {
		t.Errorf("why/evidence %q still claims the name is unclaimed on a host where nothing "+
			"could be read", joined)
	}
}

// TestAPartiallyUnknownTrailIsNotAConfidentPhantom closes the gap a
// too-narrow "all unknown" check would leave: a trail mixing a measured
// Absent with a single Unknown, and no confirmed resolution anywhere, is
// EQUALLY not a confirmed phantom — the Unknown directory might hold the
// real file, and nothing here rules that out.
func TestAPartiallyUnknownTrailIsNotAConfidentPhantom(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceAbsent},
		{Index: 1, Dir: `C:\Windows`, Presence: PresenceUnknown, Note: "scripted: denied"},
	}

	v := classifyHijack(side, trail, "evil.dll", `C:\app`)
	if v.Kind == KindPhantom {
		t.Errorf("kind = %q, want anything but KindPhantom — one directory in the trail could "+
			"not be read, so absence is not confirmed everywhere", v.Kind)
	}
	if v.Severity == SevHigh {
		t.Errorf("severity = %q, want below high", v.Severity)
	}
	if v.Confident {
		t.Error("Confident = true for a trail with an Unknown step ahead of any resolution")
	}
}

// TestEmptyTrailIsNotAConfidentPhantom pins the trickiest edge: an EMPTY
// trail (nothing was looked at — e.g. the %WINDIR%-unset case Task 7 already
// fixed for the list-construction side) must not read as "walked in full,
// found nothing everywhere" either. "No steps" and "every step confirmed
// absent" are different claims and must not share an outcome.
func TestEmptyTrailIsNotAConfidentPhantom(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	v := classifyHijack(side, nil, "evil.dll", `C:\app`)
	if v.Kind == KindPhantom {
		t.Errorf("kind = %q, want anything but KindPhantom for an EMPTY trail — nothing was "+
			"looked at, which is not the same claim as everywhere confirmed absent", v.Kind)
	}
	if v.Severity == SevHigh {
		t.Errorf("severity = %q, want below high", v.Severity)
	}
	if v.Confident {
		t.Error("Confident = true for an EMPTY trail")
	}
}

// TestEmptyTrailGetsItsOwnTextNotTheGenericSomeDirectoriesSentence is
// Review Minor 1, round 2: the generic indeterminate text says "some could
// not be read" / "at least one directory could not be read" — a sentence
// that names a cause that did not occur over a trail of ZERO directories.
// An empty trail must get text that actually describes an empty trail.
func TestEmptyTrailGetsItsOwnTextNotTheGenericSomeDirectoriesSentence(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	v := classifyHijack(side, nil, "evil.dll", `C:\app`)
	joined := strings.ToLower(v.Why + " " + v.Evidence + " " + v.Requires)
	for _, mustNot := range []string{"some could not be read", "at least one directory could not be read",
		"at least one could not be read"} {
		if strings.Contains(joined, mustNot) {
			t.Errorf("text %q names a directory failure that never happened over an EMPTY trail", joined)
		}
	}
	if !strings.Contains(joined, "empty") && !strings.Contains(joined, "never examined") &&
		!strings.Contains(joined, "no directories were available") {
		t.Errorf("text %q does not describe the trail as empty/unexamined, distinct from "+
			"the generic indeterminate wording", joined)
	}
}

// TestConfirmedPhantomStillReachableWhenTrailIsFullyAbsent is the positive
// regression companion to the three tests above: the LEGITIMATE case — side
// confirmed absent, every trail step confirmed absent, non-empty trail —
// must still reach KindPhantom/SevHigh. A fix that only ever weakens this
// decision is as wrong as one that never weakens it.
func TestConfirmedPhantomStillReachableWhenTrailIsFullyAbsent(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceAbsent},
		{Index: 1, Dir: `C:\Windows`, Presence: PresenceAbsent},
	}
	v := classifyHijack(side, trail, "evil.dll", `C:\app`)
	if v.Kind != KindPhantom {
		t.Errorf("kind = %q, want KindPhantom — this IS the confirmed case", v.Kind)
	}
	if v.Severity != SevHigh {
		t.Errorf("severity = %q, want SevHigh", v.Severity)
	}
	if !v.Confident {
		t.Error("Confident = false for a genuinely confirmed phantom")
	}
	if v.MaxSeverity != SevCritical {
		t.Errorf("MaxSeverity = %q, want unrestricted (SevCritical) for a confirmed finding", v.MaxSeverity)
	}
	if !strings.Contains(v.Why, "simply unclaimed") {
		t.Errorf("why %q lost the confident phrasing for the genuinely confirmed case", v.Why)
	}
	if !strings.Contains(v.Evidence, "was not found in any directory") {
		t.Errorf("evidence %q lost the confident phrasing for the genuinely confirmed case", v.Evidence)
	}
}

// TestConfirmedSearchOrderStillReachableWhenTrailResolves pins the other
// positive case: side confirmed absent, trail confirms the real file exists
// later — must still be KindSearchOrder, naming the resolved path.
func TestConfirmedSearchOrderStillReachableWhenTrailResolves(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceAbsent},
		{Index: 1, Dir: `C:\Windows`, Presence: PresencePresent},
	}
	v := classifyHijack(side, trail, "evil.dll", `C:\app`)
	if v.Kind != KindSearchOrder {
		t.Errorf("kind = %q, want KindSearchOrder", v.Kind)
	}
	if v.Severity != SevMedium {
		t.Errorf("severity = %q, want SevMedium", v.Severity)
	}
	if !v.Confident {
		t.Error("Confident = false for a genuinely confirmed resolution")
	}
	if v.MaxSeverity != SevCritical {
		t.Errorf("MaxSeverity = %q, want unrestricted (SevCritical) for a confirmed finding", v.MaxSeverity)
	}
	want := filepath.Join(`C:\Windows`, "evil.dll")
	if !strings.Contains(v.Evidence, want) {
		t.Errorf("evidence %q does not name the resolved path (want it to contain %q)", v.Evidence, want)
	}
}

// TestCriticalOneAnUnknownAheadOfAPresentMustNotBeAConfidentResolution is
// Review Critical 1, round 2, pinned at the classifyHijack layer (as well as
// directly on firstResolvedPath below): a trail of
// [System32=Unknown, C:\Windows=Present] must NOT read as a confident
// resolution to C:\Windows — System32, never examined, could just as easily
// have held the real file, and "search order" means nothing if an earlier,
// unexamined position is silently skipped past. The reviewer proved the bug
// by making firstResolvedPath stop at the first Unknown (the honest
// behaviour) and finding nothing failed; this pins both directions.
func TestCriticalOneAnUnknownAheadOfAPresentMustNotBeAConfidentResolution(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresenceAbsent}
	trail := []SearchStep{
		{Index: 0, Dir: `C:\Windows\System32`, Presence: PresenceUnknown, Note: "scripted: denied"},
		{Index: 1, Dir: `C:\Windows`, Presence: PresencePresent},
	}
	v := classifyHijack(side, trail, "evil.dll", `C:\app`)
	if v.Kind == KindPhantom {
		t.Errorf("kind = %q, want anything but KindPhantom", v.Kind)
	}
	if v.Confident {
		t.Error("Confident = true for a trail where an Unknown step precedes the only Present " +
			"one — System32 was never examined and could have been the real winner")
	}
	if v.Severity == SevHigh {
		t.Errorf("severity = %q, want below high", v.Severity)
	}
	if strings.Contains(v.Evidence, filepath.Join(`C:\Windows`, "evil.dll")) {
		t.Errorf("evidence %q names C:\\Windows as a confirmed resolution, walking straight past "+
			"the unexamined System32 ahead of it", v.Evidence)
	}
	if v.Requires == "" {
		t.Error("an Unknown-blocked resolution leaves something unproven — Requires should say so")
	}
}

// TestFirstResolvedPathStopsAtTheFirstNonAbsentStep is the direct unit test
// for the helper Critical 1 fixed: it must never walk PAST an Unknown step
// looking for a Present one further down, and it must report `confident`
// correctly in every case — present-first (confident resolution),
// unknown-first (indeterminate, no resolution at all), and all-absent
// (confident non-resolution — nothing left unexamined).
func TestFirstResolvedPathStopsAtTheFirstNonAbsentStep(t *testing.T) {
	cases := []struct {
		name          string
		trail         []SearchStep
		wantResolved  string
		wantConfident bool
	}{
		{
			name:          "present first",
			trail:         []SearchStep{{Dir: `C:\a`, Presence: PresencePresent}},
			wantResolved:  filepath.Join(`C:\a`, "evil.dll"),
			wantConfident: true,
		},
		{
			name:          "absent then present",
			trail:         []SearchStep{{Dir: `C:\a`, Presence: PresenceAbsent}, {Dir: `C:\b`, Presence: PresencePresent}},
			wantResolved:  filepath.Join(`C:\b`, "evil.dll"),
			wantConfident: true,
		},
		{
			name:          "unknown then present — MUST NOT resolve past the unknown",
			trail:         []SearchStep{{Dir: `C:\a`, Presence: PresenceUnknown}, {Dir: `C:\b`, Presence: PresencePresent}},
			wantResolved:  "",
			wantConfident: false,
		},
		{
			name:          "unknown first, nothing after",
			trail:         []SearchStep{{Dir: `C:\a`, Presence: PresenceUnknown}},
			wantResolved:  "",
			wantConfident: false,
		},
		{
			name:          "all absent — confident non-resolution",
			trail:         []SearchStep{{Dir: `C:\a`, Presence: PresenceAbsent}, {Dir: `C:\b`, Presence: PresenceAbsent}},
			wantResolved:  "",
			wantConfident: true,
		},
		{
			name:          "empty trail",
			trail:         nil,
			wantResolved:  "",
			wantConfident: true,
		},
	}
	for _, tc := range cases {
		resolved, confident := firstResolvedPath(tc.trail, "evil.dll")
		if resolved != tc.wantResolved {
			t.Errorf("%s: resolved = %q, want %q", tc.name, resolved, tc.wantResolved)
		}
		if confident != tc.wantConfident {
			t.Errorf("%s: confident = %v, want %v", tc.name, confident, tc.wantConfident)
		}
	}
}

// TestConfirmedSideloadWinsRegardlessOfTrail pins job 1's unconditional
// branch: a CONFIRMED present side-by-side always wins, no matter what the
// rest of the search order says — the image's own directory is the FIRST
// one SafeDllSearchMode consults.
func TestConfirmedSideloadWinsRegardlessOfTrail(t *testing.T) {
	side := SearchStep{Dir: `C:\app`, Presence: PresencePresent}
	for _, trail := range [][]SearchStep{
		nil,
		{{Presence: PresenceAbsent}},
		{{Presence: PresenceUnknown, Note: "x"}},
		{{Presence: PresencePresent}},
	} {
		v := classifyHijack(side, trail, "evil.dll", `C:\app`)
		if v.Kind != KindSideload {
			t.Errorf("trail=%v: kind = %q, want KindSideload", trail, v.Kind)
		}
		if v.Severity != SevMedium {
			t.Errorf("trail=%v: severity = %q, want SevMedium", trail, v.Severity)
		}
		if !v.Confident {
			t.Errorf("trail=%v: Confident = false for a genuinely confirmed Present side", trail)
		}
		if v.MaxSeverity != SevCritical {
			t.Errorf("trail=%v: MaxSeverity = %q, want unrestricted (SevCritical)", trail, v.MaxSeverity)
		}
		if !strings.Contains(v.Evidence, "IS already in") {
			t.Errorf("trail=%v: evidence %q does not claim the real file is already there", trail, v.Evidence)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Critical 2 + Important 1, round 2 — the "must not be SevHigh" cap is
//  portable, and now covers BOTH unmeasured axes (the side AND the trail).
// ─────────────────────────────────────────────────────────────────────────────

// TestClassifyHijackCapsMaxSeverityForEveryIndeterminateBranchNotJustTheSide
// is Review Important 1, round 2: the pre-fix cap in hunt_windows.go keyed
// ONLY on side.Presence == PresenceUnknown. An Absent side with an
// INDETERMINATE trail (an Unknown step blocking confident resolution, or an
// empty trail) is equally unmeasured and must be capped identically —
// MaxSeverity comes from classifyHijack itself now, which knows about both
// axes, not from a call site keyed on only one of them.
func TestClassifyHijackCapsMaxSeverityForEveryIndeterminateBranchNotJustTheSide(t *testing.T) {
	cases := []struct {
		name  string
		side  SearchStep
		trail []SearchStep
	}{
		{"unknown side, look-failed", SearchStep{Presence: PresenceUnknown, Reason: UnknownReasonLookFailed}, nil},
		{"unknown side, directory collision", SearchStep{Presence: PresenceUnknown, Reason: UnknownReasonDirectoryCollision}, nil},
		{"absent side, unknown-blocked trail", SearchStep{Presence: PresenceAbsent}, []SearchStep{{Presence: PresenceUnknown}}},
		{"absent side, empty trail", SearchStep{Presence: PresenceAbsent}, nil},
	}
	for _, tc := range cases {
		v := classifyHijack(tc.side, tc.trail, "evil.dll", `C:\app`)
		if v.Confident {
			t.Errorf("%s: Confident = true, want false — this branch is indeterminate", tc.name)
		}
		if v.MaxSeverity != SevMedium {
			t.Errorf("%s: MaxSeverity = %q, want SevMedium — every indeterminate branch must "+
				"cap at the same ceiling", tc.name, v.MaxSeverity)
		}
	}
	// And the confirmed branches must NOT be capped.
	for _, tc := range []struct {
		name  string
		side  SearchStep
		trail []SearchStep
	}{
		{"confirmed present", SearchStep{Presence: PresencePresent}, nil},
		{"confirmed phantom", SearchStep{Presence: PresenceAbsent}, []SearchStep{{Presence: PresenceAbsent}}},
		{"confirmed resolution", SearchStep{Presence: PresenceAbsent}, []SearchStep{{Dir: `C:\x`, Presence: PresencePresent}}},
	} {
		v := classifyHijack(tc.side, tc.trail, "evil.dll", `C:\app`)
		if !v.Confident {
			t.Errorf("%s: Confident = false, want true", tc.name)
		}
		if v.MaxSeverity != SevCritical {
			t.Errorf("%s: MaxSeverity = %q, want unrestricted (SevCritical)", tc.name, v.MaxSeverity)
		}
	}
}

// TestIndeterminateClassificationsSurviveEscalationWithoutReachingHigh is
// Review Critical 2, round 2, pinned PORTABLY over the exact arithmetic
// hunt_windows.go's analyzeBinary performs: the system-account/writability
// escalation (raise()), THEN the MaxSeverity cap (sevCap). The pre-fix cap
// lived ONLY in the windows-only file, keyed on a single field, so no
// portable test could ever see it being removed — the reviewer proved this
// by replacing the cap's condition with `if false && …` and watching the
// FULL SUITE STAY GREEN, because TestUnreadableSideBySideIsNotReportedAsAnUnclaimedPhantom
// only ever asserted classifyHijack's PRE-escalation `sev`, which can never
// be SevHigh regardless of what hunt_windows.go does with it afterwards.
// This test exercises the real post-escalation value for both indeterminate
// branches (not just the side one — Important 1) using the REAL MaxSeverity
// classifyHijack returns, so a regression in either the windows-only call
// site OR in classifyHijack's own MaxSeverity has somewhere portable to be
// caught failing.
func TestIndeterminateClassificationsSurviveEscalationWithoutReachingHigh(t *testing.T) {
	cases := []struct {
		name  string
		side  SearchStep
		trail []SearchStep
	}{
		{"unknown side", SearchStep{Presence: PresenceUnknown}, []SearchStep{{Presence: PresenceAbsent}}},
		{"absent side, indeterminate trail", SearchStep{Presence: PresenceAbsent}, []SearchStep{{Presence: PresenceUnknown}}},
	}
	for _, tc := range cases {
		v := classifyHijack(tc.side, tc.trail, "evil.dll", `C:\app`)
		// The worst-case escalation hunt_windows.go can apply: a
		// SYSTEM-owned trigger in a writable directory raises sev once
		// (SevMedium -> SevHigh), exactly the account escalation
		// (*hunter).analyzeBinary performs before applying the cap.
		escalated := raise(v.Severity)
		escalated = sevCap(escalated, v.MaxSeverity)
		if escalated == SevHigh || escalated == SevCritical {
			t.Errorf("%s: escalated+capped severity = %q, want at or below SevMedium — an "+
				"indeterminate classification must never reach SevHigh no matter how a "+
				"SYSTEM-owned trigger escalates it", tc.name, escalated)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  trailConfirmsAbsence — the direct unit test for the helper classifyHijack
//  drives its Phantom/SearchOrder fork from.
// ─────────────────────────────────────────────────────────────────────────────

func TestTrailConfirmsAbsenceRequiresEveryStepMeasuredAbsent(t *testing.T) {
	cases := []struct {
		name  string
		trail []SearchStep
		want  bool
	}{
		{"empty", nil, false},
		{"all absent", []SearchStep{{Presence: PresenceAbsent}, {Presence: PresenceAbsent}}, true},
		{"one present", []SearchStep{{Presence: PresenceAbsent}, {Presence: PresencePresent}}, false},
		{"one unknown", []SearchStep{{Presence: PresenceAbsent}, {Presence: PresenceUnknown}}, false},
		{"single absent", []SearchStep{{Presence: PresenceAbsent}}, true},
	}
	for _, tc := range cases {
		if got := trailConfirmsAbsence(tc.trail); got != tc.want {
			t.Errorf("%s: trailConfirmsAbsence = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Job 3 — row 0's own directory-collision check, through probeSearchStep.
//  Review Important 2, round 2: the collision must be paired with the RIGHT
//  uncertainty, not the generic "the look did not complete" text — the look
//  completed; what it found was a directory.
// ─────────────────────────────────────────────────────────────────────────────

// TestRowZeroAppliesTheSameDirectoryCollisionCheckAsTheTrail is job 3: Task
// 7's review put this in Task 8's inbox explicitly — the exact
// adversary-reachable directory collision searchTrail now catches for every
// OTHER directory still survived, unguarded, at row 0 (analyzeBinary's own
// side-by-side check, which ran statProbe with no dirProbe at all). This
// drives probeSearchStep — the shared, portable logic — the way
// analyzeBinary's row 0 must, and confirms the collision lands as Unknown,
// not Present, before it ever reaches classifyHijack — and, round 2, that
// it is paired with collision-specific text, not the generic
// look-failed wording.
func TestRowZeroAppliesTheSameDirectoryCollisionCheckAsTheTrail(t *testing.T) {
	origStat, origDir := statProbe, dirProbe
	t.Cleanup(func() {
		statProbe = origStat
		dirProbe = origDir
	})
	// mkdir foo.dll beside the trigger binary: stat succeeds, and it IS a
	// directory — needs only FILE_ADD_SUBDIRECTORY, which acl_windows.go
	// already counts as attacker-writable.
	statProbe = func(string) (Presence, error) { return PresencePresent, nil }
	dirProbe = func(string) bool { return true }
	writable := func(string) (Writability, []string, []string) { return WriteYes, nil, nil }

	side := probeSearchStep(`C:\writable-trigger-dir`, "foo.dll", writable)
	if side.Presence != PresenceUnknown {
		t.Fatalf("probeSearchStep's Presence = %q for a directory collision, want %q",
			side.Presence, PresenceUnknown)
	}
	if side.Reason != UnknownReasonDirectoryCollision {
		t.Errorf("probeSearchStep's Reason = %q, want %q — a consumer should not have to parse "+
			"Note's prose to tell this apart from a genuine look-failure",
			side.Reason, UnknownReasonDirectoryCollision)
	}
	if side.Note == "" {
		t.Error("the directory-collision step carries no explanation in Note")
	}

	v := classifyHijack(side, nil, "foo.dll", `C:\writable-trigger-dir`)
	if v.Kind == KindSideload {
		t.Errorf("kind = %q — a directory named foo.dll was read as the genuine library being "+
			"present, which is exactly the suppressed finding this fix exists to prevent", v.Kind)
	}
	if strings.Contains(v.Evidence, "IS already in") {
		t.Errorf("evidence %q names a directory as the genuine library", v.Evidence)
	}
	// ROUND 2: the collision must NOT be paired with "the look did not
	// complete" — it completed and found a directory, a settled fact.
	joined := strings.ToLower(v.Why + " " + v.Evidence + " " + v.Requires)
	if strings.Contains(joined, "did not complete") {
		t.Errorf("text %q says the look did not complete, but it DID — it found a directory, "+
			"a fact, not a failure", joined)
	}
	if !strings.Contains(joined, "directory") {
		t.Errorf("text %q does not even mention that a directory occupies the position", joined)
	}
	// Requires must not ask the operator to "confirm" presence/absence —
	// that is already settled; it should name removing/renaming the
	// directory as the actual precondition.
	if strings.Contains(strings.ToLower(v.Requires), "confirm whether") {
		t.Errorf("requires %q asks to confirm something already known (it is a directory)", v.Requires)
	}
	if v.Requires == "" {
		t.Error("the collision leaves a real precondition (the directory would have to be " +
			"removed or renamed) unstated in Requires")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  AST guards: analyzeBinary's row-0 check must go through probeSearchStep,
//  not a bare statProbe call with no dirProbe — the exact regression job 3
//  fixes, watched the same way Task 7's own guards are.
// ─────────────────────────────────────────────────────────────────────────────

func TestAnalyzeBinarySideBySideUsesProbeSearchStepNotBareStatProbe(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}
	fn := findHunterMethod(t, f, "analyzeBinary")
	if fn == nil {
		t.Fatal("hunt_windows.go has no func (*hunter) analyzeBinary any more — this guard is " +
			"now blind")
	}
	if callsDirectly(fn, "statProbe") {
		t.Error("(*hunter).analyzeBinary calls statProbe directly for its side-by-side check — " +
			"that is exactly the pre-Task-8 shape with no dirProbe collision check at all; it " +
			"must go through probeSearchStep (dllhunt.go), the same collision-aware logic every " +
			"other row in the trail uses")
	}
	if !callsDirectly(fn, "probeSearchStep") {
		t.Error("(*hunter).analyzeBinary no longer calls probeSearchStep for its side-by-side " +
			"check — this guard is now blind, or Task 8's row-0 fix has regressed")
	}
}

// TestAnalyzeBinaryPassesItsCachedWritableToProbeSearchStepToo closes the
// same "right call, wrong argument" gap TestAnalyzeBinaryPassesItsCachedWritableNotTheBareSeam
// closes for searchTrail, but for probeSearchStep's own row-0 call: passing
// the bare writableProbe seam there would reintroduce an uncached DACL walk
// for the one directory every import in a binary shares.
func TestAnalyzeBinaryPassesItsCachedWritableToProbeSearchStepToo(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}
	fn := findHunterMethod(t, f, "analyzeBinary")
	if fn == nil {
		t.Fatal("hunt_windows.go has no func (*hunter) analyzeBinary any more — this guard is " +
			"now blind")
	}
	if callsFunctionWithBareArg(fn, "probeSearchStep", "writableProbe") {
		t.Error("(*hunter).analyzeBinary passes the bare writableProbe seam into probeSearchStep " +
			"for its row-0 check instead of its own cached h.writable — this reintroduces an " +
			"uncached DACL walk for this directory")
	}
}

// TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation is
// Review Critical 2's own AST-guard ask, round 2: "add an AST guard that
// analyzeBinary applies the cap after raise — this package already has the
// mechanism." It checks two things the portable arithmetic test above
// cannot: that the REAL call site actually calls sevCap with
// verdict.MaxSeverity at all (not a bare SevSomething constant or a
// forgotten line), and that it does so AFTER every raise() call in the
// function — the exact ordering the escalation-then-cap design depends on.
//
// ROUND 4: checks the POSITION PAIRING, the capped value, and the
// ceiling's receiver — not merely that `sev` appears on the LHS and a
// qualifying call appears on the RHS (Review's own follow-up: "a guard
// that does not prove what its comment claims"). Round 3 checked those
// two as INDEPENDENT conditions, and the reviewer defeated it with
//
//	preCapSev := sev
//	sev, _ = preCapSev, sevCap(sev, verdict.MaxSeverity)
//
// — `sev` assigned its own pre-cap value, the cap's real result thrown
// into `_`, every condition the guard checked satisfied, suite green and
// both GOOS=windows vet targets clean. assignPositionsFromCall
// (presence_test.go) now requires the qualifying call to be the RHS
// expression AT THE SAME INDEX as `sev` on the LHS, with `sev` itself as
// the value being capped and the ceiling read off the variable
// classifyHijack's own result is bound to — the latter derived from the
// source by callResultNames rather than hardcoded, so the guard is not
// brittle to renaming the local.
//
// THERE IS NO CI ON THIS REPOSITORY and hunt_windows.go cannot be
// executed on this darwin console at all, so this AST guard plus a
// reader are the entire standing behind that one line. It is written to
// be worth that.
func TestAnalyzeBinaryAppliesTheIndeterminacyCapAfterTheAccountEscalation(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "hunt_windows.go", nil, 0)
	if err != nil {
		t.Fatalf("parse hunt_windows.go: %v — this guard is now blind", err)
	}
	fn := findHunterMethod(t, f, "analyzeBinary")
	if fn == nil {
		t.Fatal("hunt_windows.go has no func (*hunter) analyzeBinary any more — this guard is " +
			"now blind")
	}
	verdictNames := callResultNames(fn, "classifyHijack")
	if len(verdictNames) != 1 {
		t.Fatalf("(*hunter).analyzeBinary binds classifyHijack's result to %d single-value "+
			"names (%v), want exactly 1 — this guard is now blind: it cannot tell which value "+
			"the MaxSeverity ceiling must be read off", len(verdictNames), verdictNames)
	}
	verdictName := verdictNames[0]

	capPositions := assignPositionsFromCall(fn, "sev", "sevCap", verdictName, "MaxSeverity")
	raisePositions := callPositions(fn, "raise")
	if len(raisePositions) == 0 {
		t.Fatal("(*hunter).analyzeBinary no longer calls raise() at all — this guard is now blind")
	}
	if len(capPositions) == 0 {
		t.Fatalf("(*hunter).analyzeBinary does not assign `sev = sevCap(sev, %s.MaxSeverity)` — "+
			"the indeterminacy cap classifyHijack computes never lands IN sev. The whole shape "+
			"is required, positionally: the sevCap call must be the right-hand-side expression "+
			"at the same index as `sev` on the left (so `sev, _ = preCapSev, sevCap(sev, "+
			"%s.MaxSeverity)` is NOT it — that assigns sev its own pre-cap value), `sev` itself "+
			"must be the value being capped (argument 0, so a hardcoded first argument is not "+
			"it either), and the ceiling must be read off %s, the value classifyHijack's own "+
			"result is bound to", verdictName, verdictName, verdictName)
	}
	lastRaise := raisePositions[len(raisePositions)-1]
	firstCap := capPositions[0]
	if firstCap < lastRaise {
		t.Error("sev = sevCap(sev, verdict.MaxSeverity) is applied BEFORE raise(sev) — a " +
			"SYSTEM-owned trigger's escalation could still push an indeterminate " +
			"classification to SevHigh")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Important 3 + 4, round 2 — the takeable census is a CONJUNCTION (writable
//  AND measured absent), not a writability alias; and Finding carries the
//  machine-checkable SidePresence/Confident pair so a JSON/--only consumer
//  does not have to parse Evidence prose.
// ─────────────────────────────────────────────────────────────────────────────

// TestSummaryWritabilityCensusIsHonestlyLabelledNotCalledTakeable pins the
// renamed, writability-ONLY triad: it must say "writable"/"not"/"could not
// measure", never "takeable" — that word is now reserved for the conjoined
// census below.
func TestSummaryWritabilityCensusIsHonestlyLabelledNotCalledTakeable(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindAppInit, Severity: SevHigh, Writable: WriteYes},
		{Kind: KindAppInit, Severity: SevHigh, Writable: WriteNo},
		{Kind: KindAppInit, Severity: SevHigh, Writable: WriteUnknown},
	}}
	finalize(rep, Options{MaxFindings: 10}, timeZero())
	for _, want := range []string{"1 yes", "1 no", "1 could not measure"} {
		if !strings.Contains(rep.Summary, want) {
			t.Errorf("summary %q does not contain %q", rep.Summary, want)
		}
	}
	if strings.Contains(rep.Summary, "takeable") {
		t.Errorf("summary %q calls the plain writability census \"takeable\" — that word is "+
			"reserved for the presence-conjoined census now (Review Important 3)", rep.Summary)
	}
}

// TestSummaryTakeableCensusConjoinsWritabilityAndMeasuredAbsence is the
// actual §7.5a rule, applied to the Report-level header: takeable only when
// writable=yes AND SidePresence is a measured absent. A writable KindSideload
// finding (the real file is already THERE) must NOT count as takeable, and
// neither must an unknown on either axis.
func TestSummaryTakeableCensusConjoinsWritabilityAndMeasuredAbsence(t *testing.T) {
	rep := &Report{Findings: []Finding{
		// Genuinely takeable: writable AND confirmed absent.
		{Kind: KindPhantom, Severity: SevHigh, DLL: "a.dll", Writable: WriteYes, SidePresence: PresenceAbsent},
		// Writable but PRESENT (sideload) — occupied, not an open gap.
		{Kind: KindSideload, Severity: SevMedium, DLL: "b.dll", Writable: WriteYes, SidePresence: PresencePresent},
		// Not writable, even though absent.
		{Kind: KindSearchOrder, Severity: SevMedium, DLL: "c.dll", Writable: WriteNo, SidePresence: PresenceAbsent},
		// Unknown presence — "could not say", never takeable, even though writable.
		{Kind: KindSearchOrder, Severity: SevMedium, DLL: "d.dll", Writable: WriteYes, SidePresence: PresenceUnknown},
		// Unknown writability — "could not say", even though presence is absent.
		{Kind: KindPhantom, Severity: SevHigh, DLL: "e.dll", Writable: WriteUnknown, SidePresence: PresenceAbsent},
	}}
	finalize(rep, Options{MaxFindings: 10}, timeZero())

	if !strings.Contains(rep.Summary, "of 5 search-order position finding(s)") {
		t.Errorf("summary %q does not state the position-finding denominator", rep.Summary)
	}
	if !strings.Contains(rep.Summary, "1 takeable") {
		t.Errorf("summary %q does not say 1 takeable — only a.dll (writable AND absent) qualifies", rep.Summary)
	}
	if !strings.Contains(rep.Summary, "2 not takeable") {
		t.Errorf("summary %q does not say 2 not takeable — b.dll (present) and c.dll (not "+
			"writable) are both occupied/closed, neither is a free gap", rep.Summary)
	}
	if !strings.Contains(rep.Summary, "2 could not say") {
		t.Errorf("summary %q does not say 2 could not say — d.dll (presence unknown) and e.dll "+
			"(writability unknown) must never be marked takeable", rep.Summary)
	}
}

// TestSummaryExcludesFindingsWithNoSideConceptFromThePositionCensus pins the
// fallback for Kinds that never measure a side-by-side presence at all
// (AppInit, EnvPath, …): they contribute to the plain writability triad, and
// are explicitly left OUT of the position-finding denominator rather than
// silently miscounted as "not takeable" because an empty SidePresence
// happens to equal neither Absent nor Unknown.
func TestSummaryExcludesFindingsWithNoSideConceptFromThePositionCensus(t *testing.T) {
	rep := &Report{Findings: []Finding{
		{Kind: KindEnvPath, Severity: SevHigh, Writable: WriteYes}, // no SidePresence at all
	}}
	finalize(rep, Options{MaxFindings: 10}, timeZero())
	if !strings.Contains(rep.Summary, "1 yes") {
		t.Errorf("summary %q does not count the EnvPath finding in the writability triad", rep.Summary)
	}
	if !strings.Contains(rep.Summary, "no search-order position findings in this report") {
		t.Errorf("summary %q does not say there are no position findings to assess — an "+
			"EnvPath finding has no side-by-side concept and must not be silently folded into "+
			"\"not takeable\"", rep.Summary)
	}
}

func TestDirProbeDefaultsToRealFilesystem(t *testing.T) {
	dir := t.TempDir()
	if !dirProbe(dir) {
		t.Errorf("dirProbe(%q) = false, want true — this IS a directory", dir)
	}
	file := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if dirProbe(file) {
		t.Errorf("dirProbe(%q) = true, want false — this is a FILE", file)
	}
	if dirProbe(filepath.Join(dir, "nope")) {
		t.Error("dirProbe on a nonexistent path = true, want false")
	}
}
