package proxylib

import (
	"bytes"
	"debug/pe"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// ── writeDefFile ─────────────────────────────────────────────────────

func TestDefFileForwardsEveryNamedExport(t *testing.T) {
	var buf bytes.Buffer
	exports := []WantedExport{{Name: "Foo"}, {Name: "Bar"}}
	if err := writeDefFile(&buf, ModeForward, "real", exports); err != nil {
		t.Fatalf("writeDefFile: %v", err)
	}
	got := buf.String()
	if !strings.HasPrefix(got, "EXPORTS\n") {
		t.Fatalf("writeDefFile output %q does not start with the EXPORTS header", got)
	}
	for _, want := range []string{"Foo = real.Foo", "Bar = real.Bar"} {
		if !strings.Contains(got, want) {
			t.Errorf("writeDefFile output %q does not contain %q", got, want)
		}
	}
}

// Review Focus 1: an ordinal-only export (Export.Nameless) silently
// dropped from the .def would emit a proxy the host fails to load for
// exactly that one export. This is the test that catches it.
func TestDefFileCarriesOrdinalOnlyExportsByOrdinal(t *testing.T) {
	var buf bytes.Buffer
	exports := []WantedExport{{Name: "Foo"}, {Ordinal: 11, Nameless: true}}
	if err := writeDefFile(&buf, ModeForward, "real", exports); err != nil {
		t.Fatalf("writeDefFile: %v", err)
	}
	got := buf.String()
	if !strings.Contains(got, "real.#11") {
		t.Fatalf("writeDefFile output %q does not carry the ordinal-only export's forward "+
			"target real.#11 — it was silently dropped", got)
	}
	if !strings.Contains(got, "@11 NONAME") {
		t.Errorf("writeDefFile output %q does not pin the export's own ordinal to 11 and mark "+
			"it NONAME, want it reachable by ordinal only, exactly as in the genuine library: %q",
			got, got)
	}
}

func TestDefFilePreservesADecoratedExportNameVerbatim(t *testing.T) {
	var buf bytes.Buffer
	exports := []WantedExport{{Name: "_Func@4"}}
	if err := writeDefFile(&buf, ModeForward, "real", exports); err != nil {
		t.Fatalf("writeDefFile: %v", err)
	}
	got := buf.String()
	want := "_Func@4 = real._Func@4"
	if !strings.Contains(got, want) {
		t.Errorf("writeDefFile output %q does not preserve the decorated name verbatim, want it "+
			"to contain %q", got, want)
	}
}

func TestDefFileInStubModeDeclaresExportsWithNoForwardTarget(t *testing.T) {
	var buf bytes.Buffer
	exports := []WantedExport{{Name: "Bar"}, {Ordinal: 7, Nameless: true}}
	if err := writeDefFile(&buf, ModeStub, "", exports); err != nil {
		t.Fatalf("writeDefFile: %v", err)
	}
	got := buf.String()
	// "no forward target" means no MODULE.Name cross-module reference —
	// there is no genuine library in this mode to name one.
	if strings.Contains(got, ".Bar") || strings.Contains(got, ".#7") {
		t.Errorf("writeDefFile output %q names a forward target in ModeStub, where there is no "+
			"genuine library to forward to", got)
	}
	if !strings.Contains(got, "Bar = "+stubExportSymbol) {
		t.Errorf("writeDefFile output %q does not declare Bar aliased to the stub's own export "+
			"symbol %s: %q", got, stubExportSymbol, got)
	}
	if !strings.Contains(got, "@7 NONAME") {
		t.Errorf("writeDefFile output %q does not carry the ordinal-only stub export's own "+
			"ordinal: %q", got, got)
	}
}

func TestDefFileRefusesAnEmptyExportList(t *testing.T) {
	var buf bytes.Buffer
	err := writeDefFile(&buf, ModeForward, "real", nil)
	if err == nil {
		t.Fatal("expected a refusal: an EXPORTS section with nothing under it is the measured " +
			"zero-forwarder shape design §5.1 rejected")
	}
}

// ── BuildWindows ─────────────────────────────────────────────────────

// requireZig skips, by name, rather than failing: a missing zig on PATH
// is an environment limit, never a content failure — this repo draws
// that line hard and consistently (see ErrZigNotFound's own doc comment).
func requireZig(t *testing.T) string {
	t.Helper()
	zigPath, err := exec.LookPath("zig")
	if err != nil {
		t.Skipf("SKIP (environment limit, not a content failure): zig not found on PATH: %v", err)
	}
	return zigPath
}

func buildOrSkip(t *testing.T, req Request, outDir string) Built {
	t.Helper()
	requireZig(t)
	built, err := BuildWindows(req, outDir)
	if errors.Is(err, ErrZigNotFound) {
		t.Skipf("SKIP (environment limit, not a content failure): %v", err)
	}
	if err != nil {
		t.Fatalf("BuildWindows: %v", err)
	}
	return built
}

func TestBuildWindowsForwardsEveryExportOnAmd64(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-amd64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
		Marker:     "deadbeefcafef00d",
	}
	built := buildOrSkip(t, req, t.TempDir())

	if built.Machine != "amd64" {
		t.Errorf("Built.Machine = %q, want amd64", built.Machine)
	}
	requireForwardTargets(t, built, "real.GenuineNamed", "real._GenuineDecorated@4", "real.#55")
}

func TestBuildWindowsForwardsEveryExportOnArm64(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-arm64.dll",
		HostBinary: "testdata/importer-arm64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
		Marker:     "deadbeefcafef00d",
	}
	built := buildOrSkip(t, req, t.TempDir())

	if built.Machine != "arm64" {
		t.Errorf("Built.Machine = %q, want arm64", built.Machine)
	}
	requireForwardTargets(t, built, "real.GenuineNamed", "real._GenuineDecorated@4", "real.#55")
}

func requireForwardTargets(t *testing.T, built Built, targets ...string) {
	t.Helper()
	if len(built.Forwarded) == 0 {
		t.Fatal("Built.Forwarded is empty — forwarded=0 should have been refused by " +
			"BuildWindows, never returned")
	}
	found := make(map[string]bool, len(targets))
	for _, f := range built.Forwarded {
		found[f.Target] = true
	}
	exported := make(map[string]bool, len(built.Exported))
	for _, name := range built.Exported {
		exported[name] = true
	}
	for _, target := range targets {
		if !found[target] {
			t.Errorf("Built.Forwarded is missing a forwarder to %s: %+v", target, built.Forwarded)
		}
		// forwardPresent alone proves the forwarder's TARGET string, never
		// what the emitted file itself exports the name/ordinal as — the
		// half the host's loader actually resolves by (finding 2, review
		// round). "real.#55"'s own label is "#55", which must appear in
		// Built.Exported — read straight off the emitted file, not
		// derived from target — or this is the exact gap Review Focus 1
		// exists to close.
		label := strings.TrimPrefix(target, "real.")
		if !exported[label] {
			t.Errorf("Built.Exported = %v does not contain %q — %s forwards to the right "+
				"target but is not exported under its own name/ordinal", built.Exported, label, target)
		}
	}
}

func TestBuildWindowsStubModeExportsTheImportersNamesAndForwardsNothing(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeStub,
		HostBinary: "testdata/importer-amd64.exe",
		// ProxyName must match the phantom import's own DLL name
		// case-insensitively — see ExportsToSatisfy / exportsFromHostImports.
		ProxyName: "missing.dll",
		Marker:    "deadbeefcafef00d",
	}
	built := buildOrSkip(t, req, t.TempDir())

	if len(built.Forwarded) != 0 {
		t.Errorf("Built.Forwarded = %+v, want none — ModeStub has no genuine library to "+
			"forward to, and forwarded=0 is what a CORRECT stub build looks like", built.Forwarded)
	}
	want := map[string]bool{"Bar": true, "Baz": true}
	got := map[string]bool{}
	for _, name := range built.Exported {
		got[name] = true
	}
	for name := range want {
		if !got[name] {
			t.Errorf("Built.Exported = %v, missing %q, which the host's import table asks for",
				built.Exported, name)
		}
	}
}

// The measured anti-goal (design §5.1): a .def that compiles and exits
// zero but forwards nothing is exactly the shape the rejected
// #pragma-comment route produces. This bypasses writeDefFile entirely —
// a hand-written .def aliasing the export to a LOCAL symbol instead of a
// cross-module forward — and proves BuildWindows's own self-check (via
// compileAndVerify) refuses it by name rather than trusting zig's exit
// code.
func TestBuildWindowsRefusesWhenTheEmittedLibraryForwardsNothing(t *testing.T) {
	zigPath := requireZig(t)
	dir := t.TempDir()
	defPath := filepath.Join(dir, "broken.def")
	brokenDef := "EXPORTS\nFoo = " + stubExportSymbol + "\n"
	if err := os.WriteFile(defPath, []byte(brokenDef), 0o644); err != nil {
		t.Fatalf("writing the broken .def: %v", err)
	}
	outPath := filepath.Join(dir, "broken.dll")
	wanted := []WantedExport{{Name: "Foo"}}

	_, err := compileAndVerify(zigPath, "x86_64-windows-gnu", defPath, outPath, ModeForward, "real", wanted, "", "")
	if err == nil {
		t.Fatal("expected a refusal: the emitted library forwards nothing, the measured " +
			"#pragma-comment failure shape design §5.1 rejected")
	}
	if !strings.Contains(err.Error(), "forwarded=0") {
		t.Errorf("error = %q, want it to name forwarded=0", err.Error())
	}
}

// Machine must come from HostBinary and nothing else — proved by
// deliberately mixing an amd64 genuine library with an arm64 host binary.
// The genuine library's own machine type is irrelevant to what the .def
// writer produces (the .def is text naming exports, not code), so this
// mismatch is safe and isolates exactly the one fact under test.
func TestBuildWindowsDerivesTheMachineFromTheHostBinary(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-arm64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
	}
	built := buildOrSkip(t, req, t.TempDir())
	if built.Machine != "arm64" {
		t.Errorf("Built.Machine = %q, want arm64 — it must be derived from HostBinary, never "+
			"from Genuine or any other field", built.Machine)
	}
}

// Every step fails by name, and a missing zig is an environment limit,
// never a content failure (Global Constraints). This is the one test
// that actually exercises that path end to end — every other
// BuildWindows test runs with zig present and so never reaches it —
// by hiding zig from PATH rather than asserting on ErrZigNotFound's
// text alone.
func TestBuildWindowsNamesZigNotFoundWhenItIsNotOnPATH(t *testing.T) {
	emptyPath := t.TempDir() // a directory that holds no "zig" binary at all
	t.Setenv("PATH", emptyPath)

	_, err := BuildWindows(Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-amd64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
	}, t.TempDir())

	if !errors.Is(err, ErrZigNotFound) {
		t.Fatalf("BuildWindows with no zig on PATH returned %v, want an error wrapping ErrZigNotFound", err)
	}
}

func TestBuildWindowsStampsTheEngagementMarkerIntoItsOwnSection(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-amd64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
		Marker:     "deadbeefcafef00d",
	}
	built := buildOrSkip(t, req, t.TempDir())

	marker, err := readPESection(built.Path, persistwire.ProxyMarkerSection)
	if err != nil {
		t.Fatalf("reading the %s section back out of %s: %v", persistwire.ProxyMarkerSection, built.Path, err)
	}
	if marker != req.Marker {
		t.Errorf("the %s section holds %q, want %q", persistwire.ProxyMarkerSection, marker, req.Marker)
	}
}

// readPESection reads one named section's raw bytes straight through
// debug/pe, independent of pegraph entirely — this test is checking that
// BuildWindows wrote the marker into the PE, not re-exercising pegraph's
// own parser.
func readPESection(path, name string) (string, error) {
	f, err := pe.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sec := f.Section(name)
	if sec == nil {
		return "", fmt.Errorf("no section named %q", name)
	}
	data, err := sec.Data()
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(data, "\x00")), nil
}

// ── review round fixes ───────────────────────────────────────────────

// IMPORTANT 1: an emitted library whose export table pegraph cannot read
// must not be reported as "forwards nothing" — the identical three-state
// collapse Task 1 already fixed one file away, now caught at the other
// end of the pipeline. No zig cc build is needed to hit this: it is a
// property of verifyBuilt reading a fixed, hand-built PE, exactly like
// exports_test.go's own unreadable-exports fixtures.
func TestVerifyBuiltDistinguishesUnreadableExportsFromForwardsNothing(t *testing.T) {
	path := writeFixture(t, "broken.dll", buildUnreadableExportsFixture())

	_, err := verifyBuilt(path, ModeForward, "real", []WantedExport{{Name: "Foo"}})
	if err == nil {
		t.Fatal("expected an error: the export table could not be read at all")
	}
	if strings.Contains(err.Error(), "forwarded=0") {
		t.Errorf("error = %q — claims forwarded=0 about a directory that was never "+
			"successfully read, collapsing it into the measured #pragma-comment failure shape "+
			"it is not", err.Error())
	}
	if !strings.Contains(err.Error(), "could not read") {
		t.Errorf("error = %q, want it to say the export table could not be read", err.Error())
	}
}

// IMPORTANT 2: forwardPresent alone proves only the forwarder's TARGET
// string, which is derived from the WANTED ordinal — not what ordinal the
// proxy itself actually exports, which is the half the host's loader
// resolves by. This reproduces the traced counterfactual directly: a
// hand-written .def whose forwarder names the right target but pins the
// wrong ordinal on its own export (measured: `Placeholder = real.#55 @99
// NONAME` emits an export at ordinal 99 that forwards to "real.#55").
// Before the fix, forwardPresent's target-string match alone would have
// passed this.
func TestBuildWindowsRefusesWhenTheOrdinalOnlyExportsOwnOrdinalDoesNotMatchTheForward(t *testing.T) {
	zigPath := requireZig(t)
	dir := t.TempDir()
	defPath := filepath.Join(dir, "ordmismatch.def")
	brokenDef := "EXPORTS\nPlaceholder = real.#55 @99 NONAME\n"
	if err := os.WriteFile(defPath, []byte(brokenDef), 0o644); err != nil {
		t.Fatalf("writing the mismatched-ordinal .def: %v", err)
	}
	outPath := filepath.Join(dir, "ordmismatch.dll")
	wanted := []WantedExport{{Ordinal: 55, Nameless: true}}

	_, err := compileAndVerify(zigPath, "x86_64-windows-gnu", defPath, outPath, ModeForward, "real", wanted, "", "")
	if err == nil {
		t.Fatal("expected a refusal: the proxy forwards to the right target but exports it " +
			"under the wrong ordinal — the host's loader resolves by the export's own ordinal, " +
			"not by the forwarder's target string")
	}
	if !strings.Contains(err.Error(), "does not export it under its own name or ordinal") {
		t.Errorf("error = %q, want it to say the emitted export does not match its own "+
			"name/ordinal", err.Error())
	}
}

// IMPORTANT 3: outDir must hold nothing but the built library afterward.
// Measured before the fix: `proxy.dll`, `proxy.def`, `proxy.pdb` and an
// import library landed there together — the by-products a scratch
// directory now absorbs instead.
func TestBuildWindowsLeavesOnlyTheLibraryInOutDir(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-amd64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
		Marker:     "deadbeefcafef00d",
	}
	outDir := t.TempDir()
	buildOrSkip(t, req, outDir)

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatalf("reading outDir: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("outDir contains %v, want exactly one entry (the built library) — zig cc's "+
			"by-products (.def, .pdb, the stub's own import library) must land in a scratch "+
			"directory, never in outDir", names)
	}
	if entries[0].Name() != req.ProxyName {
		t.Errorf("outDir's one entry is %q, want %q", entries[0].Name(), req.ProxyName)
	}
}

// IMPORTANT 4: the emitted library must not carry this generator's own
// scratch path, source file name, or debug metadata. Measured before the
// fix: `strings` on the emitted DLL showed the console's absolute
// scratch directory and `stub_windows.c` — a proxy whose whole point is
// not shipping avoidable indicators, shipping one anyway.
func TestBuildWindowsStripsTheScratchPathAndDebugInfoFromTheEmittedLibrary(t *testing.T) {
	req := Request{
		Platform:   PlatformWindows,
		Mode:       ModeForward,
		Genuine:    "testdata/genuine-amd64.dll",
		HostBinary: "testdata/importer-amd64.exe",
		ProxyName:  "proxy.dll",
		ForwardTo:  "real",
		Marker:     "deadbeefcafef00d",
		Payload:    `C:\Users\redacted\payload.exe`,
	}
	built := buildOrSkip(t, req, t.TempDir())

	raw, err := os.ReadFile(built.Path)
	if err != nil {
		t.Fatalf("reading the emitted library: %v", err)
	}
	for _, needle := range []string{"proxylib-build-", "proxylib-stub-", "stub_windows.c", ".pdb"} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Errorf("the emitted library contains %q — the generator's own scratch path or "+
				"debug metadata leaked into an artefact built to ship to a target", needle)
		}
	}
}

// TestStubWindowsLaunchesByApplicationNameNotAnUnquotedCommandLine is the
// final review's Important 7 as a regression guard, and it is a SOURCE
// assertion rather than a behavioural one for a stated reason: nothing in
// this tree can execute a Windows DLL (no Windows host, and the attended
// detonation is Task 14's), so the only thing available here is the text
// the generator actually compiles. That is weaker than a run, and it is
// not nothing: what reopens this defect is an edit to this one call, and
// this test fails on exactly that edit.
//
// WHAT THE DEFECT WAS: `payload` is a KindWinPath value — a kind created
// specifically to allow '\', '(' and ')', i.e. "C:\Program Files
// (x86)\App\p.exe" — and it was passed as lpCommandLine with
// lpApplicationName = NULL. That is the documented CreateProcess space
// ambiguity: the loader tries "C:\Program.exe" FIRST, so a payload under
// a spaced path can resolve to a different executable, which is a hijack
// surface this tool would be creating on someone else's host.
func TestStubWindowsLaunchesByApplicationNameNotAnUnquotedCommandLine(t *testing.T) {
	// COMMENT LINES ARE STRIPPED FIRST, and that is not tidiness: this
	// stub's own doc comment has to NAME the shapes it no longer uses
	// (the unquoted command line, the lstrcpynA truncation) to explain
	// why, and a guard that greps the whole file would then be satisfied —
	// or tripped — by its own explanation. It is the same structural
	// lesson scripts/test/join-windows-rascal.sh records for its
	// self-check conditions, and it was measured here too: this test
	// failed on the stub's own comment before the stripping was added.
	var code []string
	for _, line := range strings.Split(string(stubWindowsSource), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		code = append(code, line)
	}
	src := strings.Join(code, "\n")

	if !strings.Contains(src, "CreateProcessA(payload, NULL,") {
		t.Error("the stub does not pass the payload as lpApplicationName — a KindWinPath " +
			"payload under a spaced path (\"C:\\Program Files (x86)\\App\\p.exe\") passed as an " +
			"unquoted lpCommandLine can resolve to a DIFFERENT executable")
	}
	if strings.Contains(src, "CreateProcessA(NULL,") {
		t.Error("the stub calls CreateProcessA with lpApplicationName = NULL — the shape that " +
			"makes the command line subject to the space ambiguity")
	}
	// Truncation is not a refusal: a silently shortened path installs a
	// proxy that launches nothing, and the only symptom is a callback
	// that never arrives.
	if strings.Contains(src, "lstrcpynA") {
		t.Error("the stub still copies the payload into a fixed buffer with lstrcpynA — a path " +
			"longer than the buffer is then silently truncated, which is a proxy that installs " +
			"and launches nothing, not a refusal")
	}
	if !strings.Contains(src, "lstrlenA(payload) >= MAX_PATH") {
		t.Error("the stub does not refuse an over-long payload path before launching")
	}
}

// IMPORTANT 5: a missing RD_PROXY_PAYLOAD or RD_PROXY_MARKER_SECTION
// define must fail the compile, not silently produce an inert stub —
// there is no runtime check available that could tell "the payload never
// arrived" apart from "the payload arrived and chose to do nothing" once
// the DLL exists, so the only reliable guard is refusing to build at all.
func TestStubSourceFailsToCompileWithoutRequiredDefines(t *testing.T) {
	zigPath := requireZig(t)
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub_windows.c")
	if err := os.WriteFile(stubPath, stubWindowsSource, 0o644); err != nil {
		t.Fatalf("writing the embedded stub source: %v", err)
	}
	outPath := filepath.Join(dir, "shouldnotbuild.dll")

	// Deliberately every -D BuildWindows's own compile() always passes is
	// omitted here.
	cmd := exec.Command(zigPath, "cc", "-target", "x86_64-windows-gnu", "-shared", "-o", outPath, stubPath)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected a compile error with RD_PROXY_MARKER_SECTION/RD_PROXY_PAYLOAD "+
			"undefined, got exit 0 and:\n%s", out)
	}
	for _, want := range []string{"RD_PROXY_PAYLOAD", "RD_PROXY_MARKER_SECTION"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("compile error output does not mention the missing define %s:\n%s", want, out)
		}
	}
}
