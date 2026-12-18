package pegraph

// Tests for the dependency graph and the attack-surface queries.
//
// The binaries here are CONSTRUCTED, which is deliberate: no real collection
// conveniently contains a three-node cycle, a phantom DLL, a forwarder façade
// and an unsigned proxy target at the same time, and the queries' corner cases
// are precisely where a graph tool goes wrong. The parser itself is verified
// separately against a hand-built PE and against a real signed System32 DLL
// (see pe_test.go), so what is being tested here is the reasoning, not the
// reading.

import (
	"strings"
	"testing"
)

func bin(name, kind string, imports map[string][]string) *Binary {
	// HighEntropyVA is set too: without it the weak-mitigation check fires
	// correctly for every amd64 image in the corpus (64-bit ASLR without it
	// falls back to 32 bits of entropy), which made a hardened fixture look
	// unhardened. The check was right; the fixture was incomplete.
	b := &Binary{Name: name, Kind: kind, Machine: "amd64", Subsystem: "console",
		ASLR: true, NXCompat: true, CFGuard: true, HighEntropyVA: true}
	for dll, fns := range imports {
		b.Imports = append(b.Imports, Import{DLL: dll, Functions: fns})
	}
	return b
}

func withExports(b *Binary, n int) *Binary {
	for i := 0; i < n; i++ {
		b.Exports = append(b.Exports, Export{Name: "Fn" + itoa(i), Ordinal: uint16(i + 1)})
	}
	return b
}

func signed(b *Binary) *Binary { b.SignedDirPresent = true; return b }

func delay(b *Binary, dll string, fns ...string) *Binary {
	b.DelayImports = append(b.DelayImports, Import{DLL: dll, Functions: fns})
	return b
}

// labGraph is the corpus the query tests run against. Every shape in it is
// planted on purpose, and each test names which.
func labGraph() *Graph {
	return NewGraph([]*Binary{
		// A signed EXE importing a REDIRECTABLE DLL that is present → a
		// sideload candidate, but the weaker kind.
		signed(bin("app.exe", "exe", map[string][]string{
			"kernel32.dll": {"CreateFileW", "LoadLibraryW"}, // KnownDLL: must never be a candidate
			"helper.dll":   {"DoWork"},
			"version.dll":  {"GetFileVersionInfoW"},
		})),
		// The same EXE's helper, present. It imports something app.exe does NOT
		// import directly, which is what makes the chain genuinely two levels
		// deep — the first version had it import only kernel32, which app.exe
		// already binds, so BFS reached it at depth 1 and the transitive walk
		// was never actually exercised.
		withExports(bin("helper.dll", "dll", map[string][]string{
			"kernel32.dll": {"HeapAlloc"},
			"deep.dll":     {"Deeper"},
		}), 12),
		withExports(bin("deep.dll", "dll", map[string][]string{
			"kernel32.dll": {"GetLastError"},
		}), 2),
		// A signed EXE with a DELAY import that is absent → the strongest
		// sideload shape.
		delay(signed(bin("svc.exe", "exe", map[string][]string{
			"kernel32.dll": {"CreateProcessW"},
			"advapi32.dll": {"OpenSCManagerW", "CreateServiceW"}, // KnownDLL
		})), "plugin.dll", "Init"),
		// An unsigned EXE that can load code → proxy target, but lower.
		bin("tool.exe", "exe", map[string][]string{
			"kernel32.dll": {"LoadLibraryExW", "GetProcAddress"},
		}),
		// Injection + credential primitives in a SIGNED dll.
		signed(withExports(bin("inject.dll", "dll", map[string][]string{
			"kernel32.dll": {"WriteProcessMemory", "VirtualAllocEx", "CreateRemoteThread"},
			"dbghelp.dll":  {"MiniDumpWriteDump"},
		}), 3)),
		// A three-node cycle among NON-system DLLs → must be reported and NOT
		// marked expected.
		withExports(bin("a.dll", "dll", map[string][]string{"b.dll": {"B"}}), 1),
		withExports(bin("b.dll", "dll", map[string][]string{"c.dll": {"C"}}), 1),
		withExports(bin("c.dll", "dll", map[string][]string{"a.dll": {"A"}}), 1),
		// A forwarder façade: 4 of 5 exports forwarded elsewhere.
		func() *Binary {
			b := withExports(bin("facade.dll", "dll", map[string][]string{}), 5)
			for i := 0; i < 4; i++ {
				b.ForwardedExports = append(b.ForwardedExports,
					Forward{Name: "Fn" + itoa(i), Target: "real.dll.Fn" + itoa(i)})
			}
			return b
		}(),
		// A DLL with exports that nothing imports → isolated-but-exporting.
		withExports(bin("orphan.dll", "dll", map[string][]string{}), 40),
		// An image with NO mitigations.
		func() *Binary {
			b := bin("legacy.exe", "exe", map[string][]string{"kernel32.dll": {"ExitProcess"}})
			b.ASLR, b.NXCompat, b.CFGuard = false, false, false
			return b
		}(),
		// Three images importing one absent, redirectable name → a phantom.
		bin("p1.exe", "exe", map[string][]string{"ghost.dll": {"X"}}),
		bin("p2.exe", "exe", map[string][]string{"ghost.dll": {"X"}}),
		bin("p3.exe", "exe", map[string][]string{"ghost.dll": {"Y"}}),
		// An API-set import, which must never be treated as a missing file.
		bin("modern.exe", "exe", map[string][]string{
			"api-ms-win-core-synch-l1-2-0.dll": {"WaitOnAddress"},
		}),
	}, "constructed test corpus")
}

// ─────────────────────────────────────────────────────────────────────────────
//  The loader facts that make every surface query narrow enough to use
// ─────────────────────────────────────────────────────────────────────────────

// THE test that decides whether this tool is useful. Without the KnownDLLs and
// API-set exclusions a sideload query returns every binary in Windows, because
// almost everything imports kernel32 — and a list of thousands of wrong
// candidates is worse than no query.
func TestKnownDLLsAndAPISetsAreNeverSideloadCandidates(t *testing.T) {
	for _, name := range []string{"kernel32.dll", "ntdll.dll", "advapi32.dll", "user32.dll",
		"combase.dll", "ucrtbase.dll", "KERNEL32.DLL"} {
		if !IsKnownDLL(name) {
			t.Errorf("%s is not recognised as a KnownDLL; the loader maps it from a section "+
				"object and never searches the image directory, so treating it as redirectable "+
				"makes every binary in Windows a candidate", name)
		}
		if Redirectable(name) {
			t.Errorf("%s is reported as redirectable", name)
		}
	}
	for _, name := range []string{
		"api-ms-win-core-synch-l1-2-0.dll", "ext-ms-win-kernel32-package-l1-1-1.dll",
	} {
		if !IsAPISet(name) {
			t.Errorf("%s is not recognised as an API set; they resolve through the schema in the "+
				"PEB, not by searching a directory", name)
		}
		if Redirectable(name) {
			t.Errorf("%s is reported as redirectable", name)
		}
	}
	// …and an ordinary DLL must still be redirectable, or the exclusions have
	// eaten the whole query.
	for _, name := range []string{"helper.dll", "version.dll", "plugin.dll", "ghost.dll"} {
		if !Redirectable(name) {
			t.Errorf("%s should be redirectable", name)
		}
	}

	g := labGraph()
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind != "sideload-candidate" && f.Kind != "phantom-dll" {
			continue
		}
		if !Redirectable(f.Target) {
			t.Errorf("%s was reported as %s although the loader cannot be redirected for it",
				f.Target, f.Kind)
		}
	}
}

// An API set is not a missing file, and counting it as one produces thousands
// of phantom hits on any real sweep.
func TestAPISetsAreNotCountedAsMissingFiles(t *testing.T) {
	g := labGraph()
	o := g.Overview()
	if o.MissingAPISets < 1 {
		t.Fatal("the API-set import was not classified as an API set")
	}
	if o.MissingFiles < 1 {
		t.Fatal("the genuinely absent ghost.dll was not counted as a missing file")
	}
	// The split is the point: one number invites the wrong conclusion.
	if o.MissingDLL != o.MissingAPISets+o.MissingKnownDLLs+o.MissingFiles {
		t.Errorf("the missing-name breakdown does not add up: %d total vs %d+%d+%d",
			o.MissingDLL, o.MissingAPISets, o.MissingKnownDLLs, o.MissingFiles)
	}
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind == "phantom-dll" && IsAPISet(f.Target) {
			t.Errorf("API set %s was reported as a phantom DLL", f.Target)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The seven dependency queries
// ─────────────────────────────────────────────────────────────────────────────

func TestMostImportedRanksByImportersAndCarriesTheClass(t *testing.T) {
	g := labGraph()
	stats := g.MostImportedDLLs()
	if len(stats) == 0 {
		t.Fatal("no import statistics")
	}
	if stats[0].DLL != "kernel32.dll" {
		t.Errorf("top import is %s; kernel32 is imported by more images than anything else here",
			stats[0].DLL)
	}
	for i := 1; i < len(stats); i++ {
		if stats[i].Importers > stats[i-1].Importers {
			t.Fatalf("not ordered by importer count at %d", i)
		}
	}
	// The class must travel with every row, because it decides whether the
	// dependency is replaceable at all.
	for _, s := range stats {
		switch s.Class {
		case "knowndll", "apiset", "file":
		default:
			t.Errorf("%s has class %q", s.DLL, s.Class)
		}
		if s.Class == "knowndll" && Redirectable(s.DLL) {
			t.Errorf("%s is classed knowndll but reported redirectable", s.DLL)
		}
	}
	// Importers and distinct functions are different questions and must not
	// be the same number by accident.
	var k DLLStat
	for _, s := range stats {
		if s.DLL == "kernel32.dll" {
			k = s
		}
	}
	if k.Functions <= 1 {
		t.Errorf("kernel32 shows %d distinct imported functions; the corpus binds several",
			k.Functions)
	}
}

func TestMostExportsBreaksDownTheMix(t *testing.T) {
	g := labGraph()
	stats := g.MostExports()
	if stats[0].Name != "orphan.dll" || stats[0].Exports != 40 {
		t.Errorf("top exporter is %s with %d; orphan.dll has 40", stats[0].Name, stats[0].Exports)
	}
	var facade ExportStat
	for _, s := range stats {
		if s.Name == "facade.dll" {
			facade = s
		}
	}
	// The mix is informative: a DLL that is mostly forwarders is a façade over
	// another one, and that is a different thing from a DLL with real code.
	if facade.Forwarded != 4 || facade.Exports != 5 {
		t.Errorf("facade.dll = %d forwarded of %d exports, want 4 of 5",
			facade.Forwarded, facade.Exports)
	}
	if facade.Named+facade.Nameless != facade.Exports {
		t.Errorf("the named/nameless split does not add up for facade.dll: %d+%d != %d",
			facade.Named, facade.Nameless, facade.Exports)
	}
}

func TestImportChainsFollowTheClosureAndBoundItAtWhatIsMissing(t *testing.T) {
	g := labGraph()
	chains := g.ImportChains()
	if len(chains) == 0 {
		t.Fatal("no chains for a corpus with several EXEs")
	}
	// Only executables are roots: a DLL is not independently launched.
	for _, c := range chains {
		if b, ok := g.Binaries[c.Root]; ok && b.Kind == "dll" {
			t.Errorf("%s is a DLL and was used as a chain root", c.Root)
		}
	}
	var app Chain
	for _, c := range chains {
		if c.Root == "app.exe" {
			app = c
		}
	}
	if len(app.Direct) != 3 {
		t.Errorf("app.exe has %d direct imports, want 3: %v", len(app.Direct), app.Direct)
	}
	// helper.dll → deep.dll is a dependency app.exe does not bind directly, so
	// the walk must reach it at depth 2. Depth measures where a node is FIRST
	// reached, so a dependency that is also a direct import stays at depth 1 —
	// which is why the corpus needed a name only reachable through helper.
	if app.Depth < 2 {
		t.Errorf("app.exe's chain depth is %d; deep.dll is only reachable through helper.dll",
			app.Depth)
	}
	var sawTransitive bool
	for _, x := range app.Transitive {
		if x == "deep.dll" {
			sawTransitive = true
		}
	}
	if !sawTransitive {
		t.Errorf("deep.dll is reachable only through helper.dll and is not in the transitive "+
			"set: %v", app.Transitive)
	}
	// version.dll is absent, which BOUNDS the walk — and saying so is the
	// difference between a short chain and an incomplete one.
	var sawUnresolved bool
	for _, u := range app.Unresolved {
		if u == "version.dll" {
			sawUnresolved = true
		}
	}
	if !sawUnresolved {
		t.Errorf("version.dll is absent from the corpus and was not reported as unresolved: %v",
			app.Unresolved)
	}
}

// A cycle walk must not hang on the cycles that genuinely exist, and it must
// separate the ones that are simply how Windows is built from the ones that
// are not.
func TestCycleDetectionFindsRealCyclesAndLabelsTheExpectedOnes(t *testing.T) {
	g := labGraph()
	cycles := g.CircularDependencies()
	if len(cycles) == 0 {
		t.Fatal("the corpus contains a three-node cycle (a→b→c→a) and none was found")
	}
	var found *Cycle
	for i := range cycles {
		if cycles[i].Length == 3 {
			found = &cycles[i]
		}
	}
	if found == nil {
		t.Fatalf("the planted 3-cycle was not found: %+v", cycles)
	}
	joined := strings.Join(found.Members, ",")
	for _, want := range []string{"a.dll", "b.dll", "c.dll"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the cycle does not contain %s: %v", want, found.Members)
		}
	}
	// The loop must READ as a loop: first member repeated at the end.
	if found.Members[0] != found.Members[len(found.Members)-1] {
		t.Errorf("the cycle does not close: %v", found.Members)
	}
	if found.Expected {
		t.Error("a cycle among three non-system DLLs was marked as expected")
	}

	// And a system cycle must be marked expected, or the handful that matter
	// drown in the ones that are simply how Windows is built.
	sys := NewGraph([]*Binary{
		bin("kernel32.dll", "dll", map[string][]string{"kernelbase.dll": {"X"}}),
		bin("kernelbase.dll", "dll", map[string][]string{"kernel32.dll": {"Y"}}),
	}, "system pair")
	sc := sys.CircularDependencies()
	if len(sc) != 1 || !sc[0].Expected {
		t.Errorf("kernel32 ⇄ kernelbase was not marked as expected: %+v", sc)
	}
}

func TestIsolatedBinariesExplainWhichCaseEachOneIs(t *testing.T) {
	g := labGraph()
	iso := g.IsolatedBinaries()
	if len(iso) == 0 {
		t.Fatal("nothing isolated in a corpus containing orphan.dll")
	}
	byName := map[string]Isolated{}
	for _, i := range iso {
		byName[i.Name] = i
		if i.Why == "" {
			t.Errorf("%s is isolated with no explanation", i.Name)
		}
	}
	// An exporting DLL nobody imports is the interesting case — it is loaded at
	// runtime, which is exactly what an import graph cannot see.
	o, ok := byName["orphan.dll"]
	if !ok {
		t.Fatal("orphan.dll is imported by nothing and was not reported")
	}
	if !strings.Contains(o.Why, "runtime") {
		t.Errorf("orphan.dll's explanation does not mention runtime loading: %q", o.Why)
	}
	// An EXE being isolated is unremarkable and must say so, or the list fills
	// with noise.
	if e, ok := byName["tool.exe"]; ok && !strings.Contains(e.Why, "expected") {
		t.Errorf("an isolated EXE is not marked as expected: %q", e.Why)
	}
}

func TestSharedDependenciesHonourTheMinimum(t *testing.T) {
	g := labGraph()
	shared := g.SharedDependencies(3)
	for _, s := range shared {
		if len(s.Importers) < 3 {
			t.Errorf("%s has %d importers but the minimum was 3", s.DLL, len(s.Importers))
		}
	}
	var ghost bool
	for _, s := range shared {
		if s.DLL == "ghost.dll" {
			ghost = true
			if s.Present {
				t.Error("ghost.dll is absent from the corpus but reported present")
			}
		}
	}
	if !ghost {
		t.Error("ghost.dll is imported by three images and was not reported as shared")
	}
	// A minimum below 2 is meaningless and must be clamped rather than
	// returning every dependency.
	if a, b := len(g.SharedDependencies(0)), len(g.SharedDependencies(2)); a != b {
		t.Errorf("a minimum of 0 returned %d rows and 2 returned %d; it must clamp", a, b)
	}
}

func TestOverviewFramesTheCollection(t *testing.T) {
	g := labGraph()
	o := g.Overview()
	if o.Binaries != len(g.Binaries) {
		t.Errorf("overview counts %d binaries, graph holds %d", o.Binaries, len(g.Binaries))
	}
	if o.EXEs == 0 || o.DLLs == 0 {
		t.Errorf("exes=%d dlls=%d; the corpus has both", o.EXEs, o.DLLs)
	}
	if o.Edges == 0 {
		t.Error("no edges counted")
	}
	if o.Source == "" {
		t.Error("the overview does not say where the collection came from, which every query's " +
			"meaning depends on")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
//  The attack-surface queries
// ─────────────────────────────────────────────────────────────────────────────

// A delay import that is absent is the strongest sideload shape: resolved by
// name at FIRST CALL, long after the loader has finished.
func TestTheStrongestSideloadShapeIsAnAbsentDelayImport(t *testing.T) {
	g := labGraph()
	s := g.AnalyzeSurface()

	var svc *SurfaceFinding
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.Kind == "sideload-candidate" && f.Binary == "svc.exe" && f.Target == "plugin.dll" {
			svc = f
		}
	}
	if svc == nil {
		t.Fatal("svc.exe's absent delay import of plugin.dll was not reported")
	}
	if svc.Severity != SevHigh {
		t.Errorf("severity = %s, want high: it is a delay import, absent, in a signed image",
			svc.Severity)
	}
	if !strings.Contains(svc.Summary, "DELAY") {
		t.Errorf("the summary does not say it is a delay import: %q", svc.Summary)
	}
	// The one precondition a delay import adds, and it is easy to forget.
	var saidCalled bool
	for _, r := range svc.Requires {
		if strings.Contains(r, "CALLED") {
			saidCalled = true
		}
	}
	if !saidCalled {
		t.Error("the finding does not state that the delayed function must actually be called — " +
			"until it is, nothing loads at all")
	}
	// A present dependency must rank BELOW an absent one: the real file is
	// sitting right there.
	var helper *SurfaceFinding
	for i := range s.Findings {
		if s.Findings[i].Target == "helper.dll" {
			helper = &s.Findings[i]
		}
	}
	if helper == nil {
		t.Fatal("app.exe → helper.dll was not reported at all")
	}
	if sevRank(helper.Severity) >= sevRank(svc.Severity) {
		t.Errorf("a PRESENT dependency (%s) ranks at or above an absent delay import (%s)",
			helper.Severity, svc.Severity)
	}
}

// Every actionable finding must list what the PE cannot establish. A finding
// without preconditions reads as a confirmed hijack, which it never is.
func TestEveryActionableFindingStatesItsPreconditions(t *testing.T) {
	g := labGraph()
	s := g.AnalyzeSurface()
	if len(s.Findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range s.Findings {
		if f.Summary == "" {
			t.Errorf("%s/%s has no summary", f.Kind, f.Binary)
		}
		if len(f.Evidence) == 0 {
			t.Errorf("%s/%s has no evidence, so the claim cannot be checked against the PE",
				f.Kind, f.Binary)
		}
		if len(f.Requires) == 0 {
			t.Errorf("%s/%s lists no preconditions, which reads as a confirmed hijack",
				f.Kind, f.Binary)
		}
		if f.Severity != SevInfo && len(f.ATTACK) == 0 {
			t.Errorf("%s/%s is %s with no ATT&CK technique", f.Kind, f.Binary, f.Severity)
		}
	}
	// And the honesty block must name the three things that qualify everything.
	joined := strings.Join(s.Honesty, " ")
	// Matched case-insensitively: the text emphasises BINDING in capitals, and a
	// test that pins the capitalisation breaks on a reword that changes nothing.
	lowered := strings.ToLower(joined)
	for _, want := range []string{"candidate", "binding graph", "knowndlls"} {
		if !strings.Contains(lowered, want) {
			t.Errorf("the honesty block does not mention %q", want)
		}
	}
}

// A phantom is about the NAME, not about one image: one plant satisfies every
// importer, which is why it is reported separately.
func TestPhantomDLLsAreReportedByNameWithEveryImporter(t *testing.T) {
	g := labGraph()
	var ghost *SurfaceFinding
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind == "phantom-dll" && f.Target == "ghost.dll" {
			ff := f
			ghost = &ff
		}
	}
	if ghost == nil {
		t.Fatal("ghost.dll is imported by three images and present nowhere; no phantom reported")
	}
	if ghost.Severity != SevHigh {
		t.Errorf("severity = %s; three importers and nothing providing it is the strong case",
			ghost.Severity)
	}
	ev := strings.Join(ghost.Evidence, " ")
	for _, want := range []string{"p1.exe", "p2.exe", "p3.exe"} {
		if !strings.Contains(ev, want) {
			t.Errorf("the evidence does not list importer %s: %v", want, ghost.Evidence)
		}
	}
	// The most likely way this finding is WRONG has to be stated.
	var saidIncomplete bool
	for _, r := range ghost.Requires {
		if strings.Contains(r, "absent from this collection") {
			saidIncomplete = true
		}
	}
	if !saidIncomplete {
		t.Error("the finding does not warn that an incomplete collection produces it falsely, " +
			"which is the most likely way it is wrong")
	}
}

// A SIGNED binary holding a dangerous capability outranks an unsigned one: the
// unsigned case is a program doing its job, the signed case is a
// living-off-the-land primitive.
func TestSignedBinariesOutrankUnsignedOnesForTheSameCapability(t *testing.T) {
	g := labGraph()
	s := g.AnalyzeSurface()

	var injSigned, toolUnsigned *SurfaceFinding
	for i := range s.Findings {
		f := &s.Findings[i]
		if f.Kind == "sensitive-api" && f.Binary == "inject.dll" && f.Target == "process injection" {
			injSigned = f
		}
		if f.Kind == "proxy-execution" && f.Binary == "tool.exe" {
			toolUnsigned = f
		}
	}
	if injSigned == nil {
		t.Fatal("inject.dll's WriteProcessMemory/VirtualAllocEx/CreateRemoteThread set was not " +
			"recognised as process injection")
	}
	if injSigned.Severity != SevHigh {
		t.Errorf("a signed image with the remote-write primitive set is %s, want high",
			injSigned.Severity)
	}
	if !strings.Contains(injSigned.Summary, "signed") {
		t.Errorf("the summary does not note that it is signed, which is what makes it "+
			"interesting: %q", injSigned.Summary)
	}
	if toolUnsigned == nil {
		t.Fatal("tool.exe imports LoadLibraryExW + GetProcAddress and was not reported as a " +
			"proxy-execution target")
	}
	if sevRank(toolUnsigned.Severity) >= sevRank(injSigned.Severity) {
		t.Errorf("an unsigned proxy target (%s) ranks at or above a signed injection primitive "+
			"(%s)", toolUnsigned.Severity, injSigned.Severity)
	}
	// Proxy targets are DERIVED from the import table, not matched against a
	// name list — which is what makes them cover third-party software too.
	ev := strings.Join(toolUnsigned.Evidence, " ")
	if !strings.Contains(ev, "name list") {
		t.Error("the proxy finding does not say it was derived rather than matched against a " +
			"LOLBin list, which is the whole reason it covers uncatalogued software")
	}
	// A DLL is not independently executable and must never be a proxy target.
	for _, f := range s.Findings {
		if f.Kind != "proxy-execution" {
			continue
		}
		if b, ok := g.Binaries[f.Binary]; ok && b.Kind == "dll" {
			t.Errorf("%s is a DLL and was reported as a proxy-execution target", f.Binary)
		}
	}
}

func TestWeakMitigationsAreLowUnlessBothOfTheBigTwoAreMissing(t *testing.T) {
	g := labGraph()
	var legacy *SurfaceFinding
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind == "weak-mitigations" && f.Binary == "legacy.exe" {
			ff := f
			legacy = &ff
		}
	}
	if legacy == nil {
		t.Fatal("legacy.exe has no ASLR, no NX and no CFG and was not reported")
	}
	if legacy.Severity != SevMedium {
		t.Errorf("severity = %s; both ASLR and NX are missing, which is the medium case",
			legacy.Severity)
	}
	// It must say that on its own this is not a route.
	var qualified bool
	for _, r := range legacy.Requires {
		if strings.Contains(r, "not a route") {
			qualified = true
		}
	}
	if !qualified {
		t.Error("the finding does not state that weak mitigations are not a route by themselves")
	}
	// A fully hardened image must produce nothing.
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind == "weak-mitigations" && f.Binary == "helper.dll" {
			t.Errorf("helper.dll is built with ASLR+NX+CFG and was still reported: %v", f.Evidence)
		}
	}
}

// A façade explains why an import graph is not a call graph, and that sentence
// is the finding's whole value.
func TestForwarderFacadesExplainWhyThisIsNotACallGraph(t *testing.T) {
	g := labGraph()
	var fac *SurfaceFinding
	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind == "forwarder-facade" {
			ff := f
			fac = &ff
		}
	}
	if fac == nil {
		t.Fatal("facade.dll forwards 4 of 5 exports and was not reported")
	}
	ev := strings.Join(fac.Evidence, " ")
	for _, want := range []string{"EXECUTES in the target", "not a call graph"} {
		if !strings.Contains(ev, want) {
			t.Errorf("the façade finding does not explain %q: %v", want, fac.Evidence)
		}
	}
	// A DLL with few forwarders must not be reported.
	g2 := NewGraph([]*Binary{
		func() *Binary {
			b := withExports(bin("mostly-real.dll", "dll", map[string][]string{}), 10)
			b.ForwardedExports = append(b.ForwardedExports, Forward{Name: "Fn0", Target: "x.Fn0"})
			return b
		}(),
	}, "t")
	for _, f := range g2.AnalyzeSurface().Findings {
		if f.Kind == "forwarder-facade" {
			t.Errorf("a DLL forwarding 1 of 10 exports was called a façade")
		}
	}
}

// Duplicate names must merge into one node — an import directory refers to a
// DLL by name, so two copies are one node — while the fact that there were two
// stays visible.
func TestDuplicateNamesMergeButAreReported(t *testing.T) {
	a := withExports(bin("dup.dll", "dll", map[string][]string{}), 5)
	a.Path = `C:\Windows\System32\dup.dll`
	b := withExports(bin("dup.dll", "dll", map[string][]string{}), 9)
	b.Path = `C:\App\dup.dll`
	g := NewGraph([]*Binary{a, b}, "t")

	if len(g.Binaries) != 1 {
		t.Fatalf("%d nodes for one DLL name", len(g.Binaries))
	}
	// The richer image wins: for a dependency graph it is the more useful node.
	if got := len(g.Binaries["dup.dll"].Exports); got != 9 {
		t.Errorf("the merged node has %d exports, want the richer image's 9", got)
	}
	if len(g.Paths["dup.dll"]) != 2 {
		t.Errorf("both paths were not recorded: %v", g.Paths["dup.dll"])
	}
	o := g.Overview()
	if len(o.Duplicated) != 1 || !strings.Contains(o.Duplicated[0], "dup.dll") {
		t.Errorf("the duplicate was not surfaced in the overview: %v", o.Duplicated)
	}
}

// An empty collection must not produce findings or panic — the degenerate case
// a UI will hit on its first load.
func TestAnEmptyCollectionIsHandled(t *testing.T) {
	g := NewGraph(nil, "empty")
	if o := g.Overview(); o.Binaries != 0 {
		t.Errorf("overview of an empty graph counts %d binaries", o.Binaries)
	}
	if c := g.CircularDependencies(); len(c) != 0 {
		t.Errorf("cycles found in an empty graph: %v", c)
	}
	if len(g.ImportChains()) != 0 || len(g.MostExports()) != 0 {
		t.Error("queries over an empty graph returned rows")
	}
	s := g.AnalyzeSurface()
	if len(s.Findings) != 0 {
		t.Errorf("%d findings from an empty collection", len(s.Findings))
	}
	// The honesty block is still populated: it qualifies the ABSENCE too.
	if len(s.Honesty) == 0 {
		t.Error("an empty analysis carries no honesty block, so 'no findings' reads as 'clean'")
	}
}

// A wording bug caught by reading the real-corpus output: the finding read
// "was built without no HIGH_ENTROPY_VA". The flag list already carried the
// negation and the sentence negated it again.
func TestMitigationSummaryDoesNotDoubleNegate(t *testing.T) {
	b := bin("plain.exe", "exe", map[string][]string{"kernel32.dll": {"ExitProcess"}})
	b.ASLR, b.NXCompat, b.CFGuard, b.HighEntropyVA = false, false, false, false
	g := NewGraph([]*Binary{b}, "t")

	for _, f := range g.AnalyzeSurface().Findings {
		if f.Kind != "weak-mitigations" {
			continue
		}
		if strings.Contains(f.Summary, "without no") {
			t.Errorf("double negative in %q", f.Summary)
		}
		// …and it must still name the flags, or the fix removed the content.
		for _, want := range []string{"DYNAMIC_BASE", "NX_COMPAT"} {
			if !strings.Contains(f.Summary, want) {
				t.Errorf("the summary no longer names %s: %q", want, f.Summary)
			}
		}
	}
}
