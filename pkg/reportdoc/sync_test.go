package reportdoc

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// fullInput is a realistic engagement: every section populated, with the kinds
// of input that break LaTeX (specials in a client name, a credential in
// evidence, an unknown severity, an edge to a deleted node).
func fullInput() SyncInput {
	return SyncInput{
		Engagement: "acme-q1-2026",
		Status:     "active",
		Created:    "2026-01-05T09:00:00Z",
		Scope:      []string{"10.20.0.0/16", "acme.example"},
		Client: &SyncClient{
			Company: "Smith & Sons 50% {Holdings}",
			Website: "https://acme.example",
			Contacts: []SyncContact{
				{Name: "Jane Doe", Title: "CISO", Email: "jane_doe@acme.example", Role: "sponsor"},
			},
		},
		Phases: []SyncPhase{
			{Name: "Preparation", Start: "2026-01-05", End: "2026-01-20"},
			{Name: "Red teaming", Start: "2026-01-21"},
		},
		Findings: []SyncFinding{
			{Title: "Domain admin via delegation", Severity: "critical", Category: "Active Directory",
				Background:  "Unconstrained delegation on a print server.",
				Observation: "Coerced auth (T1187), then T1558.001 to forge a ticket.",
				Affected:    "- Full domain compromise\n- 4100 accounts",
				Remediation: "Remove delegation\nEnable Protected Users",
				Evidence:    "PS> Rubeus.exe monitor\n  psk=SuperSecretValue123456"},
			{Title: "Shared local admin password", Severity: "high",
				Observation: "Reuse across 212 hosts, T1078.003."},
			{Title: "Verbose errors", Severity: "not-a-severity",
				Observation: "Stack traces exposed."},
		},
		Actors: []SyncActor{
			{Name: "Persona One", Category: "espionage", Capability: 80, Intent: 65},
			{Name: "Persona Two", Category: "cybercrime", Capability: 40, Intent: 95},
		},
		ThreatGroup: &SyncThreatGroup{
			Name: "Modelled Adversary", Overview: "A capable intrusion set.",
			TTPs: []SyncTTP{{Label: "T1566.001 Spearphishing", Quotes: []string{"macro attachments"}}},
		},
		FlowNodes: []SyncFlowNode{
			{ID: "n1", Label: "Phish", Status: "done", Technique: "T1566.001", X: 100, Y: 100},
			{ID: "n2", Label: "Execute loader", Status: "done", Technique: "T1204.002", X: 420, Y: 100},
			{ID: "n3", Label: "Dump LSASS", Status: "failed", Technique: "T1003.001", X: 740, Y: 260},
		},
		FlowEdges: []SyncFlowEdge{
			{From: "Phish", To: "Execute loader"},
			{From: "Execute loader", To: "Dump LSASS"},
			{From: "Dump LSASS", To: "A step that was deleted"},
		},
		Techniques: []SyncTechnique{
			{ID: "T1059.001", Name: "PowerShell", Tactic: "execution", Count: 42},
			{ID: "T1071.001", Name: "Web Protocols", Tactic: "command-and-control", Count: 93},
		},
		IOCs: []SyncIOC{{Type: "host", Value: "10.20.3.7", Context: "deploy target", Count: 3}},
		Notes: []SyncNote{
			{ID: "abc123", Timestamp: "2026-01-22T11:00:00Z", Operator: "alice_r",
				Text: "Caught a TGT.\n\nAlso psk=hunter2hunter2hunter2.", Tags: []string{"milestone"},
				Screenshot: "screenshots/x.png", ScreenshotBytes: []byte{0x89, 'P', 'N', 'G'},
				ScreenshotMime: "image/png", Caption: "Rubeus output"},
			{ID: "noimg", Timestamp: "2026-01-23T08:00:00Z", Text: "Unreadable image.",
				Screenshot: "screenshots/missing.png"},
		},
	}
}

// Sync must return ONLY files it owns. Returning an authored path would let a
// caller overwrite operator prose through the ordinary write path.
func TestSyncOnlyEmitsGeneratedFiles(t *testing.T) {
	res := Sync(fullInput())
	if len(res.Files) == 0 {
		t.Fatal("Sync produced no files")
	}
	for _, f := range res.Files {
		if f.Kind != KindGenerated {
			t.Errorf("%s is kind %q — Sync must only emit generated files", f.Path, f.Kind)
		}
		if !IsGenerated(f.Path) {
			t.Errorf("%s is not a generated path", f.Path)
		}
	}
	// And it must emit every file the scaffolded document \inputs, or a sync
	// turns a working project into one with a missing include.
	want := []string{
		ConfigTeX, BibPath,
		"generated/engagement.tex", "generated/timeline.tex", "generated/severity.tex",
		"generated/threat.tex", "generated/attackflow.tex", "generated/ttps.tex",
		"generated/findings.tex", "generated/iocs.tex", "generated/notes.tex",
	}
	have := map[string]bool{}
	for _, f := range res.Files {
		have[f.Path] = true
	}
	for _, p := range want {
		if !have[p] {
			t.Errorf("Sync did not emit %s", p)
		}
	}
}

// Every generated file must be brace-balanced. This is the single highest-value
// check in the package: an unbalanced brace is a hard compile failure, it is
// invisible on reading, and generated LaTeX is assembled from fragments.
func TestSyncOutputIsBraceBalanced(t *testing.T) {
	res := Sync(fullInput())
	for _, f := range res.Files {
		if f.Path == BibPath {
			continue // covered by the bibliography's own test
		}
		if d, line := braceDepth(f.Body); d != 0 {
			t.Errorf("%s is brace-unbalanced (%+d) around line %d", f.Path, d, line)
		}
	}
}

// Escaping must survive the whole pipeline: a client whose real name contains
// & or % must not break the compile.
func TestSyncEscapesClientAndNoteText(t *testing.T) {
	res := Sync(fullInput())
	eng := bodyOfRes(t, res, "generated/engagement.tex")
	if !strings.Contains(eng, `Smith \& Sons 50\% \{Holdings\}`) {
		t.Errorf("client name not escaped:\n%s", eng)
	}
	if !strings.Contains(eng, `jane\_doe@acme.example`) {
		t.Error("a contact email with an underscore was not escaped")
	}
	notes := bodyOfRes(t, res, "generated/notes.tex")
	if !strings.Contains(notes, `@alice\_r`) {
		t.Errorf("operator handle not escaped:\n%s", notes)
	}
}

// Store text passes through the secret mask by default, and the switch turns it
// off. Both directions matter: silently mangling a deliverable and silently
// shipping a credential are both unacceptable.
func TestSyncRedactionSwitch(t *testing.T) {
	in := fullInput()

	on := Sync(in)
	fin := bodyOfRes(t, on, "generated/findings.tex")
	if strings.Contains(fin, "SuperSecretValue123456") {
		t.Error("a pasted credential reached the document with masking ON")
	}
	notes := bodyOfRes(t, on, "generated/notes.tex")
	if strings.Contains(notes, "hunter2hunter2hunter2") {
		t.Error("a credential in a note reached the document with masking ON")
	}

	in.Branding.NoRedactInjected = true
	off := Sync(in)
	fin = bodyOfRes(t, off, "generated/findings.tex")
	if !strings.Contains(fin, "SuperSecretValue123456") {
		t.Error("masking was disabled but the evidence is still masked — the switch does nothing")
	}
}

// Findings group by severity, carry a stable identifier, and an unrecognised
// severity must be filed rather than dropped: a finding that vanishes because
// its severity was misspelled is the worst possible failure mode here.
func TestSyncFindingsGroupingAndStableIDs(t *testing.T) {
	in := fullInput()
	in.Branding.Assessment = "ACME-Q1-2026"
	res := Sync(in)
	fin := bodyOfRes(t, res, "generated/findings.tex")

	for _, want := range []string{
		`\subsection{Critical}`,
		`\subsection{High}`,
		`\subsection{Info}`,
		`\finding{ACME-Q1-2026-001}{critical}`,
		`\finding{ACME-Q1-2026-002}{high}`,
		`\finding{ACME-Q1-2026-003}{info}`,
	} {
		if !strings.Contains(fin, want) {
			t.Errorf("findings output is missing %q\n%s", want, fin)
		}
	}
	if !strings.Contains(fin, "Verbose errors") {
		t.Error("the finding with an unrecognised severity was dropped")
	}
	// Severity order must be worst-first.
	ci := strings.Index(fin, `\subsection{Critical}`)
	hi := strings.Index(fin, `\subsection{High}`)
	ii := strings.Index(fin, `\subsection{Info}`)
	if !(ci < hi && hi < ii) {
		t.Errorf("severity sections are out of order: critical=%d high=%d info=%d", ci, hi, ii)
	}
	// Re-running must produce identical identifiers, or every sync renumbers
	// the findings the client is already corresponding about.
	again := bodyOfRes(t, Sync(in), "generated/findings.tex")
	if again != fin {
		t.Error("two syncs of the same data produced different findings output")
	}
}

// ATT&CK ids an operator wrote into a finding become citations — this is what
// makes the bibliography useful without a dedicated field in the register.
func TestSyncExtractsTechniquesFromFindingProse(t *testing.T) {
	res := Sync(fullInput())
	fin := bodyOfRes(t, res, "generated/findings.tex")
	for _, want := range []string{`\cite{T1187}`, `\cite{T1558.001}`, `\cite{T1078.003}`} {
		if !strings.Contains(fin, want) {
			t.Errorf("findings output is missing citation %q", want)
		}
	}
	// A finding naming none must say so AND warn, not silently render an empty
	// list the reader will read as "no techniques apply".
	if !strings.Contains(fin, `No ATT\&CK technique recorded`) {
		t.Error("a finding with no technique renders an empty ATT&CK block")
	}
	if !hasWarningContaining(res.Warnings, "names no ATT&CK technique") {
		t.Errorf("no warning for the finding without a technique: %v", res.Warnings)
	}
	// And the bibliography must resolve every one of them.
	bib := bodyOfRes(t, res, BibPath)
	for _, key := range []string{"@book{T1187,", "@book{T1558.001,", "@book{T1078.003,"} {
		if !strings.Contains(bib, key) {
			t.Errorf("bibliography is missing %s", key)
		}
	}
}

// A flow edge pointing at a node that no longer exists must be reported. A
// missing arrow is invisible in a PDF, so silence here is a lie.
func TestSyncWarnsOnDanglingFlowEdge(t *testing.T) {
	res := Sync(fullInput())
	if !hasWarningContaining(res.Warnings, "no longer exists") {
		t.Errorf("no warning for the dangling attack-flow edge: %v", res.Warnings)
	}
	flow := bodyOfRes(t, res, "generated/attackflow.tex")
	// Two real edges, so exactly two arrows.
	if got := strings.Count(flow, `\draw[rdrule,->`); got != 2 {
		t.Errorf("drew %d arrows, want 2 (the third edge is dangling)", got)
	}
}

// Screenshots: stored as an asset with provenance, AND referenced from the
// document. One without the other is a silent failure.
func TestSyncImportsScreenshotsAndWarnsOnUnreadable(t *testing.T) {
	res := Sync(fullInput())
	if len(res.Assets) != 1 {
		t.Fatalf("want 1 asset, got %d", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Source != AssetSourceNotepad || a.Origin != "abc123" {
		t.Errorf("asset provenance wrong: source=%q origin=%q", a.Source, a.Origin)
	}
	if !strings.HasPrefix(a.Path, AssetDir) {
		t.Errorf("asset path %q is not under %s", a.Path, AssetDir)
	}
	if err := ValidPath(a.Path); err != nil {
		t.Errorf("asset path %q is not storable: %v", a.Path, err)
	}
	notes := bodyOfRes(t, res, "generated/notes.tex")
	if !strings.Contains(notes, a.Path) {
		t.Errorf("the asset was produced but never referenced:\n%s", notes)
	}
	if !hasWarningContaining(res.Warnings, "could not be read") {
		t.Errorf("no warning for the unreadable screenshot: %v", res.Warnings)
	}
	// The note with the unreadable image must still appear.
	if !strings.Contains(notes, "Unreadable image.") {
		t.Error("a note was dropped because its screenshot could not be read")
	}
}

// Re-syncing must produce byte-identical output for identical input, or every
// sync shows a spurious diff and two builds of one report differ.
func TestSyncIsDeterministic(t *testing.T) {
	a, b := Sync(fullInput()), Sync(fullInput())
	if len(a.Files) != len(b.Files) {
		t.Fatalf("file count differs: %d vs %d", len(a.Files), len(b.Files))
	}
	for i := range a.Files {
		if a.Files[i].Path != b.Files[i].Path {
			t.Fatalf("file order differs at %d: %q vs %q", i, a.Files[i].Path, b.Files[i].Path)
		}
		if a.Files[i].Body != b.Files[i].Body {
			t.Errorf("%s differs between two syncs of identical input", a.Files[i].Path)
		}
	}
}

// An empty engagement must still produce a COMPILABLE project: every generated
// file present, each saying what is missing and where to add it.
func TestSyncOnEmptyEngagementStillCompiles(t *testing.T) {
	res := Sync(SyncInput{Engagement: "fresh-2026"})
	if len(res.Files) < 11 {
		t.Fatalf("empty engagement produced only %d files", len(res.Files))
	}
	for _, f := range res.Files {
		if f.Path == BibPath {
			continue
		}
		if strings.TrimSpace(f.Body) == "" {
			t.Errorf("%s is empty — an \\input of an empty file is a silent hole in the PDF", f.Path)
		}
		if d, _ := braceDepth(f.Body); d != 0 {
			t.Errorf("%s is brace-unbalanced on empty input", f.Path)
		}
	}
	// The bibliography must not become the whole corpus just because nothing
	// is cited yet.
	bib := bodyOfRes(t, res, BibPath)
	if n := strings.Count(bib, "@book{"); n > 5 {
		t.Errorf("an empty engagement emitted %d bibliography entries", n)
	}
}

// ── figure geometry ──

// Pie wedges must cover exactly 360°. An off-by-a-rounding-error pie leaves a
// visible white gap, and a wedge computed from the wrong total overlaps.
func TestPieWedgesCoverFullCircle(t *testing.T) {
	slices := []pieSlice{
		{Label: "a", Value: 3, Color: "rdprimary"},
		{Label: "b", Value: 1, Color: "rdaccent"},
		{Label: "c", Value: 2, Color: "rdalert"},
	}
	out := texPie(slices, 2.6, texer{redact: true})

	starts, ends := parseArcAngles(t, out)
	if len(starts) != 3 {
		t.Fatalf("drew %d wedges for 3 slices", len(starts))
	}
	if math.Abs(starts[0]-90) > 0.01 {
		t.Errorf("the first wedge starts at %.2f, want 90 (twelve o'clock)", starts[0])
	}
	var swept float64
	for i := range starts {
		swept += starts[i] - ends[i]
		if i > 0 && math.Abs(starts[i]-ends[i-1]) > 0.01 {
			t.Errorf("wedge %d starts at %.2f but the previous ended at %.2f — gap or overlap",
				i, starts[i], ends[i-1])
		}
	}
	if math.Abs(swept-360) > 0.01 {
		t.Errorf("wedges sweep %.4f°, want 360", swept)
	}
	// Each slice needs a legend entry, or the colours mean nothing.
	for _, s := range slices {
		if !strings.Contains(out, s.Label) {
			t.Errorf("legend is missing %q", s.Label)
		}
	}
}

// A single slice must be a full circle: an arc from 90° to -270° is a degenerate
// path in some renderers, and "one severity" is a common small-report case.
func TestPieWithOneSliceIsACircle(t *testing.T) {
	out := texPie([]pieSlice{{Label: "only", Value: 5, Color: "rdprimary"}}, 2.0, texer{})
	if !strings.Contains(out, "circle [radius=2.00cm]") {
		t.Errorf("a single-slice pie is not drawn as a circle:\n%s", out)
	}
	if strings.Contains(out, "arc[") {
		t.Errorf("a single-slice pie still uses an arc:\n%s", out)
	}
}

func TestPieWithNoDataDoesNotDivideByZero(t *testing.T) {
	out := texPie(nil, 2.0, texer{})
	if !strings.Contains(out, "no data") {
		t.Errorf("an empty pie should say so, got:\n%s", out)
	}
	if d, _ := braceDepth(out); d != 0 {
		t.Error("the empty-pie fallback is brace-unbalanced")
	}
}

// The Threat Box maps intent→x and capability→y, both 0..100. Getting the axes
// backwards would silently mis-plot every actor.
func TestThreatBoxAxisMapping(t *testing.T) {
	actors := []SyncActor{
		{Name: "LowLow", Capability: 0, Intent: 0},
		{Name: "HighIntent", Capability: 0, Intent: 100},
		{Name: "HighCap", Capability: 100, Intent: 0},
		{Name: "OutOfRange", Capability: 500, Intent: -20},
	}
	out := texThreatBox(actors, texer{})
	for _, want := range []string{
		"(0.00cm,0.00cm) circle",  // low/low at the origin
		"(10.00cm,0.00cm) circle", // intent is the X axis
		"(0.00cm,7.00cm) circle",  // capability is the Y axis
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Threat Box is missing a marker at %q:\n%s", want, out)
		}
	}
	// Out-of-range values must be clamped into the box, not drawn outside it.
	if strings.Contains(out, "35.00cm") {
		t.Error("an out-of-range capability was not clamped")
	}
}

// Flow layout: canvas pixels become centimetres inside the figure, and the
// y axis must be flipped (a canvas grows downward, LaTeX upward).
func TestFlowLayoutScalesAndFlipsY(t *testing.T) {
	nodes := []SyncFlowNode{
		{Label: "first", X: 0, Y: 0},
		{Label: "last", X: 1000, Y: 400},
	}
	lay := layoutFlow(nodes, nil)
	if len(lay.nodes) != 2 {
		t.Fatalf("placed %d nodes", len(lay.nodes))
	}
	if lay.nodes[0].x >= lay.nodes[1].x {
		t.Error("x order was not preserved")
	}
	// Canvas y=0 is the TOP, so it must map to the HIGHER LaTeX y.
	if lay.nodes[0].y <= lay.nodes[1].y {
		t.Errorf("y axis was not flipped: first=%.2f last=%.2f", lay.nodes[0].y, lay.nodes[1].y)
	}
	if lay.nodes[1].x > lay.w {
		t.Errorf("a node at %.2fcm falls outside the %.2fcm figure", lay.nodes[1].x, lay.w)
	}
}

// Every node at the same coordinate is a real thing a designer canvas produces
// (a freshly inserted playbook). Stacking them would render one visible dot.
func TestFlowLayoutSpreadsCoincidentNodes(t *testing.T) {
	nodes := []SyncFlowNode{
		{Label: "a", X: 50, Y: 50}, {Label: "b", X: 50, Y: 50}, {Label: "c", X: 50, Y: 50},
	}
	lay := layoutFlow(nodes, nil)
	seen := map[float64]bool{}
	for _, n := range lay.nodes {
		if seen[n.x] {
			t.Errorf("two nodes share x=%.2f — they would overlap", n.x)
		}
		seen[n.x] = true
	}
}

// ── helpers ──

func bodyOfRes(t *testing.T, res SyncResult, path string) string {
	t.Helper()
	for _, f := range res.Files {
		if f.Path == path {
			return f.Body
		}
	}
	t.Fatalf("sync produced no %s", path)
	return ""
}

func hasWarningContaining(warns []string, needle string) bool {
	for _, w := range warns {
		if strings.Contains(w, needle) {
			return true
		}
	}
	return false
}

// braceDepth returns the net brace depth of a LaTeX body and the line where it
// first went negative (0 if it never did), ignoring comments and \{ \}.
func braceDepth(body string) (depth int, badLine int) {
	line := 1
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\n':
			line++
		case '%':
			if i > 0 && body[i-1] == '\\' {
				continue
			}
			for i < len(body) && body[i] != '\n' {
				i++
			}
			line++
		case '{':
			if i > 0 && body[i-1] == '\\' {
				continue
			}
			depth++
		case '}':
			if i > 0 && body[i-1] == '\\' {
				continue
			}
			depth--
			if depth < 0 && badLine == 0 {
				badLine = line
			}
		}
	}
	return depth, badLine
}

// parseArcAngles pulls the start/end angles out of the generated TikZ arcs, so
// the geometry can be checked rather than the string compared.
func parseArcAngles(t *testing.T, tikz string) (starts, ends []float64) {
	t.Helper()
	for _, line := range strings.Split(tikz, "\n") {
		i := strings.Index(line, "arc[start angle=")
		if i < 0 {
			continue
		}
		rest := line[i+len("arc[start angle="):]
		var s, e float64
		if _, err := sscanTwo(rest, &s, &e); err != nil {
			t.Fatalf("cannot parse arc line %q: %v", line, err)
		}
		starts = append(starts, s)
		ends = append(ends, e)
	}
	return starts, ends
}

// sscanTwo reads "<start>, end angle=<end>, radius=…" without pulling in a
// regexp for two numbers.
func sscanTwo(s string, a, b *float64) (int, error) {
	var err error
	comma := strings.Index(s, ",")
	if comma < 0 {
		return 0, errParse
	}
	if *a, err = parseFloat(s[:comma]); err != nil {
		return 0, err
	}
	rest := s[comma+1:]
	j := strings.Index(rest, "end angle=")
	if j < 0 {
		return 1, errParse
	}
	rest = rest[j+len("end angle="):]
	k := strings.Index(rest, ",")
	if k < 0 {
		return 1, errParse
	}
	if *b, err = parseFloat(rest[:k]); err != nil {
		return 1, err
	}
	return 2, nil
}

var errParse = parseError("unparsable arc")

type parseError string

func (e parseError) Error() string { return string(e) }

func parseFloat(s string) (float64, error) {
	s = strings.TrimSpace(s)
	var f float64
	neg := false
	if strings.HasPrefix(s, "-") {
		neg, s = true, s[1:]
	}
	intPart, fracPart, _ := strings.Cut(s, ".")
	for _, r := range intPart {
		if r < '0' || r > '9' {
			return 0, errParse
		}
		f = f*10 + float64(r-'0')
	}
	scale := 0.1
	for _, r := range fracPart {
		if r < '0' || r > '9' {
			return 0, errParse
		}
		f += float64(r-'0') * scale
		scale /= 10
	}
	if neg {
		f = -f
	}
	return f, nil
}

// The \finding macro's arity is a contract between two files that never see
// each other: preamble.tex declares it, sync.go calls it, and the template
// documents it in a comment. A mismatch is a hard LaTeX error ("Paragraph
// ended before \finding was complete") that no other test here would catch,
// because each side is internally consistent.
func TestFindingMacroArityMatchesTheGenerator(t *testing.T) {
	files, err := Scaffold(Branding{Engagement: "acme"})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}

	// 1. What the preamble declares.
	pre := bodyOf(t, files, "preamble.tex")
	i := strings.Index(pre, `\newcommand{\finding}[`)
	if i < 0 {
		t.Fatal(`preamble.tex does not declare \finding`)
	}
	rest := pre[i+len(`\newcommand{\finding}[`):]
	j := strings.Index(rest, "]")
	if j < 0 {
		t.Fatal(`\finding declaration is malformed`)
	}
	declared := rest[:j]

	// 2. The highest #n the macro body actually uses must equal that arity —
	//    a macro taking 7 arguments but only reading 6 silently drops a block.
	body := pre[i:]
	if end := strings.Index(body, "\n\n"); end > 0 {
		body = body[:end]
	}
	maxArg := 0
	for k := 0; k+1 < len(body); k++ {
		if body[k] == '#' && body[k+1] >= '1' && body[k+1] <= '9' {
			if n := int(body[k+1] - '0'); n > maxArg {
				maxArg = n
			}
		}
	}
	if declared != "7" {
		t.Errorf(`\finding declares %s arguments; the generator emits 7`, declared)
	}
	if maxArg != 7 {
		t.Errorf(`\finding declares %s arguments but its body only reads #%d — a block is dropped`,
			declared, maxArg)
	}

	// 3. What the generator emits, counted from real output.
	in := fullInput()
	fin := bodyOfRes(t, Sync(in), "generated/findings.tex")
	k := strings.Index(fin, `\finding{`)
	if k < 0 {
		t.Fatal("the generator emitted no \\finding call")
	}
	if got := countBraceGroups(fin[k+len(`\finding`):]); got != 7 {
		t.Errorf("the generator emitted a \\finding with %d argument groups, want 7", got)
	}

	// 4. And the commented example in the findings chapter must agree, or an
	//    operator who copies it gets a broken document.
	chapter := bodyOf(t, files, "content/70-findings.tex")
	if ex := strings.Index(chapter, `\finding{}`); ex >= 0 {
		// Back up to the start of the line: the example is inside a comment
		// block, and slicing mid-line would drop the "%" the stripper needs.
		start := strings.LastIndexByte(chapter[:ex], '\n') + 1
		example := stripTeXCommentMarkers(chapter[start:])
		call := strings.Index(example, `\finding`)
		if call < 0 {
			t.Fatalf("could not recover the \\finding example from the comment block:\n%s", example)
		}
		if got := countBraceGroups(example[call+len(`\finding`):]); got != 7 {
			t.Errorf("the example in content/70-findings.tex has %d argument groups, want 7:\n%s",
				got, example)
		}
	} else {
		t.Error("content/70-findings.tex no longer shows a \\finding example")
	}
}

// countBraceGroups counts consecutive top-level {…} groups from the start of s,
// stopping at the first non-group content.
func countBraceGroups(s string) int {
	n, i := 0, 0
	for i < len(s) {
		// Skip whitespace and comment lines between arguments.
		for i < len(s) && (s[i] == ' ' || s[i] == '\n' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= len(s) || s[i] != '{' {
			return n
		}
		depth := 0
		for i < len(s) {
			if s[i] == '\\' {
				i += 2
				continue
			}
			if s[i] == '{' {
				depth++
			} else if s[i] == '}' {
				depth--
				if depth == 0 {
					i++
					break
				}
			}
			i++
		}
		n++
	}
	return n
}

// stripTeXCommentMarkers removes a leading "%" (and one following space) from
// each line, so a commented-out example can be parsed as the LaTeX it is.
func stripTeXCommentMarkers(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimLeft(l, " \t")
		if !strings.HasPrefix(t, "%") {
			break // the example ends where the comment block ends
		}
		out = append(out, strings.TrimPrefix(strings.TrimPrefix(t, "%"), " "))
	}
	return strings.Join(out, "\n")
}

// A figure exists twice in the generated source: as a JSON sidecar the
// console's own renderer reads, and as a TikZ fallback a real TeX engine
// expands. They must print THE SAME WORDS.
//
// This is not tidiness. The secret mask is a policy decision, and the sidecar
// originally carried raw text while the TikZ carried masked text — so whether a
// credential pasted into an attack-flow step label reached the client's PDF
// depended on which engine compiled it. Nobody would notice until the client
// had the document.
func TestFigureSidecarAndTikzDrawTheSameWords(t *testing.T) {
	in := SyncInput{
		Engagement: "pin-test",
		Branding:   Branding{Company: "Acme"},
		Actors: []SyncActor{
			// A name carrying a token the mask fires on.
			{Name: "Operator password Sup3rSecret99", Category: "espionage",
				Capability: 70, Intent: 40},
		},
		FlowNodes: []SyncFlowNode{
			{ID: "a", Label: "Dump creds password hunter2", Status: "done",
				Technique: "T1003.001", X: 0, Y: 0},
			{ID: "b", Label: "Move laterally", Status: "done",
				Technique: "T1021.002", X: 300, Y: 0},
		},
		FlowEdges: []SyncFlowEdge{{From: "Dump creds password hunter2", To: "Move laterally"}},
		Techniques: []SyncTechnique{
			{ID: "T1552.001", Name: "Unsecured Credentials: Credentials In Files",
				Tactic: "credential-access", Count: 1},
		},
	}
	res := Sync(in)
	bodies := map[string]string{}
	for _, f := range res.Files {
		bodies[f.Path] = f.Body
	}

	for path, body := range bodies {
		for _, line := range strings.Split(body, "\n") {
			if !strings.HasPrefix(line, FigureDataPrefix) {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(line, FigureDataPrefix))
			kind, b64, ok := strings.Cut(rest, " ")
			if !ok {
				t.Fatalf("%s: malformed sidecar: %q", path, line)
			}
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				t.Fatalf("%s: sidecar for %s is not base64: %v", path, kind, err)
			}
			var fd FigureData
			if err := json.Unmarshal(raw, &fd); err != nil {
				t.Fatalf("%s: sidecar for %s is not JSON: %v", path, kind, err)
			}
			// Every label in the sidecar must appear in the TikZ of the same
			// file, modulo TeX escaping.
			plain := unescapeForCompare(body)
			var labels []string
			for _, a := range fd.Actors {
				labels = append(labels, a.Name)
			}
			for _, n := range fd.Nodes {
				labels = append(labels, n.Label, n.Technique)
			}
			for _, s := range fd.Slices {
				labels = append(labels, s.Label)
			}
			for _, l := range labels {
				if strings.TrimSpace(l) == "" {
					continue
				}
				if !strings.Contains(plain, l) {
					t.Errorf("%s (%s): the sidecar prints %q, which the TikZ fallback does not — "+
						"the two renderers would produce different text", path, kind, l)
				}
			}
			// And the mask must actually have been applied to the sidecar.
			for _, l := range labels {
				if strings.Contains(l, "Sup3rSecret99") || strings.Contains(l, "hunter2") {
					t.Errorf("%s (%s): the sidecar carries an unmasked secret: %q", path, kind, l)
				}
			}
		}
	}
}

// A closed in-tree vocabulary must not be masked: the ATT&CK tactic
// "Credential Access" became "Credential ******" in a client deliverable,
// which costs the reader the name of the tactic and protects nothing.
func TestAttackCorpusNamesAreNotMasked(t *testing.T) {
	in := SyncInput{
		Engagement: "corpus-test",
		Branding:   Branding{Company: "Acme"},
		Techniques: []SyncTechnique{
			{ID: "T1552.001", Name: "Unsecured Credentials: Credentials In Files",
				Tactic: "credential-access", Count: 1},
			{ID: "T1558.003", Name: "Steal or Forge Kerberos Tickets: Kerberoasting",
				Tactic: "credential-access", Count: 7},
		},
	}
	res := Sync(in)
	var ttps string
	for _, f := range res.Files {
		if strings.HasSuffix(f.Path, "ttps.tex") {
			ttps = f.Body
		}
	}
	if ttps == "" {
		t.Fatal("no ttps.tex generated")
	}
	plain := unescapeForCompare(ttps)
	for _, want := range []string{
		"Credential Access",
		"Unsecured Credentials: Credentials In Files",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("the ATT&CK table does not contain %q — the secret mask ate a "+
				"name from this repository's own STIX bundle:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "Credential ***") {
		t.Error("the tactic name is still masked")
	}
}

// unescapeForCompare undoes the TeX escaping the generator applies, so a
// sidecar string can be compared with the TikZ that carries the same words.
// It now delegates: EscapeTeX escapes about fifty characters the template's
// fonts get wrong, and a hand-written inverse here was a third copy of that
// table. Keeping it as a wrapper rather than replacing the call sites says what
// the comparison is for — "the same text, spelled for TeX".
func unescapeForCompare(s string) string {
	return UnescapeTeX(s)
}

// The C2 platform must reach the engagement record, not only the cover: the
// reader who comes to that table to check what was authorised is the same
// reader who needs to know which framework the traffic in their logs came from.
func TestEngagementRecordNamesTheC2(t *testing.T) {
	in := SyncInput{
		Engagement: "c2-test", Status: "active",
		Branding: Branding{Company: "Acme", C2: "Raccoon's Den · mesh/HTTPS"},
	}
	var rec string
	for _, f := range Sync(in).Files {
		if strings.HasSuffix(f.Path, "engagement.tex") {
			rec = f.Body
		}
	}
	if rec == "" {
		t.Fatal("no engagement.tex generated")
	}
	if !strings.Contains(unescapeForCompare(rec), "Raccoon's Den · mesh/HTTPS") {
		t.Errorf("the engagement record does not name the C2:\n%s", rec)
	}

	// And an engagement that declines to disclose its toolchain gets no row at
	// all, rather than an empty one that looks like missing data.
	in.Branding.C2 = ""
	for _, f := range Sync(in).Files {
		if strings.HasSuffix(f.Path, "engagement.tex") && strings.Contains(f.Body, "C2 platform") {
			t.Error("an empty C2 produced a row anyway")
		}
	}
}
