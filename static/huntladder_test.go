package static

// Task 9: the search-order ladder for `dylibscan`, rendered inside
// renderCommandOutput (spec §7.1/§7.2/§7.5a). huntLadder(report) is pure DOM
// construction — createElement/textContent only, matching #pc-card's
// convention — so, like persistcard_test.go, the real shipped function is
// extracted from graph.gohtml and run in node against a stub DOM
// (extractJSFunc + pcRunNode, both already defined in this package).
//
// THE TRAP THIS FILE EXISTS TO CATCH (carried from Task 4's review): Exists,
// DirWritable and Hijackable are three-state STRINGS ("present"/"absent"/
// "unknown", "yes"/"no"/"unknown"). In JavaScript every one of those
// strings — including "no" and "unknown" — is truthy, so `if (f.hijackable)`
// or `if (writable)` silently WIDENS "no"/"unknown" into "yes". Every test
// below that touches a presence/writability value asserts a result that
// would be WRONG under that substitution, not just a result consistent with
// it — see TestLadderMarksTakeableOnlyWhenWritableAndMeasuredAbsent's
// absent+no and absent+unknown cells in particular.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/dllhunt"
	"internal/sync-mesh/pkg/reconcmd"
)

// hlStubDOM is the minimal DOM huntLadder/hlLadderTable/hlLadderRow need to
// run outside a browser. Unlike pcStubDOM (persistcard_test.go), appendChild
// here STORES children — required to walk the rendered tree and find rows
// by class, the only way these tests can tell "the renderer re-sorted my
// rows" apart from "it didn't".
const hlStubDOM = `
function hlMakeEl(tag) {
  return { tagName: String(tag || 'div').toUpperCase(), className: '', textContent: '',
    children: [], appendChild: function (c) { this.children.push(c); return c; } };
}
globalThis.document = { createElement: hlMakeEl };
// hlFindAll walks the tree built by createElement/appendChild above and
// returns every node whose className contains the CSS class cls — a
// minimal querySelectorAll('.cls'), test-only, not shipped.
function hlFindAll(node, cls, out) {
  out = out || [];
  if (node && typeof node.className === 'string' &&
      node.className.split(/\s+/).indexOf(cls) >= 0) out.push(node);
  (node && node.children || []).forEach(function (c) { hlFindAll(c, cls, out); });
  return out;
}
`

// hlRealFuncs is every function huntLadder's own call graph needs, extracted
// from the SAME graph.gohtml these tests pin — never hand-copied.
//
// hlFallbackHTML/rdLooksLikeJSON/rdJsonHTML/rdJsonRuns are included here,
// not just in dhRealFuncs (review round 2, "two out-of-scope items worth
// taking"): renderDylibScanCli's own `JSON.parse`-failure branch calls
// `hlFallbackHTML` directly (NEW IMPORTANT 2), so any script extracting
// `renderDylibScanCli` via `hlRealFuncs` without it would throw
// `ReferenceError: hlFallbackHTML is not defined` the moment that branch
// actually executes — which this project explicitly disqualifies as RED
// evidence, so it must never be a missing-symbol accident in the first
// place.
var hlRealFuncs = []string{
	"hlTakeable", "hlPresenceGlyph", "hlLadderRow", "hlLadderHead",
	"hlLadderTable", "hlLegend", "huntLadder",
	"hlFallbackHTML", "rdLooksLikeJSON", "rdJsonRuns", "rdJsonHTML",
}

// hlConstNames lists the JS top-level consts hlRealFuncs' own functions
// depend on (rdJsonRuns needs RD_JSON_TOKEN; hlLadderRow and dhDirOf both
// need HL_NO_SEARCH_DIR, review round 3's CRITICAL fix) — extracted the
// same way dhExtractFull already does for the dllhunt side, so any
// script that pulls in hlRealFuncs and might actually exercise one of
// these has the const it needs rather than a second missing-symbol
// accident. IMPORTANT 4 (review round 3) made this the SINGLE place a
// new required const has to be added, instead of every call site that
// used to inline `extractJSConst` separately — this entry is that
// claim's own first real test.
var hlConstNames = []string{"RD_JSON_TOKEN", "HL_NO_SEARCH_DIR"}

func hlExtractAllWithConsts(t *testing.T, page string, names []string) string {
	t.Helper()
	var b strings.Builder
	for _, c := range hlConstNames {
		b.WriteString(extractJSConst(t, page, c))
		b.WriteString("\n")
	}
	b.WriteString(hlExtractAll(t, page, names))
	return b.String()
}

func hlExtractAll(t *testing.T, page string, names []string) string {
	t.Helper()
	var b strings.Builder
	for _, n := range names {
		b.WriteString(extractJSFunc(t, page, n))
		b.WriteString("\n")
	}
	return b.String()
}

// TestLadderMarksTakeableOnlyWhenWritableAndMeasuredAbsent is Review Focus 1
// at the render layer (spec §7.5a): all NINE presence×writability cells,
// direct against the real hlTakeable, no DOM needed at all (it is a pure
// function of two strings). Only absent+yes is "takeable". absent+no and
// absent+unknown are the cells that catch a truthiness regression: if
// `writable === 'yes'` were ever weakened to `if (writable)`, both "no" and
// "unknown" are truthy strings and both cells would wrongly read "takeable".
func TestLadderMarksTakeableOnlyWhenWritableAndMeasuredAbsent(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "hlTakeable")

	presences := []string{"present", "absent", "unknown"}
	writables := []string{"yes", "no", "unknown"}

	var script strings.Builder
	script.WriteString(fn)
	script.WriteString("\nvar out = {};\n")
	for _, p := range presences {
		for _, w := range writables {
			fmt.Fprintf(&script, "out[%q] = hlTakeable(%q, %q);\n", p+"+"+w, p, w)
		}
	}
	script.WriteString("console.log(JSON.stringify(out));\n")

	got := pcRunNode(t, node, script.String())

	want := map[string]string{
		"present+yes":     "not takeable",
		"present+no":      "not takeable",
		"present+unknown": "could not say",
		"absent+yes":      "takeable", // the ONLY takeable cell
		"absent+no":       "not takeable",
		"absent+unknown":  "could not say", // the cell §7.5a calls "most tempting"
		"unknown+yes":     "could not say",
		"unknown+no":      "could not say",
		"unknown+unknown": "could not say",
	}
	if len(got) != 9 {
		t.Fatalf("hlTakeable harness returned %d cells, want 9: %v", len(got), got)
	}
	for k, w := range want {
		g, _ := got[k].(string)
		if g != w {
			t.Errorf("hlTakeable(%s) = %q, want %q", k, g, w)
		}
	}
}

// TestLadderHeaderReportsThreeNumbersNotOne is Review Focus 4: the header
// must be takeable / not takeable / could-not-say, never a single "N of M"
// that hides a host where nothing could be read. Four findings, one per
// outcome class plus one extra "not takeable", exercise all three buckets
// at once.
//
// It now also pins the FOURTH, parenthetical number (the writable
// count), which no test in this package read before — see the two
// blocks at the end of the body.
func TestLadderHeaderReportsThreeNumbersNotOne(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/x', findings: [
  {dylib:'a', search_dir:'/d1', exists:'absent',  dir_writable:'yes',     rpath_index:0},
  {dylib:'b', search_dir:'/d2', exists:'present', dir_writable:'yes',     rpath_index:-1},
  {dylib:'c', search_dir:'/d3', exists:'unknown', dir_writable:'no',      rpath_index:-1},
  {dylib:'d', search_dir:'/d4', exists:'absent',  dir_writable:'unknown', rpath_index:-1}
]};
var node = huntLadder(report);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({text: census ? census.textContent : null}));
`
	script := hlStubDOM + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	text, _ := got["text"].(string)
	if text == "" {
		t.Fatal("huntLadder produced no .hl-census element")
	}
	for _, want := range []string{"1 takeable", "1 not takeable", "2 could not say"} {
		if !strings.Contains(text, want) {
			t.Errorf("census %q does not say %q", text, want)
		}
	}
	// Review Focus 4's own failure shape, checked directly: a census that
	// collapsed to one figure would say "X of 4" somewhere, never three
	// separate "N <label>" phrases.
	if strings.Count(text, "takeable") < 2 { // "takeable" + "not takeable" each contain the substring once more
		t.Errorf("census %q does not read as three separate counts: %s", text, text)
	}

	// THE FOURTH NUMBER, asserted in full — re-review of round 3. Every
	// census assertion in this package stopped at "... N could not say",
	// so the PARENTHETICAL writable count was read by no test at all:
	// the re-reviewer changed `f.dir_writable === 'yes'` to `!== 'no'` —
	// the exact two-state read of a three-state string that this
	// renderer's own header forbids — and the WHOLE package stayed
	// green. This is the signature defect of this plan: a guard that
	// stops one step short of the behaviour it names. The substring now
	// runs to the closing parenthesis, so the fourth number is pinned
	// with the other three.
	const wantMixed = "4 candidate position(s): 1 takeable, 1 not takeable, 2 could not say " +
		"(2 writable — not necessarily takeable; see the Takeable column)"
	if !strings.Contains(text, wantMixed) {
		t.Errorf("census %q does not contain the full four-number headline %q", text, wantMixed)
	}

	// THE FIXTURE THAT MAKES THE HARM UNMISSABLE: three candidate
	// positions whose writability was NEVER MEASURED ('unknown' on every
	// row). The honest headline says "0 writable"; a two-state
	// `!== 'no'` read says "3 writable" — claiming write access on three
	// positions where nothing was measured, while every row underneath
	// renders "unknown" and "could not say". The three leading counts
	// are IDENTICAL under both readings (0/0/3), which is precisely why
	// extending an assertion that stops at "could not say" could never
	// have caught it.
	const allUnknownJS = `
var report = { path: '/bin/x', findings: [
  {dylib:'a', search_dir:'/d1', exists:'absent', dir_writable:'unknown', rpath_index:0},
  {dylib:'a', search_dir:'/d2', exists:'absent', dir_writable:'unknown', rpath_index:1},
  {dylib:'a', search_dir:'/d3', exists:'absent', dir_writable:'unknown', rpath_index:2}
]};
var node = huntLadder(report);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({text: census ? census.textContent : null}));
`
	gotUnknown := pcRunNode(t, node, hlStubDOM+hlExtractAllWithConsts(t, page, hlRealFuncs)+allUnknownJS)
	unknownText, _ := gotUnknown["text"].(string)
	if unknownText == "" {
		t.Fatal("huntLadder produced no .hl-census element for the all-unknown-writability fixture")
	}
	const wantAllUnknown = "3 candidate position(s): 0 takeable, 0 not takeable, 3 could not say " +
		"(0 writable — not necessarily takeable; see the Takeable column)"
	if !strings.Contains(unknownText, wantAllUnknown) {
		t.Errorf("census %q does not say %q — writability was 'unknown' on all three positions, so the "+
			"writable count must be 0; a two-state `dir_writable !== 'no'` read would claim 3 writable "+
			"positions in the headline while every row says \"unknown\"", unknownText, wantAllUnknown)
	}
}

// TestLadderRowsFollowTheReportsOrder: the renderer must not re-sort what
// Task 5 already put in LC_RPATH declaration order. Three rows for the SAME
// dylib, deliberately out of ascending rpath_index order (2, 0, 1) — a
// renderer that "helpfully" sorted by rpath_index would emit 0,1,2 and fail
// this test; the real scanOne never needs that because it already emits
// declaration order, so the renderer must just pass it through.
func TestLadderRowsFollowTheReportsOrder(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/y', findings: [
  {dylib:'zzz', search_dir:'/second', exists:'absent', dir_writable:'no', rpath_index:2},
  {dylib:'zzz', search_dir:'/first',  exists:'absent', dir_writable:'no', rpath_index:0},
  {dylib:'zzz', search_dir:'/third',  exists:'absent', dir_writable:'no', rpath_index:1}
]};
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 ladder table for one multi-row dylib, got ' + tables.length); }
var dataRows = tables[0].children.slice(1); // [0] is the header row
var idxs = dataRows.map(function (tr) { return tr.children[0].textContent; });
var dirs = dataRows.map(function (tr) { return tr.children[1].textContent; });
console.log(JSON.stringify({idxs: idxs, dirs: dirs}));
`
	script := hlStubDOM + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	wantDirs := []string{"/second", "/first", "/third"}
	wantIdxs := []string{"2", "0", "1"}
	assertStrSlice(t, got, "dirs", wantDirs)
	assertStrSlice(t, got, "idxs", wantIdxs)
}

func assertStrSlice(t *testing.T, got map[string]interface{}, key string, want []string) {
	t.Helper()
	raw, ok := got[key].([]interface{})
	if !ok {
		t.Fatalf("%s: not an array in harness output: %v", key, got[key])
	}
	if len(raw) != len(want) {
		t.Fatalf("%s = %v, want %v", key, raw, want)
	}
	for i, w := range want {
		g, _ := raw[i].(string)
		if g != w {
			t.Errorf("%s[%d] = %q, want %q (rows must stay in the report's own order, never re-sorted)", key, i, g, w)
		}
	}
}

// ghtmlEscape mirrors the escHtml stub's own escaping (& < >) so this test
// can compute the EXACT expected plain-text fallback without re-implementing
// escHtml's real DOM-based behaviour — see output_dispatch_test.go's domStub
// for the shipped escaping this mirrors.
func ghtmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// TestTextOnlyReplyIsUnchanged is Review Focus 5: a `dylibscan` reply that is
// plain text (no "json" flag) must render EXACTLY as it did before this
// task added a 'dylibscan' case to renderCommandOutput's dispatch. The text
// comes from a REAL scan of a real Mach-O binary on this host (/bin/ls, a
// system binary present on every macOS host) through the SAME exported
// command the web console calls — not a hand-typed sample — so this pins
// real behaviour, not an assumption about the format.
//
// The pin is two-layered: first, independently confirm that every
// shape-based fallback heuristic renderCommandOutput already had BEFORE this
// task (rdLooksLikeJSON, looksLikeProcessList, looksLikeKeyValue) returns
// false for this real text — which is what proves the pre-task render path
// was the plain escHtml fallback and not something this test would
// otherwise have to take on faith. Then it asserts the POST-task render
// (routed through the new 'dylibscan' case) produces that exact same
// fallback.
func TestTextOnlyReplyIsUnchanged(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("dylibscan's real text pin needs a Mach-O binary to scan; this host is not darwin")
	}

	cmd := reconcmd.NewDylibScanCommand()
	textOut, err := cmd.Execute(context.Background(), "/bin/ls")
	if err != nil {
		t.Fatalf("dylibscan /bin/ls: %v", err)
	}
	if strings.TrimSpace(textOut) == "" {
		t.Fatal("dylibscan /bin/ls produced empty text output")
	}

	page := string(GraphHTML)

	// Layer 1: the pre-existing heuristics must all say "no" for this real
	// text, confirming the fallback this task must preserve is the plain
	// escHtml path, not a heuristic this task might have accidentally
	// started satisfying instead.
	heuristicScript := extractJSFunc(t, page, "rdLooksLikeJSON") + "\n" +
		extractJSFunc(t, page, "looksLikeProcessList") + "\n" +
		extractJSFunc(t, page, "looksLikeKeyValue") + "\n" +
		"console.log(JSON.stringify({json: rdLooksLikeJSON(TXT), proc: looksLikeProcessList(TXT), kv: looksLikeKeyValue(TXT)}));\n"
	hOut, hErr := json.Marshal(textOut)
	if hErr != nil {
		t.Fatal(hErr)
	}
	heuristicScript = "var TXT = " + string(hOut) + ";\n" + heuristicScript
	hGot := pcRunNode(t, node, heuristicScript)
	for _, k := range []string{"json", "proc", "kv"} {
		if v, _ := hGot[k].(bool); v {
			t.Fatalf("pre-existing heuristic %q matched the real dylibscan text — "+
				"this test's premise (today's fallback is plain escHtml) does not hold: %v", k, hGot)
		}
	}

	// Layer 2: the actual dispatch, post-task, through the real
	// renderCommandOutput — must produce exactly the plain escHtml fallback.
	const domStub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`
	var src strings.Builder
	src.WriteString(domStub)
	src.WriteString(hlExtractAllWithConsts(t, page, append(append([]string{"escHtml"}, hlRealFuncs...), "renderDylibScanCli", "renderCommandOutput")))
	argCmd, _ := json.Marshal("dylibscan /bin/ls")
	argOut, _ := json.Marshal(textOut)
	script := src.String() + "\nconsole.log(JSON.stringify(renderCommandOutput(" +
		string(argCmd) + "," + string(argOut) + ",'text')));\n"

	f := filepath.Join(t.TempDir(), "td.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node run failed: %v\n%s", err, raw)
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("could not parse node output as JSON: %v\n%s", err, raw)
	}

	want := `<div class="term-output">` + ghtmlEscape(textOut) + `</div>`
	if got != want {
		t.Errorf("a text-only dylibscan reply changed shape:\ngot:  %s\nwant: %s", got, want)
	}
}

// TestLadderLegendNamesTheLimitsItDoesNotDraw: the legend has to name, by
// mechanism, what the ladder cannot show — spec §7.5's "one-line textual
// legend", and spec §4/non-goals' own named limits for the macOS half
// (Library Validation / code-signing, DYLD_* environment overrides, the
// dyld fallback search path). A legend that only says "unknown means
// unknown" without naming any of these would pass every other test in this
// file and still leave an operator believing the picture is complete.
func TestLadderLegendNamesTheLimitsItDoesNotDraw(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	script := hlStubDOM + extractJSFunc(t, page, "hlPresenceGlyph") +
		"\n" + extractJSFunc(t, page, "hlLegend") +
		"\nvar el = hlLegend();\nconsole.log(JSON.stringify({text: el.textContent}));\n"
	got := pcRunNode(t, node, script)
	text, _ := got["text"].(string)
	if text == "" {
		t.Fatal("hlLegend() produced no text")
	}
	for _, want := range []string{
		"Library Validation",
		"DYLD_",
		"DYLD_FALLBACK_LIBRARY_PATH",
		"codesign",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("legend %q does not name %q", text, want)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────
// Review round 1: 2 Critical, 5 Important, 4 Minor. Everything below is new
// or rewritten in response. The lesson explicitly taken: all five of round
// 1's self-breaks landed inside hlTakeable/the census/the grouping/the
// fallback class/the legend — never inside hlLadderRow's OWN cell values or
// the JSON render path — so the suite's coverage SHAPE, not its presence,
// was the gap. Every test below targets a column, a path or a grouping
// decision no earlier test touched.
// ─────────────────────────────────────────────────────────────────────────

// hlCellTexts is a test-only JS snippet (not shipped) that reads every
// <td>'s textContent off a <tr>, in column order — the only way these tests
// can tell "column 2 says what it should" apart from "column 2 exists".
const hlCellTexts = `
function hlCellTexts(tr) { return tr.children.map(function (td) { return td.textContent; }); }
`

// TestLadderRowRendersEveryColumnNotJustIndexAndDirectory is CRITICAL 1's
// fix: the round-1 guard only ever read tr.children[0] and [1] (index,
// directory). This asserts EVERY column — presence, writability, takeable,
// and the new Reason column (Important 5) — for BOTH table shapes (a real
// 2-row ladder, withDylibColumn=false, and the flat singles table,
// withDylibColumn=true, which carries the Weak marker — Important 3/5) —
// over rows that differ in presence/writable/takeable/weak, not just one
// fixed combination, so a verdict or presence computed wrong for even ONE
// cell cannot hide behind another row that happens to compute the same way.
func TestLadderRowRendersEveryColumnNotJustIndexAndDirectory(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/z', findings: [
  {dylib:'ladder.dylib', weak:false, search_dir:'/w1', exists:'absent',  dir_writable:'yes',     rpath_index:0, kind:'search-writable-missing', note:''},
  {dylib:'ladder.dylib', weak:false, search_dir:'/w2', exists:'present', dir_writable:'yes',     rpath_index:1, kind:'search-writable-present', note:'dylib present but its directory is writable'},
  {dylib:'libFoo.dylib', weak:true,  search_dir:'/s1', exists:'unknown', dir_writable:'no',      rpath_index:-1, kind:'weak-missing-writability-unknown', note:''},
  {dylib:'libBar.dylib', weak:false, search_dir:'/s2', exists:'absent',  dir_writable:'unknown', rpath_index:-1, kind:'writability-unknown', note:'whether this search directory is writable could not be determined'}
]};
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 2) { throw new Error('want 1 ladder table + 1 singles table, got ' + tables.length); }
var ladderRows = tables[0].children.slice(1).map(hlCellTexts);
var singlesRows = tables[1].children.slice(1).map(hlCellTexts);
console.log(JSON.stringify({ladderRows: ladderRows, singlesRows: singlesRows}));
`
	script := hlStubDOM + hlCellTexts + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	wantLadder := [][]string{
		{"0", "/w1", "○ absent", "yes", "takeable", "search-writable-missing"},
		{"1", "/w2", "● present", "yes", "not takeable", "dylib present but its directory is writable"},
	}
	wantSingles := [][]string{
		{"libFoo.dylib [weak]", "—", "/s1", "? unknown", "no", "could not say", "weak-missing-writability-unknown"},
		{"libBar.dylib", "—", "/s2", "○ absent", "unknown", "could not say", "whether this search directory is writable could not be determined"},
	}

	assert2DStrSlice(t, got, "ladderRows", wantLadder)
	assert2DStrSlice(t, got, "singlesRows", wantSingles)
}

func assert2DStrSlice(t *testing.T, got map[string]interface{}, key string, want [][]string) {
	t.Helper()
	raw, ok := got[key].([]interface{})
	if !ok {
		t.Fatalf("%s: not an array in harness output: %v", key, got[key])
	}
	if len(raw) != len(want) {
		t.Fatalf("%s has %d rows, want %d: %v", key, len(raw), len(want), raw)
	}
	for i, wantRow := range want {
		gotRowRaw, ok := raw[i].([]interface{})
		if !ok {
			t.Fatalf("%s[%d]: not an array: %v", key, i, raw[i])
		}
		if len(gotRowRaw) != len(wantRow) {
			t.Fatalf("%s[%d] has %d cells, want %d: %v", key, i, len(gotRowRaw), len(wantRow), gotRowRaw)
		}
		for c, wantCell := range wantRow {
			gotCell, _ := gotRowRaw[c].(string)
			if gotCell != wantCell {
				t.Errorf("%s[%d][%d] = %q, want %q", key, i, c, gotCell, wantCell)
			}
		}
	}
}

// TestDylibScanJSONRendersTheLadderEndToEnd is CRITICAL 2's fix: a real
// `dylibscan /bin/ls json` reply, through the REAL exported command, fed
// through the REAL renderCommandOutput — the only thing that can catch a
// JS field-name drift against the Go json: tags, or a renderer that
// returns outerHTML before appending anything to it (exactly the break the
// review demonstrated: "all seven tests passed" against an empty
// <div class="hl-reports"></div>).
//
// The DOM stub here is NOT the simple hlStubDOM the other tests use: its
// elements' outerHTML is a LIVE getter computed from the element's current
// children/textContent, the same as a real browser's — so a renderer that
// returns outerHTML too early gets back the serialization of whatever the
// element actually IS at that moment (empty), not a snapshot taken later.
// That is what makes "outerHTML returned before appending" visible here
// instead of passing by construction.
func TestDylibScanJSONRendersTheLadderEndToEnd(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("dylibscan's real JSON round-trip needs a Mach-O binary to scan; this host is not darwin")
	}

	cmd := reconcmd.NewDylibScanCommand()
	jsonOut, err := cmd.Execute(context.Background(), "/bin/ls json")
	if err != nil {
		t.Fatalf("dylibscan /bin/ls json: %v", err)
	}
	var probe []map[string]interface{}
	if err := json.Unmarshal([]byte(jsonOut), &probe); err != nil || len(probe) == 0 || len(probe[0]) == 0 {
		t.Fatalf("dylibscan /bin/ls json did not produce a real, non-empty report array: %v\n%s", err, jsonOut)
	}

	page := string(GraphHTML)
	const hlSerializingStub = `
function hlEscapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function hlSerialize(node) {
  var tag = node.tagName.toLowerCase();
  var cls = node.className ? ' class="' + node.className + '"' : '';
  var inner;
  if (node.children && node.children.length) {
    inner = node.children.map(hlSerialize).join('');
  } else {
    inner = hlEscapeHtml(node.textContent || '');
  }
  return '<' + tag + cls + '>' + inner + '</' + tag + '>';
}
function hlMakeSerializingEl(tag) {
  var el = { tagName: String(tag || 'div').toUpperCase(), className: '', textContent: '', children: [] };
  el.appendChild = function (c) { el.children.push(c); return c; };
  Object.defineProperty(el, 'outerHTML', { get: function () { return hlSerialize(el); } });
  return el;
}
globalThis.document = { createElement: hlMakeSerializingEl };
`
	var src strings.Builder
	src.WriteString(hlSerializingStub)
	src.WriteString(hlExtractAllWithConsts(t, page, append(append([]string{"escHtml"}, hlRealFuncs...), "renderDylibScanCli", "renderCommandOutput")))
	argCmd, _ := json.Marshal("dylibscan /bin/ls json")
	argOut, _ := json.Marshal(jsonOut)
	script := src.String() + "\nconsole.log(JSON.stringify({html: renderCommandOutput(" +
		string(argCmd) + "," + string(argOut) + ",'text')}));\n"

	got := pcRunNode(t, node, script)
	html, _ := got["html"].(string)
	if html == "" {
		t.Fatal("renderCommandOutput produced no output for a real dylibscan JSON reply")
	}
	if html == `<div class="hl-reports"></div>` {
		t.Fatal("renderDylibScanCli produced an EMPTY wrapper for a real, non-empty dylibscan JSON reply — " +
			"the reports were never appended before outerHTML was read")
	}
	for _, want := range []string{
		`class="hl-census"`,
		`class="hl-table"`,
		"/bin/ls",
		"/usr/lib", // the real search_dir dylibscan reports for /bin/ls's absolute dylib refs
		"candidate position(s)",
		"Library Validation", // IMPORTANT 6 (Task 10 review): the macOS legend must actually render here
	} {
		if !strings.Contains(html, want) {
			t.Errorf("real dylibscan JSON round-trip through renderCommandOutput is missing %q:\n%s", want, html)
		}
	}
	// IMPORTANT 6's OTHER direction: the Windows legend fragment must
	// NEVER appear under a macOS ladder — the exact anti-goal-1 trap
	// Task 10's hlLegend(platform) change exists to close, unpinned
	// until this review round.
	if strings.Contains(html, "SetDllDirectory") {
		t.Error("a macOS dylibscan ladder rendered the WINDOWS legend (SetDllDirectory) — " +
			"hlLegend's platform chooser leaked across pictures")
	}
	// A JS field-name drift against the Go json: tags (e.g. search_dir
	// renamed on either side) would not throw — every row would just
	// silently fall back to the "no search directory" placeholder and
	// "unknown" everywhere, structurally present and visibly wrong. The
	// real dependency path above (/usr/lib) is what actually catches that;
	// this is the cheaper, explicit version of the same check.
	if strings.Contains(html, "(no search directory)") && !strings.Contains(html, "/usr/lib") {
		t.Error("every row fell back to the no-search-directory placeholder — " +
			"field names likely drifted from the Go json: tags")
	}
}

// TestDylibScanNonArrayJSONFallsBackToSyntaxHighlighted closes the
// out-of-scope gap the round-2 review named: renderDylibScanCli's
// "valid JSON, nothing to ladder" branch had NO test at all on the
// macOS side (the Windows equivalent, TestWindowsLadderFallsBack…, was
// covered). A JSON reply that parses but is not an array (e.g. a single
// object, which `!Array.isArray` sends down the same path as an empty
// array) must reach the SAME syntax-highlighted fallback an
// unrecognised command's JSON output already gets, matching
// `hlFallbackHTML` called directly on the same bytes — not the plain
// `escHtml` downgrade IMPORTANT 7 closed.
//
// `[]` ITSELF stays plain, and that is also pinned here, directly: a
// length-2 string fails `rdLooksLikeJSON`'s own `s.length > 2` check for
// the `[` case, so an empty array correctly renders as plain escaped
// text — not a regression, the actual shape of the pre-existing
// heuristic, stated so a future reader does not "fix" it.
func TestDylibScanNonArrayJSONFallsBackToSyntaxHighlighted(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	src.WriteString(`
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`)
	src.WriteString(hlExtractAllWithConsts(t, page, append(append([]string{"escHtml"}, hlRealFuncs...), "renderDylibScanCli")))
	funcs := src.String()

	runFallback := func(raw string) string {
		t.Helper()
		argOut, _ := json.Marshal(raw)
		script := funcs + "\nconsole.log(JSON.stringify({got: renderDylibScanCli(" + string(argOut) +
			"), want: hlFallbackHTML(" + string(argOut) + ")}));\n"
		got := pcRunNode(t, node, script)
		gotHTML, _ := got["got"].(string)
		wantHTML, _ := got["want"].(string)
		if gotHTML != wantHTML {
			t.Errorf("dylibscan reply %q did not reach the shared fallback:\ngot:  %s\nwant: %s", raw, gotHTML, wantHTML)
		}
		return gotHTML
	}

	// A single object (not an array): JSON-shaped, not an array, so it
	// MUST reach the mono/syntax-highlighted branch.
	objHTML := runFallback(`{"error":"not an array"}`)
	if objHTML == "" {
		t.Fatal("renderDylibScanCli produced no output for a non-array JSON reply")
	}
	if !strings.Contains(objHTML, `class="term-output mono"`) {
		t.Errorf("a non-array JSON dylibscan reply is not syntax-highlighted (IMPORTANT 7): %s", objHTML)
	}
	rawObj := `{"error":"not an array"}`
	if objHTML == `<div class="term-output">`+ghtmlEscape(rawObj)+`</div>` {
		t.Error("non-array JSON dylibscan reply used the OLD plain-escaped form")
	}

	// `[]` itself: too short for rdLooksLikeJSON's own heuristic, so it
	// correctly stays plain — pinned as the EXISTING shape, not a thing
	// to "fix".
	emptyHTML := runFallback(`[]`)
	want := `<div class="term-output">` + ghtmlEscape(`[]`) + `</div>`
	if emptyHTML != want {
		t.Errorf("an empty-array dylibscan reply changed shape:\ngot:  %s\nwant: %s", emptyHTML, want)
	}
}

// TestTruncatedJSONStillGetsSyntaxHighlighted is review round 2's NEW
// IMPORTANT 2: `rdLooksLikeJSON` is a SHALLOW, shape-only heuristic that
// does not require successful parsing — `{"host":"X","findings":[{`
// FAILS `JSON.parse` but still reads as JSON-shaped to it, and the
// PRE-TASK dispatch syntax-highlighted exactly this shape for an
// unrecognised command. Both JSON-form renderers' `JSON.parse`-failure
// branch must reach the SAME `hlFallbackHTML`, not the plain `escHtml`
// downgrade — otherwise the comment claiming "falls back to the exact
// plain-text rendering the dispatch gave it before this case existed"
// is false in exactly this subset, which is what the round-1 comment
// actually said.
func TestTruncatedJSONStillGetsSyntaxHighlighted(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	const truncated = `{"host":"X","findings":[{`

	var probe map[string]interface{}
	if err := json.Unmarshal([]byte(truncated), &probe); err == nil {
		t.Fatalf("fixture %q unexpectedly parsed as valid JSON — this test's premise does not hold", truncated)
	}

	var src strings.Builder
	src.WriteString(`
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`)
	src.WriteString(dhExtractFull(t, page))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "renderDylibScanCli"))
	src.WriteString("\n")
	argOut, _ := json.Marshal(truncated)
	script := src.String() + "\nconsole.log(JSON.stringify({" +
		"dylibscan: renderDylibScanCli(" + string(argOut) + "), " +
		"dllhunt: renderDLLHuntCli(" + string(argOut) + ")}));\n"
	got := pcRunNode(t, node, script)

	for _, fnName := range []string{"dylibscan", "dllhunt"} {
		html, _ := got[fnName].(string)
		if html == "" {
			t.Fatalf("render%sCli produced no output for truncated-but-JSON-shaped text", fnName)
		}
		if !strings.Contains(html, `class="term-output mono"`) {
			t.Errorf("render%sCli's parse-failure branch did not syntax-highlight truncated-but-"+
				"JSON-shaped text (NEW IMPORTANT 2): %s", fnName, html)
		}
		if html == `<div class="term-output">`+ghtmlEscape(truncated)+`</div>` {
			t.Errorf("render%sCli's parse-failure branch used the OLD plain-escaped form for "+
				"truncated-but-JSON-shaped text", fnName)
		}
	}
}

// TestLadderGroupsByDylibAndWeakNotDylibAlone is IMPORTANT 3's fix: one
// install name can be TWO distinct refs (scanOne's refSet is keyed
// "name|weak") when a fat binary's slices disagree on LC_LOAD_DYLIB vs
// LC_LOAD_WEAK_DYLIB for the same name. Grouping on dylib name alone merges
// them into ONE table whose '#' column runs 0..N-1 TWICE — a search order
// no single architecture's dyld follows. Four findings: the same dylib
// name, two rpath positions each, once strong and once weak.
func TestLadderGroupsByDylibAndWeakNotDylibAlone(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/fatbin', findings: [
  {dylib:'@rpath/libFoo.dylib', weak:false, search_dir:'/aaa', exists:'absent', dir_writable:'no', rpath_index:0},
  {dylib:'@rpath/libFoo.dylib', weak:false, search_dir:'/bbb', exists:'absent', dir_writable:'no', rpath_index:1},
  {dylib:'@rpath/libFoo.dylib', weak:true,  search_dir:'/aaa', exists:'absent', dir_writable:'no', rpath_index:0},
  {dylib:'@rpath/libFoo.dylib', weak:true,  search_dir:'/bbb', exists:'absent', dir_writable:'no', rpath_index:1}
]};
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
var titles = hlFindAll(node, 'hl-ladder-title').map(function (d) { return d.textContent; });
var rowCounts = tables.map(function (tb) { return tb.children.length - 1; });
var idxSeqs = tables.map(function (tb) {
  return tb.children.slice(1).map(function (tr) { return tr.children[0].textContent; });
});
console.log(JSON.stringify({tableCount: tables.length, titles: titles, rowCounts: rowCounts, idxSeqs: idxSeqs}));
`
	script := hlStubDOM + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	tableCount, _ := got["tableCount"].(float64)
	if tableCount != 2 {
		t.Fatalf("tableCount = %v, want 2 (the weak and non-weak refs must NOT merge into one table): %v", tableCount, got)
	}
	assertStrSlice(t, got, "titles", []string{"@rpath/libFoo.dylib", "@rpath/libFoo.dylib [weak]"})

	rowCountsRaw, _ := got["rowCounts"].([]interface{})
	for i, want := range []float64{2, 2} {
		if len(rowCountsRaw) <= i {
			t.Fatalf("rowCounts = %v, want 2 tables of 2 rows each", got["rowCounts"])
		}
		if g, _ := rowCountsRaw[i].(float64); g != want {
			t.Errorf("rowCounts[%d] = %v, want %v (a merged table would show 4)", i, g, want)
		}
	}
	idxRaw, _ := got["idxSeqs"].([]interface{})
	for i, want := range [][]string{{"0", "1"}, {"0", "1"}} {
		row, _ := idxRaw[i].([]interface{})
		for j, w := range want {
			g, _ := row[j].(string)
			if g != w {
				t.Errorf("idxSeqs[%d][%d] = %q, want %q", i, j, g, w)
			}
		}
	}
}

// TestLadderSinglesTableOrderIsPreserved is IMPORTANT 4's fix: the round-1
// order fixture had zero singles and asserted only that ONE ladder table
// existed — a .reverse() on the singles list passed it. This fixture
// interleaves a real 2-row ladder's rows WITH three distinct single-position
// references (deliberately beyond what today's scanOne would ever produce —
// scanOne always keeps one ref's own fan-out contiguous — as an extra,
// stronger pin: the grouping must not depend on that contiguity to get the
// order right). Singles must render in the report's own relative order:
// alpha, beta, gamma — never reversed, never alphabetised.
func TestLadderSinglesTableOrderIsPreserved(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/w', findings: [
  {dylib:'sing1', search_dir:'/alpha', exists:'absent',  dir_writable:'no',  rpath_index:-1},
  {dylib:'ladderDylib', search_dir:'/l0', exists:'absent', dir_writable:'no', rpath_index:0},
  {dylib:'sing2', search_dir:'/beta',  exists:'present', dir_writable:'yes', rpath_index:-1},
  {dylib:'ladderDylib', search_dir:'/l1', exists:'absent', dir_writable:'no', rpath_index:1},
  {dylib:'sing3', search_dir:'/gamma', exists:'unknown', dir_writable:'unknown', rpath_index:-1}
]};
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 2) { throw new Error('want 1 ladder + 1 singles table, got ' + tables.length); }
var ladderDirs = tables[0].children.slice(1).map(function (tr) { return tr.children[1].textContent; });
var singlesDirs = tables[1].children.slice(1).map(function (tr) { return tr.children[2].textContent; });
console.log(JSON.stringify({ladderDirs: ladderDirs, singlesDirs: singlesDirs}));
`
	script := hlStubDOM + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	assertStrSlice(t, got, "ladderDirs", []string{"/l0", "/l1"})
	assertStrSlice(t, got, "singlesDirs", []string{"/alpha", "/beta", "/gamma"})
}

// TestLadderNeverProbedFindingsAreNotCountedAsPositions is IMPORTANT 2's
// fix: bare-name-ambiguous and rpath-no-search-path findings carry
// search_dir:"" and all-unknown states not because a look FAILED, but
// because there was NOTHING to probe. Folding them into "could not say"
// would misreport "we tried and could not tell" for a row that was never a
// position — and would also inflate the "candidate position(s)"
// denominator. One real position (takeable) plus two never-probed
// references.
func TestLadderNeverProbedFindingsAreNotCountedAsPositions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: '/bin/v', findings: [
  {dylib:'realpos', search_dir:'/r1', exists:'absent', dir_writable:'yes', rpath_index:-1},
  {dylib:'barename', search_dir:'', exists:'unknown', dir_writable:'unknown', rpath_index:-1, kind:'bare-name-ambiguous'},
  {dylib:'@rpath/noSearch.dylib', search_dir:'', exists:'unknown', dir_writable:'unknown', rpath_index:-1, kind:'rpath-no-search-path'}
]};
var node = huntLadder(report);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({text: census ? census.textContent : null}));
`
	script := hlStubDOM + hlExtractAllWithConsts(t, page, hlRealFuncs) + reportJS
	got := pcRunNode(t, node, script)

	text, _ := got["text"].(string)
	if text == "" {
		t.Fatal("huntLadder produced no .hl-census element")
	}
	for _, want := range []string{
		"1 candidate position(s): 1 takeable, 0 not takeable, 0 could not say",
		"2 reference(s) had no search directory",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("census %q does not say %q", text, want)
		}
	}
	for _, reject := range []string{"3 candidate position(s)", "2 could not say"} {
		if strings.Contains(text, reject) {
			t.Errorf("census %q wrongly says %q — never-probed references must not inflate "+
				"the denominator or be classified as a measurement that was taken", text, reject)
		}
	}
}

// TestPresenceGlyphMapping (Minor 1): the glyph-to-state mapping is load
// bearing in every row AND in the legend — swapping ● and ○ would invert
// present and absent everywhere, silently, and nothing else in this file
// would notice.
func TestPresenceGlyphMapping(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "hlPresenceGlyph")
	script := fn + "\nconsole.log(JSON.stringify({" +
		"present: hlPresenceGlyph('present'), absent: hlPresenceGlyph('absent'), " +
		"unknown: hlPresenceGlyph('unknown'), other: hlPresenceGlyph('bogus')}));\n"
	got := pcRunNode(t, node, script)
	want := map[string]string{"present": "●", "absent": "○", "unknown": "?", "other": "?"}
	for k, w := range want {
		g, _ := got[k].(string)
		if g != w {
			t.Errorf("hlPresenceGlyph(%s case) = %q, want %q", k, g, w)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────
// Task 10: the SAME ladder, for `dllhunt` (Windows), with the application
// directory as row 0 (spec §7.3/§7.3a/§7.5a).
//
// dllhunt's JSON (pkg/dllhunt.Report) is a DIFFERENT SHAPE from
// recon.DylibReport: one report for the whole host, many Findings, each
// pairing ONE trigger binary with ONE DLL and carrying its own
// SearchTrail. dhLadderRows (graph.gohtml) adapts one Finding into the
// {path, findings[]} shape huntLadder already knows how to draw; row 0 is
// synthesised THERE, in the renderer, from the Finding's own
// hijack_path/side_presence/writable — never emitted into pkg/dllhunt's
// SearchTrail — matching Finding.SearchTrail's own doc comment
// (pkg/dllhunt/dllhunt.go): "a renderer synthesises row 0 from those
// existing fields instead of this package duplicating that measurement
// into a second place it could drift from."
//
// dllhunt's Windows half (hunt_windows.go) is `//go:build windows` and
// cannot run on this darwin console (spec §5/§7.7) — every test below
// says, in its own comment, whether it exercises REAL execution (the
// darwin refusal path, or the real JS against hand-built-but-real-shaped
// data) or CONSTRUCTION (a dllhunt.Report built directly from the
// package's exported Go types, which still catches a json: tag rename on
// either side, but whose FINDING DATA was never measured on a real
// Windows host).
//
// ─── FIX ROUND 1: 1 Critical, 9 Important, 7 Minor ────────────────────────
//
// The lesson this round names explicitly: three of the FIRST round's own
// self-breaks landed ONE STEP SHORT of the behaviour they were aimed at —
// row 0's WRITABILITY axis was pinned, its PRESENCE axis was not; the
// selector's MEMBERSHIP was pinned, its ORDER was not; the legend TEXT was
// pinned, the legend's PLATFORM CHOOSER (whether `huntLadder` is ever
// called with the WRONG platform argument) was not. Every new test below
// says which gap it closes and, where a self-break demonstrates it, where
// that self-break landed relative to the tests that existed before it.
// ─────────────────────────────────────────────────────────────────────────

// dhSerializingDOM is hlStubDOM's heavier sibling, needed only by tests
// that call renderDLLHuntCli (or renderCommandOutput on a `dllhunt json`
// reply) DIRECTLY: both read `wrap.outerHTML` internally, and hlStubDOM's
// plain elements have no outerHTML at all. Elements' outerHTML here is a
// LIVE getter computed from the element's CURRENT children/textContent —
// the same shape Task 9's TestDylibScanJSONRendersTheLadderEndToEnd
// uses, and for the identical reason: a renderer that read outerHTML
// before appending everything would get back the serialization of
// whatever the element actually IS at that moment (empty), not a
// snapshot taken later, which is what makes "returned too early" visible
// here instead of passing by construction.
const dhSerializingDOM = `
function dhEscapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function dhSerialize(node) {
  var tag = node.tagName.toLowerCase();
  var cls = node.className ? ' class="' + node.className + '"' : '';
  var inner;
  if (node.children && node.children.length) {
    inner = node.children.map(dhSerialize).join('');
  } else {
    inner = dhEscapeHtml(node.textContent || '');
  }
  return '<' + tag + cls + '>' + inner + '</' + tag + '>';
}
function dhMakeEl(tag) {
  var el = { tagName: String(tag || 'div').toUpperCase(), className: '', textContent: '', children: [] };
  el.appendChild = function (c) { el.children.push(c); return c; };
  Object.defineProperty(el, 'outerHTML', { get: function () { return dhSerialize(el); } });
  return el;
}
globalThis.document = { createElement: dhMakeEl };
`

// dhRealFuncs is every function renderDLLHuntCli's own call graph adds on
// top of hlRealFuncs (Task 9), extracted from the SAME graph.gohtml these
// tests pin. Grown this round: dhDirOf/dhSameDir/dhRow0Note (IMPORTANT
// 2/4/5), dhGapsBlock/dhDroppedNote/dhIsLadderable (IMPORTANT 1/CRITICAL
// 1), and hlFallbackHTML plus its own dependents (IMPORTANT 7) — every
// test in this file now gets the FULL call graph regardless of which
// branch it happens to exercise, so a function missing from this list is
// never what makes a test pass.
var dhRealFuncs = append(append([]string{}, hlRealFuncs...),
	"dhDirOf", "dhSameDir", "dhRow0Note", "dhLadderRows",
	"dhMoreNote", "dhSevRank", "dhGapsBlock", "dhDroppedNote", "dhIsLadderable",
	"renderDLLHuntCli", "escHtml",
)

// dhExtractFull concatenates DH_LADDER_CAP, RD_JSON_TOKEN (needed by
// IMPORTANT 7's JSON-aware fallback — rdJsonRuns/rdJsonHTML/
// rdLooksLikeJSON) and every function dhRealFuncs names, extracted from
// the SAME graph.gohtml these tests pin — never a hand-copied duplicate,
// and never missing a dependency because one particular test's branch
// happened not to need it before.
func dhExtractFull(t *testing.T, page string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(extractJSConst(t, page, "DH_LADDER_CAP"))
	b.WriteString("\n")
	b.WriteString(hlExtractAllWithConsts(t, page, dhRealFuncs))
	return b.String()
}

// TestWindowsLadderPutsTheApplicationDirectoryFirst is the brief's named
// test (Step 1): given a Finding with hijack_path/side_presence/writable
// for the application directory, plus a search_trail starting at
// System32, the rendered ladder's row 0 is the application directory —
// and EVERY column of EVERY row is pinned (Task 9's review Lesson 1: a
// guard asserted on columns 0-1 alone let every row silently become
// "takeable" with a green suite), over a fixture that touches four of
// the nine presence×writability cells, not just one.
//
// IMPORTANT 2 (review round 1): hijack_path is the REAL joined file-path
// form `analyzeBinary` actually produces (`filepath.Join(dir, im.DLL)`),
// never a bare directory — every fixture in the FIRST round used a bare
// directory, which is a value the Go producer can never emit, and that
// is exactly what hid the Directory-cell-is-a-file-path defect.
func TestWindowsLadderPutsTheApplicationDirectoryFirst(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'version.dll', binary: 'svchost.exe',
  binary_path: 'C:\\Windows\\System32\\svchost.exe',
  hijack_path: 'C:\\Program Files\\App\\version.dll',
  side_presence: 'absent', writable: 'yes', confidence: 'confirmed',
  search_trail: [
    {index:0, dir:'C:\\Windows\\System32', presence:'present', writable:'yes', note:'', reason:''},
    {index:1, dir:'C:\\Windows\\System',   presence:'unknown', writable:'no',  note:'', reason:'look-failed'},
    {index:2, dir:'C:\\Windows',           presence:'absent',  writable:'unknown', note:'', reason:''},
    {index:3, dir:'C:\\Some\\PathEntry',   presence:'absent',  writable:'yes', note:'', reason:''}
  ]
};
var report = { path: 'C:\\Program Files\\App\\app.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 ladder table (one dylib, >1 row), got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
console.log(JSON.stringify({rows: rows}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	want := [][]string{
		{"0", `C:\Program Files\App`, "○ absent", "yes", "takeable",
			"application directory \u2014 the only position persist apply dll-proxy writes into" +
				` (drop: C:\Program Files\App\version.dll)`},
		{"1", `C:\Windows\System32`, "● present", "yes", "not takeable", ""},
		{"2", `C:\Windows\System`, "? unknown", "no", "could not say", "look-failed"},
		{"3", `C:\Windows`, "○ absent", "unknown", "could not say", ""},
		{"4", `C:\Some\PathEntry`, "○ absent", "yes", "takeable", ""},
	}
	assert2DStrSlice(t, got, "rows", want)
}

// TestWindowsLadderRowZeroUsesTheFindingsOwnWritabilityNotTheTrails is the
// brief's own "second case": row 0 must read f.writable/f.side_presence,
// NEVER a trail step's own writable/presence. The fixture is a
// deliberate SWAP TRAP: the application directory itself is NOT takeable
// (absent, but writable=no), while the very next rung (System32, as it
// is reported in this synthetic trail) WOULD read as takeable
// (absent, writable=yes) if its value leaked into row 0. A renderer that
// mixed the two axes up would make row 0 say "yes"/"takeable" instead of
// the correct "no"/"not takeable" — this fails loudly on exactly that
// swap, not just on a value happening to differ.
//
// SELF-BREAK, round 1 (confirmed again this round): setting row 0's
// dir_writable from `f.search_trail[0].writable || f.writable` instead
// of `f.writable` alone makes THIS test fail (rows[0][3] = "yes", want
// "no") while TestWindowsLadderPutsTheApplicationDirectoryFirst (above)
// stays green, because that fixture's app-dir writable and its first
// trail step's writable happen to be equal. The break landed OUTSIDE
// that first test's own discrimination and inside this one — which is
// exactly why this dedicated fixture exists as a SEPARATE test rather
// than folded into the first.
func TestWindowsLadderRowZeroUsesTheFindingsOwnWritabilityNotTheTrails(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'swaptrap.dll', binary: 'host.exe', binary_path: 'C:\\host.exe',
  hijack_path: 'C:\\App\\swaptrap.dll',
  side_presence: 'absent', writable: 'no',
  search_trail: [
    {index:0, dir:'C:\\Windows\\System32', presence:'absent', writable:'yes', note:'', reason:''}
  ]
};
var report = { path: 'C:\\host.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 ladder table, got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
console.log(JSON.stringify({rows: rows}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	want := [][]string{
		{"0", `C:\App`, "○ absent", "no", "not takeable",
			"application directory \u2014 the only position persist apply dll-proxy writes into" +
				` (drop: C:\App\swaptrap.dll)`},
		{"1", `C:\Windows\System32`, "○ absent", "yes", "takeable", ""},
	}
	assert2DStrSlice(t, got, "rows", want)
}

// TestWindowsLadderRowZeroUnknownPresenceIsNeverTakeable is IMPORTANT 8's
// fix: the first round pinned row 0's WRITABILITY axis with its swap
// trap above, but no fixture ever put `unknown` on row 0's PRESENCE axis
// — of the nine presence×writability cells, `writable=yes,
// presence=unknown` (the cell spec §7.5a calls "the case that most
// tempts the opposite choice") was not one of the five the Windows
// renderer had pinned. "Could not look at the application directory"
// must never render as a measured, free, takeable gap — anti-goal 1
// verbatim, at the ONE row an operator acts on.
func TestWindowsLadderRowZeroUnknownPresenceIsNeverTakeable(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	// dhLadderRows with an empty trail returns a SINGLE row (row 0
	// alone), which huntLadder's own grouping sends to the SINGLES table
	// (length 1 never qualifies for a ladder table), so this reads the
	// singles table's one row instead of assuming a ladder table exists.
	const findingJS = `
var finding = {
  dll: 'unreadable.dll', binary: 'svc.exe', binary_path: 'C:\\svc.exe',
  hijack_path: 'C:\\App\\unreadable.dll',
  side_presence: 'unknown', writable: 'yes',
  search_trail: []
};
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var singles = hlFindAll(node, 'hl-table');
if (singles.length !== 1) { throw new Error('want exactly 1 table (the singles table for a 1-row Finding), got ' + singles.length); }
var row = singles[0].children[1]; // [0] is the header
console.log(JSON.stringify({cells: hlCellTexts(row)}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	cellsRaw, ok := got["cells"].([]interface{})
	if !ok || len(cellsRaw) < 6 {
		t.Fatalf("row 0 did not render the expected singles-table columns: %v", got)
	}
	cells := make([]string, len(cellsRaw))
	for i, c := range cellsRaw {
		cells[i], _ = c.(string)
	}
	// Singles columns: Dylib/DLL, #, Directory, Present, Writable, Takeable, Reason
	if cells[3] != "? unknown" {
		t.Errorf("presence cell = %q, want %q", cells[3], "? unknown")
	}
	if cells[5] != "could not say" {
		t.Errorf("takeable cell = %q, want %q — an unknown application-directory presence must "+
			"NEVER read as a free takeable gap (IMPORTANT 8)", cells[5], "could not say")
	}
}

// TestWindowsLadderRowZeroUnknownWritabilityIsNeverTakeable is IMPORTANT
// 8's companion cell: `side_presence=absent, writable=unknown` at row 0
// specifically (not merely somewhere in a trail, which the big fixture
// above already covers at rung 3) — the DACL walk for the application
// directory itself failed, and that must read "could not say", never a
// confident verdict in either direction.
func TestWindowsLadderRowZeroUnknownWritabilityIsNeverTakeable(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'dacl.dll', binary: 'svc.exe', binary_path: 'C:\\svc.exe',
  hijack_path: 'C:\\App\\dacl.dll',
  side_presence: 'absent', writable: 'unknown',
  search_trail: []
};
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var singles = hlFindAll(node, 'hl-table');
if (singles.length !== 1) { throw new Error('want exactly 1 table, got ' + singles.length); }
var row = singles[0].children[1];
console.log(JSON.stringify({cells: hlCellTexts(row)}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)
	cellsRaw, ok := got["cells"].([]interface{})
	if !ok || len(cellsRaw) < 6 {
		t.Fatalf("row 0 did not render the expected singles-table columns: %v", got)
	}
	cells := make([]string, len(cellsRaw))
	for i, c := range cellsRaw {
		cells[i], _ = c.(string)
	}
	if cells[4] != "unknown" {
		t.Errorf("writable cell = %q, want %q", cells[4], "unknown")
	}
	if cells[5] != "could not say" {
		t.Errorf("takeable cell = %q, want %q — an unknown application-directory writability "+
			"must NEVER read as a free takeable gap (IMPORTANT 8)", cells[5], "could not say")
	}
}

// TestWindowsLadderRowZeroConfidenceSuffixOnlyForIndeterminate is
// RESIDUAL I5 (review round 2): IMPORTANT 5's own test set
// `Confidence: 'indeterminate'` and checked the suffix is PRESENT, but
// nothing asserted a CONFIRMED finding LACKS it — so
// `f.confidence === 'indeterminate'` weakened to `f.confidence !== 'confirmed'`
// (which also fires for "", undefined, or any future third value) would
// stay green against every fixture that only ever sets one of the two
// known strings. Three cases in one test: 'confirmed' (no suffix),
// ” /omitted (no suffix — the zero value, "not applicable", must not
// be read as "indeterminate" either), and 'indeterminate' (suffix
// present) — named BEFORE running, per this round's own discipline:
// the property is "the suffix tracks the exact string 'indeterminate',
// not its complement of 'confirmed'", and this test is what should
// catch a widened comparison.
func TestWindowsLadderRowZeroConfidenceSuffixOnlyForIndeterminate(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	noteFor := func(confidenceJS string) string {
		t.Helper()
		findingJS := `
var finding = {
  dll: 'conf.dll', binary: 'svc.exe', binary_path: 'C:\\svc.exe',
  hijack_path: 'C:\\App\\conf.dll',
  side_presence: 'absent', writable: 'yes'` + confidenceJS + `,
  search_trail: []
};
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var singles = hlFindAll(node, 'hl-table');
if (singles.length !== 1) { throw new Error('want exactly 1 table, got ' + singles.length); }
var row = singles[0].children[1];
console.log(JSON.stringify({cells: hlCellTexts(row)}));
`
		script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
		got := pcRunNode(t, node, script)
		cellsRaw, ok := got["cells"].([]interface{})
		if !ok || len(cellsRaw) < 7 {
			t.Fatalf("row 0 did not render the expected singles-table columns: %v", got)
		}
		note, _ := cellsRaw[6].(string)
		return note
	}

	if n := noteFor(", confidence: 'confirmed'"); strings.Contains(n, "INDETERMINATE") {
		t.Errorf("a CONFIRMED finding's row 0 carries the INDETERMINATE suffix: %q", n)
	}
	if n := noteFor(""); strings.Contains(n, "INDETERMINATE") {
		t.Errorf("a finding with NO confidence field (the zero value) carries the INDETERMINATE suffix: %q", n)
	}
	if n := noteFor(", confidence: 'indeterminate'"); !strings.Contains(n, "INDETERMINATE") {
		t.Errorf("an INDETERMINATE finding's row 0 is missing the suffix: %q", n)
	}
}

// TestWindowsLadderDuplicateDirectoryIsNotDoubleCounted is IMPORTANT 4's
// fix: most of dllhunt's triggers are services and scheduled tasks
// pointing at System32 binaries, so the TRIGGER BINARY'S OWN directory
// (row 0) is frequently the SAME directory as one of the trail's own
// entries. The harmful case is exactly the one this tool exists to
// find: an unprivileged-writable System32 must report ONE takeable
// position, not two.
func TestWindowsLadderDuplicateDirectoryIsNotDoubleCounted(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'version.dll', binary: 'svchost.exe', binary_path: 'C:\\Windows\\System32\\svchost.exe',
  hijack_path: 'C:\\Windows\\System32\\version.dll',
  side_presence: 'absent', writable: 'yes',
  search_trail: [
    {index:0, dir:'C:\\Windows\\System32', presence:'absent', writable:'yes', note:'', reason:''},
    {index:1, dir:'C:\\Windows\\System',   presence:'absent', writable:'no',  note:'', reason:''}
  ]
};
var report = { path: 'C:\\Windows\\System32\\svchost.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 table, got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({rows: rows, census: census ? census.textContent : null}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	// Exactly TWO rows: row 0 (System32, carrying the fold-in note) and
	// the System directory. The DUPLICATE System32 trail entry (rung 1)
	// must NOT appear as its own row, and the surviving row's rung
	// number is its OWN true position (2) — a gap at rung 1 is honest
	// (it is not renumbered to hide the fold), per Minor 1's own rule
	// that rung numbers read step.index literally.
	want := [][]string{
		{"0", `C:\Windows\System32`, "○ absent", "yes", "takeable",
			"application directory \u2014 the only position persist apply dll-proxy writes into" +
				` (drop: C:\Windows\System32\version.dll) (also search-order position 1: the SAME directory as row 0 ` +
				"\u2014 not drawn twice, not counted twice)"},
		{"2", `C:\Windows\System`, "○ absent", "no", "not takeable", ""},
	}
	assert2DStrSlice(t, got, "rows", want)

	census, _ := got["census"].(string)
	if !strings.Contains(census, "2 candidate position(s): 1 takeable, 1 not takeable, 0 could not say") {
		t.Errorf("census %q counted the duplicated System32 directory twice, want exactly 2 positions (1 takeable): %s",
			census, census)
	}
	if strings.Contains(census, "3 candidate position(s)") {
		t.Errorf("census %q double-counted the duplicate directory", census)
	}
}

// TestWindowsLadderFoldedRowKeepsTheFindingsOwnMeasurementNotTheSteps is
// FALSIFICATION 1 (review round 3): IMPORTANT 4's own correctness
// condition — "when a trail step folds into row 0, row 0 keeps the
// finding's own application-directory measurement; the folded step's
// axes are discarded" — had NEVER been tested, because every existing
// fold fixture (including the one directly above) spelled
// `step.writable === f.writable` and `step.presence === f.side_presence`
// identically, so a bug that made row 0 ADOPT the folded step's own
// axes instead of keeping the finding's would pass every test in the
// package. This fixture deliberately sets the folded step's axes to the
// OPPOSITE verdict from the finding's own (finding: absent/yes →
// takeable; step: present/no → not takeable) — exactly the shape the
// review traced as realistic (a lowercase registry `ImagePath` against
// a `%WINDIR%`-cased trail step) — so a row-0-adopts-the-step mistake
// inverts the ONE actionable position in the census, where this test
// cannot miss it.
func TestWindowsLadderFoldedRowKeepsTheFindingsOwnMeasurementNotTheSteps(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'version.dll', binary: 'svchost.exe', binary_path: 'C:\\windows\\system32\\svchost.exe',
  hijack_path: 'C:\\windows\\system32\\version.dll',
  side_presence: 'absent', writable: 'yes',
  search_trail: [
    {index:0, dir:'C:\\Windows\\System32', presence:'present', writable:'no', note:'', reason:''}
  ]
};
var report = { path: 'C:\\windows\\system32\\svchost.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 table, got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({rows: rows, census: census ? census.textContent : null}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	rowsRaw, ok := got["rows"].([]interface{})
	if !ok || len(rowsRaw) != 1 {
		t.Fatalf("want exactly 1 row (the fold leaves only row 0), got: %v", got)
	}
	row0, _ := rowsRaw[0].([]interface{})
	// This fold leaves exactly ONE row for the whole finding, so
	// `huntLadder`'s own grouping sends it to the SINGLES table (a
	// ladder table requires >1 row), which carries the leading DLL
	// column: [DLL, #, Directory, Present, Writable, Takeable, Reason].
	presence, _ := row0[3].(string)
	writable, _ := row0[4].(string)
	takeable, _ := row0[5].(string)
	// The FINDING's own axes (absent/yes), never the folded step's
	// (present/no) — if row 0 ever adopts the step's measurement
	// instead, this reads "● present / no / not takeable".
	if presence != "○ absent" {
		t.Errorf("row 0 presence = %q, want %q (the FINDING's own side_presence, not the folded step's)", presence, "○ absent")
	}
	if writable != "yes" {
		t.Errorf("row 0 writable = %q, want %q (the FINDING's own writable, not the folded step's)", writable, "yes")
	}
	if takeable != "takeable" {
		t.Errorf("row 0 takeable = %q, want %q — the folded step's opposite verdict (present/no, not "+
			"takeable) must NOT override the finding's own measured absent/yes", takeable, "takeable")
	}

	census, _ := got["census"].(string)
	if !strings.Contains(census, "1 candidate position(s): 1 takeable, 0 not takeable, 0 could not say") {
		t.Errorf("census %q does not say 1 takeable — the one actionable position inverted silently "+
			"if the folded step's axes leaked into row 0: %s", census, census)
	}
	if strings.Contains(census, "0 takeable") {
		t.Errorf("census %q says 0 takeable — the folded step's axes overrode the finding's own: %s", census, census)
	}
}

// TestWindowsLadderDuplicateDirectoryFoldIsCaseInsensitiveOnARealisticHost
// is FALSIFICATION 1's fix (review round 2): the PRECEDING fixture
// spells row 0's directory and the trail's with IDENTICAL casing, which
// pins the fold's *existence* but — a self-break confirmed — not the
// documented property (`dhSameDir`'s own comment: "case-insensitive")
// that makes it work on a REAL host. A service's registry `ImagePath`
// is stored (and reported by this hunt) lowercase —
// `C:\windows\system32\svchost.exe` — while the trail is built from
// `winJoin(os.Getenv("WINDIR"), "System32")`, which is
// `C:\Windows\System32`. Same directory, different case; IMPORTANT 4's
// double-count returns if the fold ever stops being case-insensitive.
func TestWindowsLadderDuplicateDirectoryFoldIsCaseInsensitiveOnARealisticHost(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'version.dll', binary: 'svchost.exe', binary_path: 'C:\\windows\\system32\\svchost.exe',
  hijack_path: 'C:\\windows\\system32\\version.dll',
  side_presence: 'absent', writable: 'yes',
  search_trail: [
    {index:0, dir:'C:\\Windows\\System32', presence:'absent', writable:'yes', note:'', reason:''}
  ]
};
var report = { path: 'C:\\windows\\system32\\svchost.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 table, got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
var census = hlFindAll(node, 'hl-census')[0];
var title = hlFindAll(node, 'hl-ladder-title')[0];
console.log(JSON.stringify({rowCount: rows.length, census: census ? census.textContent : null, title: title ? title.textContent : null}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	rowCount, _ := got["rowCount"].(float64)
	if rowCount != 1 {
		t.Fatalf("rendered %v row(s), want exactly 1 (lowercase registry ImagePath and "+
			"%%WINDIR%%-cased trail entry are the SAME directory and must fold): %v", rowCount, got)
	}
	census, _ := got["census"].(string)
	if !strings.Contains(census, "1 candidate position(s): 1 takeable, 0 not takeable, 0 could not say") {
		t.Errorf("census %q double-counted a case-differing duplicate — the harmful case IMPORTANT 4 "+
			"names (an unprivileged-writable System32 reporting two takeable positions for one) is back: %s",
			census, census)
	}
	// M2 (review round 2): this IS the "all-folded" case — the entire
	// trail collapsed into row 0, so an order WAS enumerated, and the
	// singles title must not claim otherwise ("no search order to
	// draw"/"could be enumerated" would both be false here).
	title, _ := got["title"].(string)
	if strings.Contains(title, "no search order") {
		t.Errorf("singles title %q claims no search order existed for a reference whose trail "+
			"fully folded into row 0 — an order WAS enumerated; the fold is why only one row is left", title)
	}
	if !strings.Contains(title, "1 single-position reference(s)") {
		t.Errorf("singles title %q does not state the row count: %s", title, title)
	}
}

// TestWindowsLadderRungOneNeedNotBeSystem32 is IMPORTANT 3's fix: an
// unset %WINDIR% drops the System32/System/%WINDIR% triad ENTIRELY
// (orderedSearchDirs, pkg/dllhunt/paths.go), so the trail's own index 0
// can be a machine-PATH entry — rung 1 of this ladder, right after row
// 0, is NOT guaranteed to be System32, and the rendered rung number must
// not imply it is the loader's complete order either.
func TestWindowsLadderRungOneNeedNotBeSystem32(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'short.dll', binary: 'svc.exe', binary_path: 'C:\\svc.exe',
  hijack_path: 'C:\\App\\short.dll',
  side_presence: 'absent', writable: 'yes',
  search_trail: [
    {index:0, dir:'C:\\Tools', presence:'absent', writable:'no', note:'', reason:''}
  ]
};
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 table, got ' + tables.length); }
var rows = tables[0].children.slice(1).map(hlCellTexts);
var legend = hlFindAll(node, 'hl-legend')[0];
console.log(JSON.stringify({rows: rows, legendText: legend ? legend.textContent : null}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	want := [][]string{
		{"0", `C:\App`, "○ absent", "yes", "takeable",
			"application directory \u2014 the only position persist apply dll-proxy writes into" +
				` (drop: C:\App\short.dll)`},
		{"1", `C:\Tools`, "○ absent", "no", "not takeable", ""},
	}
	assert2DStrSlice(t, got, "rows", want)

	legendText, _ := got["legendText"].(string)
	for _, want := range []string{"RUNG NUMBERS", "rung 1 can be a machine-PATH entry"} {
		if !strings.Contains(legendText, want) {
			t.Errorf("windows legend %q does not warn that a rung number is not the loader's full order (IMPORTANT 3): missing %q",
				legendText, want)
		}
	}
}

// TestWindowsLadderRowZeroWithNoDirectorySeparatorShowsPlaceholder is
// review round 2's NEW IMPORTANT 1, first degenerate form: a RELATIVE
// hijack_path with no directory separator at all — reachable from the
// real producer when `dllhunt --target app.exe` runs from the binary's
// own directory (`hunt_windows.go:581`'s `h.opts.Target` verbatim,
// `filepath.Dir` → "." → `filepath.Join(".", "version.dll")` →
// "version.dll", no separator). The Directory cell must show the
// EXISTING "(no search directory)" placeholder, never the bare file
// name — a file name in a cell headed "Directory" is IMPORTANT 2
// verbatim, the defect this whole round-1 fix existed to close. The
// full string must still be visible, in the note's own "drop:" text.
//
// REVIEW ROUND 3's CRITICAL: pinning the CELLS is not enough — the
// placeholder's own value used to BE the empty string, which
// `huntLadder`'s shared census/grouping logic reads as "never probed at
// all" and excludes from the position count, even though this row
// carries a REAL measurement (`side_presence`/`writable`, both set).
// The round-2 version of this test read `cells[2]`/`cells[6]` and NEVER
// the census — exactly the shape this fix round exists to close one
// level up. Both degenerate forms that collapse to an empty slice — no
// separator at all ("version.dll") AND a bare LEADING separator with
// nothing before it ("\version.dll", `s.slice(0, 0)` is also "") — are
// pinned here, each asserting the census counts the row as ONE
// candidate position and the correct verdict (absent+yes → takeable),
// never zero positions.
func TestWindowsLadderRowZeroWithNoDirectorySeparatorShowsPlaceholder(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	run := func(hijackPath string) (cells []string, census string) {
		t.Helper()
		findingJS := `
var finding = {
  dll: 'version.dll', binary: 'app.exe', binary_path: 'app.exe',
  hijack_path: ` + fmt.Sprintf("%q", hijackPath) + `,
  side_presence: 'absent', writable: 'yes',
  search_trail: []
};
var report = { path: 'app.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var singles = hlFindAll(node, 'hl-table');
if (singles.length !== 1) { throw new Error('want exactly 1 table, got ' + singles.length); }
var row = singles[0].children[1];
var censusEl = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({cells: hlCellTexts(row), census: censusEl ? censusEl.textContent : null}));
`
		script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
		got := pcRunNode(t, node, script)
		cellsRaw, ok := got["cells"].([]interface{})
		if !ok || len(cellsRaw) < 7 {
			t.Fatalf("row 0 did not render the expected singles-table columns for %q: %v", hijackPath, got)
		}
		cells = make([]string, len(cellsRaw))
		for i, c := range cellsRaw {
			cells[i], _ = c.(string)
		}
		census, _ = got["census"].(string)
		return cells, census
	}

	check := func(hijackPath, dropWant string) {
		t.Helper()
		cells, census := run(hijackPath)
		// Singles columns: DLL, #, Directory, Present, Writable, Takeable, Reason
		if cells[2] != "(no search directory)" {
			t.Errorf("%q: directory cell = %q, want the placeholder %q — a bare file name in a "+
				"cell headed Directory is IMPORTANT 2 all over again", hijackPath, cells[2], "(no search directory)")
		}
		if !strings.Contains(cells[6], dropWant) {
			t.Errorf("%q: reason cell %q does not keep the full path in the note", hijackPath, cells[6])
		}
		// CRITICAL (review round 3): the census must count this as ONE
		// candidate position, takeable — never zero. A census that says
		// "0 candidate position(s)" while the row directly below it says
		// "takeable" is the self-contradiction this fix exists to close.
		if !strings.Contains(census, "1 candidate position(s): 1 takeable, 0 not takeable, 0 could not say") {
			t.Errorf("%q: census %q dropped a measured position out of the count — want "+
				"1 candidate position(s): 1 takeable", hijackPath, census)
		}
		if strings.Contains(census, "0 candidate position(s)") {
			t.Errorf("%q: census %q says ZERO candidate positions while the row says takeable — "+
				"the headline contradicts the row directly below it", hijackPath, census)
		}
		if strings.Contains(census, "had no search directory at all") {
			t.Errorf("%q: census %q counted a MEASURED row as never-probed", hijackPath, census)
		}
	}

	check("version.dll", "drop: version.dll")
	check(`\version.dll`, `drop: \version.dll`)
}

// TestWindowsLadderRowZeroAtDriveRootKeepsTheBackslash is review round
// 2's NEW IMPORTANT 1, second degenerate form: a hijack_path sitting
// directly at a drive's root ("C:\version.dll") must render the
// Directory cell as "C:\" — WITH the separator. "C:" (without it) means
// something ELSE in Windows path syntax: "the current directory on
// drive C", a different, unspecified directory, not the root — and
// C:\'s default DACL grants Authenticated Users create-file rights, so
// rendering a genuinely takeable position with a path that does not
// denote it is worse than cosmetic.
// TestWindowsLadderRowZeroAtDriveRootKeepsTheBackslash is review round
// 2's NEW IMPORTANT 1, second degenerate form, EXTENDED in review round
// 3's IMPORTANT 1 to the two additional namespaces reachable from the
// real producer: a hijack_path sitting directly at a drive's root must
// render the Directory cell WITH the separator, in EVERY namespace that
// can reach this function —
//
//   - the plain root ("C:\version.dll" → "C:\"): "C:" (without the
//     separator) means something ELSE in Windows path syntax — "the
//     current directory on drive C", a different, unspecified
//     directory — while "C:\" is the actual root, and C:\'s default
//     DACL grants Authenticated Users create-file rights, so rendering
//     a genuinely takeable position with a path that does not denote it
//     is worse than cosmetic.
//   - the extended-length root ("\\?\C:\version.dll" → "\\?\C:\"):
//     round 2's fix guarded only the WHOLE sliced string against the
//     plain "X:" shape, so a `\\?\`-prefixed path sliced to "\\?\C:"
//     and matched NEITHER guard — worse than the plain case, because
//     under `\\?\` semantics the bare form is not even a legal path at
//     all (no normalisation is applied), so it denotes nothing.
//   - the device-namespace root ("\\.\C:\version.dll" → "\\.\C:\"):
//     the identical shape, one prefix spelling later.
//
// Each case also pins the CENSUS (review round 3's CRITICAL, applied
// here too): a drive-root path never collapses to the empty string in
// `dhDirOf` (it always has a separator), so this axis of the Critical
// fix was never actually broken for these forms — asserting it anyway
// is what proves that, rather than assuming it.
func TestWindowsLadderRowZeroAtDriveRootKeepsTheBackslash(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	check := func(hijackPath, wantDir string) {
		t.Helper()
		findingJS := `
var finding = {
  dll: 'version.dll', binary: 'app.exe', binary_path: 'C:\\app.exe',
  hijack_path: ` + fmt.Sprintf("%q", hijackPath) + `,
  side_presence: 'absent', writable: 'yes',
  search_trail: []
};
var report = { path: 'C:\\app.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var singles = hlFindAll(node, 'hl-table');
if (singles.length !== 1) { throw new Error('want exactly 1 table, got ' + singles.length); }
var row = singles[0].children[1];
var censusEl = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({cells: hlCellTexts(row), census: censusEl ? censusEl.textContent : null}));
`
		script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
		got := pcRunNode(t, node, script)
		cellsRaw, ok := got["cells"].([]interface{})
		if !ok || len(cellsRaw) < 7 {
			t.Fatalf("%q: row 0 did not render the expected singles-table columns: %v", hijackPath, got)
		}
		cells := make([]string, len(cellsRaw))
		for i, c := range cellsRaw {
			cells[i], _ = c.(string)
		}
		if cells[2] != wantDir {
			t.Errorf("%q: directory cell = %q, want %q (WITH the separator — the bare form "+
				"denotes something else, or nothing, in this namespace)", hijackPath, cells[2], wantDir)
		}
		census, _ := got["census"].(string)
		if !strings.Contains(census, "1 candidate position(s): 1 takeable, 0 not takeable, 0 could not say") {
			t.Errorf("%q: census %q is not 1 takeable position", hijackPath, census)
		}
	}

	check(`C:\version.dll`, `C:\`)
	check(`\\?\C:\version.dll`, `\\?\C:\`)
	check(`\\.\C:\version.dll`, `\\.\C:\`)
}

// TestWindowsLadderLegendNamesWindowsLimitsNotMacOSOnes is THE trap this
// task's own design introduces and must close: huntLadder (Task 9)
// appends hlLegend() UNCONDITIONALLY, and that text is dyld's own named
// limits — "Library Validation", "DYLD_*", "codesign" — which mean
// NOTHING under a Windows DLL search-order ladder. Rendering the wrong
// legend under a real picture is anti-goal 1's shape one layer up: a
// limit drawn that is not the limit this picture actually has. This
// pins BOTH directions: the Windows legend names §7.3/§7.3a's own
// limits (plus M4's API-sets addition), and it does NOT carry the
// macOS-only vocabulary.
func TestWindowsLadderLegendNamesWindowsLimitsNotMacOSOnes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	script := hlStubDOM + extractJSFunc(t, page, "hlPresenceGlyph") + "\n" +
		extractJSFunc(t, page, "hlLegend") +
		"\nvar el = hlLegend('windows');\nconsole.log(JSON.stringify({text: el.textContent}));\n"
	got := pcRunNode(t, node, script)
	text, _ := got["text"].(string)
	if text == "" {
		t.Fatal("hlLegend('windows') produced no text")
	}
	for _, want := range []string{
		"SetDllDirectory", "KnownDLLs", "SxS", "CURRENT DIRECTORY", "per-user PATH", ".local",
		"API sets", // Minor 4: named beside KnownDLLs, which analyzeBinary skips for the same reason
	} {
		if !strings.Contains(text, want) {
			t.Errorf("windows legend %q does not name %q", text, want)
		}
	}
	for _, reject := range []string{"DYLD_", "Library Validation", "codesign"} {
		if strings.Contains(text, reject) {
			t.Errorf("windows legend %q wrongly carries the macOS-only term %q", text, reject)
		}
	}
}

// TestWindowsLadderEndToEndLegendIsWindowsOnlyNotMacOS is IMPORTANT 6's
// fix, the DIRECTION the first round left completely unpinned: no test
// ever asserted legend text through `huntLadder`/`renderDLLHuntCli`
// itself — both legend tests called `hlLegend(...)` DIRECTLY. So
// hard-coding `hlLegend('windows')` inside huntLadder (painting the
// Windows legend under EVERY macOS dylibscan ladder too) and dropping
// the argument entirely (painting the macOS legend under every Windows
// ladder) BOTH passed every test in the first round. This goes through
// the REAL renderDLLHuntCli end-to-end and checks both directions.
func TestWindowsLadderEndToEndLegendIsWindowsOnlyNotMacOS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": []map[string]interface{}{
			{
				"dll": "x.dll", "binary": "svc.exe", "hijack_path": `C:\App\x.dll`,
				"side_presence": "absent", "writable": "yes",
			},
		},
	})
	if !strings.Contains(html, "SetDllDirectory") {
		t.Error("a real dllhunt ladder, through renderDLLHuntCli, did not carry the Windows legend")
	}
	if strings.Contains(html, "Library Validation") || strings.Contains(html, "DYLD_") {
		t.Error("a real dllhunt ladder, through renderDLLHuntCli, carried the macOS legend — " +
			"the platform argument did not reach huntLadder")
	}
}

// TestLegendStillDefaultsToTheMacOSTextWithNoArgument guards the OTHER
// direction of the same change: Task 9's own TestLadderLegendNamesTheLimitsItDoesNotDraw
// calls hlLegend() with NO argument at all, and recon.DylibReport's own
// JSON never carries a `platform` field — so hlLegend(undefined) must
// still produce the ORIGINAL macOS text, unchanged, or that already-landed
// test (and the real dylibscan ladder) silently regresses the moment this
// task's platform parameter is added.
func TestLegendStillDefaultsToTheMacOSTextWithNoArgument(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	script := hlStubDOM + extractJSFunc(t, page, "hlPresenceGlyph") + "\n" +
		extractJSFunc(t, page, "hlLegend") +
		"\nvar el = hlLegend();\nconsole.log(JSON.stringify({text: el.textContent}));\n"
	got := pcRunNode(t, node, script)
	text, _ := got["text"].(string)
	for _, want := range []string{"Library Validation", "DYLD_", "DYLD_FALLBACK_LIBRARY_PATH", "codesign"} {
		if !strings.Contains(text, want) {
			t.Errorf("hlLegend() with no argument changed shape — missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, "SetDllDirectory") || strings.Contains(text, "KnownDLLs") ||
		strings.Contains(text, "RUNG NUMBERS") {
		t.Errorf("hlLegend() with no argument picked up Windows-only text: %s", text)
	}
}

// dhSyntheticFindings builds n distinct, always-laddered findings as the
// raw map shape dllhunt's own JSON tags produce, for tests that only care
// about the SELECTOR (how many ladders render, and what the cap note
// says) rather than any one row's content. hijack_path is the REAL joined
// FILE-path form (IMPORTANT 2) — `C:\AppNNN\libNNN.dll` — so dhDirOf's
// own extraction is exercised by every caller of this helper, not bypassed
// by a bare-directory shortcut.
func dhSyntheticFindings(n int) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, map[string]interface{}{
			"dll":           fmt.Sprintf("lib%03d.dll", i),
			"binary":        "svchost.exe",
			"binary_path":   `C:\Windows\System32\svchost.exe`,
			"hijack_path":   fmt.Sprintf(`C:\App%03d\lib%03d.dll`, i, i),
			"side_presence": "absent",
			"writable":      "yes",
			"search_trail": []map[string]interface{}{
				{"index": 0, "dir": `C:\Windows\System32`, "presence": "absent", "writable": "no"},
			},
		})
	}
	return out
}

// dhLadderCap reads DH_LADDER_CAP's real value out of the shipped page —
// never a hand-copied number that could silently drift from it.
func dhLadderCap(t *testing.T, page string) int {
	t.Helper()
	line := extractJSConst(t, page, "DH_LADDER_CAP")
	digits := regexp.MustCompile(`\d+`).FindString(line)
	n, err := strconv.Atoi(digits)
	if err != nil || n <= 0 {
		t.Fatalf("could not parse a positive DH_LADDER_CAP out of %q", line)
	}
	return n
}

func dhRunRenderDLLHuntCli(t *testing.T, node, page string, rep map[string]interface{}) string {
	t.Helper()
	repJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	outArg, err := json.Marshal(string(repJSON))
	if err != nil {
		t.Fatal(err)
	}
	script := dhSerializingDOM + dhExtractFull(t, page) +
		"\nconsole.log(JSON.stringify({html: renderDLLHuntCli(" + string(outArg) + ")}));\n"
	got := pcRunNode(t, node, script)
	html, _ := got["html"].(string)
	return html
}

// TestWindowsLadderSelectorCapsAndStatesHowMany is this task's answer to
// spec §9's open selector question: more findings than DH_LADDER_CAP must
// render EXACTLY DH_LADDER_CAP ladders (reusing Go's own severity/verified
// ordering — sortFindings, dllhunt.go — rather than drawing one table per
// finding, which a real "139 findings" hunt would turn into a wall nobody
// reads), and must say HONESTLY how many were not shown and how to narrow
// to see them, rather than silently dropping the rest.
//
// IMPORTANT 9 (review round 1): the ORIGINAL round of this test pinned
// only MEMBERSHIP (which findings appear) — `.slice(0, CAP).reverse()`
// passes every check that existed, because reversing a set changes its
// ORDER, not its membership, and the selector's entire justification is
// that it reuses sortFindings' decision. This round adds an explicit
// ORDER assertion: the first-shown finding's marker must appear BEFORE
// the last-shown finding's marker in the rendered HTML.
func TestWindowsLadderSelectorCapsAndStatesHowMany(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	capN := dhLadderCap(t, page)
	total := capN + 3

	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": dhSyntheticFindings(total),
	})
	if html == "" {
		t.Fatal("renderDLLHuntCli produced no output for a non-empty findings array")
	}
	if gotTables := strings.Count(html, `class="hl-report"`); gotTables != capN {
		t.Fatalf("rendered %d ladder report(s), want exactly DH_LADDER_CAP=%d: %s", gotTables, capN, html)
	}
	wantNote := fmt.Sprintf("showing %d of %d", capN, total)
	if !strings.Contains(html, wantNote) {
		t.Errorf("html does not say %q (the honest cap statement): %s", wantNote, html)
	}
	if !strings.Contains(html, "--target") || !strings.Contains(html, "--only") {
		t.Error("the cap note does not point the operator at a way to see the rest")
	}
	if !strings.Contains(html, "--lpe-only") {
		t.Error("the cap note (Minor 5) does not name --lpe-only, the flag that narrows " +
			"straight to the writable positions a ladder reader is looking for")
	}
	// WHICH capN were shown, not just how many (a self-break found this gap:
	// `laddered.slice(-DH_LADDER_CAP)` — the LAST capN, instead of the
	// FIRST — renders the identical COUNT and the identical "showing N of
	// M" note, so the two checks above alone do not discriminate "took
	// the front of the report's own order" from "took the back of it" or
	// any other capN-sized subset). dhSyntheticFindings gives every
	// finding a distinct hijack_path, so the first-shown and
	// first-omitted ones are unambiguous markers.
	first := fmt.Sprintf(`C:\App%03d`, 0)
	firstOmitted := fmt.Sprintf(`C:\App%03d`, capN)
	lastOmitted := fmt.Sprintf(`C:\App%03d`, total-1)
	if !strings.Contains(html, first) {
		t.Errorf("the report's FIRST finding (%s) was not rendered — the cap did not keep the front of the order", first)
	}
	if strings.Contains(html, firstOmitted) {
		t.Errorf("finding %s should have been past the cap but was rendered", firstOmitted)
	}
	if strings.Contains(html, lastOmitted) {
		t.Errorf("the report's LAST finding (%s) was rendered — the cap took the back of the order, not the front", lastOmitted)
	}
	// IMPORTANT 9: ORDER, not just membership. The last SHOWN finding is
	// index capN-1; its marker must appear BEFORE the (never rendered,
	// but still a valid substring target) first-omitted marker's own
	// POSITION would have been, which is not directly observable — so
	// instead this compares the two markers that ARE both rendered: the
	// very first finding and the very last SHOWN one. A reversed
	// (but still front-capN-by-membership, e.g. sorted descending then
	// capped) selector would still pass the membership checks above in
	// some constructions, but could not put the first finding's marker
	// ahead of the last one's in the OUTPUT STRING unless it preserved
	// the report's own order.
	lastShown := fmt.Sprintf(`C:\App%03d`, capN-1)
	firstIdx := strings.Index(html, first)
	lastShownIdx := strings.Index(html, lastShown)
	if firstIdx < 0 || lastShownIdx < 0 {
		t.Fatalf("could not locate both order markers in html (first=%d, lastShown=%d)", firstIdx, lastShownIdx)
	}
	if firstIdx >= lastShownIdx {
		t.Errorf("the first finding's marker (at %d) does not precede the last-shown finding's "+
			"marker (at %d) — the selector's claimed order ('most severe/verified first, the "+
			"report's own order') is not what the rendered HTML actually shows", firstIdx, lastShownIdx)
	}
}

// TestWindowsLadderSelectorShowsNoCapNoteWhenUnderCap is the companion
// check: when a hunt returns FEWER findings than the cap, every one of
// them must render, and the "showing N of M" note must NOT appear at
// all — a note that always prints regardless of whether anything was
// actually left out would itself be a small dishonesty.
func TestWindowsLadderSelectorShowsNoCapNoteWhenUnderCap(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	capN := dhLadderCap(t, page)
	total := capN - 1
	if total < 1 {
		t.Skip("DH_LADDER_CAP is too small for this fixture")
	}

	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": dhSyntheticFindings(total),
	})
	if gotTables := strings.Count(html, `class="hl-report"`); gotTables != total {
		t.Fatalf("rendered %d ladder report(s), want all %d: %s", gotTables, total, html)
	}
	if strings.Contains(html, "class=\"hl-more\"") {
		t.Errorf("a cap/dropped note appeared even though nothing was left out: %s", html)
	}
}

// TestWindowsLadderTitleUsesBinaryPathOverBinaryName is a self-break-found
// gap closed: renderDLLHuntCli's per-Finding title line
// (`binary_path || binary || …`) was never asserted by ANY other test in
// this file — the end-to-end test (below) only checks for substrings
// that are also true regardless of which field wins. binary and
// binary_path are given CLEARLY DIFFERENT, non-overlapping strings here
// specifically so a preference swap cannot hide behind one being a
// substring of the other.
func TestWindowsLadderTitleUsesBinaryPathOverBinaryName(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": []map[string]interface{}{
			{
				"dll": "x.dll", "binary": "WRONGNAME.exe", "binary_path": `C:\RightPath\app.exe`,
				"hijack_path": `C:\App\x.dll`, "side_presence": "absent", "writable": "yes",
			},
		},
	})
	if !strings.Contains(html, `C:\RightPath\app.exe`) {
		t.Errorf("title did not use binary_path: %s", html)
	}
	if !strings.Contains(html, "x.dll") {
		t.Errorf("title did not use the DLL name: %s", html)
	}
	if strings.Contains(html, "WRONGNAME") {
		t.Errorf("title used binary instead of binary_path when both are present: %s", html)
	}
}

// TestWindowsLadderRungNumberReadsStepIndexNotPosition is Minor 1's fix:
// rendering `rpath_index: rows.length` (the row's own POSITION in the
// array being built) instead of reading `step.index` (the field the Go
// producer actually sets) passes every OTHER test in this file, because
// every other fixture happens to have index === position. This fixture
// deliberately puts the trail's own steps OUT of index order (5, then 2)
// and includes one step with NO index at all, to reach the `-1` branch
// hlLadderRow renders as an em dash — unreached by any test before this
// one.
func TestWindowsLadderRungNumberReadsStepIndexNotPosition(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const findingJS = `
var finding = {
  dll: 'outoforder.dll', binary: 'svc.exe', binary_path: 'C:\\svc.exe',
  hijack_path: 'C:\\App\\outoforder.dll',
  side_presence: 'absent', writable: 'yes',
  search_trail: [
    {index:5, dir:'C:\\Five', presence:'absent', writable:'no', note:'', reason:''},
    {index:2, dir:'C:\\Two',  presence:'absent', writable:'no', note:'', reason:''},
    {dir:'C:\\NoIndex', presence:'unknown', writable:'unknown', note:'', reason:'look-failed'}
  ]
};
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: dhLadderRows(finding) };
var node = huntLadder(report);
var tables = hlFindAll(node, 'hl-table');
if (tables.length !== 1) { throw new Error('want exactly 1 table, got ' + tables.length); }
var idxs = tables[0].children.slice(1).map(function (tr) { return tr.children[0].textContent; });
console.log(JSON.stringify({idxs: idxs}));
`
	script := hlStubDOM + hlCellTexts + dhExtractFull(t, page) + findingJS
	got := pcRunNode(t, node, script)

	// Row 0 is index "0" (the application directory); the three trail
	// rows must read "6", "3" (step.index + 1, in the ORDER THE TRAIL
	// ARRIVED, never re-sorted) and "—" (the missing-index branch).
	assertStrSlice(t, got, "idxs", []string{"0", "6", "3", "\u2014"})
}

// TestWindowsCensusNeverProbedClauseNamesTheDataConditionNotAFunction is
// M2's fix (review round 2): round 1's first attempt named
// `evalCandidate` — a function that exists ONLY in pkg/recon/dylib.go
// (the macOS scanner) and is unexported — as a fact about the Windows
// census clause. `pkg/dllhunt` has no such function, so that text
// asserted a fact about the WRONG package. This bypasses `dhLadderRows`
// entirely (the real producer cannot currently reach `search_dir === ”`
// for a Windows row at all, which is why no fixture through the normal
// path could ever have caught the wrong wording) and builds the
// `huntLadder` input directly, the only way to pin this specific,
// currently-unreachable-from-the-producer sentence.
func TestWindowsCensusNeverProbedClauseNamesTheDataConditionNotAFunction(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	const reportJS = `
var report = { path: 'C:\\svc.exe', platform: 'windows', findings: [
  {dylib:'bare.dll', search_dir:'', exists:'unknown', dir_writable:'unknown', rpath_index:-1}
]};
var node = huntLadder(report);
var census = hlFindAll(node, 'hl-census')[0];
console.log(JSON.stringify({text: census ? census.textContent : null}));
`
	script := hlStubDOM + dhExtractFull(t, page) + reportJS
	got := pcRunNode(t, node, script)
	text, _ := got["text"].(string)
	if text == "" {
		t.Fatal("huntLadder produced no .hl-census element")
	}
	if strings.Contains(text, "evalCandidate") {
		t.Errorf("census %q names evalCandidate — a macOS-only, unexported pkg/recon symbol, "+
			"asserted as a fact about pkg/dllhunt", text)
	}
	if !strings.Contains(text, "no directory was ever attached to this reference") {
		t.Errorf("census %q does not name the DATA condition honestly: %s", text, text)
	}
}

// TestWindowsLadderFallsBackWhenNoLadderableFindings: a dllhunt report
// whose findings are ALL non-import Kinds (AppInit/AppCert/IFEO/.local/
// EnvPath/KnownDLLDrift) has `side_presence` empty on every one of them —
// Finding.SidePresence's own doc comment — so there is no ladder to draw
// at all, and renderDLLHuntCli must fall back.
//
// IMPORTANT 7 (review round 1): the fallback is NO LONGER plain escHtml
// for a reply that genuinely looks like JSON — `rdLooksLikeJSON` says
// yes for this exact shape — it is the SAME syntax-highlighted JSON an
// unrecognised command's JSON output already gets, never a downgrade
// from what this console renders for the identical bytes today. The
// "want" below is computed by calling the SAME SHIPPED hlFallbackHTML
// directly on the raw bytes, which is what actually proves the full
// dispatch path (JSON.parse → shape checks → filter → fallback) reaches
// that function correctly rather than inventing an independent
// reimplementation of the tokenizer in Go.
func TestWindowsLadderFallsBackWhenNoLadderableFindings(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	rep := map[string]interface{}{
		"findings": []map[string]interface{}{
			{"id": "f1", "kind": "appinit", "hijack_path": `HKLM\...\AppInit_DLLs`, "writable": "yes"},
		},
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	outRaw := string(repJSON)
	outArg, _ := json.Marshal(outRaw)

	// Premise check: this output must actually LOOK like JSON to
	// rdLooksLikeJSON, or the fallback this test exercises is not the
	// one IMPORTANT 7 is about (the parse-failure branch, unaffected by
	// this fix, would legitimately still want plain escHtml).
	premiseScript := dhExtractFull(t, page) +
		"\nconsole.log(JSON.stringify({looksJSON: rdLooksLikeJSON(" + string(outArg) + ")}));\n"
	premise := pcRunNode(t, node, premiseScript)
	if v, _ := premise["looksJSON"].(bool); !v {
		t.Fatalf("this test's premise (the output looks like JSON) does not hold: %v", premise)
	}

	script := dhSerializingDOM + dhExtractFull(t, page) +
		"\nconsole.log(JSON.stringify({got: renderDLLHuntCli(" + string(outArg) + "), want: hlFallbackHTML(" + string(outArg) + ")}));\n"
	got := pcRunNode(t, node, script)
	gotHTML, _ := got["got"].(string)
	wantHTML, _ := got["want"].(string)

	if gotHTML == "" {
		t.Fatal("renderDLLHuntCli produced no output")
	}
	if gotHTML != wantHTML {
		t.Errorf("a dllhunt report with no ladderable findings did not reach the shared fallback:\ngot:  %s\nwant: %s", gotHTML, wantHTML)
	}
	if !strings.Contains(gotHTML, `class="term-output mono"`) {
		t.Errorf("fallback for valid JSON with nothing to ladder is not syntax-highlighted (IMPORTANT 7): %s", gotHTML)
	}
	if gotHTML == `<div class="term-output">`+ghtmlEscape(outRaw)+`</div>` {
		t.Error("fallback used the OLD plain-escaped form — IMPORTANT 7 was not actually applied")
	}
}

// TestWindowsLadderCountsAndNamesDroppedFindingKinds is CRITICAL 1's fix:
// a MIXED report (one laddered finding, plus findings this picture
// cannot draw a ladder for at all) must still render the ladder AND
// account for what it dropped — before this fix, if ANY finding
// survived the eligibility filter, renderDLLHuntCli rendered ladders and
// NOTHING ELSE, so a CRITICAL AppInit finding and a KnownDLLDrift
// finding (which "decides which search-order claims are real" — this
// command's own registry description) vanished with no count and no
// name. Pre-task, the whole JSON reply rendered as text, so this was a
// LOSS of information introduced by this task, not a pre-existing gap.
func TestWindowsLadderCountsAndNamesDroppedFindingKinds(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": []map[string]interface{}{
			{
				"dll": "x.dll", "binary": "svc.exe", "hijack_path": `C:\App\x.dll`,
				"side_presence": "absent", "writable": "yes", "kind": "search-order",
			},
			{"id": "f2", "kind": "appinit", "severity": "critical", "hijack_path": `HKLM\...\AppInit_DLLs`, "writable": "yes"},
			{"id": "f3", "kind": "knowndll-drift", "severity": "medium"},
			// A SECOND appinit finding (self-break found this gap: a
			// dedup check removed from dhDroppedNote's kind-collection
			// loop made no existing test fail, because no fixture ever
			// repeated a kind) — the note must name "appinit" ONCE, not
			// twice, or a report with many AppInit findings reads as a
			// wall of repeated words instead of a short kind list.
			{"id": "f4", "kind": "appinit", "severity": "high", "hijack_path": `HKLM\...\AppInit_DLLs2`, "writable": "yes"},
		},
	})
	if html == "" {
		t.Fatal("renderDLLHuntCli produced no output")
	}
	if gotTables := strings.Count(html, `class="hl-report"`); gotTables != 1 {
		t.Fatalf("rendered %d ladder(s), want exactly 1 (the one laddered finding): %s", gotTables, html)
	}
	for _, want := range []string{"appinit", "knowndll-drift", "3 further finding(s) of 4", "not shown", "worst severity critical"} {
		if !strings.Contains(html, want) {
			t.Errorf("mixed report's output is missing %q — a dropped finding's kind, count or worst severity vanished uncounted:\n%s", want, html)
		}
	}
	if n := strings.Count(html, "appinit"); n != 1 {
		t.Errorf(`"appinit" appeared %d time(s) in the dropped-kinds note, want exactly 1 (deduplicated) — two AppInit `+
			"findings must not repeat the kind: %s", n, html)
	}
}

// TestWindowsLadderDroppedNoteNamesInfoSeverityNotUnset is the
// "out of scope, your call" decision taken (review round 3):
// `dhSevRank` used to return 0 for BOTH `'info'` and `”`
// (unset/unrecognised), so an all-`'info'` drop named NO severity at
// all in `dhDroppedNote` — the same three-states violation this task
// spent three rounds closing elsewhere, in miniature. `'info'` now
// ranks above the shared "nothing to compare" floor.
func TestWindowsLadderDroppedNoteNamesInfoSeverityNotUnset(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"findings": []map[string]interface{}{
			{
				"dll": "x.dll", "binary": "svc.exe", "hijack_path": `C:\App\x.dll`,
				"side_presence": "absent", "writable": "yes", "kind": "search-order",
			},
			{"id": "f2", "kind": "appinit", "severity": "info"},
		},
	})
	if !strings.Contains(html, "worst severity info") {
		t.Errorf("an all-'info' drop did not name 'info' as the worst severity — "+
			"dhSevRank is still conflating 'info' with 'unset': %s", html)
	}
}

// TestWindowsLadderRendersReportGapsOnce is IMPORTANT 1's fix:
// Report.Gaps (the %WINDIR%-unset gap, the upstream --max-findings
// truncation, the DACL/UNC/SxS/kernel-driver limits staticGaps() lists)
// were dropped entirely — `Finding.SearchTrail`'s own doc comment says a
// short trail "on its own does not say WHY it is short; the gap is what
// does", and this renderer drew the short trail without the gap. TWO
// shown findings make sure the gap renders ONCE, not once per ladder —
// a naive "pass notes into every huntLadder call" fix would repeat the
// identical sentence twice.
func TestWindowsLadderRendersReportGapsOnce(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	// RESIDUAL I1 (review round 2): this is the REAL sentence
	// `orderedSearchDirs` (pkg/dllhunt/paths.go:342) actually emits for
	// the %WINDIR%-unset gap, not an invented fixture string — the
	// round-1 version pinned text the producer never emits, which is
	// exactly the json:-tag-drift blind spot the e2e tests exist to
	// catch, just for prose instead of a field name.
	const gapText = "the System32/System/%WINDIR% triad could not be included in the search-order trail"
	html := dhRunRenderDLLHuntCli(t, node, page, map[string]interface{}{
		"gaps": []string{gapText},
		"findings": []map[string]interface{}{
			{"dll": "a.dll", "binary": "svc1.exe", "hijack_path": `C:\App1\a.dll`, "side_presence": "absent", "writable": "yes"},
			{"dll": "b.dll", "binary": "svc2.exe", "hijack_path": `C:\App2\b.dll`, "side_presence": "absent", "writable": "yes"},
		},
	})
	if gotTables := strings.Count(html, `class="hl-report"`); gotTables != 2 {
		t.Fatalf("rendered %d ladder(s), want 2: %s", gotTables, html)
	}
	if n := strings.Count(html, gapText); n != 1 {
		t.Errorf("gap text %q appeared %d time(s), want exactly 1 (rendered once above the ladders, "+
			"not once per shown ladder): %s", gapText, n, html)
	}
	if !strings.Contains(html, `class="hl-gaps"`) {
		t.Error("no .hl-gaps container rendered for a non-empty Report.Gaps")
	}
	// FALSIFICATION 2 (review round 2): presence and count are not
	// POSITION. IMPORTANT 1's own fix text said "rendered once ABOVE
	// the hl-reports wrapper" — the point is that the gap explains the
	// short trail the operator is about to read; below twenty ladders
	// it explains nothing. A self-break that moved the `dhGapsBlock`
	// call to AFTER `shown.forEach` passed every check above this one.
	gapsIdx := strings.Index(html, `class="hl-gaps"`)
	firstLadderIdx := strings.Index(html, `class="hl-report"`)
	if gapsIdx < 0 || firstLadderIdx < 0 {
		t.Fatalf("could not locate both the gaps block and the first ladder in html (gaps=%d, ladder=%d)",
			gapsIdx, firstLadderIdx)
	}
	if gapsIdx >= firstLadderIdx {
		t.Errorf("the gaps block (at %d) does not precede the first ladder (at %d) — "+
			"IMPORTANT 1 asked for it ABOVE the ladders, not merely present and counted once", gapsIdx, firstLadderIdx)
	}
}

// TestDLLHuntJSONRendersTheLadderEndToEnd is Task 9's own Lesson 2,
// answered for the Windows side: a REAL dllhunt.Report, run through the
// REAL renderCommandOutput, is the only thing that catches a json: tag
// rename on either the Finding/SearchStep Go structs or this renderer's
// field reads — the exact failure shape Task 9's review demonstrated
// ("all seven tests passed" against an empty wrapper no test ever
// reached).
//
// CONSTRUCTION, STATED PLAINLY: hunt_windows.go is `//go:build windows`
// and cannot run on this darwin console (spec §5/§7.7), so this Report's
// FINDING DATA is hand-built from pkg/dllhunt's own exported Go types —
// it is not a measurement from any real Windows host. What IS real: the
// `encoding/json` call (the SAME json.Marshal pkg/command/dllhunt.go's
// `json` flag uses), the Go struct tags, and the full JS render path —
// so a field renamed on either side still breaks this test, even though
// the scenario it describes was never run against a real binary.
//
// IMPORTANT 2/5 (review round 1): HijackPath is the REAL joined file
// path (`filepath.Join(dir, im.DLL)`, never a bare directory), and
// Confidence is set to the INDETERMINATE value specifically — a
// self-break in the first round flipped this field and the test STILL
// PASSED (byte-identical output), which is pinned here directly instead
// of left for a second self-break to rediscover.
func TestDLLHuntJSONRendersTheLadderEndToEnd(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	rep := &dllhunt.Report{
		Platform: "windows",
		// RESIDUAL I1 (review round 2): Gaps routed through the REAL
		// Go-types marshal too, matching the literal text
		// `orderedSearchDirs` (pkg/dllhunt/paths.go:342) actually
		// emits — a `json:"gaps"` tag drift would otherwise drop every
		// gap with this exact test still green, the class of defect
		// this e2e test exists to catch for every OTHER field.
		Gaps: []string{
			"the System32/System/%WINDIR% triad could not be included in the " +
				"search-order trail: %WINDIR% is unset in this process's environment (a " +
				"stripped or remote-exec launch, not merely an unusual host) — the trail below " +
				"covers ONLY the machine PATH, which does not depend on it, so a finding here is " +
				"a LOWER BOUND, not a complete picture of this DLL's search order",
		},
		Findings: []dllhunt.Finding{
			{
				ID: "f1", Kind: dllhunt.KindPhantom, Severity: dllhunt.SevHigh,
				Title:        "svchost.exe \u2192 version.dll: phantom",
				Binary:       "svchost.exe",
				BinaryPath:   `C:\Windows\System32\svchost.exe`,
				DLL:          "version.dll",
				HijackPath:   `C:\Program Files\App\version.dll`,
				SidePresence: dllhunt.PresenceAbsent,
				SearchTrail: []dllhunt.SearchStep{
					{Index: 0, Dir: `C:\Windows\System32`, Presence: dllhunt.PresenceAbsent, Writable: dllhunt.WriteNo},
					{Index: 1, Dir: `C:\Windows\System`, Presence: dllhunt.PresenceAbsent, Writable: dllhunt.WriteNo},
				},
				Writable:   dllhunt.WriteYes,
				WritableBy: []string{"Everyone"},
				Confidence: dllhunt.ConfidenceIndeterminate,
			},
		},
	}
	jsonOut, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal(*dllhunt.Report): %v", err)
	}
	var probe map[string]interface{}
	if err := json.Unmarshal(jsonOut, &probe); err != nil {
		t.Fatalf("round-trip sanity check failed: %v", err)
	}

	page := string(GraphHTML)
	var src strings.Builder
	src.WriteString(dhSerializingDOM)
	src.WriteString(dhExtractFull(t, page))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "renderCommandOutput"))
	src.WriteString("\n")
	argCmd, _ := json.Marshal("dllhunt json")
	argOut, _ := json.Marshal(string(jsonOut))
	script := src.String() + "\nconsole.log(JSON.stringify({html: renderCommandOutput(" +
		string(argCmd) + "," + string(argOut) + ",'text')}));\n"

	got := pcRunNode(t, node, script)
	html, _ := got["html"].(string)
	if html == "" {
		t.Fatal("renderCommandOutput produced no output for a real-shaped dllhunt JSON reply")
	}
	if html == `<div class="hl-reports"></div>` {
		t.Fatal("renderDLLHuntCli produced an EMPTY wrapper for a non-empty findings array — " +
			"the reports were never appended before outerHTML was read")
	}
	for _, want := range []string{
		`class="hl-census"`,
		`class="hl-table"`,
		`class="hl-gaps"`,
		`C:\Program Files\App`,                   // row 0: the DIRECTORY, not the file path (IMPORTANT 2)
		`drop: C:\Program Files\App\version.dll`, // the full file path, kept in the Reason column
		`C:\Windows\System32`,                    // row 1: the trail's own first entry
		"application directory",
		"takeable",
		"INDETERMINATE", // IMPORTANT 5: Confidence reaches the row, not just the Go text report
		"the System32/System/%WINDIR% triad could not be included", // RESIDUAL I1: Gaps through real Go types
	} {
		if !strings.Contains(html, want) {
			t.Errorf("real dllhunt JSON round-trip through renderCommandOutput is missing %q:\n%s", want, html)
		}
	}
	// FALSIFICATION 2's position check, repeated here against the REAL
	// Go-types marshal rather than only the synthetic fixture: the gap
	// must precede the ladder it explains.
	if gapsIdx, ladderIdx := strings.Index(html, `class="hl-gaps"`), strings.Index(html, `class="hl-report"`); gapsIdx < 0 || ladderIdx < 0 || gapsIdx >= ladderIdx {
		t.Errorf("the gaps block (at %d) does not precede the ladder (at %d) in the real Go-types round-trip",
			gapsIdx, ladderIdx)
	}
	// A json: tag rename on either struct (e.g. hijack_path → HijackPath's
	// tag drifting) would not throw — the row would just silently read
	// undefined and fall back to "(no search directory)" / "unknown"
	// everywhere, structurally present and visibly wrong. The real
	// dependency path above (the application directory's own path
	// string, verbatim) is what actually catches that; this is the
	// cheaper, explicit version of the same check.
	if strings.Contains(html, "(no search directory)") {
		t.Error("row 0 fell back to the no-search-directory placeholder — " +
			"hijack_path likely drifted from the Go json: tag")
	}
}

// TestDLLHuntTextOnlyReplyIsUnchanged is the REAL (not construction)
// counterpart: `dllhunt` with no `json` flag, through the REAL exported
// command, on THIS host. dllhunt.Hunt's non-Windows half (hunt_other.go)
// runs on every platform and honestly REFUSES rather than enumerating —
// "DLL hijack hunting is Windows-only... read this as UNKNOWN, not as
// clean" — so this is genuine Go execution of the real text-rendering
// path, even though it can never exercise a real hijack finding on this
// console. The pin mirrors Task 9's TestTextOnlyReplyIsUnchanged exactly:
// first confirm the PRE-task heuristics all say no for this real text
// (so the fallback this task must preserve is proven to be the plain
// escHtml path, not something this task happened to start satisfying by
// accident), then confirm the POST-task dispatch produces that same
// fallback, byte for byte.
func TestDLLHuntTextOnlyReplyIsUnchanged(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	cmd := reconcmd.NewDLLHuntCommand()
	textOut, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("dllhunt: %v", err)
	}
	if strings.TrimSpace(textOut) == "" {
		t.Fatal("dllhunt produced empty text output")
	}

	page := string(GraphHTML)

	heuristicScript := extractJSFunc(t, page, "rdLooksLikeJSON") + "\n" +
		extractJSFunc(t, page, "looksLikeProcessList") + "\n" +
		extractJSFunc(t, page, "looksLikeKeyValue") + "\n" +
		"console.log(JSON.stringify({json: rdLooksLikeJSON(TXT), proc: looksLikeProcessList(TXT), kv: looksLikeKeyValue(TXT)}));\n"
	hOut, hErr := json.Marshal(textOut)
	if hErr != nil {
		t.Fatal(hErr)
	}
	heuristicScript = "var TXT = " + string(hOut) + ";\n" + heuristicScript
	hGot := pcRunNode(t, node, heuristicScript)
	for _, k := range []string{"json", "proc", "kv"} {
		if v, _ := hGot[k].(bool); v {
			t.Fatalf("pre-existing heuristic %q matched the real dllhunt text — "+
				"this test's premise (today's fallback is plain escHtml) does not hold: %v", k, hGot)
		}
	}

	const domStub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`
	var src strings.Builder
	src.WriteString(domStub)
	src.WriteString(dhExtractFull(t, page))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "renderCommandOutput"))
	src.WriteString("\n")
	argCmd, _ := json.Marshal("dllhunt")
	argOut, _ := json.Marshal(textOut)
	script := src.String() + "\nconsole.log(JSON.stringify(renderCommandOutput(" +
		string(argCmd) + "," + string(argOut) + ",'text')));\n"

	f := filepath.Join(t.TempDir(), "td.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node run failed: %v\n%s", err, raw)
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("could not parse node output as JSON: %v\n%s", err, raw)
	}

	want := `<div class="term-output">` + ghtmlEscape(textOut) + `</div>`
	if got != want {
		t.Errorf("a text-only dllhunt reply changed shape:\ngot:  %s\nwant: %s", got, want)
	}
}

// TestReferenceErrorClassIsPinnedOnce is THE REFERENCEERROR CLASS
// (review round 3): this project's own house rule — "a missing-symbol
// error is not RED evidence" — has a sharper, more dangerous edge than
// prose in two separate test-file comments (this file's own
// `hlRealFuncs` doc comment; `output_dispatch_test.go`'s
// `formatterCallRe` comment) ever stated, and it was found by this
// very implementer self-breaking in round 2, then left as prose. The
// re-reviewer made it concrete: delete `hlFallbackHTML` from
// `hlRealFuncs` and run the suite — FOUR tests fail with
// `node run failed: exit status 1` (the disqualified-as-evidence
// missing-symbol shape), but TWO tests — the "text-only reply is
// unchanged" tests for both `dllhunt` and `dylibscan` — PASS, because
// `renderCommandOutput`'s own dispatch wraps its ENTIRE switch in
// `try { … } catch (e) { /* swallow */ }` ("the ONE output dispatch")
// and falls through to the SAME plain-escaped last-resort wrapper on
// ANY thrown error, and for NON-JSON-shaped real text specifically,
// that last-resort wrapper is byte-identical to what the correctly
// working formatter would have produced anyway (`hlFallbackHTML`'s own
// plain-escHtml branch, for text `rdLooksLikeJSON` says no to).
//
// This test reproduces that exact experiment, PERMANENTLY, as the ONE
// executable place this hazard is checked — not merely described —
// closing the gap the review named: "documented, not pinned". It
// deliberately omits `hlFallbackHTML` (the exact symbol the re-reviewer
// deleted) from the extracted call graph, runs a REAL `dllhunt` text
// reply (non-JSON — the subset where the swallow is invisible) through
// the REAL `renderCommandOutput`, and asserts the result STILL equals
// the correct plain-escaped output — i.e. asserts the HAZARD
// reproduces. This is deliberately NOT a "the bug is fixed" assertion
// (`renderCommandOutput`'s try/catch is a binding purity contract this
// round is told not to change): it is a characterisation test. If it
// ever starts FAILING, `renderCommandOutput`'s error handling changed
// and every "text-only reply is unchanged" test's evidentiary value
// needs re-examining; until then, its passing is the standing proof
// that those tests — real and construction-only alike — do NOT by
// themselves prove the named formatter ran without error. Only a test
// that checks for formatter-SPECIFIC markup a broken formatter could
// never produce (`class="hl-census"`, asserted by
// `TestDLLHuntJSONRendersTheLadderEndToEnd` and
// `TestDylibScanJSONRendersTheLadderEndToEnd`) actually discriminates.
func TestReferenceErrorClassIsPinnedOnce(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	cmd := reconcmd.NewDLLHuntCommand()
	textOut, err := cmd.Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("dllhunt: %v", err)
	}
	if strings.TrimSpace(textOut) == "" {
		t.Fatal("dllhunt produced empty text output")
	}

	page := string(GraphHTML)
	const domStub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`
	// THE EXPERIMENT: every function `renderDLLHuntCli` needs, MINUS
	// `hlFallbackHTML` itself — `renderDLLHuntCli`'s own fallback branch
	// calls it directly, so this is the exact dependency a `JSON.parse`
	// failure (a non-JSON reply, like this one) needs.
	brokenFuncs := make([]string, 0, len(dhRealFuncs))
	for _, fn := range dhRealFuncs {
		if fn == "hlFallbackHTML" {
			continue
		}
		brokenFuncs = append(brokenFuncs, fn)
	}

	var src strings.Builder
	src.WriteString(domStub)
	src.WriteString(extractJSConst(t, page, "DH_LADDER_CAP"))
	src.WriteString("\n")
	src.WriteString(hlExtractAllWithConsts(t, page, brokenFuncs))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "renderCommandOutput"))
	src.WriteString("\n")
	argCmd, _ := json.Marshal("dllhunt")
	argOut, _ := json.Marshal(textOut)
	script := src.String() + "\nconsole.log(JSON.stringify(renderCommandOutput(" +
		string(argCmd) + "," + string(argOut) + ",'text')));\n"

	f := filepath.Join(t.TempDir(), "refErr.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node run failed — this is NOT the expected shape of this test (the swallow should "+
			"have produced a normal return, not a crash): %v\n%s", err, raw)
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("could not parse node output as JSON: %v\n%s", err, raw)
	}

	want := `<div class="term-output">` + ghtmlEscape(textOut) + `</div>`
	if got != want {
		t.Fatalf("the hazard did not reproduce (got %q, want %q) — if this is because "+
			"renderCommandOutput's error handling changed, update this test's own comment, "+
			"which depends on the swallow-and-fall-through behaviour it describes", got, want)
	}
}

// TestDLLHuntJSONWithNoFindingsFallsBackHonestly is ALSO real execution,
// not construction: `dllhunt json` on this (non-Windows) host, through
// the real command, produces a real, empty-findings dllhunt.Report —
// genuinely marshaled JSON, genuinely run through the REAL
// `renderCommandOutput` DISPATCH. It cannot exercise the ladder-drawing
// branch (there is nothing to ladder on this platform), but it is real
// proof that the fallback branch for "valid JSON, nothing to draw" does
// not crash or silently produce an empty, misleading wrapper on the
// actual refusal shape dllhunt.Hunt really emits here.
//
// WHAT THIS TEST DOES **NOT** PROVE (review round 3, FALSIFICATION 2,
// correcting round 2's own overclaim): routing through
// `renderCommandOutput` here is NOT proof that `case 'dllhunt':` itself
// is reached or even exists. For JSON-SHAPED bytes specifically, the
// dispatch's own generic shape-based fallback (the `rdLooksLikeJSON`
// branch in "the ONE output dispatch") is BYTE-IDENTICAL to
// `hlFallbackHTML(output)` — which is exactly what this test compares
// against. The re-reviewer proved this by deleting `case 'dllhunt':`
// from the dispatch ENTIRELY: this test still passed, and so did
// `TestDLLHuntTextOnlyReplyIsUnchanged` and `TestSingleOutputDispatch`.
// This test's real, narrower job is what the paragraph above says: a
// real empty-findings refusal, run through the real dispatch, does not
// crash and renders the honest fallback. The ONLY test in this file
// that actually discriminates whether `dllhunt` reaches its OWN
// formatter is `TestDLLHuntJSONRendersTheLadderEndToEnd`, which checks
// for `class="hl-census"` — markup the generic fallback can never
// produce.
//
// IMPORTANT 7 (review round 1): this reply genuinely looks like JSON
// (`rdLooksLikeJSON` says yes, confirmed below as the test's own
// premise), so it now falls back to the syntax-highlighted form, not
// the old plain-escaped one — this is the SECOND real (non-construction)
// proof of IMPORTANT 7's fix, alongside the synthetic one above.
func TestDLLHuntJSONWithNoFindingsFallsBackHonestly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	if runtime.GOOS == "windows" {
		t.Skip("this test's whole point is the non-Windows refusal path")
	}

	cmd := reconcmd.NewDLLHuntCommand()
	jsonOut, err := cmd.Execute(context.Background(), "json")
	if err != nil {
		t.Fatalf("dllhunt json: %v", err)
	}
	var probe map[string]interface{}
	if err := json.Unmarshal([]byte(jsonOut), &probe); err != nil {
		t.Fatalf("dllhunt json did not produce valid JSON: %v\n%s", err, jsonOut)
	}
	if findings, ok := probe["findings"]; ok && findings != nil {
		if arr, ok := findings.([]interface{}); ok && len(arr) > 0 {
			t.Skip("this host unexpectedly produced real findings; nothing to pin here")
		}
	}

	page := string(GraphHTML)
	outArg, _ := json.Marshal(jsonOut)

	premiseScript := dhExtractFull(t, page) +
		"\nconsole.log(JSON.stringify({looksJSON: rdLooksLikeJSON(" + string(outArg) + ")}));\n"
	premise := pcRunNode(t, node, premiseScript)
	if v, _ := premise["looksJSON"].(bool); !v {
		t.Fatalf("this test's premise (the real dllhunt json reply looks like JSON) does not hold: %v", premise)
	}

	var src strings.Builder
	src.WriteString(dhSerializingDOM)
	src.WriteString(dhExtractFull(t, page))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "renderCommandOutput"))
	src.WriteString("\n")
	argCmd, _ := json.Marshal("dllhunt json")
	script := src.String() + "\nconsole.log(JSON.stringify({" +
		"got: renderCommandOutput(" + string(argCmd) + "," + string(outArg) + ",'text'), " +
		"want: hlFallbackHTML(" + string(outArg) + ")}));\n"
	got := pcRunNode(t, node, script)
	gotHTML, _ := got["got"].(string)
	wantHTML, _ := got["want"].(string)

	if gotHTML == "" {
		t.Fatal("renderCommandOutput produced no output for a real dllhunt json reply")
	}
	if gotHTML != wantHTML {
		t.Errorf("real empty-findings dllhunt json reply did not reach the shared fallback through "+
			"the real dispatch:\ngot:  %s\nwant: %s", gotHTML, wantHTML)
	}
	if !strings.Contains(gotHTML, `class="term-output mono"`) {
		t.Errorf("real empty-findings dllhunt json reply is not syntax-highlighted (IMPORTANT 7): %s", gotHTML)
	}
	if gotHTML == `<div class="term-output">`+ghtmlEscape(jsonOut)+`</div>` {
		t.Error("real empty-findings dllhunt json reply used the OLD plain-escaped form")
	}
}
