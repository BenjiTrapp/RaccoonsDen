package main

// Ruling R81 — five separate surfaces had independently advertised
// `install, remove, status` for `persist` long after the REPL grew
// reconfigure, discover, ledger and verify-callback: cmdhelp.go's own
// synopsis, both ⌘ Commands palettes (static/filebrowser.gohtml,
// static/graph.gohtml's commandRegistry), the REPL's completion table
// (complete_flags.go's subcommandTable) and that table's web mirror
// (static/graph.gohtml's own `subcommands`). Four of those five were found
// and fixed one surface at a time, across three separate passes — which is
// not a sweep that keeps missing a file, it is a missing invariant.
//
// Final-review finding I-1 found a SIXTH: static/graph.gohtml's
// ATTACK_TACTICS — the node-level Attack Matrix an operator reaches by
// right-clicking a peer — advertised `persist cron`, `persist launchd`
// and `persist systemd` under a tactic literally named "Persistence",
// none of which has ever been a real verb. R81's own guard never saw it
// because it was scoped to the five completion/palette surfaces above,
// not the attack-matrix menu, which is prose hints rather than a
// completion table and so is checked by membership
// (TestAttackTacticsPersistenceHintsAreRealVerbs), not the set-equality
// the other five get.
//
// Seat B2, fixing I-1 alongside seat B, found a SEVENTH: static/
// graph.gohtml's renderHelpCli() — the in-terminal `?`/help-modal CLI
// reference table (not the same surface as docs/wiki/Command-
// Reference.md:194, finding I-6's own seventh-in-the-review copy, which
// lives outside this Go-tested surface entirely and is not this file's
// job) — named only `install, remove, status, probe` under `persist` and
// called `status` a first-class verb, when it is the LEGACY
// one-technique-per-OS check and `ledger` is the console's own
// authoritative view. Unlike ATTACK_TACTICS' hand-picked hints, this
// entry shares its house style with every other row in the same
// `sections` table (ringreaper, getsystem, busybof's bf-* rows, …):
// enumerate a command's COMPLETE verb set, not a sample. So this one IS
// checked by the same set-equality assertSameVerbSet performs for the
// original five — folded into TestPersistAdvertisedVerbSurfacesStayInSync
// as a sixth assertion — rather than getting ATTACK_TACTICS' own
// membership test.
//
// persistConsoleVerbs and persistLegacyVerbs (persist_ops.go) are now the
// one place that classification lives, and persistAdvertisedVerbs() is
// derived from them rather than written out a second time. This file pins
// three things, and Ruling R83 is why there are three and not two:
//
//   - TestPersistConsoleVerbsMatchTheDispatch catches a verb CLAIMED by
//     either list that the dispatch does not actually handle the way the
//     list says — add a verb to persistConsoleVerbs or persistLegacyVerbs
//     without a matching switch case, and this goes red.
//   - TestRunPersistMeshSwitchCaseLabelsMatchTheClassification and
//     TestRunPersistWebOpSwitchCaseLabelsMatchConsoleVerbsOnly catch the
//     OPPOSITE mistake, which the first test cannot see at all: add a real
//     case to a switch without adding the verb to either list, and nothing
//     calls runPersistWebOp with that string, so
//     TestPersistConsoleVerbsMatchTheDispatch never looks at it and stays
//     green while persistAdvertisedVerbs() silently omits a working verb
//     from all five surfaces — the exact R81 symptom, reproduced with zero
//     test failure. These two read the switch statements' own case labels
//     via AST (go/parser), the same instrument
//     pkg/command/persist_apply_test.go already uses for an import-boundary
//     proof, rather than trusting a third hand-written list.
//   - TestPersistAdvertisedVerbSurfacesStayInSync is the actual R81 guard:
//     every surface an operator reads "what can persist do" from must
//     equal persistAdvertisedVerbs() exactly, as a SET.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/static"
)

// sortedCopy returns a sorted copy without mutating ss, so every
// comparison below is about the SET of verbs a surface advertises, not
// the order it happens to list them in — a surface re-ordered for
// readability is not a drift.
func sortedCopy(ss []string) []string {
	out := append([]string{}, ss...)
	sort.Strings(out)
	return out
}

func assertSameVerbSet(t *testing.T, surface string, got, want []string) {
	t.Helper()
	g, w := sortedCopy(got), sortedCopy(want)
	if strings.Join(g, ",") != strings.Join(w, ",") {
		t.Errorf("%s advertises %v, want exactly %v (persistAdvertisedVerbs)", surface, got, want)
	}
}

// TestPersistConsoleVerbsMatchTheDispatch is the brief's own naming of the
// real source of truth: "the console-side verbs are what
// runPersistMesh/runPersistWebOp actually claim." Rather than trusting
// that persistConsoleVerbs/persistLegacyVerbs were transcribed correctly
// by hand from the switch statements, this drives runPersistWebOp with
// every verb in both lists and checks its own `handled` verdict —
// exactly the signal /api/exec uses to decide whether a verb reaches the
// catalogue-driven lifecycle or falls through to the legacy peer dispatch.
func TestPersistConsoleVerbsMatchTheDispatch(t *testing.T) {
	mesh := newFakeMesh() // unscripted: handled is decided before any dispatch for every verb here
	for _, v := range persistConsoleVerbs {
		_, handled, _ := runPersistWebOp(mesh, "some-peer", []string{v})
		if !handled {
			t.Errorf("persistConsoleVerbs claims %q, but runPersistWebOp does not handle it", v)
		}
	}
	for _, v := range persistLegacyVerbs {
		_, handled, _ := runPersistWebOp(mesh, "some-peer", []string{v})
		if handled {
			t.Errorf("persistLegacyVerbs claims %q is implant-side passthrough, but runPersistWebOp claims it itself", v)
		}
	}
	// Neither list — the case this guard exists for: a seventh verb that
	// nobody has classified either way must not be silently claimed.
	if _, handled, _ := runPersistWebOp(mesh, "some-peer", []string{"frobnicate-r81-unclassified"}); handled {
		t.Error("an unclassified verb was claimed by the web dispatch")
	}
}

// TestPersistConsoleVerbsAndLegacyVerbsDoNotOverlap guards the
// classification itself: a verb claimed as BOTH console-side and legacy
// would make persistAdvertisedVerbs() ambiguous about why it is on the
// list, and would mean one of the two switch statements in persist_ops.go
// has a duplicate case — which Go's own compiler already refuses, but
// this is cheaper than relying on that and it documents the invariant.
func TestPersistConsoleVerbsAndLegacyVerbsDoNotOverlap(t *testing.T) {
	legacy := map[string]bool{}
	for _, v := range persistLegacyVerbs {
		legacy[v] = true
	}
	for _, v := range persistConsoleVerbs {
		if legacy[v] {
			t.Errorf("%q is listed as both a console verb and a legacy verb", v)
		}
	}
}

// persistSwitchCaseLabels parses controller/persist_ops.go's own source
// and returns every string-literal case label the named function's
// switch statement actually dispatches on — the labels the COMPILER
// switches on, not a third, hand-maintained transcription of them.
// Modelled on pkg/command/persist_apply_test.go's own AST-level
// import-boundary proof (parser.ParseFile/ParseDir): in-style, not novel
// machinery.
//
// "default" (ast.CaseClause.List == nil, per go/ast's own documented
// convention) is excluded — it is not a verb, it is "nothing else
// matched". A case with MULTIPLE labels (persist_ops.go's own
// `case "probe", "status", ..., "facts":`) yields every one of them, not
// just the first.
//
// This assumes funcName's body contains exactly ONE switch statement,
// and fails loudly rather than guessing if that assumption is wrong —
// either because the function dispatches some other way (a map, a chain
// of ifs, a fallthrough chain) or because it contains more than one
// switch and "the first one found" would silently be the wrong node.
// Checked, not assumed: as of this test, both runPersistMesh and
// runPersistWebOp are a single flat `switch sub { case "x": ... }` with
// no fallthrough and no nested switch, confirmed by this function's own
// failure paths never firing against either.
func persistSwitchCaseLabels(t *testing.T, funcName string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "persist_ops.go", nil, 0)
	if err != nil {
		t.Fatalf("parse persist_ops.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, decl := range f.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == funcName {
			fn = fd
			break
		}
	}
	if fn == nil {
		t.Fatalf("persist_ops.go has no func %s — this guard is now blind", funcName)
	}

	var switches []*ast.SwitchStmt
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if s, ok := n.(*ast.SwitchStmt); ok {
			switches = append(switches, s)
		}
		return true
	})
	if len(switches) == 0 {
		t.Fatalf("%s has no switch statement at all — it may dispatch some other way "+
			"(a map, a chain of ifs); this guard assumes a flat switch and would be "+
			"silently wrong if that ever changes", funcName)
	}
	if len(switches) > 1 {
		t.Fatalf("%s contains %d switch statements, not one — this guard's \"the switch\" "+
			"assumption no longer picks an unambiguous node; it needs a human to say which "+
			"one classifies verbs", funcName, len(switches))
	}

	var labels []string
	for _, stmt := range switches[0].Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			t.Fatalf("%s: a non-case statement is a direct child of the switch body (%T) — "+
				"unexpected shape, this guard needs a human", funcName, stmt)
		}
		if cc.List == nil {
			continue // default
		}
		// A case whose body falls through to the next (bare `fallthrough`)
		// would mean this case's handling is not actually its own — none
		// of persist_ops.go's cases do this today, but a silent guard is
		// the whole problem this file exists to avoid, so it is checked
		// rather than assumed.
		for _, bstmt := range cc.Body {
			if bs, ok := bstmt.(*ast.BranchStmt); ok && bs.Tok == token.FALLTHROUGH {
				t.Fatalf("%s: a case uses fallthrough — its classification is not self-"+
					"contained and this guard's per-case reading would be wrong", funcName)
			}
		}
		for _, expr := range cc.List {
			lit, ok := expr.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Fatalf("%s: a case label is not a plain string literal (%#v) — this guard "+
					"only understands literal verb strings", funcName, expr)
			}
			s, uerr := strconv.Unquote(lit.Value)
			if uerr != nil {
				t.Fatalf("%s: could not unquote case label %q: %v", funcName, lit.Value, uerr)
			}
			labels = append(labels, s)
		}
	}
	return labels
}

// withoutHelp drops the "help" case label, which is a real case in both
// switches but not a verb classified as console-side or legacy — it is
// the usage path, the same one a bare `persist` with no arguments
// reaches. Folding it into either list would misclassify it as something
// the dispatch "does" to a peer or a ledger.
func withoutHelp(ss []string) []string {
	var out []string
	for _, s := range ss {
		if s != "help" {
			out = append(out, s)
		}
	}
	return out
}

// TestRunPersistMeshSwitchCaseLabelsMatchTheClassification is Ruling
// R83's addition-direction guard for the REPL's own dispatch
// (runPersistMesh): every case label the switch actually has must be
// classified as either console-side or legacy, and nothing more. The
// REPL owns BOTH halves of the picture — it explicitly case-lists every
// legacy verb too, in one multi-label case
// (`case "probe", "status", ..., "facts":`), because the REPL itself
// runs persistLegacyPeerCmd for them — so its case set is checked
// against persistConsoleVerbs UNION persistLegacyVerbs.
func TestRunPersistMeshSwitchCaseLabelsMatchTheClassification(t *testing.T) {
	got := withoutHelp(persistSwitchCaseLabels(t, "runPersistMesh"))
	want := append(append([]string{}, persistConsoleVerbs...), persistLegacyVerbs...)
	assertSameVerbSet(t, "runPersistMesh's switch case labels", got, want)
}

// TestRunPersistWebOpSwitchCaseLabelsMatchConsoleVerbsOnly is the web
// dispatch's own addition-direction guard, and it is checked against a
// DIFFERENT target than the REPL's — the two switches dispatch
// separately and are not symmetric by design. runPersistWebOp's switch
// has NO case at all for any legacy verb: they fall to
// `default: return "", false, nil`, which is the exact mechanism Ruling
// R75 relies on to let legacy verbs fall through to the generic
// peer-command dispatch in graph.go unchanged, rather than this function
// starting to answer for them itself. So this asserts the web switch's
// case set equals persistConsoleVerbs ALONE — if it ever gained a case
// for "probe" or any other legacy verb, that would be exactly the
// behaviour change R75 ruled out, and this is what would catch it.
func TestRunPersistWebOpSwitchCaseLabelsMatchConsoleVerbsOnly(t *testing.T) {
	got := withoutHelp(persistSwitchCaseLabels(t, "runPersistWebOp"))
	assertSameVerbSet(t, "runPersistWebOp's switch case labels", got, persistConsoleVerbs)
}

// parseCmdHelpPersistVerbs reads cmdHelpRegistry["persist"]'s own
// `required` entry — the enum cmdhelp.go documents for `persist -h` and
// `persist` with no further argument. The shape is prose
// ("<a|b|c>", "action to perform"), not a machine-readable list, so this
// parses the one line rather than keying off a second table (persist_ops.go's
// own comment on subcommandTable explains why a subcommand's documented
// form is prose and not derivable the way flags are).
func parseCmdHelpPersistVerbs(t *testing.T) []string {
	t.Helper()
	e, ok := cmdHelpRegistry["persist"]
	if !ok {
		t.Fatal("cmdHelpRegistry has no \"persist\" entry")
	}
	if len(e.required) == 0 {
		t.Fatal("cmdHelpRegistry[\"persist\"].required is empty — this guard is now blind")
	}
	enum := e.required[0].name
	enum = strings.TrimPrefix(enum, "<")
	enum = strings.TrimSuffix(enum, ">")
	if enum == "" || !strings.Contains(enum, "|") {
		t.Fatalf("cmdHelpRegistry[\"persist\"].required[0].name = %q, does not look like an enum", e.required[0].name)
	}
	return strings.Split(enum, "|")
}

// parseEnumAfterName extracts the verb list out of an `args: [{ name:
// 'verb', type: 'enum:a,b,c', ...}]` entry in a raw HTML/JS page — both ⌘
// Commands palettes use this exact shape for persist (static/graph.gohtml's
// commandRegistry comment block explains the house `{ name, type, desc,
// args }` convention). Bounded to a window after the command's own `name:
// 'persist'` occurrence rather than scanning the whole file, the same
// defence consoleFlagBearingCommands (cmdhelp_test.go) uses against
// matching some OTHER command's enum by accident.
func parseEnumAfterName(t *testing.T, page, surface, cmdName string) []string {
	t.Helper()
	marker := fmt.Sprintf("name: '%s'", cmdName)
	i := strings.Index(page, marker)
	if i < 0 {
		t.Fatalf("%s: no %q entry found at all", surface, cmdName)
	}
	window := page[i:]
	if len(window) > 4000 {
		window = window[:4000]
	}
	m := regexp.MustCompile(`type:\s*'enum:([a-z0-9,\-]+)'`).FindStringSubmatch(window)
	if m == nil {
		t.Fatalf("%s: found %q but no enum:... args type within the next 4000 bytes — "+
			"either the shape changed or this guard is now blind", surface, cmdName)
	}
	return strings.Split(m[1], ",")
}

// parseWebSubcommandsPersistVerbs extracts the `'persist': [...]` entry out
// of static/graph.gohtml's own `const subcommands = {...}` table — the
// JS mirror of complete_flags.go's subcommandTable that
// TestWebSubcommandTableMatchesTheTerminalOne already keeps equal to it.
// That test proves the two copies agree with EACH OTHER; it does not
// prove either of them is the real verb set, which is the gap this file
// closes.
func parseWebSubcommandsPersistVerbs(t *testing.T, page string) []string {
	t.Helper()
	start := strings.Index(page, "const subcommands = {")
	if start < 0 {
		t.Fatal("the web subcommand table is gone; this guard is now blind")
	}
	end := strings.Index(page[start:], "};")
	if end < 0 {
		t.Fatal("could not find the end of the web subcommand table")
	}
	block := page[start : start+end]
	m := regexp.MustCompile(`'persist':\s*\[([^\]]*)\]`).FindStringSubmatch(block)
	if m == nil {
		t.Fatal("no 'persist' entry in the web subcommand table")
	}
	var items []string
	for _, im := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(m[1], -1) {
		items = append(items, im[1])
	}
	return items
}

// renderHelpCliBlock bounds static/graph.gohtml down to just the body of
// renderHelpCli() — the in-terminal `?` help modal's own CLI reference
// table — so parseHelpCliPersistEntry below cannot read a `persist`-named
// entry out of some unrelated function by accident. Bounded by the next
// top-level `function ` after this one (renderSignCli, as of this test)
// rather than a brace count, because renderHelpCli's body never declares
// a nested `function` of its own (only arrow callbacks) — checked here,
// not assumed, by failing if the marker is missing.
func renderHelpCliBlock(t *testing.T, page string) string {
	t.Helper()
	start := strings.Index(page, "function renderHelpCli()")
	if start < 0 {
		t.Fatal("static/graph.gohtml has no renderHelpCli() — this guard is now blind")
	}
	rest := page[start:]
	end := strings.Index(rest, "\nfunction ")
	if end < 0 {
		t.Fatal("could not find the end of renderHelpCli() (no following top-level function) — this guard is now blind")
	}
	return rest[:end]
}

// parseHelpCliPersistEntry extracts the verb list out of renderHelpCli()'s
// own `const sections` object's `persist` row — the in-terminal `?`
// help modal, a SEVENTH copy found live during the fix for I-1 (seat B's
// ATTACK_TACTICS fix), outside the five surfaces R81 originally enrolled
// and distinct from docs/wiki/Command-Reference.md:194 (finding I-6's own
// seventh-in-the-review copy, an unrelated file this guard does not and
// should not reach). Every other row in this same `sections` table
// enumerates a command's COMPLETE verb set as its `cmd` field (ringreaper
// get|put|users|ss|ps|privesc|killbpf, getsystem <detect|selftest|run>,
// …) rather than a sample of it — so unlike ATTACK_TACTICS' hand-picked
// hints, this is a completion-table-shaped surface and the right check on
// it is the same set-EQUALITY the original five get, not membership.
func parseHelpCliPersistEntry(t *testing.T, page string) []string {
	t.Helper()
	block := renderHelpCliBlock(t, page)
	m := regexp.MustCompile(`cmd:\s*'persist <([^>']+)>'`).FindStringSubmatch(block)
	if m == nil {
		t.Fatal("renderHelpCli()'s sections object has no `persist <...>` cmd entry — this guard is now blind")
	}
	parts := strings.Split(m[1], "|")
	if len(parts) == 0 {
		t.Fatal("renderHelpCli()'s persist entry parsed to zero verbs — this guard is now blind, not confirming an empty list")
	}
	return parts
}

// TestPersistAdvertisedVerbSurfacesStayInSync is Ruling R81's own guard:
// every surface an operator can read "what can persist do" from must
// equal persistAdvertisedVerbs() exactly, as a SET. This is what would
// have caught every one of the four drifted copies before a human found
// them by hand, and it is designed to catch the fifth and sixth kinds of
// drift too — a console verb going missing from any ONE of these six
// surfaces, or a stray verb (legacy-but-unadvertised, or outright
// invented) appearing on any one of them.
func TestPersistAdvertisedVerbSurfacesStayInSync(t *testing.T) {
	want := persistAdvertisedVerbs()
	graphPage := string(static.GraphHTML)
	filebrowserPage := string(static.FileBrowserHTML)

	assertSameVerbSet(t, "cmdhelp.go's persist synopsis", parseCmdHelpPersistVerbs(t), want)
	assertSameVerbSet(t, "complete_flags.go's subcommandTable[\"persist\"]", subcommandTable["persist"], want)
	assertSameVerbSet(t, "static/graph.gohtml's subcommands[\"persist\"] (completion mirror)",
		parseWebSubcommandsPersistVerbs(t, graphPage), want)
	assertSameVerbSet(t, "static/graph.gohtml's commandRegistry persist entry (⌘ palette)",
		parseEnumAfterName(t, graphPage, "graph.gohtml commandRegistry", "persist"), want)
	assertSameVerbSet(t, "static/filebrowser.gohtml's persist entry (⌘ palette)",
		parseEnumAfterName(t, filebrowserPage, "filebrowser.gohtml", "persist"), want)
	assertSameVerbSet(t, "static/graph.gohtml's renderHelpCli() persist entry (CLI help modal)",
		parseHelpCliPersistEntry(t, graphPage), want)
}

// parseAttackTacticsPersistHints extracts ATTACK_TACTICS' own Persistence
// tactic out of static/graph.gohtml and returns every `persist <token>`
// hint it advertises — final-review finding I-1's surface, outside the
// five surfaces enrolled above: the node-level Attack Matrix an operator
// reaches by right-clicking the peer they want persistence on, under a
// tactic literally named "Persistence". Unlike those five, this tactic
// does not advertise the full verb set as a completion table — it is a
// handful of hand-picked hints — so what this feeds is a MEMBERSHIP
// check (every token IS an advertised verb), never the set-equality
// assertSameVerbSet performs for the other five.
//
// The tactic's own object literal is found by brace-counting from the
// nearest '{' before its `name: 'Persistence'` field to the matching
// '}', rather than being bounded by the next tactic's name — so a future
// reorder of ATTACK_TACTICS (Persistence no longer last) cannot make
// this read past its own tactic into a neighbour's hints.
func parseAttackTacticsPersistHints(t *testing.T, page string) []string {
	t.Helper()
	start := strings.Index(page, "var ATTACK_TACTICS = [")
	if start < 0 {
		t.Fatal("static/graph.gohtml has no ATTACK_TACTICS array — this guard is now blind")
	}
	tacticsBlock := page[start:]

	pIdx := strings.Index(tacticsBlock, "name: 'Persistence'")
	if pIdx < 0 {
		t.Fatal("ATTACK_TACTICS has no Persistence tactic — this guard is now blind")
	}

	objStart := strings.LastIndex(tacticsBlock[:pIdx], "{")
	if objStart < 0 {
		t.Fatal("could not find the Persistence tactic's own opening brace — this guard is now blind")
	}
	depth := 0
	end := -1
	for i := objStart; i < len(tacticsBlock); i++ {
		switch tacticsBlock[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
				break
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		t.Fatal("the Persistence tactic's opening brace never returns to nesting depth 0 — " +
			"this guard is now blind")
	}
	tactic := tacticsBlock[objStart : end+1]

	// The token must start with a letter — excludes a bare flag like
	// `persist -h`, which is prose about the verb list, not a verb hint
	// itself, from being misread as one.
	matches := regexp.MustCompile(`persist\s+([a-zA-Z][\w-]*)`).FindAllStringSubmatch(tactic, -1)
	var hints []string
	for _, m := range matches {
		hints = append(hints, m[1])
	}
	if len(hints) == 0 {
		t.Fatal("found the Persistence tactic but extracted zero `persist <token>` hints from it " +
			"— this guard is now blind, not confirming the tactic advertises nothing")
	}
	return hints
}

// TestAttackTacticsPersistenceHintsAreRealVerbs is final-review finding
// I-1's own guard. The node-level Attack Matrix's Persistence tactic was
// the SIXTH place that advertised a stale persist verb list (`persist
// cron`, `persist launchd`, `persist systemd` — none of which has ever
// existed in persistConsoleVerbs, persistLegacyVerbs, or the implant's
// own switch) under a tactic literally named "Persistence", reachable by
// right-clicking the peer an operator wants persistence on. Ruling R81's
// structural guard never enrolled it because it was scoped to five
// embedded completion/palette surfaces, not the attack-matrix menu. Every
// `persist <token>` hint this tactic advertises must be a real,
// dispatchable verb.
func TestAttackTacticsPersistenceHintsAreRealVerbs(t *testing.T) {
	page := string(static.GraphHTML)
	advertised := map[string]bool{}
	for _, v := range persistAdvertisedVerbs() {
		advertised[v] = true
	}
	for _, token := range parseAttackTacticsPersistHints(t, page) {
		if !advertised[token] {
			t.Errorf("ATTACK_TACTICS' Persistence tactic hints at `persist %s`, which is not in "+
				"persistAdvertisedVerbs() %v — the sixth copy of the Ruling R81 stale-verb-list "+
				"defect (final-review finding I-1)", token, persistAdvertisedVerbs())
		}
	}
}
