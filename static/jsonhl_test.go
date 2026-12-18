package static

// JSON colouring and the wait state. Both are "cosmetic" features whose failures are not
// cosmetic at all: a highlighter that forgets to escape turns victim-controlled loot into
// markup in the operator's console, and a progress bar that outlives its request tells the
// operator to keep waiting for something that already finished.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// runJSONHL executes the SHIPPED highlighter in node and returns its HTML.
func runJSONHL(t *testing.T, input string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	arg, _ := json.Marshal(input)
	script := `
// escHtml escapes through a detached div, so the one DOM behaviour it needs is stubbed —
// the escaping under test is the shipped escaping.
globalThis.document = { createElement() { return { textContent: '',
  set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;')
      .replace(/>/g,'&gt;').replace(/"/g,'&quot;'); } }; } };
` + extractJSFunc(t, page, "escHtml") + "\n" +
		extractJSConst(t, page, "RD_JSON_TOKEN") + "\n" +
		extractJSFunc(t, page, "rdJsonRuns") + "\n" +
		extractJSFunc(t, page, "rdJsonHTML") + "\n" +
		extractJSFunc(t, page, "rdLooksLikeJSON") + `
const input = ` + string(arg) + `;
console.log(JSON.stringify({ html: rdJsonHTML(input), isJSON: rdLooksLikeJSON(input) }));
`
	f := filepath.Join(t.TempDir(), "hl.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct {
		HTML   string
		IsJSON bool
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}
	return r.HTML
}

func TestJSONHighlighterEscapesBeforeItColours(t *testing.T) {
	// Exactly the shape the hook's `capture` module returns: a page title and a URL from
	// a victim's browser, i.e. attacker-controlled text in a JSON string.
	html := runJSONHL(t, `{"title": "<img src=x onerror=alert(1)>", "n": 3}`)

	if strings.Contains(html, "<img") {
		t.Errorf("the highlighter emitted live markup from a JSON string value:\n%s", html)
	}
	if !strings.Contains(html, "&lt;img") {
		t.Errorf("the value was not escaped:\n%s", html)
	}
	// And it must still be coloured — escaping by giving up on the feature is not a fix.
	for _, want := range []string{`class="hl-key"`, `class="hl-str"`, `class="hl-num"`} {
		if !strings.Contains(html, want) {
			t.Errorf("escaped output lost its %s span:\n%s", want, html)
		}
	}
}

func TestJSONHighlighterClassifiesEveryTokenKind(t *testing.T) {
	html := runJSONHL(t, `{"k": "v", "n": -12.5e3, "yes": true, "no": false, "nil": null, "arr": [1]}`)
	for class, want := range map[string]int{
		"hl-key":  6, // one per key, and the colon is punctuation, not part of it
		"hl-str":  1,
		"hl-num":  2, // -12.5e3 and the 1 in the array
		"hl-bool": 2,
		"hl-null": 1,
	} {
		got := strings.Count(html, `class="`+class+`"`)
		if got != want {
			t.Errorf("%s appears %d times, want %d:\n%s", class, got, want, html)
		}
	}
}

func TestJSONHighlighterLeavesNonJSONAlone(t *testing.T) {
	// A refusal message is prose that happens to contain a colon and a URL. Colouring it
	// as JSON would be worse than leaving it grey.
	html := runJSONHL(t, "cross-origin: the Same-Origin Policy blocks reading https://x")
	if strings.Contains(html, "hl-key") {
		t.Errorf("prose was tokenised as JSON:\n%s", html)
	}
}

func TestJSONColoursComeFromThePalette(t *testing.T) {
	page := string(GraphHTML)
	// The global rules (NOT the Traffic Bender's scoped ones, which keep their own
	// colours by id specificity).
	start := strings.Index(page, "/* ── JSON syntax colours, console-wide ─")
	if start < 0 {
		t.Fatal("the shared JSON colour block is gone")
	}
	end := strings.Index(page[start:], "/* ── Raccoon Progress Bar ── */")
	if end < 0 {
		t.Fatal("could not delimit the shared JSON colour block")
	}
	block := page[start : start+end]
	block = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(block, "")
	for _, cls := range []string{"hl-key", "hl-str", "hl-num", "hl-bool", "hl-null", "hl-punct"} {
		re := regexp.MustCompile(`(?m)^\s*\.` + cls + `\s*\{([^}]*)\}`)
		m := re.FindStringSubmatch(block)
		if m == nil {
			t.Errorf("no global rule for .%s", cls)
			continue
		}
		if !strings.Contains(m[1], "var(--") {
			t.Errorf(".%s uses a literal colour (%s) — JSON output must follow the operator's "+
				"Settings palette like everything else", cls, strings.TrimSpace(m[1]))
		}
	}
}

func TestOnlyOneJSONTokenizerExists(t *testing.T) {
	page := string(GraphHTML)
	// Two tokenizers is how they drift: the Traffic Bender's copy was promoted, not
	// duplicated, and its wrapper must delegate rather than re-implement.
	if n := strings.Count(page, "JSON_TOKEN.exec("); n != 1 {
		t.Errorf("%d JSON tokenizer loops in the page, want exactly 1", n)
	}
	if !strings.Contains(page, "function jsonRuns(text) { return rdJsonRuns(text); }") {
		t.Error("the Traffic Bender card no longer delegates to the shared tokenizer")
	}
}

func TestWaitStatesNameTheirBoundAndAlwaysClear(t *testing.T) {
	page := string(GraphHTML)

	// 1. The hook card's queued-task bar.
	pend := extractJSFunc(t, page, "hookPendingHTML")
	if !strings.Contains(pend, "createRaccoonProgress") {
		t.Error("the queued-task state does not use the shared raccoon progress bar")
	}
	if !strings.Contains(pend, "interval_ms") {
		t.Error("the queued-task bar does not name the beacon interval — this wait has a " +
			"known upper bound, and a bar that cannot say it implies 'any moment now'")
	}
	if !strings.Contains(pend, "s.alive") {
		t.Error("the queued-task bar does not check liveness; it would keep walking for a " +
			"browser whose tab is closed, which is a lie about progress")
	}
	if !strings.Contains(pend, "return ''") {
		t.Error("the queued-task bar has no empty case, so it would render with nothing queued")
	}

	// 2. The mirror card's in-flight bar must be cleared on EVERY exit path.
	poll := extractJSFunc(t, page, "mirrorPollOnce")
	if n := strings.Count(poll, "mirrorWait(false)"); n < 2 {
		t.Errorf("mirrorPollOnce clears the wait bar on %d paths; ready, refused and error "+
			"all have to clear it or the bar outlives its request", n)
	}
	wait := extractJSFunc(t, page, "mirrorWait")
	if !strings.Contains(wait, "removeRaccoonProgress") {
		t.Error("mirrorWait never removes the bar it created — its paw-print timer would " +
			"keep running against a node that is gone")
	}
	if !strings.Contains(wait, "interval_ms") {
		t.Error("the mirror wait state does not name the beacon interval")
	}
	go2 := extractJSFunc(t, page, "mirrorGo")
	if !strings.Contains(go2, "mirrorWait(false)") {
		t.Error("a refused mirror request leaves the wait bar up")
	}
}

// ── Pre-built chains in the card ────────────────────────────────────────────
// A prepared chain is a promise that the operator stays in control. These tests pin the
// three places that promise could quietly break: it must not run itself, "done" must come
// from the loot rather than from a parallel belief, and a step's reasoning must reach the
// screen (a chain without the WHY is a macro, and a macro needs no UI).

func TestChainChecklistIsPreparedNotAutomated(t *testing.T) {
	page := string(GraphHTML)

	render := extractJSFunc(t, page, "hookRenderChain")
	run := extractJSFunc(t, page, "hookRunStep")

	// 1. Nothing in the card may fire a sequence. One click = one step.
	for _, bad := range []string{"for (", "forEach(s =>", "setInterval"} {
		if strings.Contains(run, bad) {
			t.Errorf("hookRunStep contains %q — it must queue exactly ONE step; the arguments of "+
				"later steps come from the results of earlier ones", bad)
		}
	}
	if !strings.Contains(run, "step: i + 1") {
		t.Error("hookRunStep does not post a single 1-based step index")
	}

	// 2. "Done" must be derived from the loot, not from a local flag that could claim a
	//    step ran when it did not.
	doneSet := extractJSFunc(t, page, "hookChainDoneSet")
	if !strings.Contains(doneSet, "hookLootCache") || !strings.Contains(doneSet, "task_id") {
		t.Error("the done-set does not read task ids out of the loot, so the checklist could " +
			"show a step as finished with no result behind it")
	}

	// 3. The reasoning and the limits must render, not just exist in the catalogue.
	if !strings.Contains(render, "s.why") {
		t.Error("the checklist does not render each step's reasoning")
	}
	if !strings.Contains(render, "c.limits") {
		t.Error("the checklist does not render the chain's limits — a prepared sequence invites " +
			"the belief that it is complete")
	}
	if !strings.Contains(render, "needs_arg") {
		t.Error("the checklist does not mark the steps that need an operator-supplied argument")
	}

	// 4. The card must drive the same path as the REPL.
	if !strings.Contains(run, "hookPost('step'") {
		t.Error("hookRunStep does not post to /api/hook/step (which routes through runHookOp)")
	}
}

func TestChainStepArgumentsSurviveThePoll(t *testing.T) {
	page := string(GraphHTML)
	run := extractJSFunc(t, page, "hookRunStep")
	render := extractJSFunc(t, page, "hookRenderChain")
	// The target panel is re-rendered every 2.5 s. An argument the operator half-typed
	// must not vanish under them — the same bug the overlay picker had.
	if !strings.Contains(run, "hookChainArgs") || !strings.Contains(render, "hookChainArgs") {
		t.Error("chain step arguments are not preserved across the 2.5s re-render")
	}
}

// ── Playbook library in the Attack Flow Designer ────────────────────────────

func TestPlaybookPickerInsertsPlannedNodesAndRunsNothing(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, `onclick="openFlowPlaybooks()"`) {
		t.Error("the Attack Flow card has no entry into the playbook library")
	}
	for _, fn := range []string{"openFlowPlaybooks", "closeFlowPlaybooks", "flowInsertPlaybook"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	ins := extractJSFunc(t, page, "flowInsertPlaybook")
	// It must not execute anything: no /api/exec, no command dispatch, no per-node loop
	// that fires something.
	for _, bad := range []string{"/api/exec", "execCommand", "hookPost"} {
		if strings.Contains(ins, bad) {
			t.Errorf("inserting a playbook touches %q — the library is a PICKER; a flow that ran "+
				"itself would be a report that wrote itself", bad)
		}
	}
	if !strings.Contains(ins, "/api/attack-flow/playbook") {
		t.Error("the picker does not post to the playbook endpoint")
	}
	// After the server merges, the canvas must RELOAD from the store rather than keep a
	// second idea of the document.
	if !strings.Contains(ins, "loadFlow()") {
		t.Error("the picker does not reload the flow from the store after inserting, so the " +
			"canvas and the stored document could disagree")
	}

	// The banner must state the three things an operator would otherwise assume.
	start := strings.Index(page, `id="fpb-overlay"`)
	if start < 0 {
		t.Fatal("the playbook picker overlay is gone")
	}
	warn := page[start : start+2200]
	for _, want := range []string{"executes nothing", "appended below", "report"} {
		if !strings.Contains(warn, want) {
			t.Errorf("the playbook picker does not say %q", want)
		}
	}
}

func TestPlaybookPickerShowsTheOrderAndTheLimits(t *testing.T) {
	page := string(GraphHTML)
	open := extractJSFunc(t, page, "openFlowPlaybooks")
	if !strings.Contains(open, "n.label") || !strings.Contains(open, "n.technique") {
		t.Error("the picker does not show the step order with its techniques — the order is the " +
			"thing being chosen")
	}
	if !strings.Contains(open, "p.limits") {
		t.Error("the picker does not show each playbook's limits")
	}
	if !strings.Contains(open, "escHtml") {
		t.Error("the picker interpolates playbook text without escaping it")
	}
}

// ── 🦝 RaccoonRoute card ────────────────────────────────────────────────────

func routeCardCSS(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "/* ── 🦝 RaccoonRoute card ─")
	if start < 0 {
		t.Fatal("the RaccoonRoute CSS block is gone")
	}
	end := strings.Index(page[start:], "/* ── Page Mirror card ─")
	if end < 0 {
		t.Fatal("could not delimit the RaccoonRoute CSS block")
	}
	return page[start : start+end]
}

func TestRouteCardHighlightsFollowTheSettingsAccent(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(routeCardCSS(t), "")
	allowed := map[string]bool{
		"#e74c3c": true, // error red — a ✗ in the relay matrix must stay a ✗ under a red accent
		"#f39c12": true, // "assumed" / "external tool" amber: neither a success (accent) nor a
		//                  failure (red) — an operator must be able to tell a GUESS from a fact
		//                  and an external tool from one of ours
		"rgba(243,156,18,0.45)": true, // the assumed hop's border
	}
	for _, m := range regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)`).FindAllString(css, -1) {
		if allowed[strings.ToLower(m)] {
			continue
		}
		t.Errorf("the RaccoonRoute CSS hardcodes %q — highlights must derive from --accent / "+
			"--accent-dim / --accent-mid, and a new fixed colour needs a reason in the "+
			"allow-list above", m)
	}
	if !strings.Contains(css, "var(--accent") {
		t.Error("the card uses no accent variable, so the check above passes vacuously")
	}
}

func TestRouteCardIsAViewOverThePlannerNotASecondPlanner(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, `onclick="closeHdrMenus(); openRouteCard()"`) {
		t.Error("the Tools ▾ menu has no RaccoonRoute entry, so the card is unreachable")
	}
	for _, fn := range []string{"openRouteCard", "closeRouteCard", "rrPlan", "rrTest",
		"rrRenderPlan", "rrRenderRelay", "rrRenderPeers", "rrModeChanged"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	// The card must not decide anything the planner decides. No chain-building logic, no
	// --via list of its own, no mode rules: it posts and renders.
	plan := extractJSFunc(t, page, "rrPlan")
	if !strings.Contains(plan, "/api/route/plan") {
		t.Error("rrPlan does not post to the planner endpoint")
	}
	for _, bad := range []string{"--via", "socks start", "relayscan"} {
		if strings.Contains(plan, bad) {
			t.Errorf("rrPlan builds a command itself (%q) — the commands come from pkg/raccroute, "+
				"and a second generator in JS is how the two drift apart", bad)
		}
	}
	// The --via list shown to the operator must come from the API, not be retyped here.
	mode := extractJSFunc(t, page, "rrModeChanged")
	if !strings.Contains(mode, "via_capable") {
		t.Error("the forward-mode hint does not use the API's via_capable list, so it would " +
			"drift from the set the planner actually enforces")
	}

	// A refusal has to render as the finding it is, not as a generic failure.
	render := extractJSFunc(t, page, "rrRenderPlan")
	if !strings.Contains(render, "refused") {
		t.Error("rrRenderPlan does not surface a refusal distinctly — the planner's refusals " +
			"name the command that cannot take --via and point at the mode that works")
	}
	// The manifest rows carry the external marking now, so the check follows it there
	// rather than passing vacuously.
	render += extractJSFunc(t, page, "rrManifestRow")
	for _, want := range []string{"h.evidence", "r.gaps", "s.external"} {
		if !strings.Contains(render, want) {
			t.Errorf("the plan view drops %s; evidence, gaps and external-tool marking are the "+
				"parts that keep it from reading as certainty", want)
		}
	}
}

func TestRouteCardAsksBeforeItSendsAPacket(t *testing.T) {
	page := string(GraphHTML)
	tst := extractJSFunc(t, page, "rrTest")
	if !strings.Contains(tst, "confirm(") {
		t.Error("the verify button does not ask before sending a packet — the connect is " +
			"attributable to the exit peer's host")
	}
	if !strings.Contains(tst, "confirm: !!confirmed") {
		t.Error("the first call must go WITHOUT confirm, so the server describes the packet " +
			"instead of sending it")
	}
	warn := page[strings.Index(page, `id="rr-warn"`):]
	warn = warn[:strings.Index(warn, "</div>")]
	for _, want := range []string{"PLANNER", "layer 3", "ON</b> a rascal"} {
		if !strings.Contains(warn, want) {
			t.Errorf("the card's banner does not state %q", want)
		}
	}
}

// ── the hop designer ───────────────────────────────────────────────────────

func TestHopDesignerBuildsNoCommandsOfItsOwn(t *testing.T) {
	page := string(GraphHTML)
	for _, fn := range []string{"rrRenderDesign", "rrPlanDesign", "rrImportDesign",
		"rrExportDesign", "rrAddNode", "rrMoveNode", "rrRenderInspector"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	// The designer knows the NAMES of the tunnelling tools (it has to label a hop), but it
	// must not know their command lines: those come from pkg/raccroute, which is also where
	// the OPSEC note on each of them lives. A copy in JS would drift from both.
	designer := ""
	for _, fn := range []string{"rrRenderDesign", "rrRenderInspector", "rrPlanDesign"} {
		designer += extractJSFunc(t, page, fn)
	}
	for _, bad := range []string{"chisel server", "chisel client", "ligolo-proxy", "-connect ",
		"sshuttle -r", "ssh -D", "ssh -J", "socat TCP-LISTEN", "socks start", "--via "} {
		if strings.Contains(designer, bad) {
			t.Errorf("the designer emits %q itself — every command must come from "+
				"/api/route/design, or the drawn plan and the typed plan drift apart", bad)
		}
	}
	// The tool list is the planner's, not a retyped one.
	insp := extractJSFunc(t, page, "rrRenderInspector")
	if !strings.Contains(insp, "rrState.protocols") {
		t.Error("the inspector's tunnelling-tool list is not the API's `protocols`, so it " +
			"could offer a tool the planner has no command for")
	}
	if !strings.Contains(insp, "rd_peer") {
		t.Error("the inspector cannot bind a hop to a rascal — that binding is the single " +
			"field that decides whether the plan needs a tunnelling tool at all")
	}

	// A drawn plan must render through the SAME renderer as a typed one, so a drawing cannot
	// be presented as more certain than a typed plan.
	plan := extractJSFunc(t, page, "rrPlanDesign")
	if !strings.Contains(plan, "/api/route/design") || !strings.Contains(plan, "rrRenderPlan(") {
		t.Error("rrPlanDesign does not post the drawing to the planner and render the Route " +
			"with the shared renderer")
	}
}

func TestHopDesignerRoundTripKeepsWhatItDoesNotRender(t *testing.T) {
	page := string(GraphHTML)
	imp := extractJSFunc(t, page, "rrImportDesign")
	// The whole parsed document becomes the design. Rebuilding it field by field is how
	// `infraNodes` (the upstream component catalogue this card does not draw) would get
	// silently deleted from somebody's diagram on a round trip.
	if !strings.Contains(imp, "rrDesign = d") {
		t.Error("the importer rebuilds the design instead of keeping the loaded document, so " +
			"upstream fields this card does not render (infraNodes, meta) would be dropped")
	}
	exp := extractJSFunc(t, page, "rrExportDesign")
	if !strings.Contains(exp, "JSON.stringify(rrDesign") {
		t.Error("the exporter does not serialise the whole design")
	}

	// The arrows must follow the chain order, because that is what the planner reads.
	edges := extractJSFunc(t, page, "rrDrawEdges")
	if !strings.Contains(edges, "rrDesign.nodes") {
		t.Error("the edges are not drawn from the node ORDER; drawing an edge the planner " +
			"ignores would be a lie told in SVG")
	}
	pane := page[strings.Index(page, `id="rr-pane-design"`):]
	pane = pane[:strings.Index(pane, `id="rr-pane-relay"`)]
	for _, want := range []string{"chain order", "ANNOTATION"} {
		if !strings.Contains(pane, want) {
			t.Errorf("the designer pane does not state %q", want)
		}
	}
}

// A tab button that lights up over a hidden pane is worse than a missing tab: the card looks
// broken and the operator cannot tell whether the feature failed or is empty. The first
// designer screenshot showed exactly that, because rrTab still knew only three panes.
func TestEveryRouteTabButtonHasAPaneThatRrTabCanShow(t *testing.T) {
	page := string(GraphHTML)
	var tabs []string
	for _, m := range regexp.MustCompile(`data-rrtab="([a-z]+)"`).FindAllStringSubmatch(page, -1) {
		tabs = append(tabs, m[1])
	}
	if len(tabs) < 4 {
		t.Fatalf("found only %d tab buttons: %v", len(tabs), tabs)
	}
	switcher := extractJSFunc(t, page, "rrTab")
	for _, name := range tabs {
		if !strings.Contains(page, `id="rr-pane-`+name+`"`) {
			t.Errorf("tab %q has no pane #rr-pane-%s", name, name)
		}
		if !strings.Contains(switcher, `'`+name+`'`) {
			t.Errorf("rrTab never mentions %q, so clicking that tab hides the others and shows "+
				"nothing — a lit-up button over an empty card", name)
		}
	}
}

// /api/route/state waits on an IPC round-trip to the local rascal and can take seconds. If
// nothing redraws when it lands, a hop that IS bound to a rascal renders as "not a rascal" —
// which is not a cosmetic bug but a false statement about the plan that will be produced.
func TestALatePeerListReachesTheDesignerAndIsNotMistakenForEmptiness(t *testing.T) {
	page := string(GraphHTML)
	refresh := extractJSFunc(t, page, "rrRefresh")
	if !strings.Contains(refresh, "rrRenderDesign()") {
		t.Error("rrRefresh does not redraw the designer, so a peer list that arrives after the " +
			"pane was opened never reaches the binding dropdown")
	}
	insp := extractJSFunc(t, page, "rrRenderInspector")
	if !strings.Contains(insp, "rrState === null") {
		t.Error("the inspector cannot tell 'peer list still loading' from 'there are no " +
			"rascals'; those are different claims and the second one changes the plan")
	}
}

// Several planner steps are TWO commands on two different hosts — chisel's server half on the
// operator's box and its client half on the hop. Rendered on one line they read as a single
// invocation, which is a different instruction than the one the planner gave.
func TestMultiLinePlannerCommandsAreNotCollapsedIntoOne(t *testing.T) {
	css := routeCardCSS(t)
	if !strings.Contains(css, "white-space: pre-line") {
		t.Error("#rr-card .rr-step .rr-cmd does not preserve newlines, so a two-host command " +
			"(chisel server … / chisel client …) renders as one line")
	}
}

// ── the manifest ───────────────────────────────────────────────────────────

func TestManifestRowsRunOneStepThroughTheNormalReplPath(t *testing.T) {
	page := string(GraphHTML)
	run := extractJSFunc(t, page, "rrRunStep")

	// One click = one step, through the same executor a typed command uses. A private
	// fetch-and-run path would skip the loud-action confirmation and the history.
	if !strings.Contains(run, "execCommand(cmd)") {
		t.Error("rrRunStep does not go through execCommand, so a clicked step would skip the " +
			"loud-action confirmation and the command history that a typed one gets")
	}
	for _, bad := range []string{"for (", "forEach", "while ("} {
		if strings.Contains(run, bad) {
			t.Errorf("rrRunStep contains %q — it must run ONE step; a loop here turns a "+
				"prepared checklist into an automated chain", bad)
		}
	}
	// The peer check: a peer command sent while another rascal is selected lands on the
	// wrong host, and nothing in the output says so.
	if !strings.Contains(run, "activeTabId") || !strings.Contains(run, "s.peer") {
		t.Error("rrRunStep does not verify that the step's peer is the selected one")
	}
	if !strings.Contains(run, "s.runnable") {
		t.Error("rrRunStep does not honour the server's runnable flag, so a blocked step " +
			"could still be executed from the card")
	}

	// The row must not offer a button the server said no to, and must print the reason.
	row := extractJSFunc(t, page, "rrManifestRow")
	if !strings.Contains(row, "s.runnable") || !strings.Contains(row, "s.blocked") {
		t.Error("rrManifestRow ignores runnable/blocked — a missing button without a reason " +
			"reads as a broken card, and a button on an external tool is a false promise")
	}
	// Settings chips come from the server's list (cmdhelp.go), not from a table in the page.
	if !strings.Contains(row, "s.settings") {
		t.Error("the row does not render the server's settings list")
	}
	for _, bad := range []string{"'--chain'", "\"--chain\"", "'--via'"} {
		if strings.Contains(row, bad) {
			t.Errorf("rrManifestRow hardcodes the flag %s instead of using the REPL's "+
				"documented list", bad)
		}
	}
}

func TestManifestTicksAreTheOperatorsClaimAndTheTextCarriesTheCaveats(t *testing.T) {
	page := string(GraphHTML)

	// A checklist that marks itself done is a report that writes itself — the same rule the
	// Attack Flow playbooks follow.
	// An IIFE, so it is sliced out by hand: extractJSFunc is anchored at line start.
	start := strings.Index(page, "(function wireRouteCard()")
	if start < 0 {
		t.Fatal("the card's event wiring is gone")
	}
	wire := page[start:]
	if end := strings.Index(wire, "\n})();"); end > 0 {
		wire = wire[:end]
	}
	if !strings.Contains(wire, "rrDone[d] = e.target.checked") {
		t.Error("the done tick is not driven by the operator's checkbox")
	}
	for _, bad := range []string{"rrDone[d] = true;", "autoDone", "markDone("} {
		if strings.Contains(page, bad) {
			t.Errorf("something sets a manifest step done without the operator: %q", bad)
		}
	}

	// The copyable text is read a week later with no card around it.
	txt := extractJSFunc(t, page, "rrManifestText")
	for _, want := range []string{"not a transcript", "layer-3 belief", "EXTERNAL TOOL",
		"does not establish", "h.evidence"} {
		if !strings.Contains(txt, want) {
			t.Errorf("the copyable manifest drops %q — it gets pasted into a chat and read "+
				"without the card's warnings around it", want)
		}
	}
	// It must copy what the operator actually edited, not the pristine plan.
	if !strings.Contains(txt, "rrStepBox(s.n)") {
		t.Error("the copy ignores the operator's edits in the command boxes, so the text would " +
			"not be the thing they are about to run")
	}
}

// ── the two transcribed catalogues in the card ─────────────────────────────

func TestTheCardCarriesBothCataloguesAsDataNotAsRetypedText(t *testing.T) {
	page := string(GraphHTML)

	for _, fn := range []string{"rrToolsFor", "rrLoadTools", "rrShowPlaybook", "rrRenderChains"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	// Neither catalogue may be retyped in the page: both are large, both are transcriptions
	// of somebody else's work, and a copy here would drift from the Go source silently.
	pb := extractJSFunc(t, page, "rrShowPlaybook")
	ch := extractJSFunc(t, page, "rrRenderChains")
	for _, bad := range []string{"chisel server", "ligolo", "sshuttle -", "netsh interface",
		"ntlmrelayx", "PetitPotam", "mitm6", "certipy"} {
		if strings.Contains(pb, bad) || strings.Contains(ch, bad) {
			t.Errorf("the card contains the catalogue text %q instead of rendering the API's "+
				"data — a second copy of a transcription is how the two stop matching", bad)
		}
	}
	if !strings.Contains(pb, "/api/route/tools") {
		t.Error("the playbook view does not fetch the tool catalogue")
	}
	if !strings.Contains(ch, "/api/route/chains") {
		t.Error("the chains view does not fetch the chain catalogue")
	}

	// The transcription disclaimer has to travel with the playbook, because the download URLs
	// in it name release tags that go stale.
	for _, want := range []string{"not run or version-checked", "raccoon-route"} {
		if !strings.Contains(pb, want) {
			t.Errorf("the playbook view does not state %q", want)
		}
	}
	// A chain without its defender column reads as a capability.
	for _, want := range []string{"c.detects", "c.breaks", "c.loudest", "c.needs", "external tool"} {
		if !strings.Contains(ch, want) {
			t.Errorf("the chains view drops %s — needs, detections and the control that ends "+
				"the chain are what keep it from reading as a promise", want)
		}
	}
	if !strings.Contains(ch, "nothing here coerces") {
		t.Error("the chains view does not repeat that this repo does not coerce, which " +
			"pkg/command/relay.go disclaims")
	}
}

func TestTheToolDropdownIsFilteredByTheHopOsAndNeverEmpty(t *testing.T) {
	page := string(GraphHTML)
	f := extractJSFunc(t, page, "rrToolsFor")
	if !strings.Contains(f, "t.os") {
		t.Error("the tool list is not filtered by the hop's OS, so a Windows hop would be " +
			"offered sshuttle")
	}
	// Two fallbacks, both deliberate: before the catalogue loads, and when the filter would
	// empty the list. An empty dropdown reads as "no tool applies here", which is wrong.
	if !strings.Contains(f, "rrState.protocols") {
		t.Error("there is no fallback for the moment before the catalogue has loaded")
	}
	if !strings.Contains(f, "hit.length ? hit : all") {
		t.Error("a filter that matches nothing empties the dropdown instead of showing all " +
			"tools — hiding the only applicable tool because an os field was blank is worse")
	}
	insp := extractJSFunc(t, page, "rrRenderInspector")
	if !strings.Contains(insp, "rrToolsFor(n.os)") {
		t.Error("the inspector does not use the filtered catalogue")
	}
	// The artefact line is the contrast the designer exists for.
	if !strings.Contains(insp, "tl.artefact") {
		t.Error("the inspector does not say what the chosen tool leaves on the hop")
	}
}

// Labels that pass through escHtml must not contain HTML entities: the first playbook
// screenshot showed a heading reading "CHECK IT WORKED &MDASH; …". Escaping is correct; the
// entity in the input was not.
func TestEscapedLabelsCarryNoHtmlEntities(t *testing.T) {
	page := string(GraphHTML)
	for _, fn := range []string{"rrShowPlaybook", "rrRenderChains", "rrManifestRow", "rrRenderPlan"} {
		body := extractJSFunc(t, page, fn)
		for _, m := range regexp.MustCompile(`escHtml\((?:'|")([^'"]*&[a-z]+;[^'"]*)(?:'|")\)`).FindAllStringSubmatch(body, -1) {
			t.Errorf("%s passes the literal %q through escHtml, so the entity is rendered as "+
				"text (&MDASH; in a heading was exactly this)", fn, m[1])
		}
		for _, m := range regexp.MustCompile(`phase\('[a-z]+', '([^']*&[a-z]+;[^']*)'\)`).FindAllStringSubmatch(body, -1) {
			t.Errorf("%s builds an escaped label containing the entity %q", fn, m[1])
		}
	}
}

// ── the order tab, the probe and the generated scripts ─────────────────────

func TestTheOrderTabKeepsMeasurementAndReceivedWisdomApart(t *testing.T) {
	page := string(GraphHTML)
	order := extractJSFunc(t, page, "rrRenderOrder")
	if !strings.Contains(order, "/api/route/doctrine") {
		t.Error("the order tab does not fetch the doctrine; a copy in the page would drift")
	}
	// The distinction between "we read this from the host" and "this usually holds" is the
	// whole reason this is a separate tab.
	if !strings.Contains(order, "route probe") || !strings.Contains(order, "usually holds") {
		t.Error("the order tab does not distinguish itself from the probe's measurements")
	}
	for _, want := range []string{"skip_cost", "not_bypassed", "p.defender", "o.artefact", "r.cost"} {
		if !strings.Contains(order, want) {
			t.Errorf("the order tab drops %s — the costs and the limits are the content; "+
				"without them it is a tips list", want)
		}
	}
}

func TestTheProbeSaysWhatItDoesBeforeItDoesItAndRefreshesTheView(t *testing.T) {
	page := string(GraphHTML)
	probe := extractJSFunc(t, page, "rrProbe")
	if !strings.Contains(probe, "/api/route/probe") {
		t.Error("rrProbe does not call the probe endpoint")
	}
	// It runs a command on somebody's host, so the card states the cost up front.
	if !strings.Contains(probe, "no packets") {
		t.Error("the probe does not tell the operator what it costs (a file read on the host, " +
			"nothing on the wire) before running")
	}
	// After a probe the planner's view has changed; a stale peer strip would show the old
	// prefix and the plan would still read `assumed`.
	if !strings.Contains(probe, "rrRefresh()") {
		t.Error("rrProbe does not refresh the planner view, so the card would keep showing the " +
			"mesh's old derivation after the host corrected it")
	}
}

func TestGeneratedScriptsAreOfferedWithTheirWarningsAndNoRascalScript(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "rrHopScripts")
	if !strings.Contains(fn, "/api/route/script") {
		t.Error("the script view does not call the generator")
	}
	// The three properties that justify generating a script at all must be stated where the
	// operator sees them, not only in the file.
	for _, want := range []string{"refuses to run", "teardown", "read it before you"} {
		if !strings.Contains(fn, want) {
			t.Errorf("the script view does not state %q", want)
		}
	}
	// A rascal hop comes back with no script and a reason; the view must render the reason
	// rather than an empty row.
	if !strings.Contains(fn, "s.skipped") {
		t.Error("a hop with no script renders as an empty row instead of explaining itself")
	}
	// The page must not build the scripts itself.
	for _, bad := range []string{"set -euo pipefail", "Set-StrictMode", "netsh interface portproxy add"} {
		if strings.Contains(fn, bad) {
			t.Errorf("the card generates script text itself (%q) — it must render what "+
				"pkg/raccroute produced", bad)
		}
	}
}

// ── the recon surface row ──────────────────────────────────────────────────
//
// A Shodan host carries an open-ended number of CVEs. The row was a display:flex with no
// flex-wrap, so forty of them ran off the card in a single line; and because the key cell was
// `flex:1 1 auto` with `word-break:break-all`, the flex pressure from those tags squeezed it
// to a few pixels and shredded "81.200.192.10" into one character per line. Both halves are
// pinned here, because both were invisible until a host with many CVEs turned up.

func reconRowCSS(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "        .rx-row {")
	if start < 0 {
		t.Fatal("the .rx-row rules are gone")
	}
	end := strings.Index(page[start:], ".rx-btn {")
	if end < 0 {
		t.Fatal("could not delimit the .rx-row block")
	}
	return page[start : start+end]
}

func TestReconHostRowWrapsAndKeepsItsKeyIntact(t *testing.T) {
	css := reconRowCSS(t)

	if !strings.Contains(css, "flex-wrap:wrap") {
		t.Error(".rx-row does not wrap, so a host with many CVEs renders one line that runs " +
			"off the card — the tags past the edge are unreachable and unreadable")
	}
	// The key must not be compressible by the tags beside it.
	keyRule := css[strings.Index(css, ".rx-row .rx-k"):]
	keyRule = keyRule[:strings.Index(keyRule, "}")]
	if strings.Contains(keyRule, "flex:1 1") {
		t.Error(".rx-row .rx-k is flex:1 1 again — under pressure from the tag list it " +
			"collapses, and then the IP is broken one character per line")
	}
	if strings.Contains(keyRule, "break-all") {
		t.Error(".rx-row .rx-k uses word-break:break-all, which breaks every line it can. " +
			"overflow-wrap:anywhere breaks only a token that genuinely does not fit")
	}
	if !strings.Contains(keyRule, "min-width") {
		t.Error("the key has no min-width, so nothing stops it being squeezed to nothing")
	}
}

func TestLongCveListIsCappedWithACountNotTruncated(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "renderSurface")

	if !strings.Contains(fn, "CVE_SHOWN") {
		t.Fatal("the CVE list is no longer capped; one host with forty CVEs pushes every other " +
			"host off the card even when the row wraps")
	}
	// Capped, not truncated: the hidden ones must still be in the DOM and the chip must say
	// how many. A silent slice() would hide findings behind a rendering decision.
	if !strings.Contains(fn, "cveList.slice(CVE_SHOWN)") {
		t.Error("the CVEs past the cap are dropped instead of hidden — a count that does not " +
			"match the data is worse than a long row")
	}
	// Each hidden chip needs its OWN marker. The first attempt joined them with
	// `</span><span class="rx-tag cve">`, which hid only the first: the browser showed 23 of
	// 24 while the chip claimed 14, and only a geometry check in a real browser caught it.
	if strings.Contains(fn, `join('</span>`) {
		t.Error("the hidden CVEs are joined into one span, so only the first is actually " +
			"hidden — count the visible chips in a browser before trusting this")
	}
	if !strings.Contains(fn, "rx-rest") || !strings.Contains(fn, `data-rxrest="`) {
		t.Error("the hidden chips carry no per-chip marker")
	}
	if !strings.Contains(fn, "more CVEs") || !strings.Contains(fn, "cveList.length") {
		t.Error("the overflow chip does not state the real total")
	}
	if !strings.Contains(page, "data-rxmore") {
		t.Error("nothing reveals the hidden CVEs, so the cap would be a truncation with extra steps")
	}
}

// ── CVE investigation cards ────────────────────────────────────────────────

func TestCveCardIsAViewOverTheVersionCheckersEndpoint(t *testing.T) {
	page := string(GraphHTML)
	for _, fn := range []string{"openCveCard", "cveLoad", "cveRender", "cveToVersionChecker",
		"cveToEOL", "closeCveCard"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	load := extractJSFunc(t, page, "cveLoad")
	// The same endpoint the VersionChecker's Exploit Search posts to. A second request
	// builder — or a direct call to NVD/KEV from the page — would duplicate the egress
	// warning, the key handling and the per-source error reporting.
	if !strings.Contains(load, "/api/vuln/exploits") {
		t.Error("the CVE card does not use /api/vuln/exploits, the endpoint the VersionChecker " +
			"already owns")
	}
	for _, bad := range []string{"services.nvd.nist.gov", "cisa.gov", "api.first.org",
		"inthewild.io/api", "api.github.com"} {
		if strings.Contains(load, bad) {
			t.Errorf("the card calls %q from the browser — that bypasses the controller's "+
				"egress warning, its API-key resolution and its per-source error handling", bad)
		}
	}
	// The source list must be the CVE-keyed subset, declared once.
	if !strings.Contains(page, "const CVE_CARD_SOURCES = ['nvd', 'kev', 'epss', 'inthewild', 'github']") {
		t.Error("the CVE-keyed source set is not declared as one list")
	}
	// Exploit-DB and sploitus are deliberately absent: Cloudflare-fronted, they reject
	// datacenter IPs and produce noise. The card has to SAY that rather than look incomplete.
	render := extractJSFunc(t, page, "cveRender")
	if !strings.Contains(render, "Cloudflare-fronted") {
		t.Error("the card leaves two sources off without explaining why, which reads as a gap")
	}
}

// The chips come from banner matching, not from testing the host. A card that let an operator
// forget that is worse than no card: it turns an inference into a finding.
func TestCveCardStatesThatTheListIsVersionInference(t *testing.T) {
	page := string(GraphHTML)
	open := extractJSFunc(t, page, "openCveCard")
	for _, want := range []string{"VERSION", "INFERENCE", "backported", "banner", "nothing below touched the host"} {
		if !strings.Contains(open, want) {
			t.Errorf("the card's provenance banner does not mention %q — Shodan attaches CVEs "+
				"by matching a banner against a version table, and a distribution's backported "+
				"patch leaves that banner unchanged", want)
		}
	}
	render := extractJSFunc(t, page, "cveRender")
	// Each of the four answers has to say what it is NOT.
	for _, want := range []string{
		"Absence is not evidence of safety",  // KEV
		"Not severity, not reachability",     // EPSS
		"unreported rather than unexploited", // inthewild
		"not a path to this host",            // PoC repos
	} {
		if !strings.Contains(render, want) {
			t.Errorf("the triage does not qualify one of its answers: %q missing", want)
		}
	}
	// A source that fails must be reported as failing, not rendered as silence — and the
	// endpoint distinguishes the two: counts[src] === 0 means it answered with nothing, an
	// entry in errors[] means nobody answered. The first draft conflated them, so "not in
	// KEV" could silently have meant "KEV timed out".
	if !strings.Contains(render, "did not answer") {
		t.Error("per-source failures are not surfaced; an empty section would read as " +
			"\"nothing known\" when it means \"nobody answered\"")
	}
	if !strings.Contains(render, "d.counts") || !strings.Contains(render, "answered(") {
		t.Error("the card ignores the endpoint's per-source counts, so it cannot tell " +
			"\"KEV says no\" from \"KEV did not reply\"")
	}
	if !strings.Contains(render, "not a source that said no") {
		t.Error("when a source fails the card does not state that the absence means nothing")
	}
	// The result field is `note`, not `detail` — the first draft read a field that does not
	// exist, so every explanatory line was silently empty.
	if strings.Contains(render, ".detail") {
		t.Error("the card reads a `detail` field; /api/vuln/exploits returns `note`")
	}
}

func TestCveChipsAreClickableInBothPlacesAndCarryTheirContext(t *testing.T) {
	page := string(GraphHTML)

	// Both renderers: the Attack Surface host row and the map's host panel.
	surface := extractJSFunc(t, page, "renderSurface")
	if !strings.Contains(surface, `data-cve="`) || !strings.Contains(surface, "rx-cve") {
		t.Error("the Attack Surface CVE chips are not clickable")
	}
	if !strings.Contains(surface, "data-cve-host=") {
		t.Error("the surface chips do not carry the host, so the card cannot say where the " +
			"inference came from")
	}
	mapCard := extractJSFunc(t, page, "reconMapHostHTML")
	if !strings.Contains(mapCard, `data-cve="`) {
		t.Error("the map host panel's CVE chips are not clickable")
	}
	if !strings.Contains(mapCard, "data-cve-tech=") {
		t.Error("the map panel already computes the detected tech but does not pass it — that " +
			"is what makes the card's EOL pivot useful")
	}
	// Both must go through one delegated handler: these lists re-render, so per-chip
	// handlers would not survive a second scan.
	if !strings.Contains(page, `e.target.closest('.rx-cve[data-cve]')`) {
		t.Error("there is no delegated handler for CVE chips")
	}
	// The hidden overflow chips must be clickable too, or revealing them yields dead chips.
	if !strings.Contains(surface, "rx-rest rx-cve") {
		t.Error("the CVEs revealed by the overflow chip are not clickable")
	}

	// The connection the feature was asked for, in both directions.
	toVC := extractJSFunc(t, page, "cveToVersionChecker")
	if !strings.Contains(toVC, "vcPivotToExploits") {
		t.Error("the card does not hand the CVE to the VersionChecker's own pivot")
	}
	toEOL := extractJSFunc(t, page, "cveToEOL")
	if !strings.Contains(toEOL, "vcProductPicker") {
		t.Error("the EOL pivot does not open the catalogue picker — \"Apache\" is not an " +
			"endoflife.date slug, so prefilling and running a guess would produce a wrong answer")
	}
	if strings.Contains(toEOL, "vcEOLCheck()") {
		t.Error("the EOL pivot runs the check on a guessed slug instead of letting the operator " +
			"pick the real one")
	}
}

// Two layout defects the first live capture showed, both invisible to a JS syntax check: the
// spawned card opened BEHIND the card that spawned it, and its action row drew on top of the
// results.
func TestSpawnedCveCardSitsAboveItsParentAndKeepsItsButtonsOutOfTheText(t *testing.T) {
	page := string(GraphHTML)

	// The shared shell's own z-index, read from the CSS rather than assumed.
	shell := page[strings.Index(page, "        .vc-card {"):]
	shell = shell[:strings.Index(shell, "}")]
	if !strings.Contains(shell, "z-index:1200") {
		t.Skip(".vc-card's z-index changed; update this guard with it")
	}
	if !strings.Contains(page, "let cveTopZ = 1210;") {
		t.Error("spawned CVE cards do not start above .vc-card's z-index:1200, so a card opens " +
			"behind the one it was spawned from")
	}

	css := page[strings.Index(page, ".cve-card .cve-sub"):]
	// Delimit on the rule that follows the block — .rx-btn comes EARLIER in the stylesheet,
	// so slicing to it produced a negative index and panicked the test.
	css = css[:strings.Index(css, ".ia-embed-frame")]
	if !strings.Contains(css, ".cve-card .vc-body { display:flex") {
		t.Error("the spawned card's body has no column layout, so the action row overlaps the " +
			"results — the shared .vc-body only sizes the static cards' panes")
	}
	if !strings.Contains(css, ".cve-card .rx-results { flex:1 1 auto; overflow-y:auto") {
		t.Error("the results pane does not scroll inside the card; long PoC lists would push " +
			"the buttons out of the card instead")
	}
}

// ── 📡 Threat Intel Feeds card ─────────────────────────────────────────────

func intelCardCSS(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "/* ── 📡 Intel Feeds pane ─")
	if start < 0 {
		t.Fatal("the Intel Feeds CSS block is gone")
	}
	end := strings.Index(page[start:], ".rx-row .rx-tag.rx-rest")
	if end < 0 {
		t.Fatal("could not delimit the Intel Feeds CSS block")
	}
	return page[start : start+end]
}

func TestIntelCardColoursOnlyCriticalityFixed(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(intelCardCSS(t), "")
	allowed := map[string]bool{
		// Criticality is the one thing here that must stay legible on every theme,
		// and an accent-derived ramp would make "critical" and "low" differ only
		// in opacity. Four fixed hues, enumerated.
		"#e74c3c":              true, // critical
		"#f39c12":              true, // high / a failing source
		"rgba(231,76,60,0.55)": true, // critical keyword chip border
		"rgba(243,156,18,0.5)": true, // high keyword chip border
		"rgba(10,18,24,0.5)":   true, // the alert row's own surface
	}
	for _, m := range regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)`).FindAllString(css, -1) {
		if allowed[strings.ToLower(m)] {
			continue
		}
		t.Errorf("the Intel Feeds CSS hardcodes %q — everything except criticality must derive "+
			"from --accent/--border/--text, and a new fixed colour needs a reason above", m)
	}
	if !strings.Contains(css, "var(--accent") {
		t.Error("the card uses no accent variable, so the check above passes vacuously")
	}
}

func TestIntelCardIsItsOwnToolAndHoldsNoFeedLogic(t *testing.T) {
	page := string(GraphHTML)

	// It is a TOOL, not a Recon tab: Recon is about a target, this is a standing
	// subscription to public sources with its own persistence.
	if !strings.Contains(page, `onclick="closeHdrMenus(); openIntelCard()"`) {
		t.Error("the Tools ▾ menu has no Intel Feeds entry, so the card is unreachable")
	}
	if strings.Contains(page, "rx-pane-intel") || strings.Contains(page, `reconTab('intel')`) {
		t.Error("the old Recon tab is still wired; the feature moved to its own card")
	}
	for _, fn := range []string{"openIntelCard", "closeIntelCard", "intelLoad", "intelRender",
		"intelRefresh", "intelAddKeyword", "intelAddFeed"} {
		if !strings.Contains(page, "function "+fn+"(") && !strings.Contains(page, "async function "+fn+"(") {
			t.Errorf("%s is referenced but not defined", fn)
		}
	}

	// No feed list, no keyword list and no matching in the page: all three live
	// in Go, in the encrypted corpus. A watch list duplicated in JavaScript is a
	// watch list that drifts and ends up in a browser profile.
	render := extractJSFunc(t, page, "intelRender")
	load := extractJSFunc(t, page, "intelLoad")
	for _, bad := range []string{"cisa.gov", "vxunderground", "specterops", "seclists.org",
		"RegExp(", "new RegExp"} {
		if strings.Contains(render, bad) || strings.Contains(load, bad) {
			t.Errorf("the card contains %q — the sources and the matching belong to "+
				"pkg/intelfeed, not to the page", bad)
		}
	}
	if !strings.Contains(load, "/api/intel/state") {
		t.Error("the card does not read its state from the API")
	}
}

func TestIntelCardStatesTheEgressAndTheForwardOnlyMatching(t *testing.T) {
	page := string(GraphHTML)
	warn := page[strings.Index(page, `id="intel-warn"`):]
	warn = warn[:strings.Index(warn, "</div>")]
	for _, want := range []string{"egresses from this host", "no background poller",
		"Matching is local", "a watch list is not", "RD_INTEL_SOCKS"} {
		if !strings.Contains(warn, want) {
			t.Errorf("the card's banner does not state %q", want)
		}
	}
	// A new keyword matches FORWARD only. Without saying so, an operator waits
	// for alerts that will never arrive.
	add := extractJSFunc(t, page, "intelAddKeyword")
	if !strings.Contains(add, "not re-scanned") {
		t.Error("adding a keyword does not say that the existing corpus is not re-scanned")
	}
	// Switching a source off must be presented as what it is: the egress stops.
	render := extractJSFunc(t, page, "intelRender")
	if !strings.Contains(render, "stops the egress") {
		t.Error("the source list does not say that disabling a feed stops the request")
	}
	// Deleting a source keeps its history, and the UI says why.
	if !strings.Contains(render, "evidence") {
		t.Error("the delete control does not explain that items and alerts are kept")
	}
}

// ── Recon ▸ Crawl + subfinder ────────────────────────────────────────────────
//
// Three tools with three different costs. The card's whole job is to keep them
// distinguishable: a UI that presents passive discovery, an in-process crawl and
// a headless browser as one "scan" button is lying by omission.

func TestCrawlTabExistsAndIsWiredIntoTheTabMachinery(t *testing.T) {
	page := string(GraphHTML)

	for _, want := range []string{
		`data-tab="crawl"`,
		`id="rx-pane-crawl"`,
		`reconTab('crawl')`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Crawl tab is missing %q", want)
		}
	}
	// A pane that the tab switcher does not know about never becomes visible.
	switcher := page[strings.Index(page, "function reconTab("):]
	switcher = switcher[:strings.Index(switcher, "\n}")]
	if !strings.Contains(switcher, "'crawl'") {
		t.Error("reconTab() does not list 'crawl', so the pane never shows")
	}
	if !strings.Contains(switcher, "reconCrawlTools()") {
		t.Error("opening the Crawl tab does not refresh the tool availability, so the " +
			"chips would be stale or empty on first open")
	}
}

func TestCrawlCardSaysItIsActiveAndWhereTheTrafficComesFrom(t *testing.T) {
	page := string(GraphHTML)
	pane := page[strings.Index(page, `id="rx-pane-crawl"`):]
	pane = pane[:strings.Index(pane, "<!-- Username-hunt tab -->")]

	// The Attack Surface tab is passive; this one is not, and the difference has
	// to be on screen rather than in the docs.
	for _, want := range []string{
		"Active.",
		"access log",
		"nothing here is passive",
	} {
		if !strings.Contains(pane, want) {
			t.Errorf("the Crawl pane does not state %q — an operator could take it for "+
				"another passive scan", want)
		}
	}
	// The egress line must be present and must name the default.
	if !strings.Contains(pane, `id="rx-crawl-egress"`) {
		t.Error("the Crawl pane has no egress line")
	}
	if !strings.Contains(pane, "Via mesh SOCKS") {
		t.Error("the mesh-SOCKS switch is gone; every active scan would be attributable " +
			"to the operator's own address with no alternative offered")
	}
}

// The duplicate-detection rule decides what a crawl result MEANS. If the UI does
// not explain that ?page=1 and ?page=2 count as one page, every number in the
// result is read wrongly.
func TestCrawlCardExplainsTheDuplicateRule(t *testing.T) {
	page := string(GraphHTML)
	pane := page[strings.Index(page, `id="rx-pane-crawl"`):]
	pane = pane[:strings.Index(pane, "<!-- Username-hunt tab -->")]

	if !strings.Contains(pane, "?page=1") || !strings.Contains(pane, "one") {
		t.Error("the Crawl pane never explains that parameter VALUES are excluded from " +
			"duplicate detection, which is the single thing that makes its page counts " +
			"interpretable")
	}
	// Static mode must say it is blind to JavaScript, and rendering must say what
	// it costs instead. Both halves, or the mode selector is a false choice.
	if !strings.Contains(pane, "blind to anything JavaScript builds") {
		t.Error("the Crawl pane does not say the static mode cannot see JavaScript-built " +
			"links; an empty crawl of a single-page app would read as a finished one")
	}
	if !strings.Contains(pane, "run on <b>this machine</b>") {
		t.Error("the Crawl pane does not state that rendering executes the target's own " +
			"scripts on the operator's machine, which is a different trust position")
	}
	// And the POST-form boundary, which is a safety property and not a detail.
	if !strings.Contains(pane, "POST never") {
		t.Error("the Crawl pane does not state that POST forms are never submitted")
	}
}

// Mode-specific controls must follow the selected mode, and the UI must refuse
// rendering EARLY when no browser exists rather than letting the backend 400.
func TestRenderingModeGatesItsOwnControls(t *testing.T) {
	page := string(GraphHTML)
	fn := page[strings.Index(page, "function reconCrawlEngineChanged("):]
	fn = fn[:strings.Index(fn, "\n}")]

	if !strings.Contains(fn, "rx-crawl-hl-wrap") || !strings.Contains(fn, "headless") {
		t.Error("the settle-time field is not gated to the rendering mode; it does " +
			"nothing for a static crawl and would read as a broken control")
	}
	// A disabled button with an explanation beats a 400 after the operator waits.
	if !strings.Contains(fn, "btn.disabled = true") || !strings.Contains(fn, "none was found") {
		t.Error("selecting rendering with no browser present does not disable the button " +
			"with a reason; the crawl would fail server-side after the click")
	}
	// Rendering's server-side ceilings are lower, so the form must not promise
	// numbers the backend silently overrides.
	if !strings.Contains(fn, "pages.value = '60'") {
		t.Error("the page budget does not follow the mode; the server caps a rendering " +
			"crawl far lower and the form would show a figure it refuses")
	}
}

// Both result renderers must surface the tool's own rest-gaps and the honest
// reading of its numbers.
func TestCrawlResultsCarryTheirLimits(t *testing.T) {
	page := string(GraphHTML)
	fn := page[strings.Index(page, "function renderCrawl("):]
	fn = fn[:strings.Index(fn, "\nfunction rxCrawlTable(")]

	if !strings.Contains(fn, "restGaps") {
		t.Error("renderCrawl drops the rest-gaps the API returns")
	}
	// A crawl cut off by a budget is a SAMPLE, and saying so is the difference
	// between a result and a wrong conclusion.
	if !strings.Contains(fn, "did <b>not</b> finish") {
		t.Error("renderCrawl does not flag a crawl that stopped on a budget rather than " +
			"on finishing — its page list would read as the site's full surface")
	}
	if !strings.Contains(fn, "skipped") {
		t.Error("renderCrawl does not show why URLs were not followed; a crawler that " +
			"drops targets silently cannot be trusted or debugged")
	}
}

func TestPassiveSubdomainControlStatesWhatItIsAndIsNot(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, `id="rx-subfinder-btn"`) {
		t.Fatal("the passive-subdomain button is gone from the Attack Surface tab")
	}
	btn := page[strings.Index(page, `id="rx-subfinder-btn"`):]
	btn = btn[:strings.Index(btn, "</button>")]

	// It runs here now — no binary to install. If that claim disappears, the
	// control has quietly become a pass-through again.
	for _, want := range []string{
		"IN THIS CONSOLE",
		"no binary to install",
		"NOT passive toward you",
		"NOT resolved",
		"named in the result", // the keyed sources it does not implement
	} {
		if !strings.Contains(btn, want) {
			t.Errorf("the passive-subdomain control does not mention %q", want)
		}
	}

	fn := page[strings.Index(page, "function renderSubfinder("):]
	fn = fn[:strings.Index(fn, "\nfunction ")]

	// THE property this design exists for: a source that answered with nothing
	// and one that did not answer are different facts, and a sweep where several
	// failed is a thin result rather than a small attack surface.
	if !strings.Contains(fn, "thin result, not a small attack surface") {
		t.Error("the renderer does not distinguish a sweep whose sources FAILED from a " +
			"domain with few subdomains — the two look identical otherwise")
	}
	if !strings.Contains(fn, "did not answer") || !strings.Contains(fn, "nothing for this domain") {
		t.Error("the per-source chips do not separate 'failed' from 'empty'")
	}
	if !strings.Contains(fn, "not resolved and not verified") {
		t.Error("the renderer does not say the names are unresolved")
	}
	// And the keyed sources we do NOT have must be on screen, not only in the API.
	if !strings.Contains(fn, "notCovered") || !strings.Contains(fn, "does <b>not</b> implement") {
		t.Error("the renderer hides the key-only sources this console does not implement; " +
			"covering less than the tool it replaced has to be visible")
	}
}

// The accent rule: new result styling must derive from the Settings accent
// variables, never from a literal colour.
func TestCrawlResultStylingFollowsTheSettingsAccent(t *testing.T) {
	page := string(GraphHTML)
	start := strings.Index(page, ".rx-sum {")
	if start < 0 {
		t.Fatal("the crawl result styling is gone")
	}
	end := strings.Index(page[start:], ".rx-gaps li")
	block := page[start : start+end]

	if !strings.Contains(block, "var(--accent") {
		t.Error("the crawl result styling uses no accent variable, so a Settings accent " +
			"change would not reach it")
	}
	// A hex literal here is the thing that breaks when the operator picks a theme.
	for _, bad := range []string{"#00ff88", "#3ecf6b", "#8fe6ab"} {
		if strings.Contains(block, bad) {
			t.Errorf("the crawl result styling hardcodes %s instead of using the accent", bad)
		}
	}
}

// ── Malleable C2 import / export (Evasion Builder) ───────────────────────────
//
// The feature's value is entirely in the REPORT. An import that quietly dropped
// the transform blocks would claim a fidelity it does not have, so these guards
// pin that the three sections exist, that the gap reason is on screen, and that
// an import does not reach outside the network section.

func TestMalleableDialogIsReachableAndHasBothDirections(t *testing.T) {
	page := string(EvasionHTML)

	// It is a form SECTION now, not a modal. The modal version was a <div>
	// carrying six class names that exist nowhere in this file, so it rendered
	// as a static, full-bleed block wedged into the middle of the form.
	if !strings.Contains(page, `id="sec-malleable"`) || !strings.Contains(page, `id="mall-panel"`) {
		t.Fatal("the Malleable C2 section is gone from the Evasion Builder")
	}
	if strings.Contains(page, `id="mall-overlay"`) {
		t.Error("the old unstyled overlay is back")
	}
	// Built like every other section, so the chevron, the collapse and the
	// "n set" pill come from initCollapsibles() rather than new layout code.
	sec := page[strings.Index(page, `id="sec-malleable"`):]
	sec = sec[:nextSectionStart(sec)]
	for _, want := range []string{"<h3>Malleable C2", `class="tag"`, `class="body"`} {
		if !strings.Contains(sec, want) {
			t.Errorf("the section does not follow the shape of the others (missing %q)", want)
		}
	}
	// The button the operator presses, and the panel it controls.
	if !strings.Contains(sec, `id="mall-toggle"`) || !strings.Contains(sec, "toggleMalleable()") {
		t.Error("there is no Editor button opening the panel inside the section")
	}
	if !strings.Contains(sec, `aria-controls="mall-panel"`) || !strings.Contains(sec, `aria-expanded`) {
		t.Error("the Editor button does not announce what it controls or its state")
	}
	if !strings.Contains(sec, "<textarea id=\"mall-input\"") {
		t.Error("the editor textarea is not inside the section")
	}
	if !strings.Contains(page, "openMalleable()") {
		t.Fatal("the header link's entry point is gone")
	}
	if !strings.Contains(page, "Malleable C2</a>") {
		t.Error("there is no nav link to the section, so it cannot be found from the header")
	}
	// A collapsed .section hides its .body, so revealing the panel without
	// un-collapsing the section would show the operator nothing.
	open := page[strings.Index(page, "function setMalleableOpen("):]
	open = open[:strings.Index(open, "\n        }")]
	if !strings.Contains(open, "classList.remove('collapsed')") {
		t.Error("opening the editor does not un-collapse its section, so the panel stays hidden")
	}
	for _, fn := range []string{"mallImport()", "mallExport()"} {
		if !strings.Contains(page, fn) {
			t.Errorf("%s is missing — the editor must work in both directions", fn)
		}
	}
	// The scratchpad must not inflate the section's "n set" pill: pasting a
	// profile configures nothing until Import is pressed.
	cnt := page[strings.Index(page, "function updateSectionState("):]
	cnt = cnt[:strings.Index(cnt, "\n        }")]
	if !strings.Contains(cnt, "'mall-input'") {
		t.Error("the malleable scratchpad is counted as a set knob, so the section claims " +
			"configuration it does not have")
	}
}

// THE guard for the bug this section was rewritten over: the old dialog was
// styled with .ed-overlay / .ed-win / .ed-foot / .ed-actions / .ed-sub / .ghost,
// none of which are defined anywhere in the file. Nothing failed — the markup
// was simply unstyled, which is invisible to every assertion about DOM content
// and only shows up when a human looks at the page. So: every class used in the
// malleable markup must actually exist in the CSS.
func TestMalleableMarkupUsesOnlyClassesThatExist(t *testing.T) {
	page := string(EvasionHTML)

	css := strings.Builder{}
	rest := page
	for {
		i := strings.Index(rest, "<style")
		if i < 0 {
			break
		}
		rest = rest[i:]
		j := strings.Index(rest, ">")
		k := strings.Index(rest, "</style>")
		if j < 0 || k < 0 {
			break
		}
		css.WriteString(rest[j+1 : k])
		rest = rest[k+len("</style>"):]
	}
	sheet := css.String()
	if len(sheet) < 1000 {
		t.Fatalf("could not read the page's CSS (got %d bytes)", len(sheet))
	}

	sec := page[strings.Index(page, `id="sec-malleable"`):]
	sec = sec[:nextSectionStart(sec)]

	seen := map[string]bool{}
	rest = sec
	for {
		i := strings.Index(rest, `class="`)
		if i < 0 {
			break
		}
		rest = rest[i+len(`class="`):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			break
		}
		for _, cl := range strings.Fields(rest[:j]) {
			seen[cl] = true
		}
		rest = rest[j:]
	}
	if len(seen) == 0 {
		t.Fatal("no classes found in the malleable section — the parser is wrong")
	}

	// Classes applied by JS rather than written in the markup.
	allowed := map[string]bool{"collapsed": true}
	for cl := range seen {
		if allowed[cl] {
			continue
		}
		if !strings.Contains(sheet, "."+cl) {
			t.Errorf("class %q is used in the Malleable C2 markup but defined nowhere in the "+
				"page CSS. This is exactly how the previous version shipped broken: unstyled "+
				"markup renders as a static, full-bleed block and no content assertion notices",
				cl)
		}
	}

	// And the panel's own rules must be there, since they are what replaced the
	// phantom modal chrome.
	for _, want := range []string{"#mall-panel {", ".mall-actions {", ".mall-foot {", "#mall-panel[hidden]"} {
		if !strings.Contains(sheet, want) {
			t.Errorf("the panel's CSS rule %q is missing", want)
		}
	}
}

func TestMalleableImportOnlyTouchesTheNetworkSection(t *testing.T) {
	page := string(EvasionHTML)
	fn := page[strings.Index(page, "async function mallImport("):]
	fn = fn[:strings.Index(fn, "\n        async function mallExport(")]

	// A malleable profile says nothing about telemetry, keying, runtime or the
	// loader. Overwriting those from an import would destroy operator choices the
	// language never mentions.
	if !strings.Contains(fn, "cur.network = Object.assign") {
		t.Error("the import does not merge into the network section only")
	}
	if !strings.Contains(fn, "left exactly as they were") {
		t.Error("the import does not tell the operator that the rest of the form was " +
			"untouched; silently preserving it is right, but saying so is what makes it " +
			"trustworthy")
	}
	// All three report sections must be rendered.
	for _, want := range []string{"mapped", "could NOT be represented", "Beacon internals"} {
		if !strings.Contains(fn, want) {
			t.Errorf("the import report has no %q section", want)
		}
	}
	// A parse error must not be presented as a partial success.
	if !strings.Contains(fn, "Nothing was applied to the form") {
		t.Error("a parse error does not say that nothing was applied")
	}
}

func TestMalleableExportDeclaresWhatItCannotCarry(t *testing.T) {
	page := string(EvasionHTML)
	fn := page[strings.Index(page, "async function mallExport("):]
	fn = fn[:strings.Index(fn, "\n        function openEditor(")]

	// The generated profile is NOT a working Cobalt Strike profile without the
	// transform blocks, and a reader who assumes otherwise will be surprised in
	// the worst place.
	for _, want := range []string{
		"identity layer only",
		"not</b> a ",
		"ClientHello",
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("the export report does not mention %q", want)
		}
	}
}

// The dialog's own explanation has to state the asymmetry, because that is the
// one thing a user of this feature must understand before trusting it.
func TestMalleableDialogExplainsTheAsymmetry(t *testing.T) {
	page := string(EvasionHTML)
	pane := page[strings.Index(page, `id="mall-report"`):]
	pane = pane[:strings.Index(pane, "</div>\n        </div>")]

	for _, want := range []string{
		"where the beacon's data lives",
		"no placement language",
		"named, with the reason",
		"the C2 is this console",
	} {
		if !strings.Contains(pane, want) {
			t.Errorf("the dialog's explanation omits %q", want)
		}
	}
}

// A warning must never be rendered as a success. The Burp import used to join
// EVERY note with ' · ' into one '✓'-prefixed line, so "the token you just
// pasted is now a permanent fleet-wide correlator" appeared as a success
// message. These guards pin the split, the severity colour token and the
// placeholder guidance that gives an operator somewhere to go.
func TestBurpImportRendersWarningsAsWarningsNotAsSuccess(t *testing.T) {
	page := string(EvasionHTML)

	if !strings.Contains(page, `id="burp-import-warn"`) {
		t.Fatal("there is no dedicated block for the import's warnings, so they can only be " +
			"concatenated into the status line")
	}
	fn := page[strings.Index(page, "/api/evasion/burp2profile"):]
	if e := strings.Index(fn, "\n        }"); e > 0 {
		fn = fn[:e]
	}
	if strings.Contains(fn, `'✓ ' + (data.notes || []).join(' · ')`) {
		t.Error("every note is still joined behind a green tick — a warning shown as a success " +
			"is worse than no warning at all")
	}
	for _, want := range []string{
		"WARNING", // the notes are classified, not dumped
		// The status line leads with the warning COUNT, not with a plain note:
		// '⚠' sitting in front of "inferred tls_hello=chrome" made the benign
		// note read as the warning — spotted in a screenshot of this panel.
		"'⚠ ' + warns.length",
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("the import handler does not separate warnings from notes (missing %q)", want)
		}
	}
	// A stale warning must not outlive the import that produced it.
	if !strings.Contains(fn, "box.textContent = ''") {
		t.Error("the warning block is never cleared, so warnings from a previous paste persist")
	}

	// The severity colour must be the SAME token the lint panel uses, not a new
	// one invented here — "warning" has to look identical across the builder.
	css := page[strings.Index(page, "#burp-import-warn {"):]
	css = css[:strings.Index(css, "\n\n")]
	if !strings.Contains(css, "var(--warning)") {
		t.Error("the warning block does not use var(--warning), the same token as " +
			"#lint li.lint-warn")
	}
	if !strings.Contains(page, "#burp-import-warn:empty { display: none; }") {
		t.Error("an empty warning block is not hidden, leaving a stray bordered box on a " +
			"clean import")
	}
}

// The placeholder mechanism is only usable if the form says it exists; and the
// reason it exists has to be on screen, or an operator "helpfully" types a real
// GUID and hands the defender a cross-host correlator.
func TestHeaderFormDocumentsThePerRequestPlaceholders(t *testing.T) {
	page := string(EvasionHTML)

	for _, want := range []string{"{{uuid}}", "{{hex:N}}", "{{ts}}"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Network/C2 section never mentions %s, so the per-request header "+
				"placeholders are undiscoverable", want)
		}
	}
	for _, want := range []string{
		"expanded again on", // when expansion happens (the word "every" carries
		// markup, so the claim is matched, not its formatting)
		"correlates them", // why a constant is worse
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the headers hint does not explain the rule (missing %q): without the "+
				"reason, a fixed GUID looks like the tidier choice", want)
		}
	}
	// The Burp box must warn about what a REAL capture contains, since that is
	// the likeliest way a constant secret ends up in a profile.
	burp := page[strings.Index(page, "<b>Import from Burp</b>"):]
	burp = burp[:strings.Index(burp, `id="burp-raw"`)]
	for _, want := range []string{"Authorization", "Cookie", "constants"} {
		if !strings.Contains(burp, want) {
			t.Errorf("the Import-from-Burp hint does not mention %q — the operator is not "+
				"told that a genuine capture carries genuine secrets", want)
		}
	}
}

// nextSectionStart finds where the following form section begins.
//
// NOT a literal search for `<div class="section">`: the builder's sections now
// carry a data-btab attribute that puts them in one of the four tabs, so the
// opening tag is `<div data-btab="rascal" class="section">`. The two callers
// used the literal form and silently sliced on Index == -1 when the attribute
// was added — a guard that broke on a legitimate change for a reason that had
// nothing to do with what it guards. Matching the CLASS and not the whole tag
// keeps it checking the thing it is there for.
func nextSectionStart(s string) int {
	for _, marker := range []string{`class="section"`, `class="section `} {
		if i := strings.Index(s, marker); i >= 0 {
			// Back up to the start of the tag so the slice ends before it.
			if j := strings.LastIndex(s[:i], "<div"); j >= 0 {
				return j
			}
			return i
		}
	}
	return len(s)
}
