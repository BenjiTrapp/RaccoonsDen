package static

// Structural guards for the Evasion Builder's four tabs.
//
// WHY THESE EXIST. Go coverage reports `static` as "[no statements]" — the UI
// is invisible to it — so the only protection for a page this size is a test
// that reads its text. Three things broke while building the tabs and each one
// is checked here:
//
//   - NINE OF FOURTEEN step anchors did not exist. I invented ids like
//     `sec-identity` for sections that carried no id at all, so the step bar
//     would have scrolled nowhere while looking finished. Every step target is
//     now asserted to exist.
//   - A PANE-LEVEL ELEMENT WITHOUT data-btab leaks into every tab. The preset
//     bar's "Target OS" sat on the Bandit tab, which has its own target list —
//     two contradictory controls on one screen.
//   - AN EXISTING GUARD BROKE for a reason unrelated to what it guards: it
//     searched for the literal `<div class="section">`, which the new
//     data-btab attribute moved. That one is fixed in jsonhl_test.go; this file
//     avoids the same mistake by matching on attributes rather than whole tags.

import (
	"regexp"
	"strings"
	"testing"
)

// The four tabs, and what each is for. One tab per ARTEFACT plus one for the
// build: the rascal is compiled Go, shellcode is bytes that already exist, and
// Bandit is a prebuilt blob that only gets a config patched in.
var builderTabs = []string{"rascal", "shellcode", "bandit", "pipeline"}

func TestBuilderHasOneTabPerArtefactPlusThePipeline(t *testing.T) {
	page := string(EvasionHTML)
	if page == "" {
		t.Fatal("evasion.gohtml is not embedded")
	}
	for _, tab := range builderTabs {
		if !strings.Contains(page, `data-tab="`+tab+`"`) {
			t.Errorf("no tab button for %q", tab)
		}
		if !strings.Contains(page, `setBuilderTab('`+tab+`')`) {
			t.Errorf("the %q button does not call setBuilderTab", tab)
		}
		if !strings.Contains(page, `data-btab="`+tab+`"`) &&
			!strings.Contains(page, tab+`"`) {
			t.Errorf("nothing is assigned to the %q tab", tab)
		}
	}
	// The Shellcode section must have LEFT the rascal form: it is a different
	// artefact, and keeping it inside the profile pane is what this split undid.
	if !strings.Contains(page, `data-btab="shellcode" class="section"`) {
		t.Error("the Shellcode section is not assigned to its own tab")
	}
	// And the pipeline must be the renamed one, not a second copy.
	if strings.Contains(page, "<h4>Build pipeline") {
		t.Error("the old 'Build pipeline' heading is still there — it should read 'Evasion Pipeline'")
	}
	if !strings.Contains(page, "<h4>Evasion Pipeline") {
		t.Error("the pipeline block is not titled 'Evasion Pipeline'")
	}
}

// Every element inside the two panes must declare which tab it belongs to, or
// it leaks into all four. Measured: the preset bar's "Target OS" showed up on
// the Bandit tab, which has its own target list.
var paneChildRe = regexp.MustCompile(`(?m)^ {12}<div (?:class|id)="[^"]*"`)

func TestEveryPaneChildDeclaresItsTab(t *testing.T) {
	page := string(EvasionHTML)
	start := strings.Index(page, `id="form-pane"`)
	end := strings.Index(page, `id="editor-overlay"`)
	if start < 0 || end < 0 || end < start {
		t.Fatal("could not locate the pane region")
	}
	region := page[start:end]

	var leaks []string
	for _, line := range strings.Split(region, "\n") {
		if !paneChildRe.MatchString(line) {
			continue
		}
		if strings.Contains(line, "data-btab") {
			continue
		}
		leaks = append(leaks, strings.TrimSpace(line))
	}
	if len(leaks) > 0 {
		t.Errorf("%d pane child element(s) carry no data-btab and therefore appear on EVERY tab:\n  %s",
			len(leaks), strings.Join(leaks, "\n  "))
	}
}

// Every step in every step bar must point at an id that exists. This is the
// check that would have caught nine broken anchors.
func TestEveryStepAnchorExists(t *testing.T) {
	page := string(EvasionHTML)
	// Pull the step definitions out of the STEPS table.
	stepsBlock := page[strings.Index(page, "var STEPS = {"):]
	stepsBlock = stepsBlock[:strings.Index(stepsBlock, "\n        };")]
	if stepsBlock == "" {
		t.Fatal("the STEPS table is gone")
	}
	ids := regexp.MustCompile(`id: '([a-z0-9-]+)'`).FindAllStringSubmatch(stepsBlock, -1)
	if len(ids) < 10 {
		t.Fatalf("only %d step anchors found; the three bars should have 6+3+5", len(ids))
	}
	for _, m := range ids {
		if !strings.Contains(page, `id="`+m[1]+`"`) {
			t.Errorf("step anchor %q does not exist in the page — the step would scroll nowhere", m[1])
		}
	}
	// And each step must say what it decides. A bar of bare labels guides less
	// than no bar at all, because it implies an order without explaining it.
	whys := regexp.MustCompile(`why: '`).FindAllString(stepsBlock, -1)
	if len(whys) != len(ids) {
		t.Errorf("%d steps but %d explanations", len(ids), len(whys))
	}
}

// The graph and the stage list must stay ONE plan. Two renderers reading two
// sources would drift, and the drift would be invisible.
func TestTheFlowGraphAndTheStageListShareOnePlan(t *testing.T) {
	page := string(EvasionHTML)
	for _, want := range []string{
		"function renderFlow()",
		"function flowRascal()",
		"function flowShellcode()",
		"function flowBandit()",
		// Both read planStages().
		"var plan = planStages();",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The rascal nodes must reuse the pl-<stage> ids the list rows use, so the
	// live SSE transitions in setStage() light up the graph too.
	if !strings.Contains(page, `'pl-' + key`) {
		t.Error("the graph does not reuse the pl-<stage> ids, so live stage updates cannot reach it")
	}
	// flowRascal must be driven by planStages, not by its own copy of the rules.
	flow := page[strings.Index(page, "function flowRascal()"):]
	flow = flow[:strings.Index(flow, "function flowShellcode()")]
	if !strings.Contains(flow, "planStages()") {
		t.Error("flowRascal() does not read planStages() — that is a second source of truth")
	}
}

// Bandit must be presented as a different implant, not a rascal mode — and the
// one thing an operator would otherwise assume has to be on the screen.
func TestBanditTabStatesThatThereIsNoCompileStep(t *testing.T) {
	page := string(EvasionHTML)
	for _, want := range []string{
		`id="sec-bandit-target"`,
		`id="sec-bandit-plane"`,
		`id="sec-bandit-gates"`,
		`id="bd-build-btn"`,
		"/api/bandit/info",
		"/api/bandit/build",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Bandit tab is missing %q", want)
		}
	}
	low := strings.ToLower(page)
	for _, want := range []string{
		"no compile step",
		// The authority is the thing that is easy to lose and impossible to
		// recover, so the page has to say it is shown once.
		"tasking authority",
		"never logged",
		// And the two linux HTTP constraints that silently break a deployment.
		"no dns resolver",
	} {
		if !strings.Contains(low, want) {
			t.Errorf("the Bandit tab does not state %q", want)
		}
	}
	// The gates/keys distinction is the one place the three tabs can mislead:
	// Bandit has gates, the Shellcode tab has a key. Saying so is cheap.
	if !strings.Contains(page, "gate is a branch") {
		t.Error("the page never explains that a gate is a branch and a key is not")
	}
}

// The five lanes, and the absent capabilities named under them.
//
// The lane structure follows RustPack's --obfuscate pipeline, which separates
// two things this builder had merged: what TRANSFORMS a payload and what
// ENCRYPTS and EMBEDS it. Borrowing the SHAPE is useful; implying the
// capabilities that fill it in that tool is not, which is why the absent ones
// are named on the page and asserted here.
func TestTheGraphHasFiveLanesAndNamesWhatIsAbsent(t *testing.T) {
	page := string(EvasionHTML)
	for _, lane := range []string{
		"'input payload'", "'transform'", "'encrypt + encoding'",
		"'embed into loader'", "'output payload'",
	} {
		if !strings.Contains(page, "flowLane("+lane) {
			t.Errorf("no lane %s in the graph", lane)
		}
	}
	// Bandit's third lane is NOT encryption and must not claim to be.
	if !strings.Contains(page, "flowLane('patch + authority'") {
		t.Error("the Bandit graph calls its config patch something other than a patch")
	}
	// Every graph must carry the absent-capability note, or the borrowed shape
	// reads as borrowed coverage.
	if strings.Count(page, "ABSENT_NOTE") < 4 {
		t.Errorf("ABSENT_NOTE appears %d times; it is defined once and used by all three graphs",
			strings.Count(page, "ABSENT_NOTE"))
	}
	for _, want := range []string{
		"no ASM-mutation",
		"no .NET assembly obfuscator",
		"no stego carrier",
		"no payload-encoding catalogue",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the absent-capability note does not mention %q", want)
		}
	}
	// And the one claim this project CAN make in that lane has to be stated
	// next to the one it cannot.
	if !strings.Contains(page, "ONE hardcoded constant") {
		t.Error("the rascal's RC4 mask is not described as a single hardcoded constant")
	}
}

// A saved payload profile must never carry authority or target-identifying
// values. localStorage is a file somebody else may read.
func TestPayloadProfilesNeverStoreAuthorityOrTargetValues(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, "const PP_NEVER") {
		t.Fatal("there is no exclusion list for payload profiles")
	}
	never := page[strings.Index(page, "const PP_NEVER"):]
	never = never[:strings.Index(never, "};")]
	for _, secret := range []string{
		// Tasking authority: whatever holds the seed can task that implant.
		"bd-chainseed",
		// The gates name a specific machine and account.
		"bd-g-host", "bd-g-user",
		// The keying values describe the target the payload is sealed to.
		"sgen-factval-domain", "sgen-factval-hostname",
	} {
		if !strings.Contains(never, secret) {
			t.Errorf("%q is not excluded from saved profiles", secret)
		}
	}
	// The saved list must not contain them either — belt and braces, because an
	// id added to PP_FIELDS by mistake is the realistic failure.
	fields := page[strings.Index(page, "const PP_FIELDS"):]
	fields = fields[:strings.Index(fields, "};")]
	for _, secret := range []string{"bd-chainseed", "bd-g-host", "bd-g-user", "sgen-factval"} {
		if strings.Contains(fields, secret) {
			t.Errorf("%q is in PP_FIELDS and would be written to localStorage", secret)
		}
	}
	// And the operator is told, rather than left to assume.
	if !strings.Contains(page, "deliberately NOT stored") {
		t.Error("saving a profile does not say that some fields were skipped")
	}
}

// The interlock: the behaviour configured on a tab has to be VISIBLE in the
// pipeline as the thing that will be built, with the real numbers.
//
// WHY THIS IS A TEST AND NOT A STYLE NOTE. The console shows the same cadence
// knobs two ways — a `rascal …` launch-flag line and a profile.json — and those
// are different delivery mechanisms. kitgen bakes the profile into the binary,
// so the configured fence travels without a flag; the flag line is for a rascal
// somebody launches by hand. A graph that said only "profile.json" left the
// operator unable to tell which of the two was happening.
func TestThePipelineShowsTheConfiguredBehaviourItWillBuild(t *testing.T) {
	page := string(EvasionHTML)

	// The rascal graph reads the fence and the schedule back out of the form.
	if !strings.Contains(page, "function cadenceSummary()") {
		t.Fatal("the graph does not read the configured cadence at all")
	}
	for _, id := range []string{
		"n-poll_min_ms", "n-poll_max_ms", "n-poll_jitter_pct",
		"n-jitter_sigma", "n-jitter_max_mul", "n-jitter_burst",
		"n-work_hours_start", "n-work_hours_end", "n-sleep_start", "n-sleep_end",
	} {
		if !strings.Contains(page, "'"+id+"'") {
			t.Errorf("cadenceSummary() never reads %s, so that control is invisible in the pipeline", id)
		}
	}
	if !strings.Contains(page, "flowNode('baked cadence'") {
		t.Error("there is no node showing the cadence that will be baked")
	}
	// And it must state the mechanism, because "baked" and "passed as a flag"
	// are the two things an operator needs to tell apart.
	for _, want := range []string{
		"main.profileDefaultB64",
		"no ",
		"An explicit flag still overrides it",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the profile node does not state %q", want)
		}
	}

	// Bandit's patch node must show its real beacon values too — the same
	// visibility, by a different mechanism (a config block in a built blob).
	if !strings.Contains(page, "bd-maxblank") || !strings.Contains(page, "written into the config block") {
		t.Error("the Bandit graph does not show the beacon values it will patch in")
	}
	// The one value whose default is dangerous has to be called out.
	if !strings.Contains(page, "never exits") {
		t.Error("max blank = 0 is not reported as 'never exits'")
	}
}

// Carrying a cadence from the rascal to Bandit is a LOSSY translation, and the
// losses are the part worth asserting: an operator who assumes both implants go
// quiet overnight and finds that one did not has learned it expensively.
func TestInheritingACadenceNamesWhatItCannotCarry(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, "function bdInheritCadence()") {
		t.Fatal("there is no way to take the rascal's cadence into Bandit")
	}
	fn := page[strings.Index(page, "function bdInheritCadence()"):]
	fn = fn[:strings.Index(fn, "\n}")]

	// The mapping has to be the midpoint, which is the only faithful
	// translation of a hard fence into one interval with symmetric jitter.
	if !strings.Contains(fn, "(lo + hi) / 2") {
		t.Error("the mapping is not the midpoint of the fence")
	}
	if !strings.Contains(fn, "(hi - lo)") {
		t.Error("the jitter percentage is not derived from the fence width")
	}
	// pkg/bandit caps jitter at 90; silently clamping would misreport the rate.
	if !strings.Contains(fn, "90") || !strings.Contains(fn, "clamped") {
		t.Error("a fence too wide for Bandit's 90 % jitter limit is not reported as clamped")
	}
	// The effective window is PRINTED rather than claimed, because a
	// whole-number percentage cannot land on both fence edges exactly.
	if !strings.Contains(fn, "which draws from") {
		t.Error("the resulting window is not shown, so the rounding error is invisible")
	}
	// And the two things Bandit has no equivalent for must be named.
	for _, want := range []string{"log-normal", "no hour-of-day schedule"} {
		if !strings.Contains(fn, want) {
			t.Errorf("the inherit note does not say that %q cannot be carried over", want)
		}
	}
}

// The lane connectors have to read as connections, and the motion has to carry
// information rather than decorate.
//
// Measured before the change: a 0.8rem "↓" glyph in a 21px box — punctuation
// between unrelated boxes rather than a pipeline. It is now a 38px channel with
// a drawn rail, an arrowhead and a flowing dash whose speed follows the stage.
func TestTheLaneConnectorsAreConnectorsAndTheMotionMeansSomething(t *testing.T) {
	page := string(EvasionHTML)
	if strings.Contains(page, `<div class="flow-arrow">&#x2193;</div>`) {
		t.Error("the connector is still a bare ↓ glyph")
	}
	if !strings.Contains(page, "function flowArrow(state)") {
		t.Fatal("the connector does not take a state, so the motion cannot carry information")
	}
	// The four states, each with its own meaning.
	for _, cls := range []string{".flow-arrow.fa-done", ".flow-arrow.fa-run", ".flow-arrow.fa-idle", ".flow-arrow.fa-off"} {
		if !strings.Contains(page, cls) {
			t.Errorf("no styling for %s", cls)
		}
	}
	// An animation nobody can turn off is a hostile animation.
	if !strings.Contains(page, "prefers-reduced-motion") {
		t.Error("the flow animation does not honour prefers-reduced-motion")
	}
	// The rail and the arrowhead must exist even with motion disabled, or the
	// connection disappears for anyone who turned animation off.
	if !strings.Contains(page, ".flow-arrow::before") || !strings.Contains(page, ".flow-arrow::after") {
		t.Error("the connector has no static rail/arrowhead, so it vanishes without animation")
	}
	// Lanes report their own state too.
	for _, cls := range []string{".flow-lane.lane-run", ".flow-lane.lane-done"} {
		if !strings.Contains(page, cls) {
			t.Errorf("no lane chrome for %s", cls)
		}
	}
	if !strings.Contains(page, "function laneState(plan, keys)") {
		t.Error("lane state is not derived from the stages in the lane")
	}
}

// The graph must light up from the STREAM, not only from the static plan —
// otherwise the animation is theatre.
func TestTheGraphFollowsTheLiveStreamAndResetsPerBuild(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, "var liveStage = {}") {
		t.Fatal("there is no store for what the stream reported")
	}
	// Both views must prefer the live state over the predicted one.
	if strings.Count(page, "liveStage[") < 3 {
		t.Errorf("liveStage is read %d times; the graph, the list and the lane state all need it",
			strings.Count(page, "liveStage["))
	}
	if !strings.Contains(page, "resetLiveStages()") {
		t.Error("stale stage results are never cleared, so a new build would start out looking finished")
	}
	// setStage has to redraw the graph, or only the list moves.
	st := page[strings.Index(page, "function setStage(key, state, detail)"):]
	st = st[:strings.Index(st, "\n        }")]
	if !strings.Contains(st, "renderFlow()") {
		t.Error("setStage does not redraw the graph, so the stream only updates the stage list")
	}
}

// The build log is the only place an operator reads what the build did, and it
// was one flat colour. Highlighting means innerHTML, which means the escaping is
// now a security property and not a nicety.
func TestTheBuildLogIsHighlightedWithoutBecomingAnInjectionPoint(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, "function hlLogLine(line)") {
		t.Fatal("the build log is not highlighted")
	}
	fn := page[strings.Index(page, "function hlLogLine(line)"):]
	fn = fn[:strings.Index(fn, "\n        function appendLog")]

	// EVERY emitted piece must be escaped — both the plain text between tokens
	// and the token itself.
	if strings.Count(fn, "escHtmlSc(") < 3 {
		t.Errorf("only %d escape calls in the highlighter; the text between tokens and the tokens "+
			"themselves all come from a build tool", strings.Count(fn, "escHtmlSc("))
	}
	// One pass with a single alternation, not a chain of replaces: a path regex
	// run over already-emitted markup eats the "/" in "</span>".
	if !strings.Contains(page, "var LOG_TOKEN = new RegExp") {
		t.Error("the highlighter is not a single-pass tokeniser")
	}
	if strings.Contains(fn, ".replace(/") {
		t.Error("the highlighter chains replaces over its own output — that is the bug the " +
			"tokeniser exists to avoid")
	}
	// The shapes a build log actually has.
	for _, cls := range []string{".lg-ok", ".lg-warn", ".lg-err", ".lg-path", ".lg-hash", ".lg-num", ".lg-field", ".lg-code"} {
		if !strings.Contains(page, cls) {
			t.Errorf("no highlight class %s", cls)
		}
	}
}

// The tour guides and never gates.
func TestTheGuidedTourGuidesWithoutLockingAnything(t *testing.T) {
	page := string(EvasionHTML)
	for _, want := range []string{
		"function tourStart()", "function tourMove(d)", "function tourEnd()",
		`id="tour"`, `id="tour-next"`, `id="tour-prev"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the tour is missing %q", want)
		}
	}
	// A ring, not an overlay: an overlay would make the section unclickable,
	// which is the behaviour this tour refuses to have.
	if !strings.Contains(page, ".sec-spot") || !strings.Contains(page, "function spotlight(id)") {
		t.Error("the tour does not mark the section it is describing")
	}
	if strings.Contains(page, "pointer-events: none") && strings.Contains(page, ".sec-spot {") {
		spot := page[strings.Index(page, ".sec-spot {"):]
		spot = spot[:strings.Index(spot, "}")]
		if strings.Contains(spot, "pointer-events") {
			t.Error("the spotlight blocks interaction — the tour is supposed to guide, not gate")
		}
	}
	// Escapable, and it says so on screen.
	if !strings.Contains(page, "e.key === 'Escape'") {
		t.Error("Esc does not leave the tour")
	}
	if !strings.Contains(page, "Nothing is locked") {
		t.Error("the tour does not tell the operator that nothing is locked")
	}
	// It must end where the build happens, not stop on the last form section.
	if !strings.Contains(page, "Go to the pipeline") {
		t.Error("the tour's last step does not hand over to the pipeline")
	}
	// And it must reuse the STEPS table rather than carry a second copy of the
	// explanations.
	tr := page[strings.Index(page, "function tourRender()"):]
	tr = tr[:strings.Index(tr, "\n}")]
	if !strings.Contains(tr, "STEPS[builderTab]") {
		t.Error("the tour has its own copy of the step text, which will go stale")
	}
}

// "Where is the build right now" is a question about the LANE, not about one
// node — so the lane is the unit that lights up.
//
// Measured before the change: with every node already outlined, a 1px border
// shift on the lane was invisible. The lane now gets a tinted fill, a 2px edge,
// a left bar and a worded badge.
func TestTheActiveLaneIsHighlightedAsAWholeBox(t *testing.T) {
	page := string(EvasionHTML)

	for _, want := range []string{
		".flow-lane.lane-run", ".flow-lane.lane-done", ".flow-lane.lane-next",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("no whole-lane styling for %s", want)
		}
	}
	// Each of the three must change the FILL and the edge, not just the border
	// colour — that was the invisible version.
	for _, cls := range []string{"lane-run", "lane-done", "lane-next"} {
		block := page[strings.Index(page, ".flow-lane."+cls+" {"):]
		block = block[:strings.Index(block, "}")]
		if !strings.Contains(block, "background") {
			t.Errorf(".%s does not tint the lane, so it is still just a border change", cls)
		}
		if !strings.Contains(block, "border-width: 2px") {
			t.Errorf(".%s does not thicken the lane edge", cls)
		}
		if !strings.Contains(block, "inset") {
			t.Errorf(".%s has no left bar", cls)
		}
	}

	// A WORDED BADGE, because colour alone excludes anyone who cannot tell the
	// two hues apart — and because "next" and "running" are not guessable from
	// a tint.
	if !strings.Contains(page, ".lane-badge") {
		t.Fatal("there is no badge naming the lane's state")
	}
	if !strings.Contains(page, "{ run: 'running', done: 'done', next: 'next' }") {
		t.Error("the badge does not name all three states")
	}

	// AT REST the graph must still answer "where does this start": the first
	// lane with work to do is marked `next`, and that is a different word from
	// `running` on purpose — a lane that is waiting is not a lane that is
	// working.
	fr := page[strings.Index(page, "function flowRascal()"):]
	fr = fr[:strings.Index(fr, "function flowShellcode()")]
	if !strings.Contains(fr, "'next'") {
		t.Error("nothing is marked at rest, so the graph cannot say where Execute would begin")
	}
	if !strings.Contains(fr, "Object.keys(liveStage).length") {
		t.Error("the resting marker does not stand down once a build reports — it would then " +
			"compete with the running lane")
	}
}

// The packer must be presented with the thing that stops it being oversold.
func TestThePackerSaysItIsNotConfidentiality(t *testing.T) {
	page := string(EvasionHTML)
	for _, want := range []string{
		`id="pack-launcher"`, `id="pack-payload"`, `id="pack-offset"`,
		`id="pack-btn"`, "function packBuild()", "/api/evasion/pack",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the packer control is missing %q", want)
		}
	}
	low := strings.ToLower(page)
	for _, want := range []string{
		"not confidentiality",
		"offline without running it",
		// What it DOES buy, stated next to what it does not.
		"unopenable",
		// And the stronger alternative, so nobody mistakes this for it.
		"environmental keying",
		// Attribution: the idea is pakkero's, and the licence matters.
		"pakkero",
		"gpl-3",
	} {
		if !strings.Contains(low, want) {
			t.Errorf("the packer block does not state %q", want)
		}
	}
	// It must not generate a launcher, and must say so where the operator looks.
	if !strings.Contains(page, "it does not generate one") {
		t.Error("the packer does not say that it packs INTO a launcher you bring")
	}
	// Every byte accounted for in the result, because padding is key material.
	fn := page[strings.Index(page, "async function packBuild()"):]
	fn = fn[:strings.Index(fn, "\n}")]
	for _, want := range []string{"launcherLen", "headPad", "payloadLen", "tailPad", "bakeHint", "roundTrip"} {
		if !strings.Contains(fn, want) {
			t.Errorf("the result does not report %s", want)
		}
	}
}

// The tour card must follow the viewport, because the first version did not and
// that was the whole complaint: it sat at the top of the pane, the step scrolled
// the page down to a section, and the card went off-screen — so reading the step
// meant scrolling back up, and every Next meant scrolling twice.
func TestTheTourCardFollowsTheViewport(t *testing.T) {
	page := string(EvasionHTML)
	css := page[strings.Index(page, ".tour {"):]
	css = css[:strings.Index(css, ".tour-head")]

	if !strings.Contains(page, "position: sticky") {
		t.Fatal("the tour card is not sticky, so it scrolls out of view behind the section it is " +
			"describing")
	}
	// Sticky on the ACTIVE state only: a hidden card must not reserve space.
	stick := page[strings.Index(page, ".tour.on {"):]
	stick = stick[:strings.Index(stick, "}")]
	if !strings.Contains(stick, "sticky") {
		t.Error("sticky is not on .tour.on, so an inactive card would still pin")
	}
	// OPAQUE, or the headings it passes over bleed through it.
	if !strings.Contains(css, "background: var(--bg-panel)") {
		t.Error("the tour card is translucent; section headings will show through it as it moves")
	}
	if !strings.Contains(css, "box-shadow") {
		t.Error("the tour card has no shadow, so it does not read as floating above the content")
	}
	// It must not eat a short viewport it is supposed to be guiding you around.
	if !strings.Contains(page, ".tour-body { max-height:") {
		t.Error("the tour body can grow without limit, which on a short screen hides the sections")
	}
}

// The Execute button must build WHAT THE GRAPH ABOVE IT DRAWS, and it must be
// reachable from where the graph makes you look.
//
// Two defects, reported as one sentence — "I am missing an Execute button here":
//
//   - It scrolled away. MEASURED on the pipeline block: 1272 px of content in a
//     311 px output pane, with the button at the very top, so at scroll 300 it
//     sat at y=-154 and at the bottom at y=-815. The button existed; it was
//     unreachable. Fixed by making .out-block h4 sticky — and that header also
//     carries Copy/Download for `rascal launch flags`, `profile.json`,
//     `kitgen build command` and `Bandit artifact`, all of which scrolled away
//     the same way.
//
//   - It built the wrong thing. execBuild() never read `pipeKind`, so choosing
//     artifact "Bandit", watching the graph redraw for Bandit, and pressing
//     Execute POSTed to /api/evasion/build and built a rascal. Measured: no
//     change in #bd-out, no JS error, silently the wrong artefact.
func TestExecuteBuildsTheArtefactTheGraphDraws(t *testing.T) {
	page := string(EvasionHTML)

	// Dispatch on the artifact, by delegating to the builders that already own
	// the field reading and rest-gap rendering for those endpoints.
	exec := page[strings.Index(page, "function execBuild"):]
	exec = exec[:12000]
	for _, want := range []string{"pipeKind === 'bandit'", "pipeKind === 'shellcode'", "bdBuild", "scBuild"} {
		if !strings.Contains(exec, want) {
			t.Errorf("execBuild does not mention %q — it cannot be building the artifact the "+
				"graph draws", want)
		}
	}
	// And it must not report success for a run that failed: both builders write
	// the endpoint's error into their own output block and return normally.
	if !strings.Contains(exec, "ok !== false") {
		t.Error("execBuild treats \"it resolved\" as \"it worked\", so an endpoint error would be " +
			"reported as a finished build")
	}
	for _, fn := range []string{"async function bdBuild", "async function scBuild"} {
		i := strings.Index(page, fn)
		if i < 0 {
			t.Fatalf("%s not found", fn)
		}
		body := page[i : i+9000]
		if !strings.Contains(body, "return ok;") {
			t.Errorf("%s never returns its outcome, so the caller cannot tell a failed build from "+
				"a finished one", fn)
		}
		// The early return in the error branch must carry the outcome too — a
		// bare `return` there throws the flag away, which is exactly what made
		// the first version of this fix print "built" over an error message.
		if strings.Contains(body, "ok = false;") && !strings.Contains(body, "return false;") {
			t.Errorf("%s sets ok = false and then returns bare, which discards it", fn)
		}
	}

	// The action buttons must not scroll out of the output pane.
	css := page[strings.Index(page, ".out-block h4 {"):]
	css = css[:strings.Index(css, "}")]
	if !strings.Contains(css, "position: sticky") {
		t.Error(".out-block h4 is not sticky, so the Copy/Download/Execute buttons it carries " +
			"scroll out of a pane four times shorter than its content")
	}
	if !strings.Contains(css, "background: #08080d") {
		t.Error("the sticky header is translucent; the output underneath will show through it. " +
			"It must match #out-pane's own background")
	}
	if strings.Contains(css, "margin-bottom: 6px") {
		t.Error("the sticky header still has a margin, which leaves a transparent strip for " +
			"content to scroll through")
	}
}
