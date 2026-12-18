package static

// CAN AN OPERATOR ACTUALLY REACH IT?
//
// Five packages were built, measured, executed on real hosts — and then
// reachable only from a Go test. pkg/stego had been in that state since it was
// written. A capability nobody can invoke is indistinguishable from one that
// does not exist, and this guards against sliding back into it.
//
// The test is deliberately about REACHABILITY, not behaviour: the endpoints have
// their own tests in controller/, and the packages have theirs. What is checked
// here is the chain from a control an operator can click to the fetch that calls
// the endpoint.

import (
	"strings"
	"testing"
)

// Every endpoint that exposes one of these packages must be called from a page.
// A registered route nobody fetches is the same dead end as no route at all.
func TestTheNewCapabilitiesAreFetchedFromAPage(t *testing.T) {
	pages := map[string]string{
		"graph.gohtml":   string(GraphHTML),
		"evasion.gohtml": string(EvasionHTML),
		"rly.gohtml":     string(RlyHTML),
	}
	routes := map[string]string{
		"/api/scgen/info":         "shellcode generation (pkg/scgen) — the target and container matrix",
		"/api/scgen/build":        "shellcode generation — the chain itself",
		"/api/initaccess/hta":     "the HTA launcher (pkg/htaweapon)",
		"/api/initaccess/wix":     "WiX source (pkg/htaweapon) — not an MSI",
		"/api/stego/embed":        "stego carriers (pkg/stego) — unreachable since the day it was written",
		"/api/stego/analyse":      "the stego detector, pointed at someone else's carrier",
		"/api/evasion/build/scan": "the Detection Challenge — pkg/scanengine scoring a built payload",
		// The guided relay posture. The feed is the page's ONLY source of step
		// prose, vocabularies, OpSec warnings and the dispatch disclosure, so a
		// page that stopped fetching it would not merely lose a feature — it
		// would render four empty cards and no disclosure.
		"/api/rly/steps": "the four relay decisions, their reasons, the rascal's enums and the dispatch disclosure (controller/rlysteps.go)",
		"/api/rly/plan":  "the posture four answers amount to — pkg/evasion's own flags, recipe and lint",
		"/rly":           "the page itself, which the console opens as an embedded card",
		// The preset link's schema. The Evasion Builder cannot READ a link it
		// was opened with without the allowlist, the schema version and the two
		// relay vocabularies, and it holds a copy of none of them — so a page
		// that stopped fetching this would refuse every link it was given.
		"/api/presetlink": "the preset link's allowlist, schema version, relay vocabularies and the account of what a link carries (controller/presetlink.go)",
	}
	for route, what := range routes {
		found := false
		for _, src := range pages {
			if strings.Contains(src, route) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no page fetches %s — %s is wired in the controller and unreachable from the UI",
				route, what)
		}
	}
}

// The generate mode must exist in the Shellcode tab, and the button must branch
// to it: a mode nobody can select, or a Build button that ignores the selected
// mode, is the same defect as the Execute button that built the wrong artefact.
func TestTheGenerateModeIsSelectableAndWired(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, `<option value="generate">`) {
		t.Fatal("the Shellcode tab has no generate mode to select")
	}
	for _, id := range []string{
		"sgen-gen-target", "sgen-gen-payload", "sgen-gen-command",
		"sgen-gen-badbytes", "sgen-gen-container",
	} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the generate pane is missing %s", id)
		}
	}
	// scModeChanged must show the pane, and scBuild must dispatch to it.
	mode := page[strings.Index(page, "function scModeChanged"):]
	mode = mode[:4000]
	if !strings.Contains(mode, "sgen-gen-fields") {
		t.Error("scModeChanged does not show the generate pane, so selecting the mode shows nothing")
	}
	build := page[strings.Index(page, "async function scBuild"):]
	build = build[:1500]
	if !strings.Contains(build, "scGenBuild()") {
		t.Error("the Build button does not dispatch to the generator, so selecting generate and " +
			"pressing Build would run the BYO path — the same class of defect as the Execute " +
			"button that built the wrong artefact")
	}
}

// The honesty that travels with these capabilities must be IN the page, not only
// in the API response: an operator reads the pane before pressing anything.
func TestTheCategoryWarningsAreInThePaneNotOnlyTheAPI(t *testing.T) {
	page := string(GraphHTML)
	cases := []struct {
		pane, must, why string
	}{
		{"ia-pane-hta", "cannot carry shellcode",
			"an HTA runs script; treating it as a shellcode container is the category error " +
				"pkg/scfit's InputKind exists to prevent"},
		{"ia-pane-hta", "mshta.exe &rarr; cmd.exe",
			"the process chain is the detection surface and the operator should see it"},
		{"ia-pane-stego", "storage, not execution",
			"nothing on the target runs the hidden bytes"},
		{"ia-pane-stego", "fill ratio",
			"the fill ratio is the number that matters for detection, not the byte count"},
	}
	for _, c := range cases {
		i := strings.Index(page, `id="`+c.pane+`"`)
		if i < 0 {
			t.Errorf("%s does not exist", c.pane)
			continue
		}
		seg := page[i:]
		if end := strings.Index(seg, `class="rx-pane"`); end > 0 && end < 9000 {
			seg = seg[:end]
		} else if len(seg) > 9000 {
			seg = seg[:9000]
		}
		if !strings.Contains(seg, c.must) {
			t.Errorf("%s does not say %q — %s", c.pane, c.must, c.why)
		}
	}
}

// The generate pane must render the verification tier where it can be read, not
// bury it: "executed" and "assembled, not executed" are different promises.
func TestTheVerificationTierReachesTheOperator(t *testing.T) {
	page := string(EvasionHTML)
	gen := page[strings.Index(page, "function scGenRender"):]
	gen = gen[:3000]
	if !strings.Contains(gen, "t.verified") {
		t.Error("the target list does not show each target's verification tier")
	}
	if !strings.Contains(page, `id="sgen-gen-verified"`) {
		t.Error("there is nowhere for the tier's explanation to be shown")
	}
	// And the container list must be FILTERED by platform rather than offering
	// everything and refusing later.
	tgt := page[strings.Index(page, "function scGenTargetChanged"):]
	tgt = tgt[:3000]
	for _, want := range []string{"c.platform.os !== parts[0]", "c.input !== 'shellcode'", "!c.impl"} {
		if !strings.Contains(tgt, want) {
			t.Errorf("the container list is not filtered on %s, so it would offer a container that "+
				"cannot carry this payload and refuse only after the operator presses build", want)
		}
	}
}

// The keying and packing fields must be READ, not merely present.
//
// The keying controls sit below the mode-specific field sets because keying is a
// property of the payload rather than of where the payload came from — so they
// were already on screen for the generate mode while scGenBuild ignored them
// completely. Fields that exist and are not read are worse than absent ones: the
// operator ticks a box and believes something happened.
func TestTheGeneratePaneReadsTheSharedKeyingFields(t *testing.T) {
	page := string(EvasionHTML)
	gen := page[strings.Index(page, "async function scGenBuild"):]
	gen = gen[:6000]
	for _, want := range []string{
		"sgen-fact-",    // the shared checkboxes
		"sgen-factval-", // and their values
		"sealKinds",     // sent under the names the endpoint expects
		"sealValues",
		"launcherB64", // packing
	} {
		if !strings.Contains(gen, want) {
			t.Errorf("scGenBuild does not use %q, so that control is on screen and unread", want)
		}
	}
	if !strings.Contains(page, `id="sgen-gen-launcher"`) {
		t.Error("there is no launcher upload, so the pack stage cannot be reached from the pane")
	}
	// And selecting the mode must populate the shared fields, or the facts box
	// is empty and nothing can be ticked.
	mode := page[strings.Index(page, "function scModeChanged"):]
	mode = mode[:2500]
	if !strings.Contains(mode, "scLoadInfo()") {
		t.Error("the generate mode does not load the shared info, so the facts box stays empty")
	}
}

// The pack stage's honesty has to be in the pane: a launcher-bound key is
// anti-tamper, and calling it confidentiality would be the wrong promise.
func TestThePackControlSaysWhatItIsNot(t *testing.T) {
	page := string(EvasionHTML)
	i := strings.Index(page, `id="sgen-gen-launcher"`)
	if i < 0 {
		t.Fatal("no launcher control")
	}
	// WHITESPACE-NORMALISED, because prose in HTML is line-wrapped and an
	// assertion on a contiguous phrase fails for the formatting rather than for
	// the content. "keying first" is split across a newline and eight spaces in
	// the source; that is not a missing sentence.
	seg := strings.Join(strings.Fields(page[i:i+1600]), " ")
	for _, want := range []string{
		"anti-tamper, not confidentiality",
		"keying first, so the ciphertext is what gets packed",
	} {
		if !strings.Contains(seg, want) {
			t.Errorf("the pack control does not say %q. A launcher-bound key is anti-tamper — "+
				"anything holding the launcher holds the key — and the stage order decides whether "+
				"the plaintext or the ciphertext is what gets packed.", want)
		}
	}
}

// An absent target must carry its reason, in the pane, next to the list.
//
// The generate mode offers darwin/arm64, linux/amd64 and linux/arm64 and no
// Windows. The reason was in pkg/scgen's package comment and nowhere an operator
// looks, so a user asked why — which is the measurement that this was a gap. An
// absence with no reason beside it reads as an oversight, and the operator
// cannot tell whether Windows is unsupported, unfinished, or simply elsewhere.
func TestTheGeneratePaneSaysWhyThereIsNoWindows(t *testing.T) {
	page := string(EvasionHTML)
	i := strings.Index(page, `id="sgen-gen-verified"`)
	if i < 0 {
		t.Fatal("no generate-mode target block")
	}
	// Whitespace-normalised: this is prose in indented markup, and matching a
	// contiguous phrase against it tests the formatter, not the sentence.
	seg := strings.Join(strings.Fields(page[i:i+3600]), " ")

	for _, want := range []string{
		"No Windows in this list",
		// The CAUSE, not just the fact.
		"no stable syscall numbers",
		// Where it IS covered, or the note is a dead end.
		"BYO",
		"Fritter",
		"Bandit",
		// The Windows containers DO exist and were executed — the part most
		// likely to be misread as "Windows does not work here".
		"executed on a real Server 2019 target",
		// But the note must not contradict the rest-gap two paragraphs below
		// it, which says those containers are not reachable from THIS endpoint
		// (they need nim, mingw and a loaderpack artefact). My first draft
		// claimed they were "not affected at all", which was false and sat
		// directly above the sentence that said otherwise.
		"BYO pipeline",
	} {
		if !strings.Contains(seg, want) {
			t.Errorf("the generate pane does not mention %q next to the target list. "+
				"The list has no Windows entry; without the reason beside it that absence "+
				"reads as an oversight.", want)
		}
	}
}

// The payload list must be PER TARGET, and the listener fields must appear only
// for the payload that needs them.
//
// reverse-tcp exists only where a stub for it was written AND executed — today
// that is darwin/arm64 alone. A global payload list would offer it for every
// Linux target and fail at build time, which is exactly the "the UI offers what
// the matrix refuses" failure this page exists to avoid. The first version of
// this pane did exactly that.
func TestThePayloadListIsPerTargetAndTheListenerFieldsFollowIt(t *testing.T) {
	page := string(EvasionHTML)

	// The list is filled from the SELECTED TARGET's payloads, not from a global.
	fill := page[strings.Index(page, "function scGenFillPayloads"):]
	if i := strings.Index(fill, "\n}"); i > 0 {
		fill = fill[:i]
	}
	if !strings.Contains(fill, "t.payloads") {
		t.Error("the payload list is not built from the selected target's payloads, so it can " +
			"offer a payload that target has no stub for")
	}
	// And the global list must no longer be the source.
	if strings.Contains(page, "(scGenInfo.payloads || []).forEach") {
		t.Error("the pane still fills the payload list from the global scGenInfo.payloads, " +
			"which is not per-target")
	}

	// Switching payload must toggle the listener row AND hide the command row,
	// because a bare reverse shell takes no command.
	chg := page[strings.Index(page, "function scGenPayloadChanged"):]
	if i := strings.Index(chg, "\n}"); i > 0 {
		chg = chg[:i]
	}
	for _, want := range []string{
		"reverse-tcp",
		"sgen-gen-listener-row",
		"sgen-gen-listener-hint",
		"sgen-gen-command",
	} {
		if !strings.Contains(chg, want) {
			t.Errorf("scGenPayloadChanged does not touch %q, so a field is on screen for a "+
				"payload that does not use it", want)
		}
	}

	// The build must actually send them.
	gen := page[strings.Index(page, "async function scGenBuild"):]
	gen = gen[:6000]
	for _, want := range []string{"lhost", "lport"} {
		if !strings.Contains(gen, want) {
			t.Errorf("scGenBuild does not send %q, so the listener fields are unread", want)
		}
	}
}

// A reverse shell's honesty has to be at the control: where it dials, that the
// address is recoverable from the artefact, and that a missing listener means
// no shell at all.
func TestTheListenerHintSaysWhatItCosts(t *testing.T) {
	page := string(EvasionHTML)
	i := strings.Index(page, `id="sgen-gen-listener-hint"`)
	if i < 0 {
		t.Fatal("there is no listener hint, so an operator gets a reverse shell with no " +
			"instructions for the other end")
	}
	// Whitespace-normalised: this is prose in indented markup.
	seg := strings.Join(strings.Fields(page[i:i+2200]), " ")
	for _, want := range []string{
		// It must say a hostname is refused, and why.
		"not a hostname",
		"has no resolver",
		// The listener has to be started first, with the command.
		"nc -lvnp",
		// And the two consequences an operator must know.
		"does not spawn a shell",
		"in the bytes",
	} {
		if !strings.Contains(seg, want) {
			t.Errorf("the listener hint does not say %q. A reverse shell whose address is "+
				"recoverable from the artefact, and which silently exits when the listener is "+
				"down, needs both stated where it is configured.", want)
		}
	}
}

// Two bugs a screenshot caught that every test had passed.
//
// Both were invisible to assertions on the markup, because the markup was
// right — what was wrong was which function ran and which element it touched.
// Looking at the rendered page is not optional.
func TestTheGeneratePaneRendersCompletelyOnFirstPaint(t *testing.T) {
	page := string(EvasionHTML)

	// BUG 1: scGenRender called scGenFillPayloads() INSTEAD of
	// scGenTargetChanged(), so on first paint the container dropdown was empty
	// and the verification-tier line was blank. Both are built by
	// scGenTargetChanged.
	render := page[strings.Index(page, "function scGenRender"):]
	if i := strings.Index(render, "\n}"); i > 0 {
		render = render[:i]
	}
	if !strings.Contains(render, "scGenTargetChanged()") {
		t.Error("scGenRender does not call scGenTargetChanged(), so the container list and the " +
			"verification-tier line are empty on first paint — the payload list alone is not enough")
	}

	// BUG 2: the command row was hidden for reverse-tcp and its HINT was left
	// on screen, so "Run through the platform shell (/bin/sh -c)" sat under a
	// hidden command box.
	chg := page[strings.Index(page, "function scGenPayloadChanged"):]
	if i := strings.Index(chg, "\n}"); i > 0 {
		chg = chg[:i]
	}
	if !strings.Contains(chg, "sgen-gen-command-hint") {
		t.Error("scGenPayloadChanged hides the command row but not its hint; an explanation for " +
			"a hidden field is the same fault as a field that is present and unread")
	}
	if !strings.Contains(page, `id="sgen-gen-command-hint"`) {
		t.Error("there is no sgen-gen-command-hint element to hide")
	}
	// And that id must be on the COMMAND hint, which sits after the listener
	// blocks — an earlier attempt wrapped the listener row in it, which would
	// have hidden the listener fields for the one payload that needs them.
	iHint := strings.Index(page, `id="sgen-gen-command-hint"`)
	iLis := strings.Index(page, `id="sgen-gen-listener-row"`)
	if iHint < iLis {
		t.Error("sgen-gen-command-hint appears BEFORE the listener row, so hiding it would hide " +
			"the listener fields too")
	}
}
