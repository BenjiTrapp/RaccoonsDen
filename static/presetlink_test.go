package static

// THE EVASION BUILDER'S HALF OF THE PRESET LINK, and the two gaps the link
// forced open.
//
// Everything about WHAT a link may carry is pinned in controller/, where the
// allowlist and the refusals live. What is pinned HERE is the half that is a
// property of the document:
//
//   - the prefill REFUSES BEFORE IT APPLIES, so a link it cannot read whole
//     leaves the form alone rather than half-filled;
//   - the page holds no copy of the allowlist, the schema version or the two
//     relay enums — it reads all four from /api/presetlink;
//   - the payload is read from the FRAGMENT and never from a query string;
//   - a prefilled form says so, so it is not mistaken for a hand-made one;
//   - collectProfile carries the transport, which it did not, so an exported
//     profile no longer loses the operator's transport selection;
//   - renderKitgen emits the transport flags, which it did not, so the copied
//     command is the command the build runs — in EVERY branch that previews a
//     build, not just one;
//   - the two relay settings are cleared, and the clearing announced, when the
//     transport leaves the relay family, so Execute cannot fail on a hidden
//     field;
//   - the apply walks the same field list the refusal walks, so a field dropped
//     from the allowlist cannot be skipped by one and assigned by the other.
//
// EVERY ASSERTION HERE IS A SOURCE-TEXT ASSERTION, and that is the scope. It
// can show that the page SAYS to do these things; it cannot show that a browser
// does them. The browser half is static/presetlink_browser_test.go, which is
// Chrome-gated and which CI skips (`go test -short`), so these are the ones
// that run on every push — which is the reason they are written as text
// assertions instead of being left to the CDP probe. The one exception is the
// lint-severity measurement in TestTheRelayPairIsClearedAndTheClearingIsAnnounced,
// which calls pkg/evasion's own Lint().

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

// squashWS collapses runs of whitespace, so a sentence wrapped across HTML
// lines still matches as the sentence a reader sees.
func squashWS(s string) string { return strings.Join(strings.Fields(s), " ") }

// plWordRuns returns every n-word window of s, whitespace-normalised. Windows
// rather than the whole sentence: a paste rarely keeps the full message, and a
// run of eight words is long enough that the page's own prose does not collide
// with it by accident (the count is asserted, so a guard that checks too few
// windows fails rather than passing quietly).
func plWordRuns(s string, n int) []string {
	w := strings.Fields(s)
	var out []string
	for i := 0; i+n <= len(w); i++ {
		out = append(out, strings.Join(w[i:i+n], " "))
	}
	return out
}

// plJSFunc extracts one JS function from the Evasion Builder.
//
// IT FINDS THE END BY INDENTATION, not by a regex that stops at the first
// closing brace: every function in this page is indented, so a `^\}` match ends
// at the first NESTED block and a check over the fragment reads as "the field
// is missing" when it is simply further down. That mistake was made while
// writing this file, and it made a guard pass on a page that was wrong.
func plJSFunc(t *testing.T, name string) string {
	t.Helper()
	return plFuncIn(t, string(EvasionHTML), name)
}

func plFuncIn(t *testing.T, page, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^([ \t]*)(?:async )?function ` + regexp.QuoteMeta(name) + `\s*\(`)
	m := re.FindStringSubmatchIndex(page)
	if m == nil {
		t.Fatalf("function %s() not found in evasion.gohtml", name)
	}
	indent := page[m[2]:m[3]]
	rest := page[m[0]:]
	end := strings.Index(rest, "\n"+indent+"}")
	if end < 0 {
		t.Fatalf("could not find the end of %s() at indentation %q", name, indent)
	}
	return rest[:end+len("\n"+indent+"}")]
}

// ---------------------------------------------------------------------------
// CORRECTION 1: the profile carries the transport.

// plProfileTransportGaps returns one complaint per transport field the form has
// a control for and collectProfile does not read.
//
// IT IS A FUNCTION OVER THE FUNCTION'S SOURCE so a test can run it on a
// collectProfile that is WRONG and watch it fail — see
// TestTheProfileTransportGuardFailsOnTheShapeItWasWrittenFor.
//
// SCOPE, STATED, and it is narrower than the name suggests: this reads the
// SOURCE of collectProfile for a `json_name: reader('element-id')` pair. A
// field assembled in two statements, or read through a variable holding the id,
// is invisible to it, and it says nothing about the VALUE that arrives at the
// server. What it does catch is the shape the gap actually had: the field
// simply absent from the returned object.
func plProfileTransportGaps(src string) []string {
	var out []string
	for _, f := range []struct{ field, element, what string }{
		{"transport", "b-transport", "the mesh transport the kit is built for"},
		{"ovl_peers", "b-ovl-peers", "the overlay peering baked into the kit"},
		{"ovl_listen", "b-ovl-listen", "the overlay listen URI baked into the kit"},
		{"ovl_allow", "b-ovl-allow", "the overlay key allowlist baked into the kit"},
		{"rly_signal", "b-rly-signal", "the relay signaling channel"},
		{"rly_lifetime", "b-rly-lifetime", "the relay lifetime posture"},
	} {
		if !strings.Contains(src, f.field+":") {
			out = append(out, "collectProfile() returns no "+f.field+
				" field, so an exported profile loses "+f.what)
			continue
		}
		if !strings.Contains(src, "'"+f.element+"'") {
			out = append(out, "collectProfile()'s "+f.field+" field does not read #"+f.element+
				", so the control the operator sets is not the value that travels")
		}
	}
	return out
}

// TestCollectProfileCarriesTheTransport closes a MEASURED gap, and the
// measurement is worth stating precisely because the obvious overstatement of
// it is wrong.
//
// Before this task collectProfile() carried no transport, ovl_* or rly_* field
// at all. The transport was NOT lost everywhere: the build request this page
// posts to /api/evasion/build reads #b-transport and the three overlay inputs
// directly, so a kit built with the page's own Execute button did get the
// transport. What the gap cost was every surface fed by the PROFILE — the
// exported profile.json, the `cat > profile.json` heredoc in the kitgen
// preview, the Malleable Lint pane and the rascal-flags pane, all four of which
// are rendered from the profile this function returns.
//
// The lint pane is the one that matters most: pkg/evasion attaches the relay
// transport's published-and-signatured exposure to every relay profile as an
// INFO finding, and a profile with no transport in it earns no such finding. So
// the page could not show that sentence at all, and the preset link would have
// prefilled a relay posture whose OpSec cost the page then stayed silent about.
func TestCollectProfileCarriesTheTransport(t *testing.T) {
	for _, c := range plProfileTransportGaps(plJSFunc(t, "collectProfile")) {
		t.Error(c)
	}
}

// TestTheProfileTransportGuardFailsOnTheShapeItWasWrittenFor falsifies the test
// above on the two shapes of the defect: the field absent (which is how it
// shipped) and the field present but reading the wrong control.
func TestTheProfileTransportGuardFailsOnTheShapeItWasWrittenFor(t *testing.T) {
	src := plJSFunc(t, "collectProfile")
	if len(plProfileTransportGaps(src)) != 0 {
		t.Skip("collectProfile already fails the guard; the test above reports it")
	}

	// 1. The transport line deleted — the state this function shipped in.
	gone := regexp.MustCompile(`(?m)^.*transport:.*$`).ReplaceAllString(src, "")
	if c := plProfileTransportGaps(gone); len(c) == 0 {
		t.Error("the guard passes a collectProfile with no transport field, which is the exact state " +
			"it was written to detect")
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}

	// 2. The field kept, pointed at a control that is not the one the operator
	//    sets. This is the shape every presence check in this repository passes.
	wrong := strings.Replace(src, "'b-rly-lifetime'", "'b-capset'", 1)
	if wrong == src {
		t.Fatal("could not repoint the rly_lifetime read, so this falsification proves nothing")
	}
	if c := plProfileTransportGaps(wrong); len(c) == 0 {
		t.Error("the guard passes a collectProfile whose rly_lifetime reads a different control")
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}
}

// ---------------------------------------------------------------------------
// CORRECTION 2: the previewed command carries the transport.

// plKitgenBuildCommands returns the variable name of every multi-flag kitgen
// build command renderKitgen assembles, in source order.
//
// WHY A SCAN AND NOT A COUNT. The first version of the test below required one
// kitgenTransportFlags() call anywhere in renderKitgen, which left three of the
// four previewed builds uncovered — and the staged block shipped with the flags
// on step 3 (the stub) and not on step 1 (the full rascal that actually joins
// the mesh), so copying the four steps under a relay posture produced a TCP
// payload behind a relay-flagged stub. A preview that LOOKS transport-aware and
// is not is worse than the honest omission it replaced, and a guard that counts
// calls cannot see the difference.
//
// SCOPE, STATED. It finds commands written as `var X = [ 'kitgen generate', … ]`
// and joined with line continuations, which is how all four real builds are
// assembled. A command written as a single inline string is invisible to it —
// there is one such `kitgen generate` in the function today, the nim-loader
// refusal demo for a non-windows target, and that one is deliberately not
// covered because it is printed to show kitgen's own error and is not a command
// to copy. The count assertion in the test is what catches a real build being
// rewritten into an inline string to dodge this scan.
func plKitgenBuildCommands(src string) []string {
	re := regexp.MustCompile(`(?m)^[ \t]*var (\w+) = \[\s*\n[ \t]*'[^']*kitgen generate`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	return out
}

// plKitgenCommandsMissingTransport returns one complaint per previewed build
// command that is never handed kitgenTransportFlags(). It takes the source so a
// test can run it on a renderKitgen with the call stripped from one branch and
// watch it name that branch — TestTheKitgenFlagGuardFailsOnEveryBranchItCovers.
func plKitgenCommandsMissingTransport(src string) []string {
	var out []string
	for _, name := range plKitgenBuildCommands(src) {
		fed := regexp.MustCompile(`kitgenTransportFlags\([^\n]*` + regexp.QuoteMeta(name+".push("))
		if !fed.MatchString(src) {
			out = append(out, "renderKitgen assembles the kitgen command `"+name+
				"` and never pushes kitgenTransportFlags() into it, so that previewed build comes "+
				"out without --transport while its neighbours carry it — and a kit built from the "+
				"copied command then speaks TCP under a relay posture")
		}
	}
	return out
}

// TestRenderKitgenEmitsTheTransportFlags. The flag NAMES are held equal to the
// ones the build really passes in controller/
// (TestThePreviewedCommandCarriesTheFlagsTheBuildActuallyPasses, which reads
// kitgenArgs). What is checked here is that each flag's VALUE comes from the
// control the operator set — which the controller-side test cannot see — and
// that EVERY previewed build command receives the flags, not just one.
func TestRenderKitgenEmitsTheTransportFlags(t *testing.T) {
	src := plJSFunc(t, "kitgenTransportFlags")
	for _, c := range []struct{ flag, element string }{
		{"--transport", "b-transport"},
		{"--ovl-peer", "b-ovl-peers"},
		{"--ovl-listen", "b-ovl-listen"},
		{"--ovl-allow", "b-ovl-allow"},
		{"--rly-signal", "b-rly-signal"},
		{"--rly-lifetime", "b-rly-lifetime"},
	} {
		if !strings.Contains(src, c.flag) {
			t.Errorf("the previewed command never emits %s, so an operator who copies it builds a kit "+
				"without it", c.flag)
			continue
		}
		if !strings.Contains(src, "'"+c.element+"'") {
			t.Errorf("%s is emitted but its value does not come from #%s", c.flag, c.element)
		}
	}

	// And EVERY branch that previews a build must use it: the staged payload,
	// the staged stub, the nim-loader and the stageless default. A helper
	// called from one of four is three previews nobody can copy.
	render := plJSFunc(t, "renderKitgen")
	cmds := plKitgenBuildCommands(render)
	if len(cmds) < 4 {
		t.Errorf("renderKitgen assembles only %d multi-flag kitgen build commands (%s), and there "+
			"are four previewed builds — the staged payload, the staged stub, the nim-loader and "+
			"the stageless default. A build rewritten as one inline string is invisible to this "+
			"scan, which is how the staged payload escaped the first version of this guard.",
			len(cmds), strings.Join(cmds, ", "))
	}
	for _, c := range plKitgenCommandsMissingTransport(render) {
		t.Error(c)
	}

	// The staged block's step 1 is a STAGELESS build — it is the binary that
	// joins the mesh, the stub only fetches it — so it must not be handed the
	// staged mode. kitgenTransportFlags drops --rly-signal/--rly-lifetime for
	// 'staged' because a staged STUB carries no rascal flags, and the payload
	// does carry them.
	if !strings.Contains(render, "kitgenTransportFlags('stageless')") {
		t.Error("no previewed build asks kitgenTransportFlags for the stageless flag set, so the " +
			"staged block's step 1 — the full rascal that actually joins the mesh — is previewed " +
			"without the two relay settings the build bakes into it")
	}
}

// TestTheKitgenFlagGuardFailsOnEveryBranchItCovers falsifies the guard above on
// the shape the defect actually had: the call present in some branches and
// missing from one. It removes it from EACH branch in turn, because a guard that
// only noticed the last one would have passed the staged block exactly as it
// shipped.
func TestTheKitgenFlagGuardFailsOnEveryBranchItCovers(t *testing.T) {
	render := plJSFunc(t, "renderKitgen")
	if len(plKitgenCommandsMissingTransport(render)) != 0 {
		t.Skip("renderKitgen already fails the guard; the test above reports it")
	}
	cmds := plKitgenBuildCommands(render)
	if len(cmds) < 4 {
		t.Fatalf("only %d build commands found, so this falsification proves little", len(cmds))
	}
	for _, name := range cmds {
		line := regexp.MustCompile(`(?m)^.*kitgenTransportFlags\([^\n]*` +
			regexp.QuoteMeta(name+".push(") + `[^\n]*\n`)
		stripped := line.ReplaceAllString(render, "")
		if stripped == render {
			t.Fatalf("could not strip the flags from %s, so this falsification proves nothing", name)
		}
		c := plKitgenCommandsMissingTransport(stripped)
		if len(c) == 0 {
			t.Errorf("the guard passes a renderKitgen whose `%s` command emits no transport flags, "+
				"which is the exact state the staged block's step 1 shipped in", name)
			continue
		}
		if !strings.Contains(strings.Join(c, " / "), "`"+name+"`") {
			t.Errorf("the guard complained but did not name `%s`, so it cannot tell a reader which "+
				"previewed build is wrong: %s", name, strings.Join(c, " / "))
			continue
		}
		t.Logf("falsified as expected for %s: %s", name, strings.Join(c, " / "))
	}
	// And the staged payload taking the STAGED flag set, which is the subtler
	// half of the same defect: the call present, the two relay settings
	// silently absent from the one build that bakes them.
	wrong := strings.Replace(render, "kitgenTransportFlags('stageless')", "kitgenTransportFlags(mode)", 1)
	if wrong == render {
		t.Fatal("could not repoint the stageless flag set, so this falsification proves nothing")
	}
	if strings.Contains(wrong, "kitgenTransportFlags('stageless')") {
		t.Error("more than one call asks for the stageless set, so repointing one proves nothing")
	}
}

// ---------------------------------------------------------------------------
// The prefill itself.

// plPrefillRefusalOrder reports whether the prefill checks the link before it
// writes anything into the form.
//
// THE ORDER IS THE FAIL-CLOSED REQUIREMENT. A prefill that applied the fields
// it understood and then noticed the one it did not would leave a half-applied
// posture behind — and the operator would be looking at a form that is neither
// the link's posture nor their own. So the refusal has to come first, and
// "first" is a property of the source order, which is what this reads.
//
// SCOPE: source order inside one function. A refusal moved into a helper called
// after the first assignment would read as present; the browser test is what
// shows the form is untouched.
func plPrefillRefusalOrder(src string) []string {
	var out []string
	check := strings.Index(src, "presetLinkRefusals(")
	if check < 0 {
		out = append(out, "the prefill never calls presetLinkRefusals(), so a link it cannot read "+
			"whole would be applied in part")
		return out
	}
	apply := strings.Index(src, "plApplyPosture(")
	if apply < 0 {
		out = append(out, "the prefill never calls plApplyPosture(), so it fills nothing")
		return out
	}
	if apply < check {
		out = append(out, "the prefill writes the posture into the form before it checks the link, "+
			"so a refused link still leaves part of a stranger's posture in the form")
	}
	return out
}

// TestThePrefillRefusesBeforeItApplies is the fail-closed half of the link.
func TestThePrefillRefusesBeforeItApplies(t *testing.T) {
	src := plJSFunc(t, "applyPresetLink")
	for _, c := range plPrefillRefusalOrder(src) {
		t.Error(c)
	}
	// The refusal path must also SAY so, between the check and the apply. A
	// link that silently did nothing is indistinguishable from one that worked,
	// and this is the branch where that would happen.
	check := strings.Index(src, "presetLinkRefusals(")
	apply := strings.Index(src, "plApplyPosture(")
	if check >= 0 && apply > check && !strings.Contains(src[check:apply], "plBanner(") {
		t.Error("the refusal branch does not raise the banner, so a refused link leaves the form " +
			"unchanged and says nothing about why")
	}
}

// TestThePrefillOrderGuardFailsOnAnApplyFirstPrefill falsifies the test above by
// swapping the two statements, which is the realistic shape of this defect: both
// calls present, in the wrong order.
func TestThePrefillOrderGuardFailsOnAnApplyFirstPrefill(t *testing.T) {
	src := plJSFunc(t, "applyPresetLink")
	if len(plPrefillRefusalOrder(src)) != 0 {
		t.Skip("the real prefill already fails the order guard; the test above reports it")
	}
	check := strings.Index(src, "presetLinkRefusals(")
	apply := strings.Index(src, "plApplyPosture(")
	if check < 0 || apply < 0 {
		t.Fatal("could not find both calls, so this falsification proves nothing")
	}
	swapped := src[:check] + "plApplyPosture(" + src[check+len("presetLinkRefusals("):apply] +
		"presetLinkRefusals(" + src[apply+len("plApplyPosture("):]
	if c := plPrefillRefusalOrder(swapped); len(c) == 0 {
		t.Error("the order guard passes a prefill that applies the posture before it checks the link")
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}
	// And the deletion of the check altogether.
	if c := plPrefillRefusalOrder(strings.Replace(src, "presetLinkRefusals(", "noopCheck(", 1)); len(c) == 0 {
		t.Error("the order guard passes a prefill with no refusal check at all")
	}
}

// TestAPrefilledFormSaysSo. A form filled from somebody else's link must not be
// mistaken for one the operator built, because every honesty surface downstream
// of it — the lint pane, the rest-gaps, the previewed command — describes a
// posture the operator did not choose.
//
// The banner's SENTENCE is not written here: it is PresetLinkNote() in Go,
// fetched with the spec, for the same reason the /rly page fetches its
// disclosure. A page that wrote its own account of what a link carries is a
// second copy of the one claim this feature makes.
func TestAPrefilledFormSaysSo(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, `id="pl-banner"`) {
		t.Fatal("the page has no #pl-banner, so a prefilled form looks exactly like a hand-made one")
	}
	src := plJSFunc(t, "plBanner")
	if !strings.Contains(src, "pl-banner") {
		t.Error("plBanner() does not write to #pl-banner")
	}
	apply := plJSFunc(t, "applyPresetLink")
	if !strings.Contains(apply, "plBanner(") {
		t.Error("the prefill never raises the banner, so the form is prefilled silently")
	}
	if !strings.Contains(apply, "spec.note") {
		t.Error("the prefill does not render the spec's note, so the account of what a preset link " +
			"carries is either missing or written in this page — and written here means a second copy")
	}
}

// ---------------------------------------------------------------------------
// The relay pair, and the hidden field that used to fail the build.

// plBlankHTMLComments returns page with the interior of every HTML comment
// replaced by spaces, so the readers below count tags and not prose.
//
// The length is preserved byte for byte, so an offset found in the blanked copy
// indexes the original. That matters because this page documents its own markup
// inside comments — the block above #b-rly-cleared names three element ids —
// and a tag-balancing reader that counted those would answer a question about
// the comment rather than about the document.
func plBlankHTMLComments(page string) string {
	b := []byte(page)
	for i := 0; i < len(b); {
		s := strings.Index(string(b[i:]), "<!--")
		if s < 0 {
			break
		}
		s += i
		e := strings.Index(string(b[s:]), "-->")
		if e < 0 {
			e = len(b)
		} else {
			e += s + len("-->")
		}
		for j := s; j < e; j++ {
			if b[j] != '\n' {
				b[j] = ' '
			}
		}
		i = e
	}
	return string(b)
}

// plDivExtent returns the byte offsets of the <div> element whose opening tag
// carries id="<id>": the index of its `<div`, and the index of the `<` of its
// MATCHING `</div`.
//
// The end is found by balancing nested `<div` opens against `</div` closes, the
// way static/rly_page_test.go's rlySectionOf balances <section> — and for the
// same reason. The question is "which element encloses this one", and a
// strings.Index to the next `</div` answers "where does the first nested block
// end", which is a different question that agrees on flat markup and disagrees
// on exactly the restructure a guard is for. It is narrower than rlySectionOf
// in one way that suffices here: the container is KNOWN by id, so there is no
// need to search every candidate for the innermost enclosing one.
//
// SCOPE: it reads markup as text. Comments are blanked first, but it still
// assumes the element it is asked about is well formed and that `<div` and
// `</div` appear only as tags, and it cannot see a box relocated by JavaScript
// at runtime.
func plDivExtent(page, id string) (int, int, bool) {
	src := plBlankHTMLComments(page)
	at := strings.Index(src, `id="`+id+`"`)
	if at < 0 {
		return 0, 0, false
	}
	open := strings.LastIndex(src[:at], "<div")
	if open < 0 || strings.Contains(src[open:at], ">") {
		return 0, 0, false // the id is not on a <div> opening tag
	}
	depth, j := 0, open
	for j < len(src) {
		o := strings.Index(src[j:], "<div")
		c := strings.Index(src[j:], "</div")
		switch {
		case c < 0:
			return 0, 0, false // unbalanced
		case o >= 0 && o < c:
			depth++
			j += o + len("<div")
		default:
			depth--
			j += c + len("</div")
			if depth == 0 {
				return open, j - len("</div"), true
			}
		}
	}
	return 0, 0, false
}

// plRelayClearPlacement returns a complaint when #b-rly-cleared is inside
// #b-rly-fields.
//
// THE ANNOUNCEMENT ONLY WORKS BECAUSE OF WHERE IT SITS. #b-rly-fields carries
// display:none under every non-relay transport, and that is the one state the
// sentence exists for: it names the two settings the transport change just
// dropped. A box moved inside the container would inherit that display:none and
// be invisible precisely when it is needed — the original defect restated, with
// the clearing still happening and nothing on screen to say so.
//
// It is SPLIT OUT from plRelayClearGaps on purpose. Everything that guard
// checks is "does this id appear in the page", which a moved box still
// satisfies, so the move could have landed with the whole suite green. Keeping
// the two apart lets the falsification show that directly: the placement guard
// red on the moved page and plRelayClearGaps green on the same bytes.
func plRelayClearPlacement(page string) []string {
	var out []string
	open, endAt, ok := plDivExtent(page, "b-rly-fields")
	if !ok {
		return append(out, "#b-rly-fields is not a balanced <div> carrying that id, so where the "+
			"announcement sits relative to the container that hides it cannot be read at all — "+
			"and that relationship is the whole reason the announcement is visible")
	}
	at := strings.Index(plBlankHTMLComments(page), `id="b-rly-cleared"`)
	if at < 0 {
		// Reported by plRelayClearGaps, which owns the existence check.
		return out
	}
	if at > open && at < endAt {
		out = append(out, "#b-rly-cleared sits INSIDE #b-rly-fields, which carries display:none "+
			"under every non-relay transport — so the sentence naming the two settings that were "+
			"just dropped is hidden in the one state that produces it, and the operator watches a "+
			"posture evaporate in silence. That is the defect the announcement was added for, "+
			"restated as a placement")
	}
	return out
}

// plRelayClearGaps returns one complaint per reason the two relay settings
// survive — unseen — a transport change out of the relay family.
//
// WHY THIS IS A RULE AND NOT A PREFERENCE. #b-rly-fields is hidden under every
// other transport, and the value left in it is not inert: the build request
// carries rlySignal/rlyLifetime, controller/buildengine.go's kitgenArgs emits
// --rly-lifetime for any non-staged mode regardless of transport, and
// kitgen/transport.go refuses the WHOLE bake for a relay setting baked under
// anything but rly / rly+tcp. So "pick rly, set a lifetime, go back to
// default (tcp)" made Execute fail on a field the page had stopped showing.
//
// AND THE CLEARING MUST SAY SO. Dropping a value the operator set without a
// word is the silent strip this plan refuses everywhere else, so the absence of
// the announcement is a complaint of its own.
//
// SCOPE, and it is narrower than a reader would assume: every check below is
// "does this id / this call appear in this text". It says nothing about WHERE
// the announcement sits, and the position is the mechanism — see
// plRelayClearPlacement, which is the other half and is deliberately not
// folded in here.
func plRelayClearGaps(page, hint, clear string) []string {
	var out []string
	if !strings.Contains(hint, "plClearRelayPairOutsideItsFamily(") {
		out = append(out, "updateTransportHint never clears the relay pair, so a lifetime set under "+
			"rly survives a return to default (tcp) inside a hidden field — and kitgen then refuses "+
			"the whole bake for a value the operator cannot see")
	}
	for _, id := range []string{"b-rly-signal", "b-rly-lifetime"} {
		if !strings.Contains(clear, "'"+id+"'") {
			out = append(out, "the clearing does not touch #"+id+", so that setting is the one that "+
				"stays behind")
		}
	}
	if !strings.Contains(clear, "el.value = ''") {
		out = append(out, "the clearing never empties a control, so it reports a drop it did not make")
	}
	if !strings.Contains(hint, "b-rly-cleared") {
		out = append(out, "updateTransportHint does not write to #b-rly-cleared, so the two settings "+
			"vanish silently — which is the same strip, in the other direction")
	}
	if !strings.Contains(page, `id="b-rly-cleared"`) {
		out = append(out, "the page has no #b-rly-cleared box, so the announcement has nowhere to go")
	}
	return out
}

// TestTheRelayPairIsClearedAndTheClearingIsAnnounced.
func TestTheRelayPairIsClearedAndTheClearingIsAnnounced(t *testing.T) {
	page := string(EvasionHTML)
	hint := plJSFunc(t, "updateTransportHint")
	clear := plJSFunc(t, "plClearRelayPairOutsideItsFamily")
	for _, c := range plRelayClearGaps(page, hint, clear) {
		t.Error(c)
	}
	// And the half plRelayClearGaps cannot express: the box is a SIBLING of the
	// container it announces the hiding of, not a child of it.
	for _, c := range plRelayClearPlacement(page) {
		t.Error(c)
	}
	// The clearing is conditional on the family, not unconditional: a clear
	// that ran under rly too would empty the pair a preset link just filled.
	if !strings.Contains(clear, "if (isRly) { return dropped; }") {
		t.Error("the clearing is not gated on the relay family, so it would also empty the two " +
			"settings a relay posture had just set")
	}

	// THE MEASURED SEVERITY the comments above this code rest on, pinned here
	// so it cannot go stale. Under the select's DEFAULT option the transport is
	// "" and pkg/evasion reports a relay knob as an INFO — not the error an
	// earlier version of collectProfile's comment claimed. The error path is
	// reached only for an explicitly NAMED non-relay transport. The gap between
	// "info in the pane" and "kitgen refuses the bake" is the reason the page
	// clears rather than leaving it to the pane to explain.
	unspecified := plLintSeverities(evasion.NetworkConfig{RlyLifetime: "burst"})
	if !slices.Contains(unspecified, evasion.LintInfo) {
		t.Errorf("pkg/evasion no longer reports a relay setting under an unspecified transport as "+
			"info (%v), so the comments on this behaviour are describing something else", unspecified)
	}
	if slices.Contains(unspecified, evasion.LintError) {
		t.Errorf("pkg/evasion now reports a relay setting under an unspecified transport as an "+
			"error (%v); the comments that call it info are stale", unspecified)
	}
	named := plLintSeverities(evasion.NetworkConfig{Transport: "tcp", RlyLifetime: "burst"})
	if !slices.Contains(named, evasion.LintError) {
		t.Errorf("pkg/evasion no longer reports a relay setting under a NAMED non-relay transport "+
			"as an error (%v), so the distinction the comments draw has gone", named)
	}
}

// plLintSeverities returns the severities Lint() attaches to the relay fields of
// n, which is the measurement the clearing's comments quote.
func plLintSeverities(n evasion.NetworkConfig) []evasion.LintSeverity {
	var out []evasion.LintSeverity
	for _, f := range n.Lint() {
		if f.Field == "transport" || strings.HasPrefix(f.Field, "rly_") {
			out = append(out, f.Severity)
		}
	}
	return out
}

// TestTheRelayClearGuardFailsOnTheShapeItWasWrittenFor falsifies the guard above
// on both halves of the defect: the value kept, and the value dropped in
// silence.
func TestTheRelayClearGuardFailsOnTheShapeItWasWrittenFor(t *testing.T) {
	page := string(EvasionHTML)
	hint := plJSFunc(t, "updateTransportHint")
	clear := plJSFunc(t, "plClearRelayPairOutsideItsFamily")
	if len(plRelayClearGaps(page, hint, clear)) != 0 {
		t.Skip("the page already fails the clearing guard; the test above reports it")
	}
	for _, m := range []struct {
		name              string
		page, hint, clear string
	}{
		{
			"the clearing call removed — the state this page shipped in",
			page,
			strings.Replace(hint, "plClearRelayPairOutsideItsFamily(", "noopClear(", 1),
			clear,
		},
		{
			"the clearing kept and the announcement removed — the silent strip",
			strings.Replace(page, `id="b-rly-cleared"`, `id="b-rly-quiet"`, 1),
			strings.ReplaceAll(hint, "b-rly-cleared", "b-rly-quiet"),
			clear,
		},
		{
			"only the lifetime cleared — the half fix",
			page, hint,
			strings.Replace(clear, "'b-rly-signal'", "'b-capset'", 1),
		},
	} {
		c := plRelayClearGaps(m.page, m.hint, m.clear)
		if len(c) == 0 {
			t.Errorf("the clearing guard passes %s", m.name)
			continue
		}
		t.Logf("falsified as expected (%s): %s", m.name, strings.Join(c, " / "))
	}
}

// TestThePlacementGuardFailsOnABoxMovedInsideTheHiddenContainer is the
// falsification for the containment half, and it does one more thing: it shows
// that the move it catches was INVISIBLE to the guard as it stood before this
// round.
//
// The mutation is the regression itself — #b-rly-cleared relocated to just
// inside #b-rly-fields — applied to the committed page bytes. Every check
// plRelayClearGaps makes is "does this id appear in the page", which the moved
// box still satisfies, so the whole announcement could have been buried under
// display:none with the suite green. That is why the relationship is asserted
// rather than described in a comment.
func TestThePlacementGuardFailsOnABoxMovedInsideTheHiddenContainer(t *testing.T) {
	page := string(EvasionHTML)
	if c := plRelayClearPlacement(page); len(c) != 0 {
		t.Fatalf("the committed page already fails the placement guard: %s", strings.Join(c, " / "))
	}
	bOpen, bClose, ok := plDivExtent(page, "b-rly-cleared")
	if !ok {
		t.Fatal("could not read #b-rly-cleared as a <div>, so this falsification proves nothing")
	}
	box := page[bOpen : bClose+len("</div>")]
	without := page[:bOpen] + page[bClose+len("</div>"):]
	_, fClose, ok := plDivExtent(without, "b-rly-fields")
	if !ok {
		t.Fatal("could not read #b-rly-fields as a <div>, so this falsification proves nothing")
	}
	// Re-inserted immediately before the `</div>` that closes the container, so
	// the box becomes a child of the element carrying style="display:none".
	moved := without[:fClose] + box + without[fClose:]
	if moved == page {
		t.Fatal("the move did not change the page, so this falsification proves nothing")
	}

	c := plRelayClearPlacement(moved)
	if len(c) == 0 {
		t.Error("the placement guard passes a #b-rly-cleared moved inside #b-rly-fields, which is " +
			"the announcement hidden in the exact state that produces it")
	} else {
		t.Logf("falsified as expected (the box moved inside the hidden container): %s",
			strings.Join(c, " / "))
	}

	// And the guard as it stood before this round stays GREEN on the same
	// bytes, which is the measurement that the containment assertion was
	// needed.
	before := plRelayClearGaps(moved, plJSFunc(t, "updateTransportHint"),
		plJSFunc(t, "plClearRelayPairOutsideItsFamily"))
	if len(before) != 0 {
		t.Errorf("plRelayClearGaps complains about the moved page (%s), so this test is not "+
			"measuring what it claims", strings.Join(before, " / "))
	} else {
		t.Log("plRelayClearGaps — the id-presence guard that preceded this one — is green on the " +
			"moved page: 0 complaints")
	}
}

// ---------------------------------------------------------------------------
// The announcement cannot go stale: the function that WRITES the relay pair
// recomputes it.

// plFuncSrc reads one JS function's source out of page bytes. It is plFuncIn
// without the *testing.T, because a guard handed MUTATED bytes has to be able
// to report a missing function as a complaint instead of aborting the test.
func plFuncSrc(page, name string) string {
	re := regexp.MustCompile(`(?m)^([ \t]*)(?:async )?function ` + regexp.QuoteMeta(name) + `\s*\(`)
	m := re.FindStringSubmatchIndex(page)
	if m == nil {
		return ""
	}
	indent := page[m[2]:m[3]]
	rest := page[m[0]:]
	end := strings.Index(rest, "\n"+indent+"}")
	if end < 0 {
		return ""
	}
	return rest[:end+len("\n"+indent+"}")]
}

// plRelayPairWriters returns the name of every JS function in the page that
// assigns a VALUE to one of the two relay controls, in source order.
//
// Two shapes are recognised, which are the two the page uses: a write through a
// literal id (`$('b-rly-lifetime').value =`, which is fillForm) and a
// map-driven write (a body that reaches a control through PL_CONTROLS and
// assigns `.value =`, which is plApplyPosture).
//
// SCOPE, and it is narrower than the hazard. plClearRelayPairOutsideItsFamily
// and plFillRelayChoices reach their elements through a loop variable
// (`$(p[0])`, `$(pair[0])`) and are deliberately NOT found: the first is called
// BY the refresh, and the second writes <option> children rather than a value.
// The cost is that a future writer reaching the controls indirectly would be
// invisible here — which is why the caller asserts a FLOOR on how many writers
// are found, so hiding the known two behind a helper goes red instead of
// quietly emptying the guard.
func plRelayPairWriters(page string) []string {
	hdr := regexp.MustCompile(`(?m)^([ \t]*)(?:async )?function ([A-Za-z_$][\w$]*)\s*\(`)
	literal := regexp.MustCompile(`\$\('b-rly-(?:signal|lifetime)'\)\.value\s*=[^=]`)
	var out []string
	for _, m := range hdr.FindAllStringSubmatchIndex(page, -1) {
		indent, name := page[m[2]:m[3]], page[m[4]:m[5]]
		if slices.Contains(out, name) {
			continue
		}
		// The body ends at the first `}` back at the header's own
		// indentation — the same reader plFuncSrc uses, inlined so this scan
		// does not recompile a regex per function name.
		rest := page[m[0]:]
		end := strings.Index(rest, "\n"+indent+"}")
		if end < 0 {
			continue
		}
		src := rest[:end+len("\n"+indent+"}")]
		mapDriven := strings.Contains(src, "PL_CONTROLS[") && strings.Contains(src, ".value =")
		if literal.MatchString(src) || mapDriven {
			out = append(out, name)
		}
	}
	return out
}

// plStaleHintGaps returns one complaint per way the #b-rly-cleared sentence can
// come to stand beside a value it does not describe.
//
// THE DEFECT IT IS FOR. The announcement is written by updateTransportHint,
// which ran on the transport select's own onchange and nowhere else. Three
// paths change the relay pair without that event — editorApply (the JSON
// editor's Apply), mallImport (a malleable profile's network layer) and
// plApplyPosture — all three through fillForm, and the first two then call
// analyze(), which does not touch the hint. So after a clearing, an editor
// apply that set rly_lifetime=persistent left the box reading "Cleared
// rly_lifetime = burst" beside a field holding `persistent`: a wrong sentence
// next to a control, which is the defect class this plan has fought four times.
//
// WHAT IS ASSERTED IS THE FIX THAT CANNOT BE FORGOTTEN BY THE NEXT SUCH PATH:
// the writer refreshes, so no caller has anything to remember. The alternative
// — a call added to editorApply and to mallImport — is the one this guard could
// not keep honest, because a third caller would simply not have one.
//
// AND THE REFRESH MUST BE IDEMPOTENT. Being called more than once per state
// change is now normal (fillForm refreshes, then applyPreset, plApplyPosture
// and the init refresh again), and the second pass finds nothing left to drop
// because the first pass emptied the pair. A box erased on "nothing dropped"
// would have that second call wipe the sentence the first one wrote — the
// announcement disappearing exactly when it is true — so the withdrawal is
// gated on the relay family returning.
//
// SCOPE: source text, like its neighbours. It reads which functions write the
// pair and whether each calls the refresh; it cannot show that a browser then
// renders the right sentence.
func plStaleHintGaps(page, fill, hint string) []string {
	var out []string
	writers := plRelayPairWriters(page)
	if len(writers) < 2 {
		out = append(out, "fewer than two functions were found writing the relay pair (found: "+
			strings.Join(writers, ", ")+"), so this guard has stopped seeing the writers it is "+
			"meant to hold — a write moved behind a helper empties it rather than failing it")
	}
	for _, w := range writers {
		src := plFuncSrc(page, w)
		if src == "" {
			out = append(out, "could not read the source of "+w+"(), which writes the relay pair")
			continue
		}
		if !strings.Contains(src, "updateTransportHint(") {
			out = append(out, w+"() writes the relay pair and never calls updateTransportHint(), "+
				"so the #b-rly-cleared sentence beside those two fields keeps describing the value "+
				"they held before — and #b-rly-fields keeps whatever visibility it had, over values "+
				"this write may just have set")
		}
	}
	if !strings.Contains(fill, "updateTransportHint()") {
		out = append(out, "fillForm does not refresh the hint itself, so editorApply, mallImport "+
			"and every future profile-writing path have to remember it — and the one that forgets "+
			"leaves a wrong sentence beside a right value")
	} else if i, j := strings.LastIndex(fill, "b-rly-lifetime"), strings.Index(fill, "updateTransportHint()"); i >= 0 && j >= 0 && j < i {
		out = append(out, "fillForm calls updateTransportHint() BEFORE it writes the relay pair, so "+
			"the announcement and the show/hide are computed from the values being replaced")
	}
	// Anchored on droppedBox: updateTransportHint carries a second
	// `} else if (isRly) {` further down for the hint text, so an unanchored
	// check would be satisfied by that one and discriminate nothing.
	if !strings.Contains(squashWS(hint), "} else if (isRly) { droppedBox.textContent = '';") {
		out = append(out, "updateTransportHint erases #b-rly-cleared on any pass that dropped "+
			"nothing, rather than only when the relay family returns — so the second of the two "+
			"calls one state change now makes (fillForm's, then the caller's) wipes the sentence "+
			"the first one wrote")
	}
	return out
}

// TestTheClearingAnnouncementCannotGoStale.
func TestTheClearingAnnouncementCannotGoStale(t *testing.T) {
	page := string(EvasionHTML)
	for _, c := range plStaleHintGaps(page, plJSFunc(t, "fillForm"), plJSFunc(t, "updateTransportHint")) {
		t.Error(c)
	}
	t.Logf("relay-pair writers the refresh is required of: %s",
		strings.Join(plRelayPairWriters(page), ", "))
	// Named for the record: these are the two paths the refresh now reaches
	// without being told to. Each writes the form through fillForm, so neither
	// is a writer of its own — and if that ever stops being true, the guard
	// above would not be looking at them.
	for _, fn := range []string{"editorApply", "mallImport"} {
		if !strings.Contains(plJSFunc(t, fn), "fillForm(") {
			t.Errorf("%s() no longer writes the form through fillForm, so it is a relay-pair "+
				"writer of its own and fillForm's refresh does not reach it", fn)
		}
	}
}

// TestTheStaleHintGuardFailsOnEachWayTheSentenceGoesStale falsifies the guard on
// three shapes: the refresh absent (which is the state the page shipped in last
// round), the refresh placed before the writes it describes, and the withdrawal
// un-gated so a second call erases a true sentence.
func TestTheStaleHintGuardFailsOnEachWayTheSentenceGoesStale(t *testing.T) {
	page := string(EvasionHTML)
	fill := plJSFunc(t, "fillForm")
	hint := plJSFunc(t, "updateTransportHint")
	if len(plStaleHintGaps(page, fill, hint)) != 0 {
		t.Skip("the page already fails the stale-hint guard; the test above reports it")
	}
	noRefresh := strings.Replace(fill, "            updateTransportHint();\n", "", 1)
	for _, m := range []struct {
		name             string
		page, fill, hint string
	}{
		{
			"the refresh removed from fillForm — the state this page shipped in",
			strings.Replace(page, "            updateTransportHint();\n        }", "        }", 1),
			noRefresh,
			hint,
		},
		{
			"the refresh moved above the relay-pair writes",
			page,
			noRefresh + "\n            updateTransportHint();\n            $('b-rly-lifetime').value = '';",
			hint,
		},
		{
			// The property the ternary this page shipped with had: write on a
			// drop, erase on anything else.
			"the withdrawal un-gated, so a second call erases a true sentence",
			page, fill,
			regexp.MustCompile(`\} else if \(isRly\) \{(\s*droppedBox)`).
				ReplaceAllString(hint, "} else {$1"),
		},
	} {
		if m.page == page && m.fill == fill && m.hint == hint {
			t.Fatalf("could not apply the mutation %q, so this falsification proves nothing", m.name)
		}
		c := plStaleHintGaps(m.page, m.fill, m.hint)
		if len(c) == 0 {
			t.Errorf("the stale-hint guard passes %s", m.name)
			continue
		}
		t.Logf("falsified as expected (%s): %s", m.name, strings.Join(c, " / "))
	}
}

// ---------------------------------------------------------------------------
// The apply walks the same field list the refusal walks.

// plApplyWalkGaps returns one complaint per way plApplyPosture's notion of
// which fields exist can diverge from presetLinkRefusals'.
//
// WHY IT MATTERS, AND IT IS A FAIL-OPEN INSIDE A FAIL-CLOSED DESIGN.
// presetLinkRefusals walks spec.fields; the apply used to write obj.transport,
// obj.rly_signal and obj.rly_lifetime positionally. Drop a field from the
// allowlist without bumping v and the refusal walk no longer looks at it while
// the apply still assigns it — `undefined` into a <select>.
//
// MEASURED, and the mechanism is worse than the obvious guess: a single <select>
// handed `undefined` does not keep its old value, it ends with selectedIndex -1
// and value "" (checked in a real browser). So on a probe that served a spec
// without rly_lifetime, the OLD apply came out with the field BLANK — it
// destroyed the lifetime the preset had just loaded — and the banner printed
// "--rly-lifetime undefined". Either way it is the half-applied posture this
// whole path exists to refuse, reached from inside the code that refuses it.
//
// SCOPE: source text, and obj.preset is allowed. The preset read is gated on
// the allowlist and on the payload carrying the key, and it has to happen first
// because fillForm writes the transport and the relay pair from the preset — the
// link's own values have to land after it.
//
// It is run over plApplyPosture AND plPostureSummary, because the banner had the
// same defect: assembled by name, it printed "--rly-lifetime undefined" the
// moment the payload and the allowlist disagreed, which is a banner claiming a
// value the form does not hold.
func plApplyWalkGaps(src string) []string {
	var out []string
	if !strings.Contains(src, "spec.fields") {
		out = append(out, "plApplyPosture does not read spec.fields, so it applies a field list of "+
			"its own while presetLinkRefusals checks the schema's: the two disagreeing is how a "+
			"field nobody checked gets written into the form")
	}
	if !strings.Contains(src, "hasOwnProperty") {
		out = append(out, "plApplyPosture does not ask whether the payload HAS a key before writing "+
			"it, and assigning a missing field's undefined to a <select> leaves it with "+
			"selectedIndex -1 and value \"\" (measured) — so the value the preset had just loaded "+
			"is destroyed, silently")
	}
	for _, m := range regexp.MustCompile(`\bobj\.([A-Za-z_]\w*)`).FindAllStringSubmatch(src, -1) {
		if m[1] == "preset" {
			continue
		}
		out = append(out, "plApplyPosture writes obj."+m[1]+" by name: remove that field from the "+
			"allowlist without bumping v and the refusal walk skips it while this line assigns "+
			"undefined, which blanks the control rather than leaving it alone")
	}
	return out
}

// TestThePrefillAppliesOnlyTheFieldsTheSchemaNames covers both halves of the
// prefill that name a field: the one that writes the form and the one that tells
// the operator what arrived.
func TestThePrefillAppliesOnlyTheFieldsTheSchemaNames(t *testing.T) {
	for _, fn := range []string{"plApplyPosture", "plPostureSummary"} {
		for _, c := range plApplyWalkGaps(plJSFunc(t, fn)) {
			t.Errorf("%s: %s", fn, c)
		}
	}
	// And the banner must use the walked summary rather than building its own.
	if !strings.Contains(plJSFunc(t, "applyPresetLink"), "plPostureSummary(obj, spec)") {
		t.Error("the prefill's banner does not render plPostureSummary(obj, spec), so the line an " +
			"operator reads to find out what arrived is assembled somewhere that does not know " +
			"which fields the schema names")
	}
}

// TestTheApplyWalkGuardFailsOnAPositionalApply falsifies the guard above on the
// shape it shipped in — a named assignment per field — and on each half of the
// walk removed on its own.
func TestTheApplyWalkGuardFailsOnAPositionalApply(t *testing.T) {
	src := plJSFunc(t, "plApplyPosture")
	if len(plApplyWalkGaps(src)) != 0 {
		t.Skip("plApplyPosture already fails the walk guard; the test above reports it")
	}
	for _, m := range []struct{ name, src string }{
		{
			"a field written by name — the shape it shipped in",
			strings.Replace(src, "obj[k]", "obj.rly_lifetime", 1),
		},
		{
			"the allowlist replaced by a list of the page's own",
			strings.ReplaceAll(src, "spec.fields", "PL_OWN_FIELDS"),
		},
		{
			"the presence check dropped, so a missing field is written as undefined",
			strings.ReplaceAll(src, "hasOwnProperty", "noSuchCheck"),
		},
	} {
		if m.src == src {
			t.Fatalf("could not apply the mutation %q, so this falsification proves nothing", m.name)
		}
		c := plApplyWalkGaps(m.src)
		if len(c) == 0 {
			t.Errorf("the walk guard passes %s", m.name)
			continue
		}
		t.Logf("falsified as expected (%s): %s", m.name, strings.Join(c, " / "))
	}
}

// ---------------------------------------------------------------------------
// What the page must NOT hold.

// TestThePageHoldsNoCopyOfTheAllowlistOrTheEnums. The page validates the
// envelope of a link, which means it needs the field list and the schema
// version — and a copy of either here is a copy that drifts from the Go
// authority in the direction that silently accepts a field it should refuse.
func TestThePageHoldsNoCopyOfTheAllowlistOrTheEnums(t *testing.T) {
	page := string(EvasionHTML)
	src := plJSFunc(t, "presetLinkRefusals")
	for _, want := range []string{"spec.fields", "spec.version"} {
		if !strings.Contains(src, want) {
			t.Errorf("the envelope check does not read %s, so it is either not checked or checked "+
				"against a copy held in this page", want)
		}
	}
	// The two relay vocabularies are the rascal's. The page fills its two new
	// selects from the spec, so the option lists must not be literals.
	if !strings.Contains(page, "spec.choices") {
		t.Error("the page never reads spec.choices, so the relay signal/lifetime options are either " +
			"absent or a hand-kept fourth copy of the rascal's enums")
	}
	for _, literal := range []string{
		`<option value="mesh"`, `<option value="site"`, `<option value="poll"`,
		`<option value="burst"`, `<option value="persistent"`,
	} {
		if strings.Contains(page, literal) {
			t.Errorf("the page carries a literal %s option: the relay enums live in pkg/evasion and "+
				"arrive in /api/presetlink's choices", literal)
		}
	}
	// And the allowlist itself, in any of the shapes a copy would take.
	for _, literal := range []string{`'rly_lifetime'`, `"rly_lifetime"`} {
		if strings.Contains(src, literal) {
			t.Errorf("the envelope check names %s itself, which is a second copy of the allowlist",
				literal)
		}
	}
}

// TestThePrefillReadsTheFragmentAndNotAQueryString is this page's half of the
// property the encoder is built around: the payload travels in the fragment, so
// it is not in the request line a server logs and not in a Referer. A page that
// also accepted ?t= would make that property a convention.
func TestThePrefillReadsTheFragmentAndNotAQueryString(t *testing.T) {
	src := plJSFunc(t, "presetLinkFragment")
	if !strings.Contains(src, "location.hash") {
		t.Error("the prefill does not read location.hash, so the payload is coming from somewhere " +
			"a server can log")
	}
	for _, bad := range []string{"location.search", "URLSearchParams", "searchParams"} {
		if strings.Contains(src, bad) {
			t.Errorf("the prefill reads %s: a payload in a query string reaches the access log and "+
				"the Referer header, which is the whole reason this link is a fragment", bad)
		}
	}
	// A SECOND LINK IN THE SAME TAB. A fragment-only navigation does not reload
	// the document, so without a hashchange listener an operator who pastes
	// another link is left looking at the first one's posture under the second
	// one's URL — with the first one's banner still above it.
	page := string(EvasionHTML)
	if at := strings.Index(page, "'hashchange'"); at < 0 {
		t.Error("the page does not listen for hashchange, so a second preset link pasted into the " +
			"same tab changes the URL and nothing else")
	} else if !strings.Contains(page[at:min(at+400, len(page))], "applyPresetLink(") {
		t.Error("the hashchange listener does not re-run the prefill")
	}
	// EVERY location.search in this document must be the embedded-mode test — a
	// second one would be the way a payload gets back into a request line. The
	// check is per LINE, because a page-wide
	// "does it mention embedded=1" would pass on any page at all (this one
	// always mentions it) and would therefore be vacuous.
	for _, line := range strings.Split(page, "\n") {
		if !strings.Contains(line, "location.search") && !strings.Contains(line, "URLSearchParams") {
			continue
		}
		if strings.Contains(line, "embedded=1") {
			continue
		}
		t.Errorf("this line reads the query string for something other than embedded mode, and a "+
			"payload in a query string reaches the access log and the Referer header:\n  %s",
			strings.TrimSpace(line))
	}
}

// ---------------------------------------------------------------------------
// The transport control the link prefills.

// TestTheTransportSelectOffersTheRelayTransports. A link that prefills a
// transport the select has no option for would set the select to "" — a SILENT
// strip, and the one outcome the whole design refuses. So the options the link
// may carry must exist, and the page's own refusal path (which compares the
// value it set against the value it wanted) is what makes that a rule rather
// than an assumption.
func TestTheTransportSelectOffersTheRelayTransports(t *testing.T) {
	page := string(EvasionHTML)
	for _, want := range []string{`<option value="rly">`, `<option value="rly+tcp">`} {
		if !strings.Contains(page, want) {
			t.Errorf("#b-transport has no %s, so a relay preset link could not be applied", want)
		}
	}
	if !strings.Contains(page, `id="b-rly-fields"`) {
		t.Error("the page has no #b-rly-fields block, so the two relay settings have nowhere to live")
	}
	hint := plJSFunc(t, "updateTransportHint")
	if !strings.Contains(hint, "b-rly-fields") {
		t.Error("updateTransportHint does not show or hide #b-rly-fields, so the relay settings are " +
			"either always visible or never")
	}
	for _, id := range []string{"b-rly-signal", "b-rly-lifetime"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the page has no #%s control", id)
		}
	}
}

// TestTheRlyPageOffersTheLinkFromTheFeed. The /rly page is the surface where a
// posture is assembled, so it is where the link is handed over — and like every
// other sentence on that page, the account of what the link carries is FETCHED.
// A page that wrote its own would be a second copy of the one claim this
// feature makes, and the direction a copy drifts is towards claiming the link
// carries less than it does.
func TestTheRlyPageOffersTheLinkFromTheFeed(t *testing.T) {
	page := string(RlyHTML)
	for _, want := range []string{`id="rly-link"`, `id="rly-link-note"`, "rlyCopyLink("} {
		if !strings.Contains(page, want) {
			t.Errorf("the /rly page has no %s, so a posture assembled there cannot be handed to a "+
				"colleague", want)
		}
	}
	for _, field := range []string{"data.link", "data.link_note", "data.link_error"} {
		if !strings.Contains(page, field) {
			t.Errorf("the page never reads %s from the plan response: the link, its note or the "+
				"reason there is none is either absent or written in this page", field)
		}
	}
	// A refusal must be rendered rather than dropped. The page reads link_error
	// into the same box the link goes in, so the box is never empty-and-silent.
	render := plFuncIn(t, page, "rlyRender")
	if !strings.Contains(render, "data.link_error") {
		t.Error("rlyRender does not render link_error, so a posture that cannot be carried in a " +
			"link shows an empty box — which reads as a link that has not loaded yet")
	}
}

// plLintPasteCopies returns one complaint per run of pkg/evasion's relay lint
// wording that appears in page. It takes the page as an argument so a test can
// run it on a page that HAS pasted the warning and watch it complain —
// TestTheWarningAbsenceGuardSeesAPastedWarning.
//
// It also reports how many runs it compared, because an absence guard that
// compared nothing would be green for the worst possible reason.
func plLintPasteCopies(page string) (complaints []string, checked int) {
	flat := squashWS(page)
	for _, probe := range []evasion.NetworkConfig{
		{Transport: "rly"}, // the exposure info, on every relay profile
		{Transport: "rly", RlyLifetime: "persistent"}, // the round-the-clock warning
	} {
		for _, f := range probe.Lint() {
			if f.Field != "transport" && f.Field != "rly_lifetime" {
				continue
			}
			for _, run := range plWordRuns(f.Message, 8) {
				checked++
				if strings.Contains(flat, run) {
					complaints = append(complaints, "evasion.gohtml carries pkg/evasion's own lint "+
						"wording ("+run+"): the warning belongs in the Malleable Lint pane, where it "+
						"arrives from Lint() and cannot be softened here")
					break
				}
			}
		}
	}
	return complaints, checked
}

// TestThePageDoesNotWriteItsOwnRelayOpSecWarning. The relay transport's OpSec
// cost is pkg/evasion's sentence, it reaches this page through the lint pane
// (/api/evasion/analyze returns Network.Lint() and renderLint prints each
// finding's message verbatim), and the one direction a hand-copied warning
// drifts is softer.
//
// So the assertion is an ABSENCE, and the words it looks for are DERIVED from
// pkg/evasion's own Lint() at assert time rather than quoted here: a quoted run
// goes stale the day the finding is reworded, and a stale absence check passes
// on a page that has since pasted the new wording. A page that carried the
// sentence would pass a "does it warn" check and be a second copy that can be
// softened with every test green — which is the defect this plan has had four
// times.
//
// SCOPE: it reads eight-word runs, so a PARAPHRASE of the warning in this page
// would not be caught. Nothing can catch that; saying so is the point.
func TestThePageDoesNotWriteItsOwnRelayOpSecWarning(t *testing.T) {
	complaints, checked := plLintPasteCopies(string(EvasionHTML))
	for _, c := range complaints {
		t.Error(c)
	}
	if checked < 20 {
		t.Fatalf("only %d word runs were compared, so this absence guard is close to vacuous", checked)
	}
	// The positive half: the pane that does carry it prints the finding's own
	// message, unedited.
	lint := plJSFunc(t, "renderLint")
	if !strings.Contains(lint, "f.message") {
		t.Error("renderLint does not print each finding's own message, so the lint pane is not the " +
			"place pkg/evasion's sentence arrives")
	}
	// And the hint beside the control points at it rather than restating it.
	hint := plJSFunc(t, "updateTransportHint")
	if !strings.Contains(hint, "Malleable Lint") {
		t.Error("the transport hint for the relay transports does not point at the Malleable Lint " +
			"pane, so an operator who chooses one is not told where its OpSec cost is stated")
	}
}

// TestTheWarningAbsenceGuardSeesAPastedWarning falsifies the test above on the
// paste it exists to refuse — the warning wrapped in markup, which is the shape
// a template author actually writes and the shape that defeated an earlier
// probe on this plan.
func TestTheWarningAbsenceGuardSeesAPastedWarning(t *testing.T) {
	page := string(EvasionHTML)
	if c, _ := plLintPasteCopies(page); len(c) != 0 {
		t.Skip("the real page already fails the absence guard; the test above reports it")
	}
	msg := ""
	for _, f := range (&evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistent"}).Lint() {
		if f.Field == "rly_lifetime" && f.Severity == evasion.LintWarn {
			msg = f.Message
		}
	}
	if msg == "" {
		t.Fatal("test premise: pkg/evasion no longer warns about a persistent lifetime")
	}
	words := strings.Fields(msg)
	pasted := strings.Replace(page, `<div class="hint" id="b-transport-hint"></div>`,
		`<div class="hint">`+strings.Join(words[:12], "\n   ")+`</div>`, 1)
	if pasted == page {
		t.Fatal("could not inject the pasted warning, so this falsification proves nothing")
	}
	if c, _ := plLintPasteCopies(pasted); len(c) == 0 {
		t.Error("the absence guard passes a page that has pasted pkg/evasion's lifetime warning " +
			"into its own markup, which is exactly the drift it exists to refuse")
	} else {
		t.Logf("falsified as expected: %s", strings.Join(c, " / "))
	}
}
