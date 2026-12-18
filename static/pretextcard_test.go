package static

// Guards for the 🎬 Pretext Designer card.
//
// This card is almost entirely PROSE, and prose has a specific failure mode in
// this console: it renders, it looks fine, and the sentence that stated a limit
// was clipped, shrunk to nothing or never reachable because its class does not
// exist. Several of the tests below exist only for that — they are the same
// faults flexlayout_test.go and hookcard_test.go were written after.
//
// The other half is the honesty contract. This is an authoring surface whose
// whole claim is "it sends nothing", so that claim is asserted against the code
// rather than against the banner that makes it.

import (
	"regexp"
	"strings"
	"testing"
)

func TestPretextCardIsWiredEndToEnd(t *testing.T) {
	page := string(GraphHTML)

	// Reachable from the Engagement menu, with the exact literal the other
	// entries use (one space after the semicolon).
	if !strings.Contains(page, `onclick="closeHdrMenus(); openPretextCard()"`) {
		t.Error("no Engagement-menu entry opens the Pretext Designer — the card would exist and " +
			"be unreachable")
	}
	if !strings.Contains(page, `id="pretext-btn"`) {
		t.Error(`the menu item has no id="pretext-btn", so pollAudit cannot retitle it per engagement`)
	}
	if !strings.Contains(page, `id="pretext-card"`) || !strings.Contains(page, `id="pretext-card-head"`) {
		t.Fatal("the card or its drag header is missing")
	}

	// The dock registry, in the exact literal shape dock_structure_test.go parses.
	if !strings.Contains(page, "open: function () { openPretextCard(); }") {
		t.Error("the card is not in DOCK_WINDOWS, so it gets no minimise control")
	}

	for _, fn := range []string{
		"function openPretextCard()", "function closePretextCard()", "function setPretextEng(",
		"async function pretextLoad()", "function pretextRender()", "function pretextTab(",
		"function pxRenderLibrary()", "function pxRenderWorkbook()", "function pxRenderFlow()",
		"function pxArcStrip(", "function pxAdopt(", "async function pretextSave()",
		"function pxRepaintArc()", "function pxRepaintLibraryRows()",
	} {
		if !strings.Contains(page, fn) {
			t.Errorf("%s is missing", fn)
		}
	}

	// Draggable + resizable like every sibling card.
	if !strings.Contains(page, "makePretextDraggable") {
		t.Error("no drag handler — the card cannot be moved")
	}
	if !strings.Contains(page, "makeResizable(document.getElementById('pretext-card')") {
		t.Error("the card is not resizable; a card full of textareas that cannot grow is the " +
			"one that most needs to")
	}

	// Esc closes it, gated on focus like its siblings.
	if !strings.Contains(page, "closePretextCard(); e.stopPropagation(); return;") {
		t.Error(`the × claims "Close (Esc)" but Esc does not close the card`)
	}

	// Per-engagement lifecycle: label, and close when the engagement goes away.
	if !strings.Contains(page, "setPretextEng(data.engagement)") {
		t.Error("the card header never learns which engagement it is editing")
	}
	if !strings.Contains(page, "closePretextCard(); }") && !strings.Contains(page, "closePretextCard();") {
		t.Error("the card is not closed when no engagement is active")
	}
}

// The card is a VIEW over /api/pretext/*. If it ever grows its own copy of the
// library or its own technique-name table, the two will drift and the card will
// start showing text that is in no Go file anybody reviews.
func TestPretextCardHoldsNoLibraryOfItsOwn(t *testing.T) {
	page := string(GraphHTML)
	for _, ep := range []string{"/api/pretext/state", "/api/pretext/designs"} {
		if !strings.Contains(page, ep) {
			t.Errorf("the card never calls %s", ep)
		}
	}
	// Technique names come from the controller, keyed by id.
	if !strings.Contains(page, "pxState.technique_names") {
		t.Error("the card does not use the controller-resolved technique names, so it is either " +
			"inventing them or showing bare ids it could have explained")
	}
	// A library baked into the page would show up as the library's own prose.
	for _, leak := range []string{"it-callback-remote-access", "Advanced Persistent"} {
		if strings.Contains(page, leak+"\":") {
			t.Errorf("the page appears to carry library data (%q) — the library lives in "+
				"pkg/pretext and is served, not embedded", leak)
		}
	}
	// It must not scrape the REPL for a structured answer.
	px := pretextJS(t, page)
	if strings.Contains(px, "/api/exec") {
		t.Error("the card goes through /api/exec. It has a JSON API precisely so it does not " +
			"have to parse human-readable output")
	}
}

// AUTHORING ONLY is the card's central claim. Assert it against the code: no
// delivery call, and no fetch to anything but its own two endpoints.
func TestPretextCardSendsNothing(t *testing.T) {
	px := pretextJS(t, string(GraphHTML))
	for _, forbidden := range []string{
		"/api/teamsphish", "/api/spearphish", "/api/initaccess", "/api/pretext/send",
	} {
		if strings.Contains(px, forbidden) {
			t.Errorf("the Pretext Designer calls %q. Writing the story and contacting a human "+
				"must not be one click apart — delivery stays in its own card, with its own "+
				"audit trail and its own OPSEC note", forbidden)
		}
	}
	for _, m := range regexp.MustCompile(`fetch\('([^']+)'`).FindAllStringSubmatch(px, -1) {
		if !strings.HasPrefix(m[1], "/api/pretext/") {
			t.Errorf("the card fetches %q, which is outside its own API", m[1])
		}
	}
}

// The banner is where this feature states what it does not do. Each of these is
// a specific commitment made elsewhere in the code, and a banner that loses one
// is a banner that overclaims.
func TestPretextBannerNamesEveryLimit(t *testing.T) {
	page := string(GraphHTML)
	start := strings.Index(page, `id="pretext-warn"`)
	if start < 0 {
		t.Fatal("the honesty banner is gone")
	}
	end := strings.Index(page[start:], "</div>")
	warn := page[start : start+end]
	musts := map[string]string{
		"sends nothing":          "that the card performs no delivery",
		"no deliver button":      "that the absence of a delivery button is deliberate",
		"baked into this binary": "that opening the card makes no outbound request",
		"known pattern":          "that every library entry is a shape awareness training already covers",
		"rules of engagement":    "that a voice or in-person pretext needs written authorisation",
		"never synced over":      "that the workbook does not travel over the mesh",
	}
	low := strings.ToLower(warn)
	for frag, why := range musts {
		if !strings.Contains(low, strings.ToLower(frag)) {
			t.Errorf("the banner no longer says %q — it is how the card states %s", frag, why)
		}
	}
	for _, tool := range []string{"spearphish", "teamsphish", "clickfix", "bitb", "icalweapon"} {
		if !strings.Contains(warn, tool) {
			t.Errorf("the banner does not name %s as where delivery actually lives, so "+
				`"it sends nothing" reads as a missing feature rather than a boundary`, tool)
		}
	}
}

// Prose in a scrolling flex column gets shrunk to nothing unless it declares
// flex:none. These are the elements that carry this feature's statements of
// limitation — the exact fault flexlayout_test.go was written for.
func TestPretextProseCannotBeShrunkBelowItsContent(t *testing.T) {
	for _, sel := range []string{
		"#pretext-card .rx-warn", "#pretext-card .px-caution", "#pretext-card .px-p",
		"#pretext-card .px-ul", "#pretext-card .px-why", "#pretext-card .px-objrisk",
		"#pretext-card .px-arclegend", "#pretext-card .px-story",
	} {
		rule := cssRule(t, sel)
		if rule == "" {
			t.Errorf("%s has no CSS rule at all, so the markup using it is unstyled", sel)
			continue
		}
		if !strings.Contains(rule, "flex:none") && !strings.Contains(rule, "flex-shrink:0") &&
			!strings.Contains(rule, "flex:0 0") {
			t.Errorf("%s does not declare flex:none. It carries prose that states a limit, and "+
				"a flex child without it is shrunk to its line-height with no error", sel)
		}
		if strings.Contains(rule, "overflow:hidden") || strings.Contains(rule, "max-height") {
			t.Errorf("%s clips its own text — these are the lines that say what this feature "+
				"does not do", sel)
		}
	}
}

// Every class the card's markup and renderers use must actually have a rule.
// Markup styled with a class defined nowhere produces no error — the element is
// simply unstyled, which is how the Malleable panel shipped full-bleed.
//
// Classes are harvested from class="…" attributes only (markup AND the renderers'
// HTML strings, which build the same attribute). Harvesting every px-* token in
// the page instead picks up element IDs — px-q, px-f-method — and reports them as
// unstyled classes, which is a false failure.
func TestPretextCardUsesOnlyClassesThatExist(t *testing.T) {
	page := string(GraphHTML)
	css := pageCSS(t, page)
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		for _, tok := range strings.Fields(m[1]) {
			// A renderer's attribute is open-ended in the source
			// (class="px-row' + (open ? ' open' : '')), so trim anything that is
			// not part of a class name off the ends.
			tok = strings.Trim(tok, "'\"+ ")
			if strings.HasPrefix(tok, "px-") {
				used[tok] = true
			}
		}
	}
	if len(used) < 15 {
		t.Fatalf("found only %d px-* classes; this guard is not looking at the card", len(used))
	}
	for cls := range used {
		if !strings.Contains(css, "."+cls+" ") && !strings.Contains(css, "."+cls+".") &&
			!strings.Contains(css, "."+cls+",") && !strings.Contains(css, "."+cls+"::") &&
			!strings.Contains(css, "."+cls+"{") {
			t.Errorf("class %q is used but has no CSS rule — the element renders unstyled and "+
				"nothing reports it", cls)
		}
	}
}

// The arc is the card's one chart and its whole point is that the two directions
// are DIFFERENT, not the same hue at two opacities. That makes two fixed colours
// a deliberate semantic exception, and the block has to say so — otherwise the
// next person deletes them for violating the accent rule.
func TestPretextArcColoursAreDeclaredSemanticExceptions(t *testing.T) {
	page := string(GraphHTML)
	block := pretextCSS(t, page)

	for _, must := range []string{"signed value", "semantic exception"} {
		if !strings.Contains(strings.ToLower(block), must) {
			t.Errorf("the CSS block does not explain the fixed colours as a %q — an unexplained "+
				"hardcoded colour in this console is deleted on sight", must)
		}
	}
	stripped := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(block, "")
	if !strings.Contains(stripped, "var(--accent") {
		t.Error("the card uses no accent variable, so it does not follow the settings accent at all")
	}
	// Pressure and relief must be visually distinct, not one colour at two alphas.
	if !strings.Contains(stripped, ".px-arcbar.up") || !strings.Contains(stripped, ".px-arcbar.down") {
		t.Error("the arc strip does not colour its two directions separately, which is the only " +
			"thing the chart is for")
	}
}

// Renderers must not build onclick handlers out of library or operator text. A
// pretext is full of quotes and apostrophes, and the first entry containing one
// would break the card silently.
func TestPretextCardUsesDelegationNotInlineHandlers(t *testing.T) {
	px := pretextJS(t, string(GraphHTML))
	if regexp.MustCompile(`onclick=\\?'`).MatchString(px) ||
		strings.Contains(px, `'onclick="' +`) {
		t.Error("a renderer builds an inline onclick. Interpolating pretext prose into an " +
			"attribute breaks on the first entry that contains a quote mark")
	}
	for _, attr := range []string{"data-pxadopt", "data-pxsel", "data-pxphase", "data-pxvocab"} {
		if !strings.Contains(px, attr) {
			t.Errorf("no %s attribute — the card is not using delegation for its rows", attr)
		}
	}
	if !strings.Contains(px, "escHtml(") || !strings.Contains(px, "escAttr(") {
		t.Error("the renderers do not escape interpolated values")
	}
}

// Typing in a textarea must not trigger a full repaint, or the caret jumps out
// of the field on every keystroke and the card is unusable for its only purpose.
func TestPretextTypingDoesNotRepaintTheCard(t *testing.T) {
	px := pretextJS(t, string(GraphHTML))
	i := strings.Index(px, "pane.addEventListener('input'")
	if i < 0 {
		t.Fatal("no input listener — the editors do not persist anything")
	}
	handler := px[i:]
	if j := strings.Index(handler, "pane.addEventListener('change'"); j > 0 {
		handler = handler[:j]
	}
	if strings.Contains(handler, "pretextRender()") {
		t.Error("the input handler calls pretextRender(), which rebuilds every textarea on each " +
			"keystroke and throws the caret out of the field. Update the model in place and " +
			"repaint only what changed (pxRepaintArc / pxRepaintLibraryRows)")
	}
	for _, targeted := range []string{"pxRepaintArc()", "pxRepaintLibraryRows()"} {
		if !strings.Contains(handler, targeted) {
			t.Errorf("the input handler never calls %s, so the arc chart and the search results "+
				"do not follow what is being typed", targeted)
		}
	}
}

// A workbook that cannot be read must not be replaced by an empty one. Silently
// overwriting a corrupt doc with {"designs":[]} would destroy the operator's
// drafts at exactly the moment they most need recovering.
func TestPretextCardDoesNotOverwriteAnUnreadableWorkbook(t *testing.T) {
	px := pretextJS(t, string(GraphHTML))
	i := strings.Index(px, "JSON.parse(pxState.doc)")
	if i < 0 {
		t.Fatal("the card no longer parses the stored workbook")
	}
	window := px[i:]
	if j := strings.Index(window, "\nfunction "); j > 0 {
		window = window[:j]
	}
	if !strings.Contains(window, "pxSetSaveState(") {
		t.Error("a workbook that fails to parse is swallowed silently. The operator has to be " +
			"told, or the next edit saves over drafts they could still have recovered")
	}
	if strings.Contains(window, "pretextSave()") || strings.Contains(window, "pxMarkDirty()") {
		t.Error("the card writes immediately after failing to read the stored workbook, which " +
			"destroys it")
	}
}

// pretextJS isolates this card's script region so the guards above cannot
// accidentally match something another card does.
func pretextJS(t *testing.T, page string) string {
	t.Helper()
	return slicePretext(t, page, "// ══ 🎬 Pretext Designer ══", "// ══ Attack Flow Designer ══", "JS")
}

// pretextCSS isolates this card's stylesheet block, the same way
// intelCardCSS does for the Intel Feeds card.
func pretextCSS(t *testing.T, page string) string {
	t.Helper()
	return slicePretext(t, page, "/* ── 🎬 Pretext Designer card ─", ".rx-tip-tag.rx-tip-hot", "CSS")
}

func slicePretext(t *testing.T, page, from, to, what string) string {
	t.Helper()
	start := strings.Index(page, from)
	if start < 0 {
		t.Fatalf("the Pretext Designer %s block is gone (no %q)", what, from)
	}
	end := strings.Index(page[start:], to)
	if end < 0 {
		t.Fatalf("could not delimit the Pretext Designer %s block (no %q after it)", what, to)
	}
	return page[start : start+end]
}
