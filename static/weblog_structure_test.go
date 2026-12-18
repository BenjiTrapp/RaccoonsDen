package static

// Structure guards for the Log Explorer's Traffic and C2 Sentry views.
//
// WHY THESE EXIST AT ALL. Go's coverage tooling reports this package as "[no
// statements]" — it is a template, so nothing in it is a statement and the
// whole UI is structurally invisible to coverage. A class that does not exist,
// an id a function reaches for and never finds, a button wired to a function
// nobody defined: every one of those is a silent no-op in a browser, and the
// malleable-C2 section shipped with six undefined CSS classes before a guard
// like this was written.
//
// These are cheap text assertions, not a browser. The browser test is next to
// them (weblog_browser_test.go) and actually runs the thing.

import (
	"regexp"
	"strings"
	"testing"
)

// graphPage is the console template. Named once so a rename shows up here.
func graphPage() string { return string(GraphHTML) }

// graphCSS extracts every <style> block.
func graphCSS(t *testing.T) string {
	t.Helper()
	page := graphPage()
	var css strings.Builder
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
	out := css.String()
	if len(out) < 1000 {
		t.Fatalf("could not read the page's CSS (got %d bytes)", len(out))
	}
	return out
}

// Every wl-* class the new markup and the new JS use must be defined. An
// undefined class is a silent no-op: the element renders unstyled and nothing
// reports it.
func TestTrafficViewUsesOnlyClassesThatExist(t *testing.T) {
	page := graphPage()
	css := graphCSS(t)

	// Collect the wl-* classes referenced anywhere on the page — in markup
	// (class="…") and in JS (className = '…', classList.add('…')).
	used := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`class="([^"]*)"`),
		regexp.MustCompile(`className = '([^']*)'`),
		regexp.MustCompile(`className = "([^"]*)"`),
		regexp.MustCompile(`classList\.(?:add|toggle)\('([^']*)'`),
	} {
		for _, m := range re.FindAllStringSubmatch(page, -1) {
			for _, cls := range strings.Fields(m[1]) {
				if strings.HasPrefix(cls, "wl-") {
					used[cls] = true
				}
			}
		}
	}
	// The severity classes are built by concatenation, so they are listed
	// explicitly rather than scraped.
	for _, s := range []string{"wl-sev-high", "wl-sev-medium", "wl-sev-low", "wl-sev-info"} {
		if !strings.Contains(css, ".wl-find."+s) {
			t.Errorf(".wl-find.%s is used by the sentry rendering and is not defined in the CSS",
				s)
		}
	}

	if len(used) < 8 {
		t.Fatalf("only %d wl-* classes were found on the page; the scraper is probably "+
			"broken rather than the markup: %v", len(used), used)
	}
	for cls := range used {
		if cls == "" || strings.Contains(cls, " ") {
			continue
		}
		if !strings.Contains(css, "."+cls) {
			t.Errorf("the class %q is used and never defined in the CSS — the element renders "+
				"unstyled and nothing reports it", cls)
		}
	}
}

// Highlighting follows the Settings accent. A hardcoded colour here is a colour
// that stops matching the moment the operator changes the theme.
func TestTrafficViewHighlightingFollowsTheSettingsAccent(t *testing.T) {
	css := graphCSS(t)
	i := strings.Index(css, ".wl-panel {")
	if i < 0 {
		t.Fatal("the traffic-panel CSS block was not found")
	}
	j := strings.Index(css[i:], ".wl-find-sample")
	if j < 0 {
		t.Fatal("the end of the traffic CSS block was not found")
	}
	block := css[i : i+j]

	if !strings.Contains(block, "--signin-glow-rgb") {
		t.Error("the traffic panels do not use the Settings accent variable at all")
	}
	// Comments are stripped first: they explain WHY a colour was chosen and
	// naming one in prose is not using it.
	noComments := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(block, "")

	// Two hex colours are allowed, each for a reason the accent cannot serve:
	//
	//   #ff6b6b  the HIGH-severity stripe. It has to read as alarming whatever
	//            the operator's accent is — an accent-coloured "high" is not a
	//            warning, it is decoration.
	//   #e0e0e0  the page's own text colour. Body text is not highlighting, and
	//            it is spelled out here because --text-dim (#444) and
	//            --text-muted (#666) are both near-black against this card.
	allowed := map[string]string{
		"#ff6b6b": "the high-severity stripe",
		"#e0e0e0": "the page's own text colour",
	}
	hex := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	for _, m := range hex.FindAllString(noComments, -1) {
		if _, ok := allowed[strings.ToLower(m)]; ok {
			continue
		}
		t.Errorf("hardcoded colour %s in the traffic CSS; HIGHLIGHTING must follow the "+
			"Settings accent (var(--signin-glow) / --signin-glow-rgb). If this colour is "+
			"deliberate, add it to the allow-list in this test with the reason, so the next "+
			"person reads the reason rather than the exception", m)
	}
}

// Every id the new JS reads must exist in the markup, and the other way round.
// A getElementById that returns null is a function that does nothing and says
// nothing.
func TestEveryTrafficViewIdIsBothDefinedAndUsed(t *testing.T) {
	page := graphPage()

	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`id="(wl-[a-z0-9-]+|logx-pane-[a-z]+|logx-view-[a-z]+)"`).
		FindAllStringSubmatch(page, -1) {
		defined[m[1]] = true
	}
	if len(defined) < 20 {
		t.Fatalf("only %d traffic-view ids found in the markup: %v", len(defined), defined)
	}

	// Ids reached for from JS: getElementById('x'), and the helpers that take
	// an id as their first argument.
	reached := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`getElementById\('(wl-[a-z0-9-]+|logx-pane-[a-z]+|logx-view-[a-z]+)'\)`),
		regexp.MustCompile(`(?:setVal|getVal|isOn|wlRenderHonesty)\('(wl-[a-z0-9-]+)'`),
	} {
		for _, m := range re.FindAllStringSubmatch(page, -1) {
			reached[m[1]] = true
		}
	}
	// The three panes and the three view buttons are reached by concatenation.
	for _, v := range []string{"events", "traffic", "sentry"} {
		reached["logx-pane-"+v] = true
		reached["logx-view-"+v] = true
	}

	for id := range reached {
		if strings.HasPrefix(id, "logx-pane-") || strings.HasPrefix(id, "logx-view-") {
			if !defined[id] {
				t.Errorf("the JS reaches for #%s and the markup does not define it", id)
			}
			continue
		}
		if !defined[id] {
			t.Errorf("the JS reaches for #%s and the markup does not define it — "+
				"getElementById returns null and the function silently does nothing", id)
		}
	}
	for id := range defined {
		if !reached[id] {
			t.Errorf("#%s is defined in the markup and nothing reads it", id)
		}
	}
}

// Every onclick in the new markup must name a function the page defines.
func TestEveryTrafficViewHandlerIsDefined(t *testing.T) {
	page := graphPage()
	// Only the handlers introduced by these views: wl* and logxView.
	calls := regexp.MustCompile(`on(?:click|change|input)="((?:wl|logxView)[A-Za-z]*)\(`).
		FindAllStringSubmatch(page, -1)
	if len(calls) < 10 {
		t.Fatalf("only %d traffic-view handlers found in the markup", len(calls))
	}
	seen := map[string]bool{}
	for _, m := range calls {
		fn := m[1]
		if seen[fn] {
			continue
		}
		seen[fn] = true
		if !strings.Contains(page, "function "+fn+"(") {
			t.Errorf("the markup calls %s() and the page does not define it", fn)
		}
	}
}

// The panel contract has to be visible in the RENDERING, not only in the data:
// an unavailable panel must be drawn differently and must show its reason.
func TestTheRenderingDistinguishesUnavailableFromEmpty(t *testing.T) {
	page := graphPage()
	i := strings.Index(page, "function wlPanelEl(")
	if i < 0 {
		t.Fatal("wlPanelEl was not found")
	}
	fn := page[i : i+4000]

	if !strings.Contains(fn, "wl-na") {
		t.Error("the panel renderer does not apply a distinct class to an unavailable panel, " +
			"so on screen it looks like one that merely has no data")
	}
	if !strings.Contains(fn, "pn.why") {
		t.Error("the panel renderer never shows the reason a panel is unavailable, which is " +
			"the one sentence the operator needs")
	}
	if !strings.Contains(fn, "if (!pn.available) return el;") {
		t.Error("the renderer does not stop before drawing rows for an unavailable panel")
	}
	css := graphCSS(t)
	if !strings.Contains(css, ".wl-panel.wl-na") {
		t.Error("the unavailable-panel class has no styling, so the distinction is invisible")
	}
}

// A sentry result with no findings must not read as a clean bill of health.
func TestAnEmptySentryResultWarnsThatItIsNotAnAllClear(t *testing.T) {
	page := graphPage()
	i := strings.Index(page, "function wlRenderSentry(")
	if i < 0 {
		t.Fatal("wlRenderSentry was not found")
	}
	fn := page[i : i+3000]
	if !strings.Contains(fn, "NOT the same as all clear") {
		t.Error("an empty sentry result does not warn that it is not an all-clear; the " +
			"strongest checks depend on fields a log may not carry")
	}
	if !strings.Contains(fn, "fd.confirm") {
		t.Error("the sentry rendering drops the confirm steps, which makes every finding a " +
			"dead end")
	}
	if !strings.Contains(fn, "fd.samples") {
		t.Error("the sentry rendering drops the raw log lines, so the operator reads this " +
			"console's summary instead of the evidence")
	}
}

// The caveat bar is collapsed and above the content, like the k8s card's — five
// paragraphs rendered unconditionally take a third of a card away.
func TestTheTrafficCaveatsAreCollapsedAndAboveTheContent(t *testing.T) {
	page := graphPage()
	for _, id := range []string{"wl-honesty", "wl-s-honesty"} {
		i := strings.Index(page, `id="`+id+`"`)
		if i < 0 {
			t.Fatalf("#%s is missing", id)
		}
		seg := page[i : i+140]
		if !strings.Contains(seg, "k8s-honesty") || !strings.Contains(seg, "collapsed") {
			t.Errorf("#%s does not reuse the collapsed caveat bar: %q", id, seg)
		}
	}
	// And it must come BEFORE the panels in the document, because a caveat
	// below the fold is a caveat nobody reads.
	hi := strings.Index(page, `id="wl-honesty"`)
	pi := strings.Index(page, `id="wl-panels"`)
	if hi < 0 || pi < 0 || hi > pi {
		t.Error("the caveat bar is not above the panels")
	}
}

// The views must be mutually exclusive, or two panes render at once inside one
// flex column.
func TestTheThreeViewsAreMutuallyExclusive(t *testing.T) {
	page := graphPage()
	i := strings.Index(page, "function logxView(")
	if i < 0 {
		t.Fatal("logxView was not found")
	}
	fn := page[i : i+1200]
	if !strings.Contains(fn, "'flex' : 'none'") {
		t.Error("logxView does not hide the panes it is not showing")
	}
	// The two new panes must start hidden, or the card opens with three views
	// stacked.
	for _, id := range []string{"logx-pane-traffic", "logx-pane-sentry"} {
		i := strings.Index(page, `id="`+id+`"`)
		if i < 0 {
			t.Fatalf("#%s is missing", id)
		}
		if !strings.Contains(page[i:i+120], "display:none") {
			t.Errorf("#%s does not start hidden", id)
		}
	}
}

// THE SEVERITY CLASSES MUST BE PREFIXED. This page carries a GLOBAL `.sev-high`
// rule with a brown fill and amber text, and a bare `.wl-find.sev-high` silently
// inherited both — measured in the browser as background rgb(91,58,26) on an
// element whose own CSS sets no background. The findings rendered as brown boxes
// with #444 text, which a screenshot showed and no assertion could.
func TestTheSentrySeverityClassesDoNotCollideWithTheGlobalOnes(t *testing.T) {
	page := graphPage()
	if strings.Contains(page, "'wl-find sev-'") {
		t.Error("the sentry rendering uses the bare sev-* class names, which this page " +
			"already defines globally with a brown fill — the finding text becomes " +
			"unreadable and nothing reports it")
	}
	if !strings.Contains(page, "'wl-find wl-sev-'") {
		t.Error("the sentry rendering does not use the prefixed severity classes")
	}
	// And the global rule really does exist, so this guard is not hypothetical.
	css := graphCSS(t)
	if !strings.Contains(css, ".sev-high") {
		t.Skip("the page no longer defines a global .sev-high, so the collision is gone")
	}
}

// --text-dim is #444 and --text-muted is #666 on this page, and this card's
// background is #07090c. Using them here is dark-on-dark.
func TestTheTrafficViewDoesNotUseTheNearBlackTextVariables(t *testing.T) {
	css := graphCSS(t)
	i := strings.Index(css, ".wl-panel {")
	j := strings.Index(css, ".wl-find-sample")
	if i < 0 || j < 0 || j < i {
		t.Fatal("the traffic CSS block was not found")
	}
	block := css[i:j]
	for _, v := range []string{"var(--text-dim)", "var(--text-muted)"} {
		if strings.Contains(block, v) {
			t.Errorf("%s is used in the traffic CSS; it resolves to #444/#666 against a "+
				"#07090c card and the text is unreadable", v)
		}
	}
}
