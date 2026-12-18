package static

// The Browser Hooks card is the BeEF-style front end for pkg/browserhook. Its failure
// modes are the ones a screenshot cannot show: a button wired to nothing, a module list
// that silently drops a module's honest limit, or a card that reads the REPL's
// human-readable output instead of the JSON API and breaks on the next format change.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestHookCardIsWiredEndToEnd(t *testing.T) {
	page := string(GraphHTML)

	// Reachable from the Tools menu, and the card exists.
	if !strings.Contains(page, `onclick="closeHdrMenus(); openHookCard()"`) {
		t.Error("the Tools ▾ menu has no Browser Hooks entry, so the card is unreachable")
	}
	if !strings.Contains(page, `id="hook-card"`) {
		t.Fatal("the hook card markup is gone")
	}

	// Every control the card offers must call something that exists.
	handlers := regexp.MustCompile(`onclick="(hook[A-Za-z]+)\(`).FindAllStringSubmatch(page, -1)
	if len(handlers) < 6 {
		t.Errorf("only %d hook* handlers are wired in the card markup", len(handlers))
	}
	seen := map[string]bool{}
	for _, m := range handlers {
		seen[m[1]] = true
	}
	for fn := range seen {
		if !regexp.MustCompile(`(?m)^(async )?function ` + fn + `\(`).MatchString(page) {
			t.Errorf("the card calls %s() but no such function is defined", fn)
		}
	}
	for _, must := range []string{"openHookCard", "closeHookCard", "hookStart", "hookStop", "hookDeploy", "hookSelect", "hookRefreshLoot", "hookCopy", "hookToggleXSS"} {
		if !regexp.MustCompile(`(?m)^(async )?function ` + must + `\(`).MatchString(page) {
			t.Errorf("%s() is missing", must)
		}
	}

	// It must use the JSON API, not scrape the REPL's text output. Scraping is what
	// breaks the moment `hook list` is reformatted.
	for _, ep := range []string{"/api/hook/state", "/api/hook/loot?session=", "'/api/hook/' + path"} {
		if !strings.Contains(page, ep) {
			t.Errorf("the card does not use %s", ep)
		}
	}
	if strings.Contains(page, `command: 'hook list'`) || strings.Contains(page, `command: "hook list"`) {
		t.Error("the card scrapes `hook list` through /api/exec instead of reading the JSON API")
	}

	// Esc must close it, and it must be draggable + resizable like its siblings —
	// a sticky card that cannot be moved sits on top of the graph.
	if !strings.Contains(page, "closeHookCard(); e.stopPropagation(); return;") {
		t.Error("Esc does not close the hook card")
	}
	if !strings.Contains(page, "makeHookDraggable") {
		t.Error("the hook card is not draggable")
	}
	if !strings.Contains(page, "makeResizable(document.getElementById('hook-card')") {
		t.Error("the hook card is not resizable")
	}

	// Polling must stop when the card closes: a card nobody is looking at should not
	// keep asking the controller every 2.5s.
	closeFn := extractJSFunc(t, page, "closeHookCard")
	if !strings.Contains(closeFn, "clearInterval(hookPollTimer)") || !strings.Contains(closeFn, "clearInterval(hookLootTimer)") {
		t.Errorf("closeHookCard does not stop its timers:\n%s", closeFn)
	}

	// The honesty banner has to name the limits that matter, in the card itself —
	// not only in a wiki page the operator is not reading at that moment.
	start := strings.Index(page, `id="hook-warn"`)
	end := strings.Index(page[start:], "</div>")
	warn := page[start : start+end]
	for _, want := range []string{"VICTIM-FACING", "baked into the payload", "HttpOnly", "Same-Origin Policy", "dies with the tab", "memory-only"} {
		if !strings.Contains(warn, want) {
			t.Errorf("the card's honesty banner does not mention %q", want)
		}
	}
}

// Each module button must carry that module's documented LIMIT in its tooltip. The
// limits are the honesty contract; a button that offers `mirror` without "the
// Same-Origin Policy bounds this" is the card quietly dropping it.
func TestHookCardModuleButtonsCarryTheirLimits(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	// Run the shipped renderer against a module list shaped like /api/hook/state's.
	script := `
globalThis.document = {
  _el: {},
  getElementById(id) { return this._el[id] || (this._el[id] = { innerHTML: '', textContent: '', style: {}, classList: { toggle(){}, add(){}, remove(){}, contains(){return false;} } }); },
  createElement() { return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); } }; },
  querySelectorAll() { return []; },
  addEventListener() {},
};
` + extractJSFunc(t, page, "escHtml") + "\n" + extractJSFunc(t, page, "hookRenderModules") + `
hookRenderModules([
  { name: 'capture', arg: '', desc: 'Blind-XSS loot', limit: 'HttpOnly cookies never appear' },
  { name: 'mirror', arg: '<path|url>', desc: 'Fetch a URL THROUGH the victim', limit: 'The Same-Origin Policy holds' },
]);
console.log(JSON.stringify({ html: document.getElementById('hook-modules').innerHTML }));
`
	f := filepath.Join(t.TempDir(), "m.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct{ HTML string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}

	for _, want := range []string{"capture", "mirror", "HttpOnly cookies never appear", "Same-Origin Policy holds", `data-mod="capture"`, `data-mod="mirror"`} {
		if !strings.Contains(r.HTML, want) {
			t.Errorf("the rendered module buttons are missing %q:\n%s", want, r.HTML)
		}
	}
	// The argument hint must be shown, or an operator cannot tell `mirror` needs one.
	if !strings.Contains(r.HTML, "&lt;path|url&gt;") {
		t.Errorf("the mirror button does not show its argument:\n%s", r.HTML)
	}
}

// A failed module must render as prominently as a success: "the CSP blocked this" and
// "the SOP stopped here" are findings, and a card that hides them teaches the operator
// that nothing happened.
func TestHookCardRendersFailuresAsFindings(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "hookRefreshLoot")
	for _, want := range []string{"loot-item", "err", "r.err"} {
		if !strings.Contains(fn, want) {
			t.Errorf("hookRefreshLoot does not handle the error case (%q missing)", want)
		}
	}
	if !strings.Contains(page, "#hook-card .loot-item.err") {
		t.Error("there is no distinct style for a failed result, so a failure reads like a success")
	}
	// Newest first, because during an engagement the last thing deployed is the thing
	// being read.
	if !strings.Contains(fn, ".reverse()") {
		t.Error("loot is not rendered newest-first")
	}
}

// The roster rows and module buttons interpolate a session id / module name into
// markup. Doing that with an inline onclick means quoting a JS string literal inside an
// HTML attribute, and the first attempt used JSON.stringify — double quotes inside a
// double-quoted attribute, which terminated the attribute. The click then did nothing
// while the browser reported a successful click; it took a screenshot to notice.
//
// Delegation removes the problem. This test keeps it removed.
func TestHookCardUsesDelegationNotInlineHandlers(t *testing.T) {
	page := string(GraphHTML)

	roster := extractJSFunc(t, page, "hookRenderRoster")
	mods := extractJSFunc(t, page, "hookRenderModules")
	for name, fn := range map[string]string{"hookRenderRoster": roster, "hookRenderModules": mods} {
		if strings.Contains(fn, "JSON.stringify") && strings.Contains(fn, "onclick=") {
			t.Errorf("%s builds an inline onclick from JSON.stringify — a double-quoted JS "+
				"literal inside a double-quoted HTML attribute terminates the attribute", name)
		}
		if strings.Contains(fn, "onclick=") {
			t.Errorf("%s still uses an inline handler; use a data- attribute and delegation", name)
		}
	}
	if !strings.Contains(roster, `data-sid="`) {
		t.Error("roster rows carry no data-sid, so delegation has nothing to read")
	}
	if !strings.Contains(mods, `data-mod="`) {
		t.Error("module buttons carry no data-mod")
	}
	// And the delegated listeners must exist, or the data attributes are decoration.
	for _, want := range []string{"row.dataset.sid", "btn.dataset.mod", "closest('.hook-row')"} {
		if !strings.Contains(page, want) {
			t.Errorf("the delegated click wiring is missing %q", want)
		}
	}
	// The interpolated values must still be escaped: a session id comes from the wire.
	if !strings.Contains(roster, `escHtml(s.id)`) {
		t.Error("the session id is not HTML-escaped on its way into the attribute")
	}
}

// The loot renderer gets ALREADY-PARSED values: Go marshals json.RawMessage as raw JSON,
// so what reaches the browser is an object. The first version ran JSON.parse over it,
// which stringifies to "[object Object]" and then throws — and the catch printed exactly
// that. A whole loot pane of "[object Object]", caught by looking at a screenshot.
func TestHookCardRendersParsedLootNotObjectObject(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	script := `
let html = '';
globalThis.document = {
  _el: {},
  getElementById(id) { return this._el[id] || (this._el[id] = {
    set innerHTML(v) { if (id === 'hook-loot') html = v; }, get innerHTML() { return ''; },
    textContent: '', style: {}, value: '' }); },
  createElement() { return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); } }; },
  querySelectorAll() { return []; }, addEventListener() {},
};
let hookSelected = 'abc';
// No pending tasks in this fixture: the wait state has its own test below.
let hookState = { sessions: [{ id: 'abc', pending: 0, alive: true }], interval_ms: 5000 };
// The loot pane also drives the chain checklist now. No catalogue in this fixture, so the
// checklist renders nothing — its own behaviour is covered by TestChainChecklistIsPrepared.
let hookLootCache = [], hookChains = null, hookChainKey = 'recon';
function hookRenderChain() {}
// The shape /api/hook/loot returns: data is RAW JSON, so it is parsed by fetch().json().
globalThis.fetch = async () => ({ json: async () => ({ results: [
  { module: 'capture', ago_ms: 1000, data: { cookies: 'ui_theme=dark', origin: 'https://x.test' } },
  { module: 'mirror', ago_ms: 2000, data: { status: 200, body: '<code>VAULT-SECRET-7b3f1a9c</code>' } },
  { module: 'mirror', ago_ms: 3000, err: 'cross-origin: the Same-Origin Policy blocks reading https://other' },
] }) });
` + extractJSFunc(t, page, "escHtml") + "\n" +
		extractJSConst(t, page, "RD_JSON_TOKEN") + "\n" +
		extractJSFunc(t, page, "rdJsonRuns") + "\n" +
		extractJSFunc(t, page, "rdJsonHTML") + "\n" +
		extractJSFunc(t, page, "rdLooksLikeJSON") + "\n" +
		extractJSFunc(t, page, "hookAgo") + "\n" +
		extractJSFunc(t, page, "hookPendingHTML") + "\n" +
		"function createRaccoonProgress(l) { return { id: 'x', html: '<bar>' + l + '</bar>' }; }\n" +
		extractJSFunc(t, page, "hookRefreshLoot") + `
hookRefreshLoot().then(() => console.log(JSON.stringify({ html })));
`
	f := filepath.Join(t.TempDir(), "l.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct{ HTML string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}

	if strings.Contains(r.HTML, "[object Object]") {
		t.Errorf("the loot pane renders [object Object] instead of the payload:\n%s", r.HTML)
	}
	for _, want := range []string{
		"ui_theme=dark",         // the capture payload is readable
		"VAULT-SECRET-7b3f1a9c", // and so is the mirrored page
		"Same-Origin Policy",    // a failure is rendered, not dropped
		"loot-item err",         // and marked as one
	} {
		if !strings.Contains(r.HTML, want) {
			t.Errorf("the rendered loot is missing %q:\n%s", want, r.HTML)
		}
	}
	// Newest first.
	if strings.Index(r.HTML, "Same-Origin") > strings.Index(r.HTML, "ui_theme=dark") {
		t.Error("loot is not newest-first")
	}
}

// hookCardCSS returns the card's own CSS block.
func hookCardCSS(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "/* ── Browser Hooks card ─")
	if start < 0 {
		t.Fatal("the card's CSS block is gone")
	}
	end := strings.Index(page[start:], "#hook-card .vc-btn.sm")
	if end < 0 {
		t.Fatal("could not delimit the card's CSS block")
	}
	return page[start : start+end]
}

// The operator picks an accent colour in Settings, and applyPrefs() publishes it as
// --accent / --accent-dim / --accent-mid. Every highlight in this card must derive from
// those: the first version hardcoded #2ecc71, so a console themed amber or magenta still
// had green hooks in it.
//
// The one deliberate exception is the ERROR red. A failure must stay visually distinct
// from a success, and deriving it from the accent would make it invisible for an operator
// who picked red.
func TestHookCardHighlightsFollowTheSettingsAccent(t *testing.T) {
	css := hookCardCSS(t)
	// Strip comments first: this block's own comment NAMES the colour the old version
	// hardcoded, and a colour mentioned in prose is not a style. Scanning it tripped the
	// test on its own explanation.
	css = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(css, "")

	// Any literal colour that is not the error red or a neutral grey is a bug.
	colourRe := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)`)
	allowed := map[string]bool{
		// Semantic, deliberately theme-independent. Enumerated rather than
		// pattern-matched, so a third fixed colour cannot creep in unnoticed.
		"#e74c3c": true, // error red — a failure must stay a failure under a red accent
		"#e91e63": true, // credential magenta — a harvested credential must not blend
		//                  into the loot beside it, nor be mistaken for a failure
		"rgba(233,30,99,0.45)": true, // its border
		"rgba(233,30,99,0.07)": true, // its fill
		"#f8c8d8":              true, // its value text
		"#fff":                 true, // the credential badge's label, on magenta
		"#05140c":              true, // badge text: a near-black that reads on any accent
	}
	neutralGreys := map[string]bool{
		"#333": true, "#444": true, "#666": true, "#777": true, "#888": true, "#999": true,
		"#bbb": true, "#c9c9c9": true, "#d6d6d6": true,
	}
	for _, m := range colourRe.FindAllString(css, -1) {
		low := strings.ToLower(m)
		if allowed[low] {
			continue
		}
		// Neutral greys and transparent black/white overlays are theme-agnostic, so
		// they are allowed — listed explicitly, so adding a new literal colour is a
		// conscious act rather than something a pattern waves through.
		if neutralGreys[low] {
			continue
		}
		if regexp.MustCompile(`^rgba\(\s*(0,\s*0,\s*0|255,\s*255,\s*255|140,\s*140,\s*140)\s*,`).MatchString(low) {
			continue
		}
		t.Errorf("the card's CSS hardcodes the colour %q — highlights must derive from "+
			"--accent / --accent-dim / --accent-mid so they follow the Settings accent", m)
	}

	// The semantic exceptions must stay exactly two. If a third appears, the promise
	// "highlighting follows Settings" has quietly become "most of it does".
	semantic := 0
	for _, c := range []string{"#e74c3c", "#e91e63"} {
		if strings.Contains(strings.ToLower(css), c) {
			semantic++
		}
	}
	if semantic != 2 {
		t.Errorf("expected exactly the two semantic colours (error red, credential magenta), found %d", semantic)
	}

	// And the accent variables must actually be used, or the check above passes
	// vacuously on a card with no highlights at all.
	for _, v := range []string{"var(--accent)", "var(--accent-dim)", "var(--accent-mid)"} {
		if !strings.Contains(css, v) {
			t.Errorf("the card never uses %s", v)
		}
	}
	// The pieces the operator reads as "selected" / "live" / "counted" must each be
	// accent-driven, not just some of them.
	for _, sel := range []string{
		".hook-row.sel", ".r-dot.alive", ".hook-badge", ".hook-bullet", ".hook-pill.on", ".hook-fp",
	} {
		i := strings.Index(css, sel)
		if i < 0 {
			t.Errorf("%s is missing from the card's CSS", sel)
			continue
		}
		block := css[i:]
		if j := strings.Index(block, "}"); j > 0 {
			block = block[:j]
		}
		if !strings.Contains(block, "var(--accent") {
			t.Errorf("%s does not use the accent: %s", sel, strings.TrimSpace(block))
		}
	}
}

// The three-column arrangement is the point of the adaptation: which browsers (left),
// what IS this one (centre), what happened (right).
func TestHookCardHasTheThreeColumnLayout(t *testing.T) {
	page := string(GraphHTML)
	for _, want := range []string{
		`class="hook-grid"`, `id="hook-list"`, `id="hook-target"`, `id="hook-activity"`, `id="hook-loot"`,
		`id="hook-count"`, `id="hook-loot-count"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the layout is missing %s", want)
		}
	}
	css := hookCardCSS(t)
	if !strings.Contains(css, "grid-template-columns") {
		t.Error("hook-grid is not a grid")
	}
	// The order in the markup is the reading order; a reversed grid would be confusing.
	li, ti, ai := strings.Index(page, `id="hook-list"`), strings.Index(page, `id="hook-target"`), strings.Index(page, `id="hook-activity"`)
	if !(li < ti && ti < ai) {
		t.Error("the columns are not in roster → target → activity order")
	}
}

// The fingerprint table is what makes the centre column worth having. It must render
// every field the API reports AND label the browser/OS line as the heuristic it is.
func TestHookCardFingerprintTableRendersAndLabelsItsHeuristic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	script := `
let html = '';
globalThis.document = {
  _el: {},
  getElementById(id) { return this._el[id] || (this._el[id] = {
    set innerHTML(v) { if (id === 'hook-target') html = v; }, get innerHTML() { return ''; },
    textContent: '', style: {}, value: '' }); },
  createElement() { return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); } }; },
  querySelectorAll() { return []; }, addEventListener() {},
};
let hookArgValue = '';
let hookOvSkin = 'microsoft', hookOvPreset = 'vpn-portal', hookOvLocale = 'en';
let hookSelected = 'sess-1';
let hookState = { modules: [{ name: 'capture', arg: '', desc: 'd', limit: 'l' }],
  skins: [{ key: 'microsoft', label: 'Microsoft' }], presets: [{ key: 'vpn-portal', label: 'VPN / SSO gateway' }],
  locales: ['en', 'de'], sessions: [{
  id: 'sess-1', short: 'sess-1', alive: true, describe: 'Chrome / Windows 10/11',
  ip: '10.1.2.3', origin: 'https://helpdesk.corp', cookies: 2, lang: 'en-GB',
  platform: 'Win32', screen: '1920x1080', suite: 'AES-256-GCM',
  url: 'https://helpdesk.corp/t/9', title: 'Queue', referrer: 'https://intranet',
  ua: 'Mozilla/5.0 (Windows NT 10.0) Chrome/131',
}] };
` + extractJSFunc(t, page, "escHtml") + "\n" +
		extractJSFunc(t, page, "hookRenderModules") + "\n" +
		extractJSFunc(t, page, "hookSelectEl") + "\n" +
		extractJSFunc(t, page, "hookRenderTarget") + `
hookRenderTarget();
console.log(JSON.stringify({ html }));
`
	f := filepath.Join(t.TempDir(), "fp.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct{ HTML string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}

	for _, want := range []string{
		"Chrome / Windows 10/11", "10.1.2.3", "helpdesk.corp", "2 JS-readable",
		"en-GB", "Win32", "1920x1080", "AES-256-GCM", "Queue", "intranet",
		"Mozilla/5.0", "hook-fp",
	} {
		if !strings.Contains(r.HTML, want) {
			t.Errorf("the fingerprint table is missing %q", want)
		}
	}
	// The honesty that has to travel with the data, not sit in a wiki page.
	if !strings.Contains(r.HTML, "the client controls that string") {
		t.Error("the browser/OS line is not labelled as a user-agent heuristic")
	}
	if !strings.Contains(r.HTML, "HttpOnly ones are invisible") {
		t.Error("the cookie count does not say that HttpOnly cookies are excluded — an " +
			"operator would read the count as complete")
	}
	if !strings.Contains(r.HTML, "secure context") {
		t.Error("the suite row does not explain what it implies about the page")
	}
}

// The activity feed is the SEQUENCE a roster cannot show. Newest first, and an error
// must be visually distinct.
func TestHookCardActivityFeedIsNewestFirstAndMarksErrors(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	script := `
let html = '';
globalThis.document = {
  _el: {},
  getElementById(id) { return this._el[id] || (this._el[id] = {
    set innerHTML(v) { if (id === 'hook-activity') html = v; }, get innerHTML() { return ''; } }); },
  createElement() { return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); } }; },
};
` + extractJSFunc(t, page, "escHtml") + "\n" + extractJSFunc(t, page, "hookAgo") + "\n" +
		extractJSFunc(t, page, "hookRenderActivity") + `
hookRenderActivity([
  { session: 'aaaa1111', kind: 'hooked', text: 'new browser hooked', ago_ms: 9000 },
  { session: 'aaaa1111', kind: 'task',   text: 'dispatched capture', ago_ms: 5000 },
  { session: 'aaaa1111', kind: 'error',  text: 'task mirror failed: SOP', ago_ms: 1000 },
]);
console.log(JSON.stringify({ html }));
`
	f := filepath.Join(t.TempDir(), "fd.js")
	os.WriteFile(f, []byte(script), 0o600)
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct{ HTML string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}
	if strings.Index(r.HTML, "task mirror failed") > strings.Index(r.HTML, "new browser hooked") {
		t.Error("the feed is not newest-first")
	}
	if !strings.Contains(r.HTML, `feed-row error`) {
		t.Error("an error line carries no error class, so it looks like any other line")
	}
	if !strings.Contains(r.HTML, "[aaaa1111]") {
		t.Error("the feed does not show which session a line belongs to")
	}
}

// TestOverlayHasExactlyOnePathInTheCard guards the thing that makes the overlay row
// usable: the module it drives must not ALSO appear as a generic module button, where the
// argument box next to it looks like the input being read and is not.
func TestOverlayHasExactlyOnePathInTheCard(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "hookRenderModules")
	if !strings.Contains(fn, "'overlay'") || !strings.Contains(fn, "'overlay-close'") {
		t.Error("hookRenderModules no longer filters the overlay pair out of the generic " +
			"module buttons, so the card now offers two paths to it — one of which " +
			"silently ignores the argument box beside it")
	}
	// And the dedicated row must still be there, or filtering them out leaves no path.
	// The pickers are built by hookSelectEl, so the ids appear as its arguments rather
	// than as literal markup.
	for _, want := range []string{"'hook-ov-skin'", "'hook-ov-preset'", "'hook-ov-locale'"} {
		if !strings.Contains(page, want) {
			t.Errorf("the overlay picker is missing %s", want)
		}
	}
	if !strings.Contains(page, `data-mod="overlay"`) || !strings.Contains(page, `data-mod="overlay-close"`) {
		t.Error("the overlay row lost its Deploy/Close buttons")
	}
}

// ── Page Mirror card ────────────────────────────────────────────────────────
// This card is the only place in the console that displays markup from a host the
// operator does not control, inside the document that signs commands and holds the
// engagement store. The tests below are about that, not about layout.

func TestMirrorCardNeverRendersTargetHTMLIntoTheConsole(t *testing.T) {
	page := string(GraphHTML)

	// The frame must be sandboxed, and the sandbox must be EMPTY. allow-scripts would be
	// code execution from the target inside the operator console; allow-same-origin would
	// hand it this origin, which is where the signing key and the store live.
	if !strings.Contains(page, `id="mir-frame"`) {
		t.Fatal("the Page Mirror card has no frame")
	}
	frame := page[strings.Index(page, `id="mir-frame"`):]
	frame = frame[:strings.Index(frame, ">")+1]
	if !strings.Contains(frame, `sandbox=""`) {
		t.Errorf("the mirror frame is not sandboxed with an EMPTY sandbox: %s", frame)
	}
	for _, bad := range []string{"allow-scripts", "allow-same-origin", "allow-top-navigation", "allow-forms"} {
		if strings.Contains(frame, bad) {
			t.Errorf("the mirror frame relaxes its sandbox with %q", bad)
		}
	}

	// It must be loaded by URL, never assembled as markup: srcdoc or innerHTML with the
	// mirrored body would put target HTML into this document's parser.
	mirJS := extractJSFunc(t, page, "mirrorFrame")
	if !strings.Contains(mirJS, "/api/hook/mirror/view") {
		t.Error("mirrorFrame does not point the frame at the view endpoint")
	}
	if strings.Contains(mirJS, "srcdoc") {
		t.Error("the mirror uses srcdoc; the body must come from a URL so the RESPONSE's CSP " +
			"(which includes `sandbox`) applies, and so the HTML never passes through this page")
	}
	for _, fn := range []string{"mirrorPoll", "mirrorRenderLinks", "mirrorGo"} {
		src := extractJSFunc(t, page, fn)
		// Everything from the API is target-controlled: a URL, a link label, a page title,
		// an error message. All of it must be escaped on its way into the sidebar.
		if strings.Contains(src, "innerHTML") && !strings.Contains(src, "escHtml") {
			t.Errorf("%s writes innerHTML without escHtml — a link label or a page title from "+
				"the target would be parsed as markup in the operator's console", fn)
		}
	}
}

func TestMirrorCardStatesWhatItIsNotShowing(t *testing.T) {
	page := string(GraphHTML)
	warnStart := strings.Index(page, `id="mir-warn"`)
	if warnStart < 0 {
		t.Fatal("the Page Mirror card has no honesty banner")
	}
	warn := page[warnStart:]
	warn = warn[:strings.Index(warn, "</div>")]
	// The three things an operator will otherwise misread: an empty SPA shell, an unstyled
	// page, and dead links.
	for _, want := range []string{"no scripts", "subresource", "Links in the frame do nothing"} {
		if !strings.Contains(warn, want) {
			t.Errorf("the mirror banner does not mention %q — the operator would read a broken "+
				"render as a broken target", want)
		}
	}
	// And the reason subresources are blocked has to be the OPSEC one, not "it is hard".
	if !strings.Contains(warn, "YOUR") || !strings.Contains(warn, "operator's address") {
		t.Error("the banner does not say that loading subresources would put the OPERATOR's " +
			"address in the target's logs — that is the whole reason they are blocked")
	}
}

func TestMirrorCardIsReachableAndDrivesTheApiNotTheRepl(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, `data-mirror="`) {
		t.Error("nothing in the hook card opens the Page Mirror")
	}
	for _, fn := range []string{"openMirrorCard", "closeMirrorCard", "mirrorGo", "mirrorBack",
		"mirrorReload", "mirrorToggleSource", "mirrorPoll"} {
		if !strings.Contains(page, "function "+fn+"(") {
			t.Errorf("%s is referenced by the card but not defined", fn)
		}
	}
	// It must talk to the JSON API, not scrape `hook task … mirror`'s human-readable output.
	if !strings.Contains(extractJSFunc(t, page, "mirrorGo"), "/api/hook/mirror") {
		t.Error("mirrorGo does not post to /api/hook/mirror")
	}
	// Reload must RE-FETCH through the victim rather than reload the frame, or the card
	// would present stale bytes as live.
	rl := extractJSFunc(t, page, "mirrorReload")
	if !strings.Contains(rl, "mirrorGo") {
		t.Error("mirrorReload does not re-fetch through the victim; a frame reload would show " +
			"the same snapshot and call it live")
	}
}

func mirrorCardCSS(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "/* ── Page Mirror card ─")
	if start < 0 {
		t.Fatal("the Page Mirror card's CSS block is gone")
	}
	end := strings.Index(page[start:], "/* ── Browser Hooks card ─")
	if end < 0 {
		t.Fatal("could not delimit the Page Mirror CSS block")
	}
	return page[start : start+end]
}

// The accent guard again, for the second card. Its own exception list, because this card
// has two colours the hook card does not need: the SURFACES. A mirrored page is a document
// from somewhere else, and tinting it in the console's palette would misrepresent what the
// victim actually sees.
func TestMirrorCardHighlightsFollowTheSettingsAccent(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(mirrorCardCSS(t), "")
	allowed := map[string]bool{
		"#e74c3c": true, // error red — a failure stays a failure under a red accent
		"#e91e63": true, // password marker, the same magenta the credentials panel uses
		"#f39c12": true, // "not loaded" amber — WE blocked the subresource, so it is
		//                  neither a success (accent) nor a failure (red); an operator
		//                  must be able to tell a page we broke from a page that is broken
		"#fff":    true, // the mirrored document's surface: paper, not console chrome
		"#0a0c10": true, // the source view's surface, where it IS console chrome again
	}
	neutralOverlay := regexp.MustCompile(`^rgba\(\s*(0,\s*0,\s*0|255,\s*255,\s*255)\s*,`)
	for _, m := range regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)`).FindAllString(css, -1) {
		if allowed[strings.ToLower(m)] {
			continue
		}
		if neutralOverlay.MatchString(strings.ToLower(m)) {
			continue
		}
		t.Errorf("the Page Mirror CSS hardcodes %q — highlights must derive from --accent / "+
			"--accent-dim / --accent-mid, and a new fixed colour needs a reason in the "+
			"allow-list above", m)
	}
	if !strings.Contains(css, "var(--accent") {
		t.Error("the Page Mirror card uses no accent variable at all, so the check above " +
			"passes vacuously")
	}
}

// TestSharedHookClassesApplyInTheMirrorCard catches a failure that renders as a visual
// shrug rather than an error: the hook card's vocabulary (section label, count badge,
// status pill, scroll pane, dim text) is scoped with `#hook-card .x`, so reusing those
// class names in a second card produces *unstyled* markup — "Links4" with no badge and a
// pill that is not a pill. Nothing throws, nothing logs, and only a screenshot shows it.
func TestSharedHookClassesApplyInTheMirrorCard(t *testing.T) {
	page := string(GraphHTML)
	start := strings.Index(page, `id="mir-card"`)
	if start < 0 {
		t.Fatal("the Page Mirror card markup is gone")
	}
	end := strings.Index(page[start:], "<!-- Log Explorer card")
	if end < 0 {
		t.Fatal("could not delimit the Page Mirror markup")
	}
	markup := page[start : start+end]

	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllStringSubmatch(markup, -1) {
		for _, cls := range strings.Fields(m[1]) {
			if strings.HasPrefix(cls, "hook-") {
				used[cls] = true
			}
		}
	}
	if len(used) == 0 {
		t.Skip("the mirror card no longer borrows any hook-* class")
	}
	for cls := range used {
		// Either the rule names this card, or it is not scoped to the hook card at all.
		scoped := strings.Contains(page, "#mir-card ."+cls)
		bare := regexp.MustCompile(`(?m)^\s*\.` + regexp.QuoteMeta(cls) + `[\s,{.:]`).MatchString(page)
		if !scoped && !bare {
			t.Errorf("the mirror card uses .%s, but every rule for it is scoped to #hook-card — "+
				"it will render with no styling at all and nothing will report that", cls)
		}
	}
}

// extractJSConst pulls a single-line `const NAME = …;` out of the page, so a harness can
// use a constant the functions it extracts depend on without a copy that can drift.
func extractJSConst(t *testing.T, page, name string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=.*$`)
	m := re.FindString(page)
	if m == "" {
		t.Fatalf("could not find the JS constant %s in the page", name)
	}
	return m
}
