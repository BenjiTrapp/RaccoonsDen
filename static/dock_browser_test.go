package static

// The window dock, tested by RUNNING it.
//
// WHY THIS FILE IS DIFFERENT FROM EVERY OTHER TEST IN THIS PACKAGE. The rest
// assert over the embedded HTML as text: that an id exists, that a hint says
// something, that a handler is referenced. That is all this package could do,
// and it is exactly how a UI defect shipped verified twice in this repo — a
// panel styled with six class names that exist nowhere rendered as a full-bleed
// block, and no content assertion noticed, because unstyled markup and
// undefined CSS produce no error at all.
//
// Go coverage cannot help either: this package reports "[no statements]",
// because it holds no Go code. So the only way to know the dock WORKS is to
// run it in a browser and look at the result.
//
// What this does: serves the embedded console HTML from an httptest server,
// launches the repo's own headless-Chrome helper (pkg/tunnel), drives it over
// CDP, and asserts the real thing — that the window is laid out or not, that
// localStorage holds what it should, that a reload restores the dock.
//
// It skips, with a reason, under -short (CI runs -race -short) and when no
// Chrome/Chromium is installed. A test that silently passes when it could not
// run is worse than no test.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// dockBrowser is the fixture: the console page in a real browser.
type dockBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
	url string
}

func newDockBrowser(t *testing.T) *dockBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			// The console polls a handful of endpoints on load. They are not
			// what is under test, and an empty JSON object keeps the page's own
			// error paths quiet without pretending to be the controller.
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(GraphHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-docktest")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	t.Cleanup(func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = cdp.Close() })

	b := &dockBrowser{t: t, cdp: cdp, url: srv.URL}
	b.load()
	return b
}

// load navigates to the page and waits until dockInit has run. It waits for a
// CONDITION rather than sleeping a guessed duration, so a slow machine does not
// turn into a flaky test.
func (b *dockBrowser) load() {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := b.cdp.NavigateTo(ctx, b.url+"/"); err != nil {
		b.t.Fatalf("navigate: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := b.cdp.Execute(ctx,
			`(function(){try{return String(typeof dockInit==='function' && `+
				`document.querySelectorAll('.win-min-btn').length>0);}catch(e){return 'err:'+e;}})()`)
		if err == nil && strings.Contains(out, "true") {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the dock never initialised in the page (last answer: %q, err %v).\n"+
				"If the console's inline JS threw before DOMContentLoaded, every later "+
				"definition is lost — check TestEmbeddedInlineJSParsesWithNode first", out, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// eval runs JS and decodes its JSON result into v.
func (b *dockBrowser) eval(js string, v any) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, js)
	if err != nil {
		b.t.Fatalf("eval failed: %v\njs: %s", err, js)
	}
	if v == nil {
		return
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		b.t.Fatalf("eval returned %q, which is not the JSON this test expects: %v\njs: %s", out, err, js)
	}
}

func (b *dockBrowser) run(js string) {
	b.t.Helper()
	b.eval(`(function(){`+js+`;return "null";})()`, nil)
}

// winState is what the browser reports about one window.
type winState struct {
	Display   string `json:"display"`
	Minimised bool   `json:"minimised"`
	Chip      bool   `json:"chip"`
	Chips     int    `json:"chips"`
	DockPx    int    `json:"dockPx"`
	Stored    string `json:"stored"`
}

func (b *dockBrowser) state(id string) winState {
	var s winState
	b.eval(fmt.Sprintf(`(function(){
        var el = document.getElementById(%q);
        var strip = document.getElementById('dock-strip');
        return JSON.stringify({
            display:   el ? getComputedStyle(el).display : 'MISSING',
            minimised: !!(el && el.classList.contains('win-minimised')),
            chip:      !!document.querySelector('.dock-chip[data-win=%q]'),
            chips:     strip ? strip.children.length : -1,
            dockPx:    Math.round(document.getElementById('dock').getBoundingClientRect().height),
            stored:    localStorage.getItem('raccden-dock.v1') || ''
        });
    })()`, id, id), &s)
	return s
}

// ── the tests ────────────────────────────────────────────────────────────────

// Every registered window must actually have its control, and an empty dock
// must cost nothing. The second half is the reason the strip uses :empty: a
// permanent empty bar would take a row away from the console forever.
func TestDockInjectsItsControlIntoEveryRegisteredWindow(t *testing.T) {
	b := newDockBrowser(t)

	var got struct {
		Registered int      `json:"registered"`
		Buttons    int      `json:"buttons"`
		NoButton   []string `json:"noButton"`
		NotOnPage  []string `json:"notOnPage"`
		DockPx     int      `json:"dockPx"`
		StripShown string   `json:"stripShown"`
		SigninBtn  bool     `json:"signinBtn"`
	}
	b.eval(`(function(){
        var noBtn = [], absent = [];
        DOCK_WINDOWS.forEach(function(w){
            var el = document.getElementById(w.id);
            if (!el) { absent.push(w.id); return; }
            var head = w.head ? el.querySelector(w.head) : el.firstElementChild;
            if (!head || !head.querySelector('.win-min-btn')) noBtn.push(w.id);
        });
        var strip = document.getElementById('dock-strip');
        return JSON.stringify({
            registered: DOCK_WINDOWS.length,
            buttons: document.querySelectorAll('.win-min-btn').length,
            noButton: noBtn,
            notOnPage: absent,
            dockPx: Math.round(document.getElementById('dock').getBoundingClientRect().height),
            stripShown: getComputedStyle(strip).display,
            signinBtn: !!document.querySelector('#signin-overlay .win-min-btn')
        });
    })()`, &got)

	if got.Registered < 20 {
		t.Fatalf("only %d windows are registered; the console has far more than that", got.Registered)
	}
	if len(got.NotOnPage) > 0 {
		t.Errorf("the registry names windows that do not exist on the page: %v", got.NotOnPage)
	}
	if len(got.NoButton) > 0 {
		t.Errorf("these registered windows got no minimise control: %v", got.NoButton)
	}
	if got.Buttons != got.Registered {
		t.Errorf("%d controls injected for %d registered windows", got.Buttons, got.Registered)
	}
	if got.DockPx != 0 || got.StripShown != "none" {
		t.Errorf("an empty dock occupies %dpx (strip display %q) — it must cost nothing until "+
			"something is minimised", got.DockPx, got.StripShown)
	}
	// Deliberate exclusion: the sign-in overlay gates access to the console, so
	// a minimise control there would let an operator hide the one thing they
	// have to finish.
	if got.SigninBtn {
		t.Error("the sign-in overlay has a minimise control; it must not — it gates access")
	}
}

// The round trip, asserted on LAYOUT rather than on a class name: a window's
// own open/close logic uses .open, inline display or nothing depending on which
// family it belongs to, so "is the browser laying it out" is the only portable
// question.
func TestDockMinimisesAndRestoresAWindow(t *testing.T) {
	b := newDockBrowser(t)
	b.run(`localStorage.removeItem('raccden-dock.v1'); dockOrder=[]; dockRender(); openIntelCard()`)

	if st := b.state("intel-card"); st.Display == "none" {
		t.Fatalf("the window did not open, so there is nothing to minimise (display %q)", st.Display)
	}

	b.run(`document.getElementById('intel-card').firstElementChild.querySelector('.win-min-btn').click()`)
	time.Sleep(700 * time.Millisecond) // the flight animation, then the hide

	st := b.state("intel-card")
	if st.Display != "none" || !st.Minimised {
		t.Errorf("after minimising: display=%q minimised=%v — the window is still laid out",
			st.Display, st.Minimised)
	}
	if !st.Chip || st.Chips != 1 {
		t.Errorf("after minimising: chip=%v chips=%d — the window vanished without a way back",
			st.Chip, st.Chips)
	}
	if st.DockPx <= 0 {
		t.Errorf("the dock is %dpx tall while holding a chip", st.DockPx)
	}
	if !strings.Contains(st.Stored, "intel-card") {
		t.Errorf("localStorage holds %q, without the minimised window", st.Stored)
	}

	b.run(`document.querySelector('.dock-chip[data-win="intel-card"]').click()`)
	time.Sleep(700 * time.Millisecond)

	st = b.state("intel-card")
	if st.Display == "none" || st.Minimised {
		t.Errorf("after restoring: display=%q minimised=%v — the chip did not bring it back",
			st.Display, st.Minimised)
	}
	if st.Chip || st.Chips != 0 {
		t.Errorf("after restoring: chip=%v chips=%d — a stale chip is left behind", st.Chip, st.Chips)
	}
	if strings.Contains(st.Stored, "intel-card") {
		t.Errorf("localStorage still holds %q after the window came back", st.Stored)
	}
}

// THE case persistence exists for, and the only one that needs each window's
// opener: after a reload the DOM is back to its initial state with every window
// CLOSED, so a chip restored from storage has to re-open its window rather than
// just un-hide it. Un-hiding alone would produce a chip that looks right and
// does nothing.
func TestDockSurvivesAReloadAndReopensTheWindow(t *testing.T) {
	b := newDockBrowser(t)
	b.run(`localStorage.removeItem('raccden-dock.v1'); dockOrder=[]; dockRender();
	       openChat(); dockMinimise('chat-card')`)
	time.Sleep(600 * time.Millisecond)
	if st := b.state("chat-card"); !st.Chip {
		t.Fatalf("setup failed: no chip before the reload (stored %q)", st.Stored)
	}

	b.load() // reload: the page is rebuilt from the template

	st := b.state("chat-card")
	if !st.Chip || st.Chips != 1 {
		t.Fatalf("the dock did not survive the reload: chip=%v chips=%d stored=%q",
			st.Chip, st.Chips, st.Stored)
	}
	if st.Display != "none" {
		t.Errorf("the window is laid out (%q) although its chip says it is minimised — it must "+
			"not flash open before the operator asks for it", st.Display)
	}

	b.run(`document.querySelector('.dock-chip[data-win="chat-card"]').click()`)
	time.Sleep(900 * time.Millisecond)

	st = b.state("chat-card")
	if st.Display == "none" {
		t.Errorf("clicking the chip after a reload did not reopen the window (display %q). "+
			"Removing .win-minimised is not enough here: the reload closed it, so the "+
			"registry's open function has to run", st.Display)
	}
	if st.Chip {
		t.Error("the chip is still in the dock after the window came back")
	}
}

// A stale or hand-edited storage key must not inject chips for windows that do
// not exist — the same rule loadPrefs() follows field by field.
func TestDockValidatesWhatItReadsFromStorage(t *testing.T) {
	b := newDockBrowser(t)
	b.run(`localStorage.setItem('raccden-dock.v1', JSON.stringify({
	           minimised: ['intel-card', 'a-window-that-never-existed', 42, null, 'intel-card']
	       }))`)
	b.load()

	var got struct {
		Chips  int      `json:"chips"`
		Wins   []string `json:"wins"`
		Stored string   `json:"stored"`
	}
	b.eval(`(function(){
        var strip = document.getElementById('dock-strip');
        return JSON.stringify({
            chips: strip.children.length,
            wins: [].slice.call(strip.children).map(function(c){ return c.dataset.win; }),
            stored: localStorage.getItem('raccden-dock.v1') || ''
        });
    })()`, &got)

	if got.Chips != 1 || len(got.Wins) != 1 || got.Wins[0] != "intel-card" {
		t.Errorf("chips=%d wins=%v — the unknown id, the number, the null and the duplicate "+
			"must all be dropped, leaving exactly one chip", got.Chips, got.Wins)
	}

	// And garbage must not throw: a broken key should read as "nothing
	// minimised", not take the console's startup down with it.
	b.run(`localStorage.setItem('raccden-dock.v1', 'not json at all{{{')`)
	b.load()
	var after struct {
		Chips int  `json:"chips"`
		Alive bool `json:"alive"`
	}
	b.eval(`(function(){
        return JSON.stringify({
            chips: document.getElementById('dock-strip').children.length,
            alive: typeof dockMinimise === 'function'
        });
    })()`, &after)
	if after.Chips != 0 || !after.Alive {
		t.Errorf("after a corrupt storage key: chips=%d dockAlive=%v", after.Chips, after.Alive)
	}
}

// Several windows at once, in order, and the dock order must match the order
// they were minimised in — otherwise chips shuffle under the operator's cursor.
func TestDockKeepsChipsInTheOrderTheyWereMinimised(t *testing.T) {
	b := newDockBrowser(t)
	b.run(`localStorage.removeItem('raccden-dock.v1'); dockOrder=[]; dockRender();
	       openIntelCard(); openChat(); openVersionChecker();
	       ['intel-card','chat-card','vc-card'].forEach(function(id){ dockMinimise(id); })`)
	time.Sleep(900 * time.Millisecond)

	var got struct {
		Wins   []string `json:"wins"`
		Hidden bool     `json:"hidden"`
		Stored string   `json:"stored"`
	}
	b.eval(`(function(){
        var strip = document.getElementById('dock-strip');
        return JSON.stringify({
            wins: [].slice.call(strip.children).map(function(c){ return c.dataset.win; }),
            hidden: ['intel-card','chat-card','vc-card'].every(function(id){
                return getComputedStyle(document.getElementById(id)).display === 'none';
            }),
            stored: localStorage.getItem('raccden-dock.v1') || ''
        });
    })()`, &got)

	want := []string{"intel-card", "chat-card", "vc-card"}
	if len(got.Wins) != 3 {
		t.Fatalf("expected 3 chips, got %v", got.Wins)
	}
	for i, w := range want {
		if got.Wins[i] != w {
			t.Errorf("chip %d is %q, want %q (order: %v)", i, got.Wins[i], w, got.Wins)
		}
	}
	if !got.Hidden {
		t.Error("not every minimised window is hidden")
	}
}

// A window whose opener REFUSES must not leave a chip that does nothing
// forever. Crackcoon is gated behind a Settings toggle and returns silently
// when it is off, which is exactly the shape of that problem.
func TestDockDropsAChipWhoseWindowRefusesToReopen(t *testing.T) {
	b := newDockBrowser(t)

	var enabled struct {
		On bool `json:"on"`
	}
	b.eval(`(function(){ return JSON.stringify({on: !!(window.prefs && prefs.crackcoonEnabled)}); })()`, &enabled)
	if enabled.On {
		b.run(`prefs.crackcoonEnabled = false`)
	}

	// The state a reload would leave behind: a chip, and a window that is closed.
	b.run(`dockOrder = ['crackcoon-panel']; dockSave(); dockRender();
	       document.getElementById('crackcoon-panel').classList.add('win-minimised')`)
	b.run(`document.querySelector('.dock-chip[data-win="crackcoon-panel"]').click()`)
	time.Sleep(600 * time.Millisecond)

	var got struct {
		Chips  int    `json:"chips"`
		Stored string `json:"stored"`
		Said   string `json:"said"`
	}
	b.eval(`(function(){
        var out = document.getElementById('terminal-output');
        return JSON.stringify({
            chips: document.getElementById('dock-strip').children.length,
            stored: localStorage.getItem('raccden-dock.v1') || '',
            said: out ? out.textContent.slice(-240) : ''
        });
    })()`, &got)

	if got.Chips != 0 {
		t.Errorf("%d chip(s) left for a window that cannot reopen — a button that does nothing "+
			"is worse than no button", got.Chips)
	}
	if strings.Contains(got.Stored, "crackcoon") {
		t.Errorf("storage still holds the unusable window: %q", got.Stored)
	}
	if !strings.Contains(got.Said, "refused to reopen") {
		t.Errorf("the console was not told why the window did not come back. Tail was:\n%s", got.Said)
	}
}

// The control has to sit NEXT TO the ×, which is not what inserting it before
// the close element achieves on its own. Measured on the shipped page: the
// .vc-head family's close control carries `margin-left: auto` (resolved to
// 862px on the Hooks card, 666px on the BOF card) and the Settings header is
// `justify-content: space-between` with three children, which centres the
// middle one. So the button landed on the far side of a gap in 12 of 27
// windows — which is how this was reported: a screenshot of Settings with the
// minimise control floating in the middle of the title bar.
//
// The fix is one CSS rule (`.win-min-btn { margin-left: auto }` plus zeroing
// the following close's own auto margin). This test is what stops it from
// silently regressing, because nothing else would: a control 862px from the ×
// is laid out, visible, clickable and perfectly functional.
func TestMinimiseControlSitsNextToTheCloseControl(t *testing.T) {
	b := newDockBrowser(t)
	// Three windows, one per title-bar family that the measurement found, rather
	// than all 27: opening every window makes the page fire dozens of requests
	// at the stub server and the evaluation times out. These three are the
	// shapes that differ —
	//   hook-card      .vc-head, whose close carries margin-left:auto (862px)
	//   settingsOverlay .settings-head, justify-content:space-between (centred)
	//   evasion-card   .em-actions, a content-sized group that was always fine
	// so the rule is checked where it has to act AND where it must not.
	b.run(`openHookCard(); openSettings(); openEmbed('evasion')`)
	time.Sleep(1500 * time.Millisecond)

	var got struct {
		Checked  int      `json:"checked"`
		TooFar   []string `json:"tooFar"`
		OffAxis  []string `json:"offAxis"`
		Reversed []string `json:"reversed"`
		BarWidth string   `json:"barWidth"`
		BtnText  string   `json:"btnText"`
	}
	b.eval(`(function(){
        var far = [], off = [], rev = [], n = 0;
        var ids = ['hook-card', 'settingsOverlay', 'evasion-card'];
        DOCK_WINDOWS.filter(function(x){ return ids.indexOf(x.id) >= 0; }).forEach(function(w){
            var el = document.getElementById(w.id);
            if (!el) return;
            var head = w.head ? el.querySelector(w.head) : el.firstElementChild;
            var btn = head && head.querySelector('.win-min-btn');
            var close = head && head.querySelector('[class*="close"]');
            if (!btn || !close) return;          // queue/audit have no × of their own
            n++;
            var br = btn.getBoundingClientRect(), cr = close.getBoundingClientRect();
            var gap = Math.round(cr.left - br.right);
            var dy  = Math.round((cr.top + cr.height/2) - (br.top + br.height/2));
            if (gap > 14)        far.push(w.id + ':' + gap + 'px');
            if (Math.abs(dy) > 3) off.push(w.id + ':' + dy + 'px');
            if (br.left > cr.left) rev.push(w.id);
        });
        var cs = getComputedStyle(document.querySelector('.win-min-btn'), '::before');
        return JSON.stringify({
            checked: n, tooFar: far, offAxis: off, reversed: rev,
            barWidth: cs.width,
            btnText: document.querySelector('.win-min-btn').textContent
        });
    })()`, &got)

	if got.Checked != 3 {
		t.Fatalf("expected the 3 representative windows, measured %d — did one of them fail "+
			"to open?", got.Checked)
	}
	if len(got.TooFar) > 0 {
		t.Errorf("the minimise control is adrift from the × in these windows: %v.\n"+
			"A control that is laid out, visible and clickable but 800px from the × is "+
			"functionally perfect and visually wrong, which is why only a measurement "+
			"catches it", got.TooFar)
	}
	if len(got.OffAxis) > 0 {
		t.Errorf("the minimise control is not on the same centre line as the ×: %v", got.OffAxis)
	}
	if len(got.Reversed) > 0 {
		t.Errorf("the minimise control sits to the RIGHT of the × in %v; OS order is "+
			"minimise then close", got.Reversed)
	}
	// The glyph is drawn, not typed: an underscore character sits on the
	// descender and reads as dropped next to a centred ×.
	if got.BarWidth == "" || got.BarWidth == "auto" || got.BarWidth == "0px" {
		t.Errorf("the minimise bar is not drawn (::before width %q); a literal underscore "+
			"character would sit on the baseline", got.BarWidth)
	}
	// …while the character stays in the DOM, so the control is still
	// identifiable when the page is read as text.
	if strings.TrimSpace(got.BtnText) != "_" {
		t.Errorf("the button's text is %q; keep the underscore so a text-only reading of the "+
			"page still shows a minimise control", got.BtnText)
	}
}
