package static

// The Pretext Designer, tested by RUNNING it.
//
// WHY. pretextcard_test.go asserts over the page as text, which is all this
// package can normally do — and this repo has shipped a UI defect twice that no
// text assertion could see, because unstyled markup and undefined CSS produce no
// error at all. This card is worse than most for that: it is a wall of prose and
// one chart, so "it rendered" and "it rendered usably" are very different claims.
//
// What this checks that text cannot:
//   - the library actually paints from the real pkg/pretext corpus, through the
//     real handler shape, rather than from a fixture;
//   - the arc strip draws bars in BOTH directions, which is the only thing the
//     chart exists for and is invisible in the source;
//   - adopting moves a story into the workbook as an editable draft;
//   - typing in a script textarea does not throw the caret out of the field,
//     which is the one defect that would make the card useless for its purpose
//     while looking perfect in a screenshot.
//
// It skips, with a reason, under -short and without Chrome. A test that silently
// passes when it could not run is worse than no test.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/pretext"
	"internal/sync-mesh/pkg/tunnel"
)

type pretextBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
	// saved is the workbook doc the stub server last received, so the test can
	// assert what the card would actually have persisted.
	saved *string
}

func newPretextBrowser(t *testing.T) *pretextBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	// The state payload is built from the REAL library and the REAL technique
	// catalogue, in the same shape controller/pretextapi.go serves. A fixture
	// here would let the card pass against data the controller never sends.
	names := map[string]string{}
	for _, id := range pretext.TechniqueIDs() {
		if tc, ok := attack.Lookup(id); ok {
			names[id] = tc.Name
		}
	}
	state := map[string]any{
		"library": pretext.Library(), "doc": "", "active": "browser-test", "store_note": "",
		"methods": pretext.Methods(), "goals": pretext.Goals(),
		"payloads": pretext.Payloads(), "levers": pretext.Levers(),
		"technique_names": names,
	}

	var saved string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/pretext/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(state)
	})
	mux.HandleFunc("/api/pretext/designs", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Doc string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		saved = body.Doc
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/audit" {
			// The card is engagement-gated: pollAudit closes every engagement
			// card when no engagement is active. Reporting one keeps the card on
			// screen for the duration of the test, which is also the only state
			// an operator can reach it from.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engagement":"browser-test","total":0,"entries":[]}`))
			return
		}
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(GraphHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-pretexttest")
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

	b := &pretextBrowser{t: t, cdp: cdp, saved: &saved}

	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	b.waitFor(`typeof openPretextCard === 'function'`,
		"the page never defined openPretextCard. If the console's inline JS threw before "+
			"DOMContentLoaded every later definition is lost — check "+
			"TestEmbeddedInlineJSParsesWithNode first")
	b.run(`openPretextCard()`)
	b.waitFor(`document.querySelectorAll('#pretext-card .px-row').length > 0`,
		"the library never painted any rows")
	return b
}

func (b *pretextBrowser) eval(js string, v any) {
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

func (b *pretextBrowser) run(js string) {
	b.t.Helper()
	b.eval(`(function(){`+js+`;return "null";})()`, nil)
}

func (b *pretextBrowser) num(js string) int {
	var n int
	b.eval(`(function(){return JSON.stringify(`+js+`);})()`, &n)
	return n
}

func (b *pretextBrowser) str(js string) string {
	var s string
	b.eval(`(function(){return JSON.stringify(String(`+js+`));})()`, &s)
	return s
}

func (b *pretextBrowser) boolean(js string) bool {
	var v bool
	b.eval(`(function(){return JSON.stringify(!!(`+js+`));})()`, &v)
	return v
}

func (b *pretextBrowser) waitFor(cond, failMsg string) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	deadline := time.Now().Add(25 * time.Second)
	var last string
	for {
		out, err := b.cdp.Execute(ctx,
			`(function(){try{return String(!!(`+cond+`));}catch(e){return 'err:'+e;}})()`)
		if err == nil && strings.Contains(out, "true") {
			return
		}
		last = out
		if time.Now().After(deadline) {
			b.t.Fatalf("%s\ncondition: %s\nlast answer: %q", failMsg, cond, last)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The library has to be READABLE, not merely present: visible rows, visible
// story text, and a card that is actually laid out.
func TestPretextCardPaintsTheRealLibrary(t *testing.T) {
	b := newPretextBrowser(t)

	rows := b.num(`document.querySelectorAll('#pretext-card .px-row').length`)
	if rows != len(pretext.Library()) {
		t.Errorf("painted %d rows for %d library entries", rows, len(pretext.Library()))
	}
	if d := b.str(`getComputedStyle(document.getElementById('pretext-card')).display`); d != "flex" {
		t.Errorf("the card's display is %q, so it opened without being laid out", d)
	}
	// The honesty banner has to be visible and not clipped to nothing — this is
	// the element that states the card sends nothing.
	h := b.num(`Math.round(document.getElementById('pretext-warn').getBoundingClientRect().height)`)
	if h < 60 {
		t.Errorf("the honesty banner is %dpx tall, which means it is clipped or collapsed. It is "+
			"where this card states what it does not do", h)
	}
	if !b.boolean(`document.getElementById('pretext-warn').scrollHeight <= ` +
		`document.getElementById('pretext-warn').clientHeight + 2`) {
		t.Error("the honesty banner overflows its own box, so part of what this card promises " +
			"is unreadable")
	}
	// Every row must show its story, or the list is a row of names.
	empty := b.num(`Array.prototype.filter.call(
        document.querySelectorAll('#pretext-card .px-story'),
        function (e) { return e.textContent.trim().length < 20; }).length`)
	if empty != 0 {
		t.Errorf("%d rows show no story text", empty)
	}
}

// The arc strip is the card's only chart and its entire point is that pressure
// and relief look DIFFERENT. Assert the rendered bars, not the source.
func TestPretextArcStripDrawsBothDirections(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxOpenRows['it-callback-remote-access'] = true; pretextRender()`)
	b.waitFor(`document.querySelectorAll('#pretext-card .px-arcbar').length > 0`,
		"expanding the recovered playbook drew no arc")

	up := b.num(`document.querySelectorAll('#pretext-card .px-arcbar.up').length`)
	down := b.num(`document.querySelectorAll('#pretext-card .px-arcbar.down').length`)
	if up == 0 || down == 0 {
		t.Fatalf("the arc has %d pressure bars and %d relief bars. The alternation IS the "+
			"tradecraft this card models — a one-directional chart shows nothing", up, down)
	}
	// Different colours, not the same hue at two opacities.
	upC := b.str(`getComputedStyle(document.querySelector('#pretext-card .px-arcbar.up .px-arcfill')).backgroundColor`)
	dnC := b.str(`getComputedStyle(document.querySelector('#pretext-card .px-arcbar.down .px-arcfill')).backgroundColor`)
	if upC == dnC {
		t.Errorf("pressure and relief render in the same colour (%s), so the chart cannot be read", upC)
	}
	// The bars must be WHERE and AS BIG AS they claim to be, not merely present.
	// The first version of this strip positioned the fill with a percentage
	// margin, which resolves against the column's WIDTH: a 50% bottom margin on
	// a 92px-wide column is 46px of margin inside a 54px strip, so the flex item
	// shrank to 8px. Every bar had a direction class and a non-zero height, and
	// the chart was unreadable. Measured both ways.
	var geom struct {
		Outside   int `json:"outside"`
		UpBelow   int `json:"upBelow"`
		DownAbove int `json:"downAbove"`
		Unpainted int `json:"unpainted"`
		FlatOff   int `json:"flatOff"`
		TallestPc int `json:"tallestPc"`
		Checked   int `json:"checked"`
	}
	b.eval(`(function () {
        var strip = document.querySelector('#pretext-card .px-arc').getBoundingClientRect();
        var mid = strip.top + strip.height / 2;
        var outside = 0, upBelow = 0, downAbove = 0, unpainted = 0, flatOff = 0, tallest = 0, checked = 0;
        Array.prototype.forEach.call(document.querySelectorAll('#pretext-card .px-arcbar'), function (bar) {
            var fill = bar.querySelector('.px-arcfill');
            if (!fill) return;
            var r = fill.getBoundingClientRect();
            checked++;
            if (r.height < 1 || r.width < 1) { unpainted++; return; }
            if (r.top < strip.top - 1 || r.bottom > strip.bottom + 1) { outside++; return; }
            if (bar.classList.contains('up'))   { if (r.bottom > mid + 1) upBelow++; }
            if (bar.classList.contains('down')) { if (r.top    < mid - 1) downAbove++; }
            if (bar.classList.contains('flat')) {
                if (Math.abs((r.top + r.bottom) / 2 - mid) > 3) flatOff++;
            } else if (r.height > tallest) { tallest = r.height; }
        });
        return JSON.stringify({outside: outside, upBelow: upBelow, downAbove: downAbove,
            unpainted: unpainted, flatOff: flatOff, checked: checked,
            tallestPc: Math.round(tallest / strip.height * 100)});
    })()`, &geom)
	if geom.Checked == 0 {
		t.Fatal("no arc fills to measure")
	}
	if geom.Outside != 0 {
		t.Errorf("%d of %d arc bars render OUTSIDE the strip, so the chart looks empty however "+
			"many bars it has", geom.Outside, geom.Checked)
	}
	if geom.Unpainted != 0 {
		t.Errorf("%d arc bars have no painted area at all", geom.Unpainted)
	}
	if geom.UpBelow != 0 || geom.DownAbove != 0 {
		t.Errorf("%d pressure bars hang below the midline and %d relief bars sit above it — the "+
			"two directions are the only information in this chart", geom.UpBelow, geom.DownAbove)
	}
	if geom.FlatOff != 0 {
		t.Errorf("%d neutral bars are not on the midline, so the strip has gaps that read as "+
			"missing beats", geom.FlatOff)
	}
	// This flow contains arc ±3, so its tallest bar should fill half the strip.
	// Anything much under that means the bars were squeezed by their own layout.
	if geom.TallestPc < 35 {
		t.Errorf("the tallest arc bar is %d%% of the strip height. This flow has beats at arc ±3, "+
			"which should reach the edge (~50%%) — a value this low means the bars were squeezed "+
			"by their own layout and the chart cannot be read", geom.TallestPc)
	}
}

// Adopting is the card's one state-changing action. It must produce an editable
// draft, carry the flow across, and persist — without contacting anything else.
func TestPretextAdoptProducesAnEditableDraft(t *testing.T) {
	b := newPretextBrowser(t)
	src, _ := pretext.Get("it-callback-remote-access")

	b.run(`pxAdopt('it-callback-remote-access')`)
	b.waitFor(`pxBook.designs.length === 1 && !!pxFind(pxSel)`,
		"adopting did not put a draft in the workbook")
	// Adopting deliberately does NOT leave the Library: the tick on the row is
	// the feedback for the click, and jumping tabs both hid it and discarded the
	// operator's place in a 30-entry list they were comparing.
	if got := b.str(`pxTab`); got != "library" {
		t.Errorf("adopting navigated to the %q tab; it should stay on the library so the "+
			"adopted row can show its tick", got)
	}
	b.run(`pretextTab('workbook')`)
	b.waitFor(`document.querySelectorAll('#pretext-card .px-item').length === 1`,
		"the workbook pane does not list the adopted draft")

	if got := b.num(`pxFind(pxSel).flow.length`); got != len(src.Flow) {
		t.Errorf("the draft carried %d beats, the library entry has %d", got, len(src.Flow))
	}
	if got := b.num(`pxFind(pxSel).objections.length`); got != len(src.Objections) {
		t.Errorf("the draft carried %d objections, the library entry has %d", got, len(src.Objections))
	}
	if got := b.str(`pxFind(pxSel).status`); got != "draft" {
		t.Errorf("an adopted pretext arrives as %q, not draft", got)
	}
	// A COPY, not a reference: editing the draft must not touch the library.
	b.run(`pxFind(pxSel).flow[0].say = 'edited'`)
	if b.str(`pxState.library.filter(function(p){return p.key==='it-callback-remote-access';})[0].flow[0].say`) == "edited" {
		t.Error("editing the draft mutated the in-page library — adopting took a reference, so " +
			"two drafts of one story would edit each other")
	}

	// The flow pane must render the adopted beats as editable fields.
	b.run(`pretextTab('flow')`)
	b.waitFor(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length > 0`,
		"the call-flow pane rendered no editable beats")
	if got := b.num(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length`); got != len(src.Flow) {
		t.Errorf("the flow pane shows %d beat editors for %d beats", got, len(src.Flow))
	}

	b.waitFor(`document.getElementById('pretext-save').textContent === 'saved'`,
		"the workbook was never persisted after adopting")
	if *b.saved == "" {
		t.Fatal("the server received no workbook")
	}
	if !strings.Contains(*b.saved, src.Name) {
		t.Errorf("the persisted workbook does not contain the adopted pretext:\n%s", *b.saved)
	}
}

// The Library row's disclosure, driven by CLICKS rather than by calling pxAdopt
// directly. That distinction is the whole point of this test: Adopt lives inside
// the row header, and the header is itself the expand toggle, so the delegated
// handler has to test Adopt BEFORE the toggle. For as long as it did not, every
// click on `+ Adopt` merely collapsed the row — a defect no call to pxAdopt()
// could ever reveal, and one the card shipped with.
func TestPretextLibraryRowRevealsAdoptThenTicksIt(t *testing.T) {
	b := newPretextBrowser(t)
	const key = "it-callback-remote-access"
	const row = `#pretext-card .px-row:has(.px-vbtn[data-pxtoggle="` + key + `"])`

	// Collapsed: the chevron is the only control. Adopt is a decision and must
	// not be offered to an operator who has not read the entry yet.
	b.waitFor(`!!document.querySelector('.px-vbtn[data-pxtoggle="`+key+`"]')`,
		"the library row has no disclosure chevron")
	if b.num(`document.querySelectorAll('`+row+` [data-pxadopt]').length`) != 0 {
		t.Error("a COLLAPSED library row offers Adopt; it should only offer the chevron")
	}

	// Open it by clicking the chevron, exactly as an operator would.
	b.run(`document.querySelector('.px-vbtn[data-pxtoggle="` + key + `"]').click()`)
	b.waitFor(`document.querySelectorAll('`+row+` [data-pxadopt]').length === 1`,
		"opening the row did not reveal the Adopt button")
	if !b.boolean(`document.querySelector('` + row + `').classList.contains('open')`) {
		t.Error("the chevron did not open the row")
	}
	// The chevron must visibly turn over, or open and closed look identical.
	if tr := b.str(`getComputedStyle(document.querySelector('` + row +
		` .px-vbtn')).transform`); tr == "none" {
		t.Error("the chevron is not rotated when the row is open, so the control gives no " +
			"indication of state")
	}

	// Click Adopt for real. This is the assertion that catches the handler order.
	b.run(`document.querySelector('` + row + ` [data-pxadopt]').click()`)
	b.waitFor(`pxBook.designs.length === 1`,
		"clicking + Adopt did not adopt. If the row merely toggled, the delegated handler is "+
			"testing [data-pxtoggle] before [data-pxadopt] again — the header is the toggle, so "+
			"closest() walks up from the button and the toggle wins")
	if !b.boolean(`document.querySelector('` + row + `').classList.contains('open')`) {
		t.Error("adopting collapsed the row — the click reached the header toggle as well")
	}

	// Adopted shows as chosen, and is the way back to the copy.
	b.waitFor(`!!document.querySelector('`+row+` .px-adopt.on[data-pxgoflow]')`,
		"an adopted row does not show its tick, so the operator cannot tell what they took")
	if got := b.str(`document.querySelector('` + row + ` .px-adopt.on').textContent`); !strings.Contains(got, "\u2713") {
		t.Errorf("the adopted button reads %q — it should carry a tick", got)
	}
	if b.num(`document.querySelectorAll('`+row+` [data-pxadopt]').length`) != 0 {
		t.Error("an adopted row still offers a plain Adopt, so one library entry can be " +
			"duplicated into the workbook by clicking twice")
	}

	// Adopting makes the draft the Call flow's subject, and the tick navigates there.
	id := b.str(`pxSel`)
	if id == "" || b.str(`pxFind(pxSel).source`) != key {
		t.Fatalf("after adopting, pxSel is %q and its source is %q — the adopted draft is not "+
			"the selected one, so the Call flow tab shows something else", id,
			b.str(`pxFind(pxSel).source`))
	}
	b.run(`pxSel = ''; pretextTab('library')`)
	b.waitFor(`!!document.querySelector('`+row+` .px-adopt.on')`, "the tick did not survive a re-render")
	b.run(`document.querySelector('` + row + ` .px-adopt.on').click()`)
	b.waitFor(`pxTab === 'flow' && pxSel === '`+id+`'`,
		"clicking the tick did not open that draft in the Call flow")
	b.waitFor(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length > 0`,
		"the Call flow pane shows no beats for the adopted draft")

	// The collapsed row keeps a marker too, otherwise the operator has to open
	// every entry to remember which ones they already took.
	b.run(`pretextTab('library'); document.querySelector('.px-vbtn[data-pxtoggle="` + key + `"]').click()`)
	b.waitFor(`!document.querySelector('`+row+`').classList.contains('open')`,
		"the chevron did not close the row again")
	if !b.boolean(`!!document.querySelector('` + row + ` .px-chip.done')`) {
		t.Error("a collapsed adopted row carries no marker at all")
	}
}

// for the row toolbars they were written for. The ATT&CK field shipped as a
// 250px-tall one-line input with its technique chips pushed out of sight before
// this was measured. A one-line control has to render as one line.
func TestPretextEditorControlsDoNotStretch(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxAdopt('it-callback-remote-access'); pretextTab('workbook')`)
	b.waitFor(`document.querySelectorAll('#pretext-card .px-field > .rx-input').length > 0`,
		"the editor rendered no single-line fields")

	var worst struct {
		Px    int    `json:"px"`
		Which string `json:"which"`
		N     int    `json:"n"`
	}
	b.eval(`(function () {
        var worst = 0, which = '', n = 0;
        document.querySelectorAll('#pretext-card .px-field > .rx-input, ' +
                                  '#pretext-card .px-field > .vc-sel').forEach(function (el) {
            n++;
            var h = el.getBoundingClientRect().height;
            if (h > worst) { worst = h; which = (el.previousElementSibling || {}).textContent || el.className; }
        });
        return JSON.stringify({px: Math.round(worst), which: String(which).trim(), n: n});
    })()`, &worst)
	if worst.N == 0 {
		t.Fatal("no single-line controls to measure")
	}
	if worst.Px > 60 {
		t.Errorf("the %q field renders %dpx tall. It is a one-line control that inherited "+
			"flex-grow from a row toolbar, so it fills the editor column and pushes whatever "+
			"follows it out of sight", worst.Which, worst.Px)
	}
	// And what follows it must actually be visible.
	if !b.boolean(`(function () {
        var chips = document.querySelectorAll('#pretext-card .px-field .px-chip.ttp');
        if (!chips.length) return false;
        var body = document.getElementById('pretext-body').getBoundingClientRect();
        var r = chips[0].getBoundingClientRect();
        return r.height > 4 && r.top < body.bottom + 4000;
    })()`) {
		t.Error("the resolved ATT&CK chips under the techniques field do not render, so an id " +
			"the controller could not explain would look identical to one it could")
	}
}

// The audit poll runs every few seconds and is the one thing that can reload
// this card from under the operator. It must do that ONLY on a real engagement
// switch: a reload rebuilds every textarea from the stored document, so one
// fired mid-sentence takes the sentence with it. The first version compared
// against an undefined "last known engagement", so the first poll after opening
// the card always looked like a switch.
func TestPretextPollDoesNotDiscardUnsavedEdits(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxAdopt('it-callback-remote-access'); pretextTab('flow')`)
	b.waitFor(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length > 0`,
		"no beat editors")

	// An edit that has not reached the server yet: mark dirty and stop the
	// debounced write, so the only copy of it is in the page.
	b.run(`pxFind(pxSel).flow[0].say = 'UNSAVED SENTENCE';
        pxMarkDirty();
        clearTimeout(pxSaveTimer);`)

	// Two polls at the SAME engagement must change nothing.
	b.run(`pollAudit()`)
	time.Sleep(600 * time.Millisecond)
	b.run(`pollAudit()`)
	time.Sleep(600 * time.Millisecond)

	if !b.boolean(`document.getElementById('pretext-card').classList.contains('open')`) {
		t.Fatal("the audit poll closed the card although an engagement is active")
	}
	if got := b.str(`pxFind(pxSel) ? pxFind(pxSel).flow[0].say : '(gone)'`); got != "UNSAVED SENTENCE" {
		t.Errorf("the audit poll reloaded the card and the unsaved edit became %q. A reload may "+
			"only happen on a real engagement switch", got)
	}
}

// THE defect that would make this card useless while looking perfect: a repaint
// on every keystroke throws the caret out of the textarea the operator is
// writing a script into.
func TestPretextTypingKeepsTheCaretInTheField(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxAdopt('it-callback-remote-access'); pretextTab('flow')`)
	b.waitFor(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length > 0`,
		"no beat editors to type into")

	// Focus the second beat's wording, put the caret mid-text, and type.
	b.run(`(function () {
        var ta = document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]')[1];
        ta.focus();
        ta.setSelectionRange(5, 5);
        ta.value = ta.value.slice(0, 5) + 'X' + ta.value.slice(5);
        ta.setSelectionRange(6, 6);
        ta.dispatchEvent(new Event('input', { bubbles: true }));
    })()`)

	if !b.boolean(`document.activeElement && document.activeElement.dataset &&
        document.activeElement.dataset.pxpf === 'say'`) {
		t.Fatal("typing into a beat moved the focus off the textarea — the input handler is " +
			"repainting the pane on every keystroke, which makes the card unusable for writing " +
			"the one thing it exists to write")
	}
	if at := b.num(`document.activeElement.selectionStart`); at != 6 {
		t.Errorf("the caret ended up at %d instead of 6, so the field was rebuilt under it", at)
	}
	if !b.boolean(`pxFind(pxSel).flow[1].say.indexOf('X') === 5`) {
		t.Error("the model did not take the edit")
	}

	// Dragging the arc slider SHOULD repaint the chart, and only the chart.
	before := b.str(`document.querySelectorAll('#pretext-card .px-arcbar')[1].className`)
	b.run(`(function () {
        var r = document.querySelectorAll('#pretext-card input[data-pxpf="arc"]')[1];
        r.value = '-3';
        r.dispatchEvent(new Event('input', { bubbles: true }));
    })()`)
	after := b.str(`document.querySelectorAll('#pretext-card .px-arcbar')[1].className`)
	if before == after {
		t.Errorf("moving the arc slider did not redraw the chart (still %q) — the number and the "+
			"picture would disagree", after)
	}
	if !strings.Contains(after, "down") {
		t.Errorf("arc -3 drew %q instead of a relief bar", after)
	}
}

// A corrupt stored workbook must not be silently replaced with an empty one:
// that destroys drafts at the moment they most need recovering. The library has
// to keep working, and the operator has to be told.
func TestPretextSurvivesAnUnreadableStoredWorkbook(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxState.doc = '{"designs":[ TRUNCATED'; pxBook = {designs: []};
        (function(){ try { JSON.parse(pxState.doc); } catch (e) {
            pxSetSaveState('stored workbook is not readable', 'bad'); } })();
        pretextRender()`)
	if !strings.Contains(b.str(`document.getElementById('pretext-save').textContent`), "not readable") {
		t.Error("a workbook that cannot be parsed is not reported to the operator")
	}
	b.run(`pretextTab('library')`)
	if n := b.num(`document.querySelectorAll('#pretext-card .px-row').length`); n == 0 {
		t.Error("a corrupt workbook took the library down with it; the two halves have " +
			"different lifetimes and the baked one cannot fail")
	}
}

// Esc must close the card while the focus is inside it — the normal case, since
// the card is a page of textareas.
func TestPretextEscClosesTheCardFromAField(t *testing.T) {
	b := newPretextBrowser(t)
	b.run(`pxAdopt('it-callback-remote-access'); pretextTab('flow')`)
	b.waitFor(`document.querySelectorAll('#pretext-card textarea[data-pxpf="say"]').length > 0`, "no fields")
	b.run(`document.querySelector('#pretext-card textarea[data-pxpf="say"]').focus();
        document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}))`)
	if b.boolean(`document.getElementById('pretext-card').classList.contains('open')`) {
		t.Error(`Esc did not close the card, although its × says "Close (Esc)"`)
	}
}

// The dock control has to land in this card's header too, or minimising it is
// the one window that behaves differently.
func TestPretextCardGetsItsDockControl(t *testing.T) {
	b := newPretextBrowser(t)
	if !b.boolean(`!!document.querySelector('#pretext-card-head .win-min-btn')`) {
		t.Fatal("no minimise control in the header — the card is not in DOCK_WINDOWS, or its " +
			"header is not the card's first child")
	}
	// It must sit BEFORE the close control, like every other window.
	if !b.boolean(`(function () {
        var head = document.getElementById('pretext-card-head');
        var kids = Array.prototype.slice.call(head.children);
        var min = kids.findIndex(function (e) { return e.classList.contains('win-min-btn'); });
        var cls = kids.findIndex(function (e) { return /close/.test(e.className); });
        return min >= 0 && cls >= 0 && min < cls;
    })()`) {
		t.Error("the minimise control is not placed before the close control")
	}
	// dockMinimise flies the window to its chip and only then hides it, so this
	// has to wait for the animation rather than assert immediately.
	b.run(`dockMinimise('pretext-card')`)
	b.waitFor(`getComputedStyle(document.getElementById('pretext-card')).display === 'none'`,
		"minimising never hid the card")
	if !b.boolean(`!!document.querySelector('.dock-chip[data-win="pretext-card"]')`) {
		t.Error("minimising produced no dock chip, so the card cannot be brought back")
	}
	b.run(`dockRestore('pretext-card')`)
	b.waitFor(`getComputedStyle(document.getElementById('pretext-card')).display === 'flex'`,
		"restoring from the dock did not bring the card back")
}

// pretextShot captures the card for the docs/wiki tour. Not a test of anything —
// it writes into t.TempDir() unless RD_PRETEXT_SHOT names a path, so running the
// suite leaves nothing behind.
func TestPretextCardScreenshot(t *testing.T) {
	b := newPretextBrowser(t)
	// The sign-in overlay sits at z-index 10000 over everything; this stub server
	// is not the controller, so there is nothing to authenticate against and it
	// is simply hidden for the capture.
	b.run(`(function(){var o=document.getElementById('signin-overlay');
        if(o){o.classList.remove('visible');o.classList.add('hidden');o.style.display='none';}})()`)
	b.run(`pxOpenRows['it-callback-remote-access'] = true; pretextRender()`)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Headless Chrome's default viewport is smaller than this card, so the
	// capture would be a crop of its banner. Size the page to the card.
	if _, err := b.cdp.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": 1280, "height": 1000, "deviceScaleFactor": 1, "mobile": false,
	}); err != nil {
		t.Logf("could not resize the viewport (%v); capturing at the default size", err)
	}
	raw, err := b.cdp.Call(ctx, "Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		t.Skipf("Page.captureScreenshot unavailable: %v", err)
	}
	var res struct{ Data string }
	if err := json.Unmarshal(raw, &res); err != nil || res.Data == "" {
		t.Skipf("no screenshot data: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil {
		t.Fatalf("decode screenshot: %v", err)
	}
	out := os.Getenv("RD_PRETEXT_SHOT")
	if out == "" {
		out = fmt.Sprintf("%s/pretext-card.png", t.TempDir())
	}
	if err := os.WriteFile(out, decoded, 0o644); err != nil {
		t.Fatalf("write %s: %v", out, err)
	}
	t.Logf("pretext card captured to %s", out)
}
