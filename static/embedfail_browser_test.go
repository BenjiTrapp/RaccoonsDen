package static

// AN EMBEDDED CARD THAT CANNOT LOAD MUST SAY SO, AND MUST BE RETRYABLE.
//
// The console embeds several tools (Evasion Profile Builder, file browser, SMB,
// RDP viewer) as iframes. The veil over each was hidden on the iframe's `load`
// event, and the lazy-load branch was guarded by `if (!frame.src)`.
//
// Together those produced a card that could get stuck forever. If the first
// attempt did not finish — the controller restarting, a dropped forward, a
// response cut off mid-body (the evasion page is 432 KB) — then `load` never
// fired, so the veil stayed up; and `frame.src` was set, so every later open
// took the other branch and did nothing. The card spun, claimed to be loading,
// and only a full reload of the console cleared it.
//
// This was MEASURED in the live console before the fix: after one failed load,
// two further openEmbed('evasion') calls left src on the failed URL and the veil
// without its `hidden` class.
//
// Asserting over the HTML as text cannot catch this: the old code contained the
// word "load", an addEventListener and a veil, and read perfectly well. Only
// running it shows that a failure is permanent. So this test serves a page that
// really fails and drives a real browser.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

type embedBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
	url string
}

// newEmbedBrowser serves the console and, at /evasion, a handler whose
// behaviour the test controls.
func newEmbedBrowser(t *testing.T, evasion http.HandlerFunc) *embedBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/evasion", evasion)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(GraphHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-embedfailtest")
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

	b := &embedBrowser{t: t, cdp: cdp, url: srv.URL}
	b.load()
	return b
}

func (b *embedBrowser) load() {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := b.cdp.NavigateTo(ctx, b.url+"/"); err != nil {
		b.t.Fatalf("navigate: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := b.cdp.Execute(ctx,
			`(function(){try{return String(typeof openEmbed==='function' &&`+
				`typeof retryEmbed==='function');}catch(e){return 'err:'+e;}})()`)
		if err == nil && strings.Contains(out, "true") {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("openEmbed/retryEmbed never appeared in the page (last %q, err %v)", out, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (b *embedBrowser) eval(js string, v any) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, js)
	if err != nil {
		b.t.Fatalf("eval failed: %v\njs: %s", err, js)
	}
	if v == nil {
		return
	}
	if err := json.Unmarshal([]byte(out), v); err != nil {
		b.t.Fatalf("eval returned %q, not JSON: %v\njs: %s", out, err, js)
	}
}

// embedState is what the browser reports about one embedded card.
type embedState struct {
	State    string `json:"state"`
	VeilHid  bool   `json:"veilHidden"`
	VeilText string `json:"veilText"`
	HasRetry bool   `json:"hasRetry"`
	Src      string `json:"src"`
}

func (b *embedBrowser) stateOf(which string) embedState {
	var st embedState
	b.eval(`(function(){
		var d = EMBED_DEFS['`+which+`'];
		var f = document.getElementById(d.frame);
		var v = document.getElementById(d.veil);
		return JSON.stringify({
			state: EMBED_STATE['`+which+`'] || '',
			veilHidden: v ? v.classList.contains('hidden') : false,
			veilText: v ? (v.textContent || '').replace(/\s+/g,' ').trim() : '',
			hasRetry: v ? !!v.querySelector('button[onclick*="retryEmbed"]') : false,
			src: f ? f.src : ''
		});
	})()`, &st)
	return st
}

// waitFor polls until the card reaches one of the given states, or fails with
// what it saw instead. A CONDITION, not a sleep: the whole point is that one
// path here takes 12 s by design.
func (b *embedBrowser) waitFor(which string, timeout time.Duration, states ...string) embedState {
	b.t.Helper()
	deadline := time.Now().Add(timeout)
	var st embedState
	for {
		st = b.stateOf(which)
		for _, want := range states {
			if st.State == want {
				return st
			}
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the %s card never reached %v within %s; it is %q "+
				"(veil hidden=%v, text %q)", which, states, timeout, st.State,
				st.VeilHid, st.VeilText)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// A PAGE THAT NEVER FINISHES MUST NOT LEAVE THE CARD CLAIMING TO LOAD.
//
// The handler writes a Content-Length it never satisfies and then hangs. That
// fires NEITHER `load` NOR `error` — the browser goes on parsing a document
// that will never be complete, which is why the clock has to exist.
func TestAnEmbeddedPageThatNeverFinishesSaysSoInsteadOfSpinningForever(t *testing.T) {
	// THE HANDLER MUST BE RELEASABLE, AND IN THE RIGHT ORDER.
	//
	// httptest.Server.Close WAITS for outstanding requests. Registering the
	// release before newEmbedBrowser (which registers srv.Close) deadlocked the
	// test: cleanups run last-registered-first, so Close ran first and waited
	// for a handler that only the later cleanup would free. Measured as a 900 s
	// timeout with no output — a third outcome, neither pass nor fail.
	//
	// So the handler also watches the request context, and the release is
	// registered AFTER the fixture.
	hang := make(chan struct{})

	b := newEmbedBrowser(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", "500000")
		w.WriteHeader(200)
		w.Write([]byte("<!DOCTYPE html><html><body>partial"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-hang: // the test is finished with us
		case <-r.Context().Done(): // the browser or the server gave up
		}
	})
	t.Cleanup(func() { close(hang) })

	b.eval(`(function(){openEmbed('evasion');return "null";})()`, nil)

	// It is loading at first, which is honest.
	st := b.stateOf("evasion")
	if st.State != "loading" {
		t.Fatalf("the card did not even start loading: %+v", st)
	}

	// And within the timeout it stops claiming to.
	st = b.waitFor("evasion", 25*time.Second, "failed", "ready")
	if st.State == "ready" {
		t.Fatal("a truncated response was reported as a successful load, so the card " +
			"shows an incomplete page as if it were the tool")
	}

	if st.VeilHid {
		t.Error("the veil was hidden over a page that never loaded; an empty card is a " +
			"worse lie than a spinner")
	}
	if !st.HasRetry {
		t.Error("there is no way to try again, so the operator's only recourse is to " +
			"reload the whole console — which is exactly what the old behaviour forced")
	}
	// The message says WHY, and names the symptom that makes the clock necessary.
	if !strings.Contains(st.VeilText, "did not load") {
		t.Errorf("the card does not say it failed: %q", st.VeilText)
	}
	if !strings.Contains(st.VeilText, "neither load nor error") {
		t.Errorf("the message does not explain why a clock was needed: %q", st.VeilText)
	}
}

// A REFUSED CONNECTION IS REPORTED, AND A LATER OPEN RETRIES.
//
// This is the case that actually bit: the controller restarts while the console
// is open, the operator clicks the tool, the load fails — and before the fix,
// every subsequent click did nothing at all.
func TestAFailedEmbedRetriesOnTheNextOpenInsteadOfStayingStuck(t *testing.T) {
	var serve atomicBool
	b := newEmbedBrowser(t, func(w http.ResponseWriter, r *http.Request) {
		if !serve.get() {
			// Hijack and close without a response: what a restarting
			// controller behind a forward actually does.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "down", 502)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<!DOCTYPE html><html><body>the evasion builder</body></html>"))
	})

	b.eval(`(function(){openEmbed('evasion');return "null";})()`, nil)
	st := b.waitFor("evasion", 25*time.Second, "failed", "ready")
	// MEASURED: headless Chrome fires `load` for its OWN error page after a
	// dropped connection, and never fires `error`. So believing `load` reported
	// this as a successful load and took the veil off "this site can't be
	// reached". The distinguishing signal is that contentDocument is null.
	if st.State != "failed" {
		t.Fatalf("a dropped connection was not reported as a failure: %+v — the "+
			"browser fires `load` for its own error page, so `load` alone is not "+
			"proof that anything loaded", st)
	}

	// THE CARD IS STILL RETRYABLE, which is the whole defect. Before the fix
	// `frame.src` was set, so this call took the other branch and did nothing.
	serve.set(true)
	b.eval(`(function(){openEmbed('evasion');return "null";})()`, nil)
	st = b.waitFor("evasion", 25*time.Second, "ready", "failed")
	if st.State != "ready" {
		t.Fatalf("opening the card again did not load the now-working page: %+v — "+
			"one failed attempt therefore makes the tool unreachable until the whole "+
			"console is reloaded", st)
	}
	if !st.VeilHid {
		t.Error("the page loaded but the veil is still over it")
	}

	// The explicit retry button does the same from a failed state.
	b.eval(`(function(){retryEmbed('evasion');return "null";})()`, nil)
	st = b.waitFor("evasion", 25*time.Second, "ready", "failed")
	if st.State != "ready" {
		t.Errorf("retryEmbed did not reload the page: %+v", st)
	}
}

// THE FAILURE CARD'S BUTTONS ARE ACTUALLY STYLED.
//
// They carry class="em-btn", and the rule for it was scoped to `.embed-head
// .em-btn` — so inside the veil they rendered as DEFAULT BROWSER BUTTONS: white
// background, system font, a style that appears nowhere else in this console.
// Found by looking at the screenshot, not by any assertion, because a class name
// that matches no rule produces no error at all.
//
// Asserting the class name is therefore worthless here. This asks the browser
// what it actually painted.
func TestTheFailureCardsButtonsAreStyledAndNotDefaultBrowserButtons(t *testing.T) {
	b := newEmbedBrowser(t, func(w http.ResponseWriter, r *http.Request) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	})
	b.eval(`(function(){openEmbed('evasion');return "null";})()`, nil)
	st := b.waitFor("evasion", 25*time.Second, "failed", "ready")
	if st.State != "failed" {
		t.Fatalf("the card did not fail, so there is no button to check: %+v", st)
	}

	var got struct {
		Count      int    `json:"count"`
		Background string `json:"background"`
		Font       string `json:"font"`
		Border     string `json:"border"`
	}
	b.eval(`(function(){
		var btns = document.getElementById('evasion-loading')
			.querySelectorAll('button.em-btn');
		if (!btns.length) return JSON.stringify({count:0});
		var cs = getComputedStyle(btns[0]);
		return JSON.stringify({
			count: btns.length,
			background: cs.backgroundColor,
			font: cs.fontFamily,
			border: cs.borderTopWidth + ' ' + cs.borderTopStyle
		});
	})()`, &got)

	if got.Count < 2 {
		t.Fatalf("the failure card has %d buttons; it needs both a retry and an "+
			"escape to a real tab", got.Count)
	}
	// A DEFAULT BUTTON HAS AN OPAQUE LIGHT BACKGROUND. The console's own is
	// transparent, so this is the assertion that separates "styled" from
	// "class name that matches nothing".
	if !strings.Contains(got.Background, "rgba(0, 0, 0, 0)") &&
		!strings.Contains(got.Background, "transparent") {
		t.Errorf("the button's background is %q, not transparent — the .em-btn rule "+
			"is not reaching it, so it renders as a default browser button in a "+
			"console that has none", got.Background)
	}
	if !strings.Contains(strings.ToLower(got.Font), "mono") {
		t.Errorf("the button's font is %q; every control in this console is "+
			"monospaced, so this one was not styled", got.Font)
	}
	if strings.HasPrefix(got.Border, "0px") || strings.Contains(got.Border, "none") {
		t.Errorf("the button has no border (%q), which the console's buttons all have",
			got.Border)
	}
}

// A WORKING PAGE STILL JUST WORKS. A failure path that broke the normal case
// would be a poor trade, and this is the assertion that notices.
func TestAWorkingEmbeddedPageHidesTheVeil(t *testing.T) {
	b := newEmbedBrowser(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<!DOCTYPE html><html><body>builder</body></html>"))
	})
	b.eval(`(function(){openEmbed('evasion');return "null";})()`, nil)
	st := b.waitFor("evasion", 25*time.Second, "ready", "failed")
	if st.State != "ready" {
		t.Fatalf("a page that serves fine was reported as %q: %+v", st.State, st)
	}
	if !st.VeilHid {
		t.Error("the veil stayed over a page that loaded")
	}
	if st.HasRetry {
		t.Error("a working page shows a retry button")
	}
}

// atomicBool is a tiny guard so the handler and the test can disagree about
// whether the server is up without racing.
type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (a *atomicBool) get() bool  { a.mu.Lock(); defer a.mu.Unlock(); return a.v }
func (a *atomicBool) set(v bool) { a.mu.Lock(); defer a.mu.Unlock(); a.v = v }
