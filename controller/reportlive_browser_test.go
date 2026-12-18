//go:build !nosqlite

package main

// TWO BROWSER TABS, TYPING AT EACH OTHER, THROUGH THE REAL SERVER.
//
// Everything below this test is already covered: pkg/rga converges,
// static/rga_conformance_test.go proves the two implementations agree, and
// controller/reportlive_test.go drives the socket from Go. What none of them
// can show is whether the EDITOR actually uses any of it — whether a keystroke
// in a textarea becomes an operation, whether the other tab's textarea updates,
// and whether the caret survives a remote edit.
//
// That last one is the defect worth the cost of this test. An editor that
// throws the caret to position zero whenever a colleague types is useless for
// its purpose and looks perfect in a screenshot.
//
// It skips with a reason under -short and without Chrome.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/reportdoc"
	"internal/sync-mesh/pkg/store"
	"internal/sync-mesh/pkg/tunnel"
	"internal/sync-mesh/static"
)

// liveTab is one browser tab with the Report Writer open.
type liveTab struct {
	t   *testing.T
	cdp *tunnel.CDPClient
}

func (tb *liveTab) eval(js string) string {
	tb.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := tb.cdp.Execute(ctx, js)
	if err != nil {
		tb.t.Fatalf("eval: %v\njs: %.200s", err, js)
	}
	return out
}

func (tb *liveTab) waitFor(cond, why string) {
	tb.t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(tb.eval(cond), "true") {
			return
		}
		time.Sleep(120 * time.Millisecond)
	}
	tb.t.Fatalf("never became true: %s\n%s", cond, why)
}

// TestTwoTabsCoEditTheSameChapter is the end-to-end check of Layer 4.
func TestTwoTabsCoEditTheSameChapter(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	withReportEngagement(t)
	createProject(t, `{"company":"Live GmbH"}`)
	const path = "content/40-narrative.tex"

	// The real console: the real page, the real report API, the real socket.
	mux := newTestMux(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// TWO SEPARATE BROWSERS, not two attachments to one.
	//
	// The first version of this test attached a second CDP client to the same
	// Chrome and got the same page — so "two tabs" were one tab navigated
	// twice, sharing storage and a socket. It failed on the replica label being
	// identical, which is how the real defect behind it was found: Chrome's
	// "duplicate tab" copies sessionStorage, so storing the label there gave
	// two replicas one identifier space. The label is now minted per page load
	// and this test uses two independent browsers, which is what two operators
	// on two machines actually are.
	open := func(label string) *liveTab {
		port, proc, profileDir, err := tunnel.LaunchHeadless("rd-colive-" + label)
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
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		t.Cleanup(cancel)
		cdp := tunnel.NewCDPClient(port)
		if err := cdp.Connect(ctx); err != nil {
			t.Skipf("could not attach to Chrome: %v", err)
		}
		t.Cleanup(func() { _ = cdp.Close() })
		if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
			t.Fatalf("%s: navigate: %v", label, err)
		}
		tb := &liveTab{t: t, cdp: cdp}
		tb.waitFor(`typeof rwOpen === 'function' && typeof RGA === 'object'`,
			label+": the page never defined rwOpen or RGA — if the inline JS threw "+
				"before DOMContentLoaded every later definition is lost")
		tb.eval(`rwOpen()`)
		tb.waitFor(`rwFiles && rwFiles.length > 0`, label+": the project never loaded")
		tb.eval(fmt.Sprintf(`rwShow(%q)`, path))
		tb.waitFor(`rwLive.state === 'live' && rwLive.doc !== null && rwLive.file === `+
			fmt.Sprintf("%q", path),
			label+": the live session never opened. The socket is /ws/report; a 409 "+
				"means the engagement gate refused it")
		return tb
	}

	a := open("tab-a")
	b := open("tab-b")

	// Each tab has its own replica identity: two tabs are two replicas, and
	// sharing one would mint colliding character identifiers.
	siteA := strings.Trim(a.eval(`rwSiteID()`), `"`)
	siteB := strings.Trim(b.eval(`rwSiteID()`), `"`)
	if siteA == siteB || siteA == "" {
		t.Fatalf("both tabs claim the same replica id (%q / %q)", siteA, siteB)
	}

	// Tab A types at the front, the way a person does: set the value and fire
	// the input event the editor listens on.
	a.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		ta.value = 'ALPHA ' + ta.value;
		ta.dispatchEvent(new Event('input'));
	})()`)

	// Tab B must see it, in its TEXTAREA — not merely in its replica.
	b.waitFor(`document.getElementById('rw-ta').value.indexOf('ALPHA ') === 0`,
		"tab B never received tab A's insert in the textarea")

	// Now B types at the END and A must see that, which exercises the other
	// direction and a different anchor.
	b.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		ta.value = ta.value + '\nBRAVO';
		ta.dispatchEvent(new Event('input'));
	})()`)
	a.waitFor(`document.getElementById('rw-ta').value.indexOf('BRAVO') > 0`,
		"tab A never received tab B's append")

	// THE TWO REPLICAS MUST AGREE, character for character.
	textA := a.eval(`document.getElementById('rw-ta').value`)
	textB := b.eval(`document.getElementById('rw-ta').value`)
	if textA != textB {
		t.Fatalf("the two tabs show different text:\n  A: %.120s\n  B: %.120s", textA, textB)
	}

	// THE CARET MUST SURVIVE A REMOTE EDIT. Put A's caret in the middle, have B
	// insert before it, and check A's caret still sits on the same character.
	a.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		ta.focus();
		ta.setSelectionRange(30, 30);
		window.__charBefore = ta.value.slice(0, 30).slice(-12);
	})()`)
	b.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		ta.value = 'XX' + ta.value;
		ta.dispatchEvent(new Event('input'));
	})()`)
	a.waitFor(`document.getElementById('rw-ta').value.indexOf('XX') === 0`,
		"tab A never received the remote insert before its caret")
	same := a.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		return String(ta.value.slice(0, ta.selectionStart).slice(-12) === window.__charBefore);
	})()`)
	if !strings.Contains(same, "true") {
		pos := a.eval(`String(document.getElementById('rw-ta').selectionStart)`)
		t.Errorf("a remote insert moved tab A's caret off its character (now at %s) — "+
			"an editor that does this is useless while looking perfect in a screenshot", pos)
	}

	// Presence: each tab knows the other is there. This is the only mitigation
	// available for the one thing a CRDT cannot do — converge intent.
	a.waitFor(`rwLive.peers.filter(function(p){return p.site !== rwSiteID();}).length >= 1`,
		"tab A never saw tab B in the presence list")
	if ind := a.eval(`document.getElementById('rw-live').textContent`); !strings.Contains(ind, "live") {
		t.Errorf("the live indicator does not say the pane is live: %q", ind)
	}

	// And the text reached the store, where the compiler reads it.
	s := getStore()
	deadline := time.Now().Add(8 * time.Second)
	for {
		f, err := s.ReportFile(path)
		if err == nil && strings.Contains(f.Body, "ALPHA") && strings.Contains(f.Body, "BRAVO") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the co-edited text never reached report_files.body")
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// A generated file must open read-only in the live session too, and typing
// into it must not produce operations.
func TestTabRefusesToCoEditAGeneratedFile(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}
	withReportEngagement(t)
	createProject(t, "")

	mux := newTestMux(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-colive-ro")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	defer func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to Chrome: %v", err)
	}
	defer cdp.Close()
	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}
	tb := &liveTab{t: t, cdp: cdp}
	tb.waitFor(`typeof rwOpen === 'function'`, "the page never loaded")
	tb.eval(`rwOpen()`)
	tb.waitFor(`rwFiles && rwFiles.length > 0`, "the project never loaded")
	tb.eval(`rwShow("generated/findings.tex")`)
	tb.waitFor(`rwLive.file === 'generated/findings.tex'`, "the session never opened")

	if ro := tb.eval(`String(rwLive.readOnly)`); !strings.Contains(ro, "true") {
		t.Error("a generated file was not marked read-only in the live session")
	}
	if ro := tb.eval(`String(document.getElementById('rw-ta').readOnly)`); !strings.Contains(ro, "true") {
		t.Error("the textarea is editable for a generated file")
	}
	// rwLiveEdit must decline it even if something did fire an input event.
	if out := tb.eval(`String(rwLiveEdit())`); !strings.Contains(out, "false") {
		t.Error("rwLiveEdit accepted a change to a generated file")
	}
}

// newTestMux serves the real console page and the real report APIs.
func newTestMux(t *testing.T) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	registerReportAPI(mux)
	registerReportCompileAPI(mux)
	registerReportLiveAPI(mux)
	mux.HandleFunc("/static/rga.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write(static.RGAJS)
	})
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, _ *http.Request) {
		// The card is engagement-gated: pollAudit closes every engagement card
		// when no engagement is active, so one has to be reported for the card
		// to stay on screen.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"engagement":"test-eng","total":0,"entries":[]}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(static.GraphHTML)
	})
	return mux
}

// ── the gap that cannot be closed, only shown ──
//
// A CRDT converges CONTENT, not INTENT: two operators rewriting one sentence
// get a sentence neither of them wrote, and no merge rule can prevent it
// because both edits are individually valid. This is not fixable. What is
// fixable is the operator not KNOWING it is about to happen, so the pane warns
// when another caret is in the same paragraph — and stays quiet otherwise,
// because a warning that is always on is furniture.
func TestSameParagraphWarningAppearsAndClears(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	withReportEngagement(t)
	createProject(t, `{"company":"Clash GmbH"}`)
	const path = "content/40-narrative.tex"

	mux := newTestMux(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	open := func(label string) *liveTab {
		port, proc, profileDir, err := tunnel.LaunchHeadless("rd-clash-" + label)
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
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		t.Cleanup(cancel)
		cdp := tunnel.NewCDPClient(port)
		if err := cdp.Connect(ctx); err != nil {
			t.Skipf("could not attach to Chrome: %v", err)
		}
		t.Cleanup(func() { _ = cdp.Close() })
		if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
			t.Fatalf("%s: navigate: %v", label, err)
		}
		tb := &liveTab{t: t, cdp: cdp}
		tb.waitFor(`typeof rwOpen === 'function' && typeof RGA === 'object'`,
			label+": the page never loaded")
		tb.eval(`rwOpen()`)
		tb.waitFor(`rwFiles && rwFiles.length > 0`, label+": the project never loaded")
		tb.eval(fmt.Sprintf(`rwShow(%q)`, path))
		tb.waitFor(fmt.Sprintf(`rwLive.state === 'live' && rwLive.file === %q`, path),
			label+": the live session never opened")
		return tb
	}

	a := open("a")
	b := open("b")

	// A document with two paragraphs far apart, so "same paragraph" and
	// "different paragraph" are unambiguous.
	a.eval(`(function(){
		const ta = document.getElementById('rw-ta');
		ta.value = 'ERSTER Absatz, in dem gearbeitet wird.\n\nZWEITER Absatz, voellig getrennt.';
		ta.dispatchEvent(new Event('input'));
	})()`)
	b.waitFor(`document.getElementById('rw-ta').value.indexOf('ZWEITER') > 0`,
		"tab B never received the two-paragraph document")

	// Both carets into the FIRST paragraph.
	a.eval(`(function(){ const ta=document.getElementById('rw-ta');
		ta.focus(); ta.setSelectionRange(5,5);
		ta.dispatchEvent(new KeyboardEvent('keyup')); })()`)
	b.eval(`(function(){ const ta=document.getElementById('rw-ta');
		ta.focus(); ta.setSelectionRange(12,12);
		ta.dispatchEvent(new KeyboardEvent('keyup')); })()`)

	a.waitFor(`document.getElementById('rw-live').className.indexOf('clash') >= 0`,
		"no warning although both carets are in the same paragraph — this is the "+
			"only signal for the one failure the merge cannot prevent")
	if txt := a.eval(`document.getElementById('rw-live').textContent`); !strings.Contains(txt, "same paragraph") {
		t.Errorf("the warning does not say what is wrong: %q", txt)
	}
	// And it explains itself on hover, because "warning" without a reason is
	// just an alarm.
	if tip := a.eval(`document.getElementById('rw-live').title`); !strings.Contains(tip, "intent") {
		t.Errorf("the warning does not explain the merge's limit: %q", tip)
	}

	// Move B to the SECOND paragraph: the warning must clear. A warning that
	// never clears is one an operator learns to ignore.
	b.eval(`(function(){ const ta=document.getElementById('rw-ta');
		ta.setSelectionRange(ta.value.length - 5, ta.value.length - 5);
		ta.dispatchEvent(new KeyboardEvent('keyup')); })()`)
	a.waitFor(`(function(){
			const ta = document.getElementById('rw-ta');
			ta.dispatchEvent(new KeyboardEvent('keyup'));
			return document.getElementById('rw-live').className.indexOf('clash') < 0;
		})()`,
		"the warning never cleared after the other caret left the paragraph")
	if txt := a.eval(`document.getElementById('rw-live').textContent`); !strings.Contains(txt, "live") {
		t.Errorf("after clearing, the indicator does not show the live state: %q", txt)
	}
}

// The Template pane, rendered in a real browser.
//
// A pane that throws takes the whole side panel with it, and a JS exception is
// invisible to every text assertion in static/. The inline-JS test proves the
// page PARSES; this proves this pane RUNS — against a project that is actually
// behind, which is the state it exists for.
func TestTemplatePaneRendersTheDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	s := withReportEngagement(t)
	createProject(t, `{"company":"Drift GmbH"}`)

	// Put the project behind the engine, the way a project created before a
	// template fix is: the body is an older template's and the fingerprint
	// matches that body, so nobody has touched it.
	//
	// BOTH a machinery file and a prose chapter are put in that state, and the
	// prose one is the point. If only the preamble were behind, "no prose is
	// pre-selected" would hold for free — there would be no safe prose file to
	// pre-select — and the assertion would prove nothing. With a prose chapter
	// that is equally safe to refresh, the pre-selection rule is the only thing
	// keeping it unchecked.
	behind := []store.ReportFile{}
	for _, path := range []string{"preamble.tex", "content/40-narrative.tex"} {
		old, err := s.ReportFile(path)
		if err != nil {
			t.Fatal(err)
		}
		olderBody := old.Body + "\n% an older template said this\n"
		behind = append(behind, store.ReportFile{
			Path: path, Kind: old.Kind, Body: olderBody,
			TmplHash: reportdoc.TemplateHash(olderBody),
		})
	}
	if err := s.ReportFilesPut(behind, "test"); err != nil {
		t.Fatal(err)
	}

	mux := newTestMux(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-drift")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	defer func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to Chrome: %v", err)
	}
	defer cdp.Close()
	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatal(err)
	}

	tb := &liveTab{t: t, cdp: cdp}
	tb.waitFor(`typeof rwOpen === 'function'`, "the page never loaded")
	tb.eval(`rwOpen()`)
	tb.waitFor(`rwFiles && rwFiles.length > 0`, "the project never loaded")
	tb.eval(`rwSideOn = true; rwSideTab = 'template'; rwRenderSide()`)
	tb.waitFor(`rwDrift !== null`, "the pane never fetched the comparison")
	tb.eval(`rwRenderSide()`)

	html := tb.eval(`document.getElementById('rw-side').innerHTML`)
	if !strings.Contains(html, "preamble.tex") {
		t.Errorf("the pane does not name the file that is behind:\n%.400s", html)
	}
	if !strings.Contains(html, "behind the template") {
		t.Errorf("the pane does not say what the state is:\n%.400s", html)
	}
	// A prose chapter must never be pre-selected, even when it is EQUALLY SAFE
	// to refresh: the default must not be able to throw away writing. Both
	// files above are untouched-since-scaffold, so only the machinery/prose
	// split keeps the chapter unchecked.
	pre := tb.eval(`(function(){
		const boxes = document.querySelectorAll('[data-rwdrift]');
		let prose = 0, machinery = 0, proseShown = 0;
		boxes.forEach(function(b){
			const isProse = b.dataset.rwdrift.indexOf('content/') === 0;
			if (isProse) proseShown++;
			if (!b.checked) return;
			if (isProse) prose++; else machinery++;
		});
		return JSON.stringify({prose: prose, proseShown: proseShown,
			machinery: machinery, total: boxes.length});
	})()`)
	if !strings.Contains(pre, `"proseShown":1`) {
		t.Fatalf("the behind prose chapter is not even listed, so the "+
			"pre-selection assertion below would be vacuous: %s", pre)
	}
	if !strings.Contains(pre, `"prose":0`) {
		t.Errorf("a prose chapter is pre-selected for refresh: %s", pre)
	}
	if !strings.Contains(pre, `"machinery":1`) {
		t.Errorf("the machinery file behind the template is not pre-selected: %s", pre)
	}
}
