package main

// THE /rly PAGE, IN A REAL BROWSER.
//
// Every other test of this page reads it as text. That can prove the fetch URL
// is written and the element ids exist; it cannot prove the four steps arrive,
// or that the warning an operator must read is on screen beside the control it
// is about. static/evasion.gohtml has two bugs on record that every text
// assertion passed — the markup was right and the wrong function filled it —
// and the gap this closes is the one the step-table test logged in its own
// NOTE: "it does NOT yet prove the /rly page renders all four steps".
//
// So this one runs the real handlers, loads the real page bytes, and reads the
// rendered DOM.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/tunnel"
)

func TestThePageRendersTheFourStepsFromTheFeedInARealBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short")
	}
	if _, _, err := tunnel.FindBrowser(); err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}

	mux := http.NewServeMux()
	registerRlyHandlers(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-rlypage")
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
	defer cancel()
	b := tunnel.NewCDPClient(port)
	if err := b.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if err := b.NavigateTo(ctx, srv.URL+"/rly"); err != nil {
		t.Fatal(err)
	}

	type box struct {
		Top    float64 `json:"top"`
		Bottom float64 `json:"bottom"`
		H      float64 `json:"h"`
	}
	type view struct {
		Labels    []string       `json:"labels"`
		Whys      []string       `json:"whys"`
		Dispatch  string         `json:"dispatch"`
		Applied   string         `json:"applied"`
		Lifetimes []string       `json:"lifetimes"`
		Signals   []string       `json:"signals"`
		Presets   []string       `json:"presets"`
		WarnText  string         `json:"warnText"`
		Warn      box            `json:"warn"`
		Section   box            `json:"section"`
		Ctl       box            `json:"ctl"`
		Drift     string         `json:"drift"`
		Flags     string         `json:"flags"`
		Lint      int            `json:"lint"`
		Extra     map[string]any `json:"extra"`
	}
	const probe = `JSON.stringify((function () {
		var ids = ['peer', 'signal', 'lifetime', 'preset'];
		function txt(id) { var e = document.getElementById(id); return e ? e.textContent.trim() : ''; }
		function qtxt(sel) { var e = document.querySelector(sel); return e ? e.textContent.trim() : ''; }
		function rect(id) {
			var e = document.getElementById(id);
			if (!e) { return { top: 0, bottom: 0, h: 0 }; }
			var r = e.getBoundingClientRect();
			return { top: r.top + window.scrollY, bottom: r.bottom + window.scrollY, h: r.height };
		}
		function opts(id) {
			var e = document.getElementById(id);
			if (!e) { return []; }
			return Array.prototype.map.call(e.options, function (o) { return o.value; });
		}
		return {
			labels: ids.map(function (i) { return txt('rly-label-' + i); }),
			whys: ids.map(function (i) { return txt('rly-why-' + i); }),
			dispatch: txt('rly-honesty-dispatch'),
			applied: txt('rly-honesty-applied'),
			lifetimes: opts('rly-ctl-lifetime'),
			signals: opts('rly-ctl-signal'),
			presets: opts('rly-ctl-preset'),
			warnText: qtxt('#rly-warn-lifetime .msg'),
			warn: rect('rly-warn-lifetime'),
			section: rect('sec-lifetime'),
			ctl: rect('rly-ctl-lifetime'),
			drift: txt('rly-drift'),
			flags: txt('rly-flags'),
			lint: (document.querySelectorAll('#rly-lint li') || []).length
		};
	})())`

	look := func() view {
		out, err := b.Execute(ctx, probe)
		if err != nil {
			t.Fatalf("reading the page: %v", err)
		}
		var v view
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("%q: %v", out, err)
		}
		return v
	}

	steps := RlySteps()
	var v view
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		v = look()
		if v.Labels[0] != "" && v.Dispatch != "" && len(v.Lifetimes) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the page rendered nothing from /api/rly/steps in 20 s: %+v", v)
		}
	}

	// THE FOUR STEPS, IN ORDER, WORD FOR WORD. This is the half no text
	// assertion could make: the page holds none of this prose, so if the feed
	// is not read, or is read and three of four fields are rendered, these are
	// empty or short.
	for i, s := range steps {
		if v.Labels[i] != s.Label {
			t.Errorf("step %d renders label %q, the table says %q", i+1, v.Labels[i], s.Label)
		}
		if squash(v.Whys[i]) != squash(s.Why) {
			t.Errorf("step %d's reason on the page is not the table's:\n  page  %q\n  table %q",
				i+1, squash(v.Whys[i]), squash(s.Why))
		}
	}
	if v.Drift != "" {
		t.Errorf("the page reports drift between the feed and its own sections: %q", v.Drift)
	}

	// The disclosure an operator reads before touching anything.
	h := RlyHonestyText()
	if squash(v.Dispatch) != squash(h.Dispatch) || squash(v.Applied) != squash(h.Applied) {
		t.Errorf("the rendered disclosure is not the authority's:\n  page %q / %q\n  go   %q / %q",
			squash(v.Applied), squash(v.Dispatch), squash(h.Applied), squash(h.Dispatch))
	}

	// The vocabularies are the rascal's, not a hand-kept list in the page.
	if strings.Join(v.Lifetimes, ",") != strings.Join(evasion.KnownRlyLifetimes(), ",") {
		t.Errorf("the lifetime control offers %v, pkg/evasion knows %v", v.Lifetimes, evasion.KnownRlyLifetimes())
	}
	if strings.Join(v.Signals, ",") != strings.Join(evasion.KnownRlySignals(), ",") {
		t.Errorf("the signal control offers %v, pkg/evasion knows %v", v.Signals, evasion.KnownRlySignals())
	}
	if len(v.Presets) == 0 {
		t.Error("the preset control offers nothing, so step 4 cannot be answered")
	}

	// THE WARNING IS ON SCREEN, INSIDE THE SECTION WITH THE SWITCH. The markup
	// test asserts the containment structurally; this asserts the GEOMETRY,
	// which is what an operator actually has: a block with no height, or one
	// laid out below its section, is beside nothing.
	if strings.TrimSpace(v.WarnText) == "" {
		t.Error("the lifetime warning is empty on screen, so the control that buys the loudest " +
			"artefact of this feature is unannotated")
	}
	if v.Warn.H <= 0 {
		t.Error("the lifetime warning has no height — it is in the document and not on the screen")
	}
	if v.Section.H <= 0 {
		t.Fatalf("the lifetime section has no height, so this geometry check is blind: %+v", v)
	}
	if v.Warn.Top < v.Section.Top || v.Warn.Bottom > v.Section.Bottom {
		t.Errorf("the lifetime warning is laid out outside its section (warn %.0f–%.0f, section "+
			"%.0f–%.0f): an operator who stops at the switch has not read it",
			v.Warn.Top, v.Warn.Bottom, v.Section.Top, v.Section.Bottom)
	}
	if v.Warn.Top < v.Ctl.Top-400 {
		t.Errorf("the warning is %.0f px above the switch; that is not beside it", v.Ctl.Top-v.Warn.Top)
	}
	// And it is pkg/evasion's own sentence, so it cannot be softened here.
	want := (&evasion.NetworkConfig{Transport: "rly", RlyLifetime: "persistent"}).Lint()
	var lintWant string
	for _, f := range want {
		if f.Field == "rly_lifetime" && f.Severity == evasion.LintWarn {
			lintWant = f.Message
		}
	}
	if lintWant == "" {
		t.Fatal("pkg/evasion no longer warns about a persistent lifetime with no window, so the " +
			"page's warning has no authority behind it and this check is blind")
	}
	if squash(v.WarnText) != squash(lintWant) {
		t.Errorf("the lifetime warning on screen is not pkg/evasion's:\n  page %q\n  lint %q",
			squash(v.WarnText), squash(lintWant))
	}

	// --- and the posture, through the real endpoint ------------------------
	fill := `(function () {
		document.getElementById('rly-ctl-peer').value = '12D3KooWBrowserProbePeer';
		document.getElementById('rly-ctl-signal').value = 'site';
		document.getElementById('rly-ctl-lifetime').value = 'burst';
		var p = document.getElementById('rly-ctl-preset');
		p.value = p.options[0].value;
		document.getElementById('rly-render').click();
		return 'ok';
	})()`
	if _, err := b.Execute(ctx, fill); err != nil {
		t.Fatalf("filling the form: %v", err)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		v = look()
		if strings.Contains(v.Flags, "-transport") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the page showed no posture 15 s after Render: flags=%q lint=%d", v.Flags, v.Lint)
		}
	}
	if !strings.Contains(v.Flags, "-rly-lifetime burst") {
		t.Errorf("the rendered posture does not carry the answered lifetime: %q", v.Flags)
	}
	if v.Lint == 0 {
		t.Error("the posture pane shows no lint, so this transport's exposure is not on screen " +
			"where the operator reads the result")
	}
}
