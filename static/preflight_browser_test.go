package static

// THE PREFLIGHT PANEL, TESTED BY RUNNING IT.
//
// WHAT IT CLAIMS. "2 of 16 combinations can be built here", a grid of verdicts,
// and two buttons that select a configuration. Every one of those is a claim
// about the host, and a panel that renders the claim wrongly is worse than no
// panel: the operator would trust a grid that is lying to them.
//
// WHY A TEXT ASSERTION IS NOT ENOUGH, twice over:
//
//  1. The panel is built from JSON by JavaScript. The markup contains empty
//     divs; the content exists only after a fetch and a render, so there is
//     nothing in the HTML to assert.
//  2. Its buttons carry class="btn-sm", for which this page had NO CSS RULE
//     when the panel was first written. In this codebase that renders as a
//     white Arial system button — a style that appears nowhere else — and
//     produces no error at all. The same defect shipped in graph.gohtml one
//     commit earlier and was found by looking at a screenshot, not by a test.
//     So the style is asserted from the browser's COMPUTED values.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

type pfBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
	url string
}

// newPFBrowser serves the evasion page with a preflight endpoint the test
// controls, so the panel is checked against a STATED host rather than against
// whatever is installed on the machine running the tests.
func newPFBrowser(t *testing.T, preflight any) *pfBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/evasion/preflight", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(preflight)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/evasion" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(EvasionHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-pftest")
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

	b := &pfBrowser{t: t, cdp: cdp, url: srv.URL}
	b.load()
	return b
}

func (b *pfBrowser) load() {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := b.cdp.NavigateTo(ctx, b.url+"/evasion?embedded=1"); err != nil {
		b.t.Fatalf("navigate: %v", err)
	}
	// Wait for the panel to have RENDERED, not merely for the functions to
	// exist: the fetch is deliberately not awaited by init(), so a test that
	// raced it would be flaky for a reason that looks like a product defect.
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := b.cdp.Execute(ctx, `(function(){try{
			return String(typeof pfLoad==='function' && !!window.PF &&
				(document.getElementById('pf-grid')||{}).children.length>0);
		}catch(e){return 'err:'+e;}})()`)
		if err == nil && strings.Contains(out, "true") {
			return
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the preflight panel never rendered (last answer %q, err %v).\n"+
				"If the page's inline JS threw before init(), every later definition "+
				"is lost — check TestEmbeddedInlineJSParsesWithNode first", out, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (b *pfBrowser) eval(js string, v any) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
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

// pfFixture is a host where only kitgen is installed — which is what the
// controller's own container actually looks like, measured: 2 of 16
// combinations workable.
func pfFixture() map[string]any {
	return map[string]any{
		"tools": []map[string]any{
			{"key": "go", "binary": "go", "present": false},
			{"key": "kitgen", "binary": "kitgen", "present": true, "path": "/usr/local/bin/kitgen"},
			{"key": "garble", "binary": "garble", "present": false},
			{"key": "nim", "binary": "nim", "present": false},
			{"key": "mingw", "binary": "x86_64-w64-mingw32-gcc", "present": false},
			{"key": "docker", "binary": "docker", "present": false,
				"note": "NOT USABLE: the binary is on PATH but the daemon did not answer."},
		},
		"verdicts": []map[string]any{
			{"strategy": "host-kitgen", "mode": "stageless", "workable": true},
			{"strategy": "host-kitgen", "mode": "staged", "workable": true},
			{"strategy": "host-kitgen", "mode": "nim-loader", "workable": false,
				"missing": []map[string]string{
					{"key": "nim", "binary": "nim", "install": "brew install nim"},
					{"key": "mingw", "binary": "x86_64-w64-mingw32-gcc",
						"install": "brew install mingw-w64"},
				}},
			{"strategy": "host-kitgen", "mode": "shellcode", "workable": false,
				"blocked": "no shellcode has been supplied."},
			{"strategy": "raw-host", "mode": "stageless", "workable": false,
				"missing": []map[string]string{{"key": "go", "binary": "go", "install": "install Go"}}},
			{"strategy": "raw-host", "mode": "staged", "workable": false,
				"missing": []map[string]string{{"key": "go", "binary": "go", "install": "install Go"}}},
			{"strategy": "raw-host", "mode": "nim-loader", "workable": false,
				"blocked": "raw-host does not implement the nim-loader wrap."},
			{"strategy": "raw-host", "mode": "shellcode", "workable": false,
				"blocked": "no shellcode has been supplied."},
			{"strategy": "release-download", "mode": "stageless", "workable": false,
				"unchecked": "needs network reach to the release host."},
			{"strategy": "release-download", "mode": "staged", "workable": false,
				"unchecked": "needs network reach to the release host."},
			{"strategy": "release-download", "mode": "nim-loader", "workable": false,
				"unchecked": "needs network reach to the release host."},
			{"strategy": "release-download", "mode": "shellcode", "workable": false,
				"blocked": "no shellcode has been supplied."},
		},
		"minimal": map[string]any{"strategy": "host-kitgen", "mode": "staged",
			"garble": false, "label": "Minimal that works here",
			"why": "host-kitgen + staged needs kitgen and nothing else."},
		"best": map[string]any{"strategy": "host-kitgen", "mode": "stageless",
			"garble": false, "label": "Best this host can do",
			"why": "stageless is the most capable mode that works on this host."},
		"workable": 2,
		"total":    12,
		"options":  map[string]any{"goos": "windows", "garble": false, "has_shellcode": false},
		"honesty": []string{
			"What is NOT available here: go would unlock the raw-host strategy.",
			"A tool being on PATH is not proof that it works.",
		},
	}
}

// A BUTTON-SHAPED LINK MUST NOT DRAW THROUGH THE TEXT ABOVE IT.
//
// REPORTED FROM THE RUNNING CONSOLE, as a line struck through the build result.
// The Download button after a build is an <a class="btn"> created by
// showDownload(). An <a> is display:inline, and vertical padding on an inline
// box does NOT grow its line box — so the border box bled 6px above and below
// the line, and the top border was painted across the text on the line above.
//
// MEASURED before the fix:
//
//	text line "✓ built rascal-linux-amd64 …"   1311 → 1326
//	the button's border box                    1322 → 1351
//
// 4px of overlap, which reads exactly like a strikethrough — and the button also
// overflowed its own container by 6px.
//
// ASSERTING THE CSS WOULD BE WORTHLESS HERE. `display: inline-block` in the
// stylesheet proves nothing about what the browser laid out, and the class was
// there all along. This asks for the rectangles.
func TestAButtonShapedLinkDoesNotOverlapTheTextAboveIt(t *testing.T) {
	b := newPFBrowser(t, pfFixture())

	// Reproduce the state a finished build leaves: a result line, a <br>, and
	// the download anchor. No build is run — the defect is in the layout, and a
	// 25-second build would only make the test slow and flaky.
	b.eval(`(function(){
		setBuilderTab('pipeline');
		var el = document.getElementById('build-status');
		el.className = 'ok';
		el.textContent = '\u2713 built rascal-linux-amd64 (41984162 bytes) ' +
			'\u2014 sha256 f39a49416a2884ccd3711bc59dd9982185e2c14fc40271845add806893788ed3';
		showDownload('testjob', {artifact: 'rascal-linux-amd64'});
		return "null";
	})()`, nil)

	var got struct {
		Display    string  `json:"display"`
		TextBottom float64 `json:"textBottom"`
		BtnTop     float64 `json:"btnTop"`
		BtnBottom  float64 `json:"btnBottom"`
		HostBottom float64 `json:"hostBottom"`
		PadTop     string  `json:"padTop"`
	}
	b.eval(`(function(){
		var s = document.getElementById('build-status');
		var a = s.querySelector('a.btn');
		if (!a) return JSON.stringify({display:'NO ANCHOR'});
		var cs = getComputedStyle(a);
		// The last client rect of the result text, i.e. the line directly above
		// the button.
		var r = document.createRange();
		r.selectNodeContents(s.firstChild);
		var rects = r.getClientRects();
		var last = rects[rects.length - 1];
		var ra = a.getBoundingClientRect();
		return JSON.stringify({
			display: cs.display, padTop: cs.paddingTop,
			textBottom: last ? last.bottom : 0,
			btnTop: ra.top, btnBottom: ra.bottom,
			hostBottom: s.getBoundingClientRect().bottom
		});
	})()`, &got)

	if got.Display == "NO ANCHOR" {
		t.Fatal("showDownload produced no anchor, so there is nothing to measure")
	}
	// The padding has to be real, or the test would pass for the wrong reason.
	if got.PadTop == "0px" {
		t.Skipf("the button has no vertical padding (%q), so this defect cannot "+
			"occur and this test proves nothing", got.PadTop)
	}

	// THE CONDITION, not the stylesheet.
	if got.BtnTop < got.TextBottom {
		t.Errorf("the button's border box starts at %.0f, above the end of the text "+
			"line at %.0f — %.0fpx of overlap, which paints its top border across "+
			"the build result and reads as a strikethrough",
			got.BtnTop, got.TextBottom, got.TextBottom-got.BtnTop)
	}
	// And it must not hang out of its own container either, which is the same
	// cause with a different symptom: it collides with whatever follows.
	if got.BtnBottom > got.HostBottom+1 {
		t.Errorf("the button's box ends at %.0f, %.0fpx below its container's %.0f "+
			"— vertical padding on an inline box does not grow the line, so it "+
			"overflows into whatever is next", got.BtnBottom,
			got.BtnBottom-got.HostBottom, got.HostBottom)
	}
	if got.Display == "inline" {
		t.Errorf("the button is laid out as %q; an inline box ignores vertical "+
			"padding for layout purposes, which is the cause of both symptoms above",
			got.Display)
	}
}

// NO LINK IN THIS PAGE CARRIES A BUTTON CLASS AND IS LAID OUT INLINE.
//
// The specific defect above was one anchor. This is the class of defect: any
// <a> given a padded button class has it, and three more such anchors exist in
// the console's own page. Checked by asking the browser about every one, so the
// next one added is caught rather than reported by an operator.
func TestNoPaddedButtonIsLaidOutInline(t *testing.T) {
	b := newPFBrowser(t, pfFixture())

	// THE ANCHOR HAS TO EXIST BEFORE IT CAN BE SCANNED.
	//
	// MEASURED: without this the sweep found ZERO anchors — the download link is
	// created by showDownload() and is not in the markup — so the test scanned an
	// empty set and reported no problems. Three falsifications of the real defect
	// went undetected by it, which is how an empty sweep was discovered at all.
	b.eval(`(function(){
		setBuilderTab('pipeline');
		showDownload('testjob', {artifact: 'rascal-linux-amd64'});
		return "null";
	})()`, nil)

	var res struct {
		Bad []struct {
			Sel     string `json:"sel"`
			Display string `json:"display"`
			Pad     string `json:"pad"`
		} `json:"bad"`
		Looked int `json:"looked"`
	}
	b.eval(`(function(){
		var out = [];
		var els = document.querySelectorAll('a[class*="btn"], a[class*="button"]');
		Array.prototype.forEach.call(els, function (el) {
			var cs = getComputedStyle(el);
			var pt = parseFloat(cs.paddingTop) || 0;
			var pb = parseFloat(cs.paddingBottom) || 0;
			if (cs.display === 'inline' && (pt > 0 || pb > 0)) {
				out.push({
					sel: el.tagName.toLowerCase() + '.' + (el.className || '(none)'),
					display: cs.display, pad: cs.paddingTop + '/' + cs.paddingBottom
				});
			}
		});
		return JSON.stringify({bad: out, looked: els.length});
	})()`, &res)

	// A SWEEP MUST PROVE IT SCANNED SOMETHING. A clean result over an empty set
	// is indistinguishable from a clean result over the real thing, and the
	// first version of this test was the former.
	if res.Looked == 0 {
		t.Fatal("the sweep found no button-classed links at all, so a clean result " +
			"means nothing — showDownload should have created one")
	}
	for _, x := range res.Bad {
		t.Errorf("%s is display:%s with padding %s — vertical padding on an inline "+
			"box does not grow its line box, so its border is painted across the "+
			"text above it", x.Sel, x.Display, x.Pad)
	}
}

// THE SAME SWEEP ON THE CONSOLE'S OWN PAGE.
//
// MEASURED there: two button-classed anchors exist, and they are display:block
// and display:none — never inline, with or without a stylesheet change. So this
// page does not have the defect today, and I briefly "fixed" three classes there
// on the strength of the evasion page's symptom alone. That change was reverted:
// a fix with no measured defect behind it, carrying a comment that claims one,
// is worse than no fix.
//
// The sweep stays, because a NEW padded inline anchor would have the defect, and
// it asserts it looked at something — a clean result over an empty set is what
// made the first version of these tests worthless.
func TestNoPaddedButtonIsLaidOutInlineInTheConsole(t *testing.T) {
	b := newDockBrowser(t)

	var res struct {
		Bad []struct {
			Sel     string `json:"sel"`
			Display string `json:"display"`
			Pad     string `json:"pad"`
		} `json:"bad"`
		Looked int `json:"looked"`
	}
	b.eval(`(function(){
		var out = [];
		var els = document.querySelectorAll('a[class*="btn"], a[class*="button"]');
		Array.prototype.forEach.call(els, function (el) {
			var cs = getComputedStyle(el);
			var pt = parseFloat(cs.paddingTop) || 0;
			var pb = parseFloat(cs.paddingBottom) || 0;
			if (cs.display === 'inline' && (pt > 0 || pb > 0)) {
				out.push({
					sel: el.tagName.toLowerCase() + '.' + (el.className || '(none)'),
					display: cs.display, pad: cs.paddingTop + '/' + cs.paddingBottom
				});
			}
		});
		return JSON.stringify({bad: out, looked: els.length});
	})()`, &res)

	if res.Looked == 0 {
		t.Skip("no button-classed links in the console page, so this sweep has " +
			"nothing to check — reported rather than passed silently")
	}
	for _, x := range res.Bad {
		t.Errorf("%s is display:%s with padding %s — its border is painted across "+
			"whatever is on the line above it", x.Sel, x.Display, x.Pad)
	}
}

// THE PANEL SHOWS WHAT DOES NOT WORK, GREYED OUT, RATHER THAN HIDING IT.
//
// An omitted option looks like one that does not exist, and the operator then
// cannot tell "not possible on this host" from "not a feature of this tool".
func TestThePreflightGridShowsEveryCombinationIncludingTheUnusableOnes(t *testing.T) {
	b := newPFBrowser(t, pfFixture())

	var got struct {
		Count   int               `json:"count"`
		Header  string            `json:"header"`
		Classes map[string]string `json:"classes"`
		Titles  map[string]string `json:"titles"`
	}
	b.eval(`(function(){
		var g = document.getElementById('pf-grid');
		var cls = {}, ti = {};
		// Row-major after the header row: 4 modes per strategy row.
		var modes = ['stageless','staged','nim-loader','shellcode'];
		var strats = ['host-kitgen','raw-host','release-download'];
		var cells = Array.prototype.slice.call(g.children);
		// Skip the corner + mode headers.
		var i = 1 + modes.length;
		strats.forEach(function(s){
			i++; // the strategy label cell
			modes.forEach(function(m){
				var c = cells[i++];
				if (!c) return;
				cls[s+'/'+m] = c.className;
				ti[s+'/'+m] = c.getAttribute('title') || '';
			});
		});
		return JSON.stringify({
			count: g.children.length,
			header: (document.getElementById('pf-count')||{}).textContent || '',
			classes: cls, titles: ti
		});
	})()`, &got)

	// 3 strategies x 4 modes, plus a header row of 5.
	if got.Count != 5+3*5 {
		t.Fatalf("the grid has %d cells for 3 strategies x 4 modes plus headers; "+
			"a missing cell is an option the operator cannot see at all", got.Count)
	}

	// The four categories must be VISUALLY DISTINCT, because a single "✗" for
	// "install nim" and for "this can never work" sends the operator to install
	// a compiler that will not help.
	for pair, want := range map[string]string{
		"host-kitgen/stageless":      "yes",
		"host-kitgen/nim-loader":     "no",
		"host-kitgen/shellcode":      "blocked",
		"raw-host/nim-loader":        "blocked",
		"raw-host/stageless":         "no",
		"release-download/stageless": "unknown",
	} {
		if !strings.Contains(got.Classes[pair], want) {
			t.Errorf("%s has class %q, want the %q category — the four outcomes "+
				"(works / install something / never works / cannot be checked) must "+
				"be distinguishable, or the advice is wasted",
				pair, got.Classes[pair], want)
		}
	}

	// Every unusable cell carries its reason, and a missing-tool cell names the
	// install command.
	if !strings.Contains(got.Titles["host-kitgen/nim-loader"], "brew install nim") {
		t.Errorf("a missing-tool cell does not name the install command: %q",
			got.Titles["host-kitgen/nim-loader"])
	}
	if !strings.Contains(got.Titles["raw-host/nim-loader"], "does not implement") {
		t.Errorf("a blocked cell does not carry its reason: %q",
			got.Titles["raw-host/nim-loader"])
	}
	// A blocked cell must NOT suggest an install, which would not help.
	if strings.Contains(got.Titles["raw-host/nim-loader"], "brew install") {
		t.Errorf("a blocked cell suggests installing something: %q",
			got.Titles["raw-host/nim-loader"])
	}

	// THE QUESTION IS VISIBLE NEXT TO THE ANSWER. Measured defect: with the
	// target set to linux the whole nim-loader column is correctly blocked, and
	// nothing on the grid said why — only four separate tooltips did.
	if !strings.Contains(got.Header, "for target windows") {
		t.Errorf("the header does not state the configuration the grid answers "+
			"for: %q", got.Header)
	}
	if !strings.Contains(got.Header, "2 of 12") {
		t.Errorf("the header does not report the count: %q", got.Header)
	}
}

// THE PLAN BUTTONS APPLY A CONFIGURATION, and only a workable one.
func TestThePlanButtonsSelectAConfigurationThatActuallyWorks(t *testing.T) {
	b := newPFBrowser(t, pfFixture())

	var before, after struct {
		Strategy string `json:"strategy"`
		Mode     string `json:"mode"`
		Garble   bool   `json:"garble"`
	}
	read := `(function(){return JSON.stringify({
		strategy: (document.querySelector('#strat-row button.active')||{}).getAttribute
			? document.querySelector('#strat-row button.active').getAttribute('data-strat') : '',
		mode: (document.getElementById('dl-mode')||{}).value || '',
		garble: !!(document.getElementById('b-garble')||{}).checked
	});})()`
	b.eval(read, &before)

	b.eval(`(function(){pfApply('best');return "null";})()`, nil)
	time.Sleep(600 * time.Millisecond)
	b.eval(read, &after)

	if after.Strategy != "host-kitgen" || after.Mode != "stageless" {
		t.Errorf("pressing the best-plan button set %s + %s, not the plan's "+
			"host-kitgen + stageless (it was %s + %s before)",
			after.Strategy, after.Mode, before.Strategy, before.Mode)
	}

	// The MINIMAL plan is a different configuration, and pressing it changes to
	// it — two buttons that did the same thing would be two lies.
	b.eval(`(function(){pfApply('minimal');return "null";})()`, nil)
	time.Sleep(600 * time.Millisecond)
	b.eval(read, &after)
	if after.Mode != "staged" {
		t.Errorf("the minimal plan selected mode %q, not the plan's staged", after.Mode)
	}

	// A clickable grid cell does the same. The handler is attached ONLY to
	// workable cells, so a greyed cell cannot be clicked into a failing build.
	var clickable struct {
		Workable  int `json:"workable"`
		WithClick int `json:"withClick"`
	}
	b.eval(`(function(){
		var cells = Array.prototype.slice.call(document.getElementById('pf-grid').children);
		var w = cells.filter(function(c){return c.className.indexOf('yes')>=0;});
		return JSON.stringify({
			workable: w.length,
			withClick: w.filter(function(c){return !!c.getAttribute('onclick');}).length
		});
	})()`, &clickable)
	if clickable.Workable != 2 {
		t.Errorf("%d cells are marked workable; the fixture has 2", clickable.Workable)
	}
	if clickable.WithClick != clickable.Workable {
		t.Errorf("%d of %d workable cells are clickable", clickable.WithClick,
			clickable.Workable)
	}
	var unclickable int
	b.eval(`(function(){
		var cells = Array.prototype.slice.call(document.getElementById('pf-grid').children);
		return String(cells.filter(function(c){
			return c.className.indexOf('yes')<0 && !!c.getAttribute('onclick');
		}).length);
	})()`, &unclickable)
	if unclickable != 0 {
		t.Errorf("%d unusable cells are clickable, so a greyed option can be "+
			"selected into a build that fails", unclickable)
	}
}

// WHEN NO PLAN EXISTS THE BUTTON IS DISABLED AND SAYS WHY.
//
// A button that selects nothing, or selects a configuration that fails, is
// worse than one that is visibly unavailable.
func TestWithNoWorkablePlanTheButtonsAreDisabledWithAReason(t *testing.T) {
	fx := pfFixture()
	fx["minimal"] = nil
	fx["best"] = nil
	fx["workable"] = 0
	fx["honesty"] = []string{"NOTHING CAN BE BUILT ON THIS HOST RIGHT NOW."}
	b := newPFBrowser(t, fx)

	var got struct {
		MinDisabled bool   `json:"minDisabled"`
		MinTitle    string `json:"minTitle"`
		MinText     string `json:"minText"`
		Honesty     string `json:"honesty"`
	}
	b.eval(`(function(){
		var m = document.getElementById('pf-apply-min');
		return JSON.stringify({
			minDisabled: !!m.disabled, minTitle: m.title || '', minText: m.textContent || '',
			honesty: (document.getElementById('pf-honesty')||{}).textContent || ''
		});
	})()`, &got)

	if !got.MinDisabled {
		t.Error("the minimal-plan button is enabled although no plan exists; pressing " +
			"it would either do nothing or select a configuration that fails")
	}
	if !strings.Contains(got.MinTitle, "No such plan") {
		t.Errorf("the disabled button does not say why: %q", got.MinTitle)
	}
	if !strings.Contains(got.MinText, "none") {
		t.Errorf("the button label does not show that there is no plan: %q", got.MinText)
	}
	if !strings.Contains(got.Honesty, "NOTHING CAN BE BUILT") {
		t.Errorf("the refusal is not displayed: %q", got.Honesty)
	}
}

// THE BUTTONS ARE ACTUALLY STYLED.
//
// They carry class="btn-sm", for which this page had NO rule when the panel was
// written. In this codebase that renders as a white Arial system button — and a
// class name matching no rule produces no error at all. The identical defect
// shipped in graph.gohtml one commit earlier and was found by looking at a
// screenshot. So this asks the browser what it painted.
func TestThePreflightButtonsAreStyledAndNotDefaultBrowserButtons(t *testing.T) {
	b := newPFBrowser(t, pfFixture())

	var got struct {
		Background string `json:"background"`
		Font       string `json:"font"`
		Border     string `json:"border"`
		Radius     string `json:"radius"`
	}
	b.eval(`(function(){
		var cs = getComputedStyle(document.getElementById('pf-apply-best'));
		return JSON.stringify({
			background: cs.backgroundColor, font: cs.fontFamily,
			border: cs.borderTopWidth + ' ' + cs.borderTopStyle,
			radius: cs.borderTopLeftRadius
		});
	})()`, &got)

	// A default button is light and opaque. The console's own controls use
	// --bg-input, which is dark.
	if strings.Contains(got.Background, "239, 239, 239") ||
		strings.Contains(got.Background, "rgb(255, 255, 255)") {
		t.Errorf("the button's background is %q — a default browser button. The "+
			"btn-sm class is not reaching it, and nothing would have reported that",
			got.Background)
	}
	if strings.Contains(strings.ToLower(got.Font), "arial") ||
		!strings.Contains(strings.ToLower(got.Font), "mono") {
		t.Errorf("the button's font is %q; every control in this page is "+
			"monospaced", got.Font)
	}
	if strings.HasPrefix(got.Border, "0px") || strings.Contains(got.Border, "none") {
		t.Errorf("the button has no border (%q)", got.Border)
	}
	if got.Radius == "0px" {
		t.Errorf("the button has square corners (%q); every control in this page "+
			"is rounded, so this one is unstyled", got.Radius)
	}

	// AND A PRESENT TOOL MUST LOOK DIFFERENT FROM AN ABSENT ONE.
	//
	// The first version of this assertion checked the chip's BORDER STYLE, which
	// comes from `.pf-tool` — so deleting `.pf-tool.ok`, the rule that actually
	// distinguishes present from absent, changed nothing it could see. An
	// assertion has to test what the rule does, not what a neighbouring rule
	// does.
	var chip struct {
		OkColor  string `json:"okColor"`
		NoColor  string `json:"noColor"`
		OkBorder string `json:"okBorder"`
		Border   string `json:"border"`
		Primary  string `json:"primary"`
	}
	b.eval(`(function(){
		var ok = document.querySelector('#pf-tools .pf-tool.ok');
		var no = document.querySelector('#pf-tools .pf-tool.no');
		if (!ok || !no) return JSON.stringify({okColor:'',noColor:'',okBorder:'',border:''});
		var a = getComputedStyle(ok), b = getComputedStyle(no);
		// The primary colour is read from the page's own custom property and
		// resolved to the same rgb() form getComputedStyle returns, so the
		// comparison does not depend on how the variable is written.
		var probe = document.createElement('span');
		probe.style.color = 'var(--primary)';
		document.body.appendChild(probe);
		var primary = getComputedStyle(probe).color;
		probe.remove();
		return JSON.stringify({
			okColor: a.color, noColor: b.color,
			okBorder: a.borderTopColor, border: a.borderTopStyle,
			primary: primary
		});
	})()`, &chip)
	if chip.OkColor == "" {
		t.Fatal("there are no tool chips to check")
	}
	if chip.OkColor == chip.NoColor {
		t.Errorf("a present tool and an absent one are both %q — the chips carry "+
			"✓ and ✗ but render identically", chip.OkColor)
	}
	// MEASURED: with `.pf-tool.ok` deleted the chip is rgb(224,224,224) and the
	// absent one rgb(160,160,184) — DIFFERENT, just not the accent colour. So an
	// inequality assertion cannot see that rule being lost. What the rule does
	// is paint a present tool in the page's PRIMARY colour, so that is what is
	// checked, resolved from the page's own custom property rather than
	// hard-coded here.
	if chip.OkColor != chip.Primary {
		t.Errorf("a present tool is painted %q, not the page's primary colour %q — "+
			"the .pf-tool.ok rule is not reaching it, and the row then reads as "+
			"plain text in which nothing stands out", chip.OkColor, chip.Primary)
	}
	if chip.Border == "none" || chip.Border == "" {
		t.Errorf("a tool chip has no border (%q), so .pf-tool is not styled",
			chip.Border)
	}
}
