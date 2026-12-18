package static

// THE OVERLAY PRESETS, TESTED BY LOADING THEM IN A BROWSER.
//
// WHAT WAS BROKEN. pkg/evasion carries two presets whose entire content is a
// transport: `ratatoskr` (ovl + a QUIC link listener) and `ratatoskr-hub`
// (ovl+tcp + a TLS listener on 443). Every host-side section in them is at its
// zero value on purpose, so they compose with whatever posture they are layered
// on. fillForm read p.network for the HTTP and cadence knobs and never touched
// #b-transport or the three overlay fields — so loading either preset was a
// NO-OP. The operator picked "ratatoskr", the select stayed on "default (tcp)",
// and the kit came out speaking TCP. Nothing failed; the choice was simply
// dropped on the floor.
//
// WHY A TEXT ASSERTION WOULD NOT HAVE CAUGHT IT. The markup was already
// correct: the select, the options and the three inputs all existed and all
// read correctly when BUILDING. The defect was a missing write on a code path
// that only runs in the browser, against JSON only the server produces. So the
// presets are served from pkg/evasion here — the real definitions, not a
// hand-copied fixture — and the form is driven the way an operator drives it.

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

type presetBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
}

func newPresetBrowser(t *testing.T) *presetBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	// The REAL presets. A fixture here would let the Go definitions and the
	// form drift apart in exactly the way this test exists to catch.
	mux.HandleFunc("/api/evasion/profiles", func(w http.ResponseWriter, r *http.Request) {
		profiles := map[string]*evasion.Profile{}
		for _, n := range evasion.Names() {
			if p, err := evasion.Get(n); err == nil {
				profiles[n] = p
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"names": evasion.Names(), "profiles": profiles,
		})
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

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-presettest")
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

	b := &presetBrowser{t: t, cdp: cdp}
	if err := cdp.NavigateTo(ctx, srv.URL+"/evasion?embedded=1"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	// Wait for the preset list to have ARRIVED, not merely for the functions
	// to exist: the fetch is not awaited by init(), so racing it would be
	// flaky for a reason that looks like a product defect.
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, _ := cdp.Execute(ctx, `(function(){try{
			return String(typeof applyPreset==='function' &&
				!!(presetCache && presetCache['ratatoskr']));
		}catch(e){return 'err:'+e;}})()`)
		if strings.Contains(out, "true") {
			return b
		}
		if time.Now().After(deadline) {
			t.Fatalf("the presets never loaded (last answer %q).\n"+
				"If the page's inline JS threw before init(), every later definition is "+
				"lost — check TestEmbeddedInlineJSParsesWithNode first", out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// load selects a preset the way the operator does and applies it.
func (b *presetBrowser) load(name string) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{
		document.getElementById('preset').value = `+jsStr(name)+`;
		applyPreset();
		return 'ok';
	}catch(e){return 'err:'+e;}})()`)
	if err != nil || !strings.Contains(out, "ok") {
		b.t.Fatalf("applying preset %q: %v %s", name, err, out)
	}
}

// ask evaluates an expression in the page and returns it as a string.
func (b *presetBrowser) ask(expr string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, `(function(){try{return String(`+expr+`);}catch(e){return 'err:'+e;}})()`)
	if err != nil {
		b.t.Fatalf("evaluating %s: %v", expr, err)
	}
	return strings.Trim(strings.TrimSpace(out), `"`)
}

func jsStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestLoadingAnOverlayPresetActuallySetsTheTransport(t *testing.T) {
	b := newPresetBrowser(t)

	// THE DEFECT. Before the fix this answered "" — the select kept its
	// default and the kit would have been built for TCP.
	b.load("ratatoskr")
	if got := b.ask(`document.getElementById('b-transport').value`); got != "ovl" {
		t.Errorf("after loading `ratatoskr` the transport is %q, want \"ovl\" — "+
			"the preset's only content is being dropped", got)
	}
	// The preset carries a link listener; it has to arrive too, or the hub has
	// nothing to dial.
	if got := b.ask(`document.getElementById('b-ovl-listen').value`); !strings.Contains(got, "quic://0.0.0.0:0") {
		t.Errorf("the overlay listener is %q, want the preset's quic://0.0.0.0:0", got)
	}
	// And the peering stays EMPTY. That is the preset's deliberate choice: a
	// baked peering names the operator's host inside a recoverable sample.
	if got := b.ask(`document.getElementById('b-ovl-peers').value`); got != "" {
		t.Errorf("the overlay peering came out as %q; both overlay presets leave it "+
			"empty on purpose and the form must not invent one", got)
	}
	// The fields the transport governs have to be VISIBLE, or the operator
	// cannot see what the preset just set.
	if got := b.ask(`document.getElementById('b-ovl-fields').style.display`); got == "none" {
		t.Error("the overlay fields are still hidden after an overlay preset was loaded")
	}

	b.load("ratatoskr-hub")
	if got := b.ask(`document.getElementById('b-transport').value`); got != "ovl+tcp" {
		t.Errorf("after loading `ratatoskr-hub` the transport is %q, want \"ovl+tcp\"", got)
	}
	if got := b.ask(`document.getElementById('b-ovl-listen').value`); !strings.Contains(got, "tls://0.0.0.0:443") {
		t.Errorf("the hub listener is %q, want tls://0.0.0.0:443", got)
	}
}

// Switching AWAY from an overlay preset has to clear the transport, or the
// previous preset's choice leaks into the next build — a kit built for TCP that
// silently carries an overlay transport, or the reverse.
func TestLeavingAnOverlayPresetClearsWhatItSet(t *testing.T) {
	b := newPresetBrowser(t)

	b.load("ratatoskr")
	if got := b.ask(`document.getElementById('b-transport').value`); got != "ovl" {
		t.Fatalf("precondition failed: transport is %q, want \"ovl\"", got)
	}

	b.load("stealth")
	if got := b.ask(`document.getElementById('b-transport').value`); got != "" {
		t.Errorf("after loading a non-overlay preset the transport is still %q — the "+
			"previous preset leaked into this one", got)
	}
	if got := b.ask(`document.getElementById('b-ovl-listen').value`); got != "" {
		t.Errorf("the overlay listener survived the switch as %q", got)
	}
	if got := b.ask(`document.getElementById('b-ovl-fields').style.display`); got != "none" {
		t.Errorf("the overlay fields are still shown (display %q) on a TCP preset", got)
	}
}

// The preset's own description was written in pkg/evasion and shown nowhere.
// Those texts carry the reasons a preset is shaped the way it is — including
// why the overlay ones leave the peering empty.
func TestThePresetsOwnDescriptionIsShown(t *testing.T) {
	b := newPresetBrowser(t)

	b.load("ratatoskr")
	note := b.ask(`document.getElementById('preset-note').textContent`)
	want, err := evasion.Get("ratatoskr")
	if err != nil {
		t.Fatalf("ratatoskr preset missing: %v", err)
	}
	if note != want.Desc {
		t.Errorf("the note shows %q, want the preset's own description %q", note, want.Desc)
	}
	if b.ask(`document.getElementById('preset-note').classList.contains('on')`) != "true" {
		t.Error("the note is not made visible, so the description renders into a hidden box")
	}
}

// The two marks. The transport select cannot carry a picture — an <option>
// holds text — so "which side of the mesh is this for" lives beside the
// control, and it has to follow the SELECTION rather than be set by hand.
func TestTheMarksFollowTheTransport(t *testing.T) {
	b := newPresetBrowser(t)

	b.load("ratatoskr")
	for _, id := range []string{"preset-mark", "transport-mark"} {
		src := b.ask(`document.getElementById(` + jsStr(id) + `).src`)
		if !strings.Contains(src, "/static/ovl.svg") {
			t.Errorf("%s shows %q on an overlay preset, want the world tree", id, src)
		}
		if b.ask(`document.getElementById(`+jsStr(id)+`).classList.contains('rd-mark-ovl')`) != "true" {
			t.Errorf("%s is missing the overlay class that gives it its amber glow", id)
		}
	}

	b.load("stealth")
	for _, id := range []string{"preset-mark", "transport-mark"} {
		src := b.ask(`document.getElementById(` + jsStr(id) + `).src`)
		if !strings.Contains(src, "/static/raccoon.svg") {
			t.Errorf("%s shows %q on a TCP preset, want the raccoon vector", id, src)
		}
		if strings.Contains(src, "racc_logo.png") {
			t.Errorf("%s uses the 281 kB PNG; the mark is 22 px", id)
		}
	}
}
