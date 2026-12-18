package main

// THE PRESET LINK, END TO END, IN A REAL BROWSER.
//
// Everything else about this feature is pinned by reading text or by running
// the page's decoder in node, and both of those are deliberate: the browser
// tests on this plan are Chrome-gated and CI skips them (`go test -short`), so
// a property pinned only here is unverified on every push.
//
// WHAT ONLY THIS CAN SHOW. That a link ARRIVES. The source tests prove the page
// says to read the fragment, refuse first and apply second; the node test
// proves its decoder and its refusal check behave; neither proves that opening
// /evasion#t=… leaves the form holding the sender's posture and the banner
// saying so. That is the whole feature, and it is the one claim an operator
// checks by pressing nothing.
//
// It runs the REAL handlers — /api/presetlink, /api/evasion/profiles and
// /api/evasion/analyze — because a fixture for any of the three would let the
// page and the authority drift apart in exactly the way this test exists to
// catch.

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
	"internal/sync-mesh/static"
)

func TestAPresetLinkPrefillsTheFormAndSaysSoInARealBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -short)")
	}
	if _, _, err := tunnel.FindBrowser(); err != nil {
		t.Skipf("no Chrome or Edge on this host: %v", err)
	}

	mux := http.NewServeMux()
	registerPresetLinkHandlers(mux)
	// The two endpoints the Evasion Builder's init needs before a link can be
	// applied: the presets (so the form can be filled from one) and the
	// analyze pass (so the page does not sit in a failed state). Both are the
	// real pkg/evasion data, as graphOn serves them.
	mux.HandleFunc("/api/evasion/profiles", func(w http.ResponseWriter, r *http.Request) {
		profiles := map[string]*evasion.Profile{}
		for _, n := range evasion.Names() {
			if p, err := evasion.Get(n); err == nil {
				profiles[n] = p
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"names": evasion.Names(), "profiles": profiles})
	})
	mux.HandleFunc("/api/evasion/analyze", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Profile evasion.Profile `json:"profile"`
			GOOS    string          `json:"goos"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		pretty, _ := req.Profile.Encode()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"json":        string(pretty),
			"restgaps":    req.Profile.RestGaps("linux"),
			"lint":        req.Profile.Network.Lint(),
			"rascalFlags": req.Profile.Network.RascalFlags(),
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/evasion" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(static.EvasionHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := PresetLink{
		V: presetLinkVersion, Transport: "rly+tcp", RlySignal: "poll",
		RlyLifetime: "persistent", Preset: "gjallarhorn-hub",
	}
	link, err := EncodePresetLink(presetLinkPage, cfg)
	if err != nil {
		t.Fatalf("encoding the link: %v", err)
	}

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-presetlink")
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

	const probe = `JSON.stringify((function () {
		function val(id) { var e = document.getElementById(id); return e ? e.value : null; }
		var banner = document.getElementById('pl-banner');
		return {
			transport: val('b-transport'),
			signal: val('b-rly-signal'),
			lifetime: val('b-rly-lifetime'),
			preset: val('preset'),
			banner: banner ? banner.textContent.trim() : '',
			bannerOn: !!(banner && banner.classList.contains('on')),
			bannerBad: !!(banner && banner.classList.contains('bad')),
			rlyFieldsShown: (function () {
				var e = document.getElementById('b-rly-fields');
				return !!e && e.style.display !== 'none';
			})(),
			lint: Array.prototype.map.call(document.querySelectorAll('#lint li'),
				function (li) { return li.textContent; }).join(' || '),
			kitgen: (document.getElementById('kitgen-cmd') || {}).textContent || ''
		};
	})())`

	type view struct {
		Transport      string `json:"transport"`
		Signal         string `json:"signal"`
		Lifetime       string `json:"lifetime"`
		Preset         string `json:"preset"`
		Banner         string `json:"banner"`
		BannerOn       bool   `json:"bannerOn"`
		BannerBad      bool   `json:"bannerBad"`
		RlyFieldsShown bool   `json:"rlyFieldsShown"`
		Lint           string `json:"lint"`
		Kitgen         string `json:"kitgen"`
	}
	// look navigates and waits until the page's state satisfies ok. The
	// PREDICATE matters: a fragment-only navigation does not reload the
	// document, so a substring check would be satisfied by the PREVIOUS link's
	// banner and the test would assert against a stale page — which is exactly
	// how the first version of this test passed its second case.
	look := func(url string, ok func(view) bool) view {
		t.Helper()
		if err := b.NavigateTo(ctx, url); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(45 * time.Second)
		var v view
		var last string
		var lastErr error
		for {
			out, err := b.Execute(ctx, probe)
			last, lastErr = out, err
			if err == nil {
				raw := strings.TrimSpace(out)
				// CDP may hand the result back as a JSON string holding the
				// JSON the probe built; unwrap that case before decoding.
				var inner string
				if json.Unmarshal([]byte(raw), &inner) == nil {
					raw = inner
				}
				lastErr = json.Unmarshal([]byte(raw), &v)
				if lastErr == nil && ok(v) {
					return v
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("the page never settled (%v): %s", lastErr, last)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	// --- the link applied -------------------------------------------------
	v := look(srv.URL+link, func(v view) bool {
		return v.Preset == cfg.Preset && v.BannerOn && v.Kitgen != "" && v.Lint != ""
	})
	if v.Transport != cfg.Transport || v.Signal != cfg.RlySignal ||
		v.Lifetime != cfg.RlyLifetime || v.Preset != cfg.Preset {
		t.Errorf("the form does not hold the link's posture:\n  got  %+v\n  want %+v", v, cfg)
	}
	if !v.RlyFieldsShown {
		t.Error("the relay settings are hidden after a relay posture was applied, so the operator " +
			"cannot see or change two of the four values the link set")
	}
	if !v.BannerOn || v.BannerBad {
		t.Errorf("the banner is not raised as an applied prefill (on=%v bad=%v): a prefilled form "+
			"that looks hand-made is the defect this banner exists for", v.BannerOn, v.BannerBad)
	}
	if !strings.Contains(v.Banner, "PREFILLED") || !strings.Contains(v.Banner, PresetLinkNote()[:60]) {
		t.Errorf("the banner does not carry the controller's own account of what the link carries:\n%s",
			v.Banner)
	}
	// THE OPSEC SENTENCE, ON SCREEN, FROM pkg/evasion. The prefill applied a
	// persistent lifetime with no work-hours window, which is the finding this
	// transport is most likely to be caught by — and until collectProfile
	// carried the transport, no transport finding could reach this pane at all.
	for _, probe := range []evasion.NetworkConfig{
		{Transport: "rly+tcp"},
		{Transport: "rly+tcp", RlyLifetime: "persistent"},
	} {
		for _, f := range probe.Lint() {
			if f.Field != "transport" && f.Field != "rly_lifetime" {
				continue
			}
			if !strings.Contains(v.Lint, f.Message) {
				t.Errorf("the lint pane does not carry pkg/evasion's %s finding after the prefill, "+
					"so the page applied a posture and said nothing about its cost:\n  want %q\n  got  %s",
					f.Field, f.Message, v.Lint)
			}
		}
	}
	// And the previewed command carries the transport the link set.
	for _, flag := range []string{"--transport rly+tcp", "--rly-signal poll", "--rly-lifetime persistent"} {
		if !strings.Contains(v.Kitgen, flag) {
			t.Errorf("the previewed kitgen command does not carry %q, so an operator who copies it "+
				"builds a different kit from the one the posture describes:\n%s", flag, v.Kitgen)
		}
	}

	// --- a link from a newer schema, refused whole ------------------------
	forged := presetLinkForge(t, map[string]any{
		"v": presetLinkVersion + 1, "transport": "rly", "rly_signal": "site",
		"rly_lifetime": "burst", "preset": "gjallarhorn-burst",
	})
	v2 := look(srv.URL+presetLinkPage+forged, func(v view) bool {
		return v.BannerBad && strings.Contains(v.Banner, "schema v2")
	})
	if !v2.BannerBad {
		t.Errorf("a newer-schema link did not raise a refusal banner: %+v", v2)
	}
	if v2.Transport == "rly" || v2.Preset == "gjallarhorn-burst" {
		t.Errorf("a refused link still changed the form (transport=%q preset=%q), which is the "+
			"half-applied posture this design refuses", v2.Transport, v2.Preset)
	}

	// --- a link carrying a credential-shaped field, refused whole ---------
	hostile := presetLinkForge(t, map[string]any{
		"v": presetLinkVersion, "transport": "rly", "rly_signal": "site",
		"rly_lifetime": "burst", "preset": "gjallarhorn-burst", "psk": "6f2b9c1d4e8a",
	})
	v3 := look(srv.URL+presetLinkPage+hostile, func(v view) bool {
		return v.BannerBad && strings.Contains(v.Banner, `"psk"`)
	})
	if !v3.BannerBad || !strings.Contains(v3.Banner, "psk") {
		t.Errorf("a link carrying a psk field was not refused by name: on=%v bad=%v\n%s",
			v3.BannerOn, v3.BannerBad, v3.Banner)
	}
	if v3.Preset == "gjallarhorn-burst" {
		t.Error("the hostile link's posture was applied anyway, so the extra field was stripped " +
			"rather than refused")
	}
}
