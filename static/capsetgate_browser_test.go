package static

// THE CAPABILITY PICKER MUST NOT OFFER WHAT THE BUILD REFUSES.
//
// `rustArtefact` in controller/buildengine.go maps `""`, `full` and `sleeper` to
// profile=sleeper and REFUSES `standard`, `minimal` and any non-empty custom
// allowlist: a Rust core is Tier A plus `info`, with no BOF loader, so a wider
// profile would advertise capability groups it answers with a refusal and an
// operator would route work to a peer that cannot do it.
//
// `pkg/buildreq.Options` HAS NO CAPSET FIELD, so the preflight grid is green for
// every one of those choices and the refusal arrives only after Execute. The
// operator picks `minimal`, waits, and is told no. Review F-I8.
//
// ASSERTED FROM THE BROWSER, not from the source, because the thing that was
// broken is a RUNTIME state: `updateCapHint` owned the picker's disabled flag
// and only ran on its own change events, so switching the language left
// `minimal` both selectable and selected. A grep for the new code would have
// passed with the call to it still missing from `setPipeKind`.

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

func TestTheCapsetPickerIsGatedForARustCoreAndRestoredForARascal(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(EvasionHTML)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-capsetgate")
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
	if err := cdp.NavigateTo(ctx, srv.URL); err != nil {
		t.Fatalf("navigating: %v", err)
	}

	// The page reads its own state through these ids, so the probe reads the
	// same ones rather than a copy of them.
	const probe = `(function () {
		var sel = document.getElementById('b-capset');
		var ci = document.getElementById('b-caps');
		if (!sel || !ci) { return JSON.stringify({ missing: true }); }
		var off = [];
		for (var i = 0; i < sel.options.length; i++) {
			if (sel.options[i].disabled) { off.push(sel.options[i].value); }
		}
		return JSON.stringify({
			value: sel.value,
			disabledOptions: off,
			allowlistDisabled: !!ci.disabled,
			allowlistValue: ci.value,
			hint: (document.getElementById('b-capset-hint') || {}).textContent || ''
		});
	})()`

	read := func(step string) struct {
		Missing           bool     `json:"missing"`
		Value             string   `json:"value"`
		DisabledOptions   []string `json:"disabledOptions"`
		AllowlistDisabled bool     `json:"allowlistDisabled"`
		AllowlistValue    string   `json:"allowlistValue"`
		Hint              string   `json:"hint"`
	} {
		t.Helper()
		raw, rerr := cdp.Execute(ctx, probe)
		if rerr != nil {
			t.Fatalf("%s: evaluating the probe: %v", step, rerr)
		}
		var out struct {
			Missing           bool     `json:"missing"`
			Value             string   `json:"value"`
			DisabledOptions   []string `json:"disabledOptions"`
			AllowlistDisabled bool     `json:"allowlistDisabled"`
			AllowlistValue    string   `json:"allowlistValue"`
			Hint              string   `json:"hint"`
		}
		if uerr := json.Unmarshal([]byte(raw), &out); uerr != nil {
			t.Fatalf("%s: the probe returned %q: %v", step, raw, uerr)
		}
		if out.Missing {
			t.Fatalf("%s: the page has no b-capset / b-caps, so this guard is looking for "+
				"the wrong ids", step)
		}
		return out
	}

	// AN OPERATOR WHO PICKED minimal FIRST, which is the order that hurts: the
	// choice is made on the Go page and the language is switched after.
	if _, err := cdp.Execute(ctx, `(function () {
		document.getElementById('b-capset').value = 'minimal';
		document.getElementById('b-caps').value = 'recon,bof';
		return 'set';
	})()`); err != nil {
		t.Fatalf("choosing minimal: %v", err)
	}
	if _, err := cdp.Execute(ctx, `setPipeKind('rust-core')`); err != nil {
		t.Fatalf("switching to rust-core: %v", err)
	}

	rust := read("after switching to rust-core")
	for _, refused := range []string{"standard", "minimal"} {
		var found bool
		for _, d := range rust.DisabledOptions {
			if d == refused {
				found = true
			}
		}
		if !found {
			t.Errorf("the %q profile is still selectable for a rust core, and the build "+
				"refuses it: the operator picks it, the preflight stays green because "+
				"buildreq.Options has no capset field, and the refusal arrives after "+
				"Execute", refused)
		}
	}
	if rust.Value == "standard" || rust.Value == "minimal" {
		t.Errorf("the picker is still SET to %q after switching to rust-core. Disabling the "+
			"option is not enough when it is the one already chosen — the form posts the "+
			"value, not the enabled-ness", rust.Value)
	}
	if !rust.AllowlistDisabled {
		t.Error("the custom allowlist is still editable for a rust core; any non-empty value " +
			"is refused by the build (`caps=core and nothing wider`)")
	}
	if rust.AllowlistValue != "" {
		t.Errorf("the allowlist still carries %q, which execBuild posts unconditionally",
			rust.AllowlistValue)
	}
	if !strings.Contains(rust.Hint, "caps=core") {
		t.Errorf("the hint does not say WHY the choice is narrowed: %q. A greyed-out option "+
			"with no reason reads as a broken page", rust.Hint)
	}

	// AND IT IS NOT A ONE-WAY DOOR. Switching back must restore the Go page's
	// own choices, or the gate has broken the path it was added to protect.
	if _, err := cdp.Execute(ctx, `setPipeKind('rascal')`); err != nil {
		t.Fatalf("switching back to rascal: %v", err)
	}
	back := read("after switching back to rascal")
	if len(back.DisabledOptions) != 0 {
		t.Errorf("the rascal page still has %v disabled after the language went back; the "+
			"gate has to lift as cleanly as it falls", back.DisabledOptions)
	}
	if back.AllowlistDisabled {
		t.Error("the custom allowlist is still disabled on the rascal page, where the build " +
			"accepts it")
	}
}
