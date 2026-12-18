package browserhook

// The module payload is a Go STRING of JavaScript. Nothing in the Go build parses it, so a
// stray brace or a mistyped identifier ships silently and fails in the victim's browser —
// where the only symptom is a module that returns an error nobody can read.
//
// These tests run the real string through node: first to prove it parses, then to exercise
// the one module whose logic is pure inference and therefore worth unit-testing away from a
// browser. netprobe's classification decides what goes into a report ("closed" vs "the
// browser refused the port"), and getting that wrong is how a scan fills a finding with
// phantom ports — which it already did once.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runNode(t *testing.T, script string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	f := filepath.Join(t.TempDir(), "m.mjs")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	return strings.TrimSpace(string(out))
}

// The shim gives the module table the few globals it closes over, so the table can be
// built and called outside a browser. Deliberately minimal: anything it has to stub is a
// browser dependency the modules genuinely have.
const moduleShim = `
const CREDS = [], KEYS = [];
const HOOK = "https://hook.test/h.js";
function OVCLOSE() { return false; }
globalThis.location = { href: "https://app.test/p", origin: "https://app.test" };
globalThis.document = { cookie: "", title: "t", referrer: "",
  documentElement: { outerHTML: "<html></html>" },
  getElementById: () => null, createElement: () => ({ style: {}, setAttribute(){}, appendChild(){},
    attachShadow: () => ({ appendChild(){}, querySelectorAll: () => [], addEventListener(){} }) }),
  querySelector: () => null, querySelectorAll: () => [] };
globalThis.localStorage = { length: 0, key: () => null, getItem: () => null };
globalThis.sessionStorage = globalThis.localStorage;
Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true, writable: true });
`

func TestEveryModuleParsesAndIsCallable(t *testing.T) {
	script := moduleShim + `
const MODULES = {
` + moduleJS() + `
};
const names = Object.keys(MODULES);
const bad = names.filter(n => typeof MODULES[n] !== "function");
console.log(JSON.stringify({ names, bad }));
`
	var got struct {
		Names []string
		Bad   []string
	}
	if err := json.Unmarshal([]byte(runNode(t, script)), &got); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	if len(got.Bad) != 0 {
		t.Errorf("these entries are not functions: %v", got.Bad)
	}

	// Every module in the operator-facing catalogue must exist in the payload, and the
	// other way round: a catalogue entry with no implementation is a button that fails in
	// a victim's browser, and an implementation with no catalogue entry has no honest
	// limit written down anywhere.
	inJS := map[string]bool{}
	for _, n := range got.Names {
		inJS[n] = true
	}
	for _, m := range Modules() {
		if m.Name == "keys" {
			continue // streamed by the beacon loop, not a table entry
		}
		if !inJS[m.Name] {
			t.Errorf("module %q is in the catalogue but not in the payload", m.Name)
		}
	}
	for _, n := range got.Names {
		found := false
		for _, m := range Modules() {
			if m.Name == n {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("module %q is in the payload but not in the catalogue, so its honest "+
				"limit is written down nowhere", n)
		}
	}
}

// netprobe is the one module whose output is pure inference. Its four states have to map to
// the four causes, because an operator reads them as findings.
func TestNetprobeClassifiesEachOutcome(t *testing.T) {
	script := moduleShim + `
// A fetch stub that reproduces the four things a real browser does, without a network.
globalThis.performance = { now: (() => { let t = 0; return () => (t += 7); })() };
globalThis.AbortController = class { constructor(){ this.signal = {}; } abort(){} };
globalThis.fetch = async (url) => {
  if (url.includes("answers"))  return {};                                  // opaque success
  if (url.includes("refused"))  throw new TypeError("Failed to fetch");     // immediate
  if (url.includes("pna"))      throw new TypeError("Private network access blocked");
  if (url.includes("silent"))   { globalThis.performance.now = () => 9999; throw new TypeError("Failed to fetch"); }
  throw new TypeError("Failed to fetch");
};
const MODULES = {
` + moduleJS() + `
};
const r = await MODULES.netprobe("answers.test:8080,refused.test:8081,pna.test:80,silent.test:81,blocked.test:22");
console.log(JSON.stringify(r.probes.map(p => p.target + "=" + p.state)));
`
	var states []string
	if err := json.Unmarshal([]byte(runNode(t, script)), &states); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	want := map[string]string{
		"answers.test:8080": "answered",
		"refused.test:8081": "refused-fast",
		"pna.test:80":       "blocked-by-browser",
		"blocked.test:22":   "blocked-port",
	}
	got := map[string]string{}
	for _, s := range states {
		i := strings.LastIndex(s, "=")
		got[s[:i]] = s[i+1:]
	}
	for target, state := range want {
		if got[target] != state {
			t.Errorf("%s classified as %q, want %q", target, got[target], state)
		}
	}
	// :22 must be refused WITHOUT a fetch — the browser would refuse it, and reporting it
	// as "closed" would be a phantom finding.
	if got["blocked.test:22"] != "blocked-port" {
		t.Error("a browser-blocked port was probed anyway")
	}
}

func TestNetprobeRefusesASweep(t *testing.T) {
	var many []string
	for i := 0; i < 70; i++ {
		many = append(many, "h.test:8080")
	}
	script := moduleShim + `
globalThis.performance = { now: () => 1 };
globalThis.AbortController = class { constructor(){ this.signal = {}; } abort(){} };
globalThis.fetch = async () => ({});
const MODULES = {
` + moduleJS() + `
};
let err = "";
try { await MODULES.netprobe(` + "`" + strings.Join(many, ",") + "`" + `); }
catch (e) { err = String(e.message || e); }
let empty = "";
try { await MODULES.netprobe(""); } catch (e) { empty = String(e.message || e); }
console.log(JSON.stringify({ err, empty }));
`
	var got struct{ Err, Empty string }
	if err := json.Unmarshal([]byte(runNode(t, script)), &got); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	if !strings.Contains(got.Err, "64") {
		t.Errorf("a 70-target sweep was accepted (%q). Each probe is a real connection from "+
			"the victim's browser, and a sweep is what gets a watering hole noticed", got.Err)
	}
	if !strings.Contains(got.Empty, "nothing to probe") {
		t.Errorf("an empty target list was accepted: %q", got.Empty)
	}
}

func TestSwgenRefusesToPretendItInstalled(t *testing.T) {
	script := moduleShim + `
globalThis.isSecureContext = true;
Object.defineProperty(globalThis, "navigator",
  { value: { serviceWorker: { getRegistrations: async () => [] } }, configurable: true });
const MODULES = {
` + moduleJS() + `
};
const r = await MODULES.swgen();
console.log(JSON.stringify({
  keys: Object.keys(r).sort(),
  hasHook: (r.sw_js || "").includes("https://hook.test/h.js"),
  reqs: (r.requirements || []).length,
  installed: Object.keys(r).some(k => /installed|registered|active/.test(k)),
}));
`
	var got struct {
		Keys      []string
		HasHook   bool
		Reqs      int
		Installed bool
	}
	if err := json.Unmarshal([]byte(runNode(t, script)), &got); err != nil {
		t.Fatalf("harness output: %v", err)
	}
	if !got.HasHook {
		t.Error("the generated worker does not carry the hook URL, so it would re-inject nothing")
	}
	if got.Reqs < 3 {
		t.Errorf("swgen lists %d requirements; the ones that matter are the origin, HTTPS, the "+
			"scope and its visibility in DevTools", got.Reqs)
	}
	if got.Installed {
		t.Errorf("swgen reports a field that reads as 'installed' (%v) — it GENERATES, and a "+
			"field implying otherwise is the one lie this module could tell", got.Keys)
	}
}
