package webweapon

// The paired YARA rules for the BITB lure are only worth shipping if they COMPILE and
// actually MATCH the artifacts this package produces. Both were in doubt:
//
//   - the first version of bitb_upstream_dom_ids did not compile at all (two declared
//     strings were never referenced in the condition), and `kitgen detect validate`
//     passed it, because that check is a structural lint and not a libyara compile, and
//   - bitb_structural_fake_address_bar silently matched only the macOS chrome, because
//     it required two window-control colours and a Windows build has exactly one.
//
// Neither would have been found by reading. This test compiles the rules with the real
// `yara` binary when it is on PATH, runs them against freshly generated artifacts, and
// asserts both the hits and the absence of hits on unrelated files from this repo.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const bitbYaraPath = "../../detection/yara/bitb_fake_browser_window.yar"

func yaraBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("yara")
	if err != nil {
		t.Skip("yara not on PATH; skipping the paired-rule compile and match checks")
	}
	if _, err := os.Stat(bitbYaraPath); err != nil {
		t.Fatalf("the paired YARA rules are missing: %v", err)
	}
	return p
}

// yaraScan returns the rule names that matched a file.
func yaraScan(t *testing.T, bin, path string) []string {
	t.Helper()
	out, err := exec.Command(bin, "-w", bitbYaraPath, path).CombinedOutput()
	s := string(out)
	if err != nil {
		// A non-zero exit with no output means "no match", which is not an error; a
		// compile failure prints to stderr and is.
		if strings.Contains(s, "error:") || strings.Contains(s, "syntax error") {
			t.Fatalf("the paired YARA rules do not compile: %s", s)
		}
		if strings.TrimSpace(s) == "" {
			return nil
		}
	}
	var hits []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if line == "" {
			continue
		}
		if i := strings.Index(line, " "); i > 0 {
			hits = append(hits, line[:i])
		}
	}
	return hits
}

func has(hits []string, want string) bool {
	for _, h := range hits {
		if h == want {
			return true
		}
	}
	return false
}

func TestPairedYaraRulesMatchTheArtifacts(t *testing.T) {
	bin := yaraBin(t)
	dir := t.TempDir()

	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	build := func(o BITBOptions) []byte {
		t.Helper()
		b, err := BITB(bitbOpts(o))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// The id-based rule must fire on EVERY page variant: the chrome DOM is what the
	// attack needs, so it cannot be built away.
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac, ChromeAuto} {
		for _, mode := range []string{"light", "dark", "auto"} {
			for _, obf := range []BITBObf{BITBObfNone, BITBObfRevB64, BITBObfCharCode} {
				p := write("p.html", build(BITBOptions{Chrome: ck, ChromeMode: mode, Obfuscate: obf, AutoOpen: true}))
				hits := yaraScan(t, bin, p)
				if !has(hits, "bitb_upstream_dom_ids") {
					t.Errorf("%s/%s/%s: bitb_upstream_dom_ids did not match (hits: %v)", ck, mode, obf, hits)
				}
			}
		}
	}

	// The structural rule survives an id rename but needs the panel labels, so it must
	// fire on an UNOBFUSCATED build of both chromes — the macOS-only miss is the
	// regression this guards.
	for _, ck := range []ChromeKind{ChromeWindows, ChromeMac} {
		p := write("s.html", build(BITBOptions{Chrome: ck, Obfuscate: BITBObfNone, AutoOpen: true}))
		if hits := yaraScan(t, bin, p); !has(hits, "bitb_structural_fake_address_bar") {
			t.Errorf("%s: the structural rule did not match an unobfuscated build (hits: %v)", ck, hits)
		}
	}

	// Obfuscation adds its own fingerprint — and, honestly, defeats the structural rule
	// because the panel labels are no longer text. Both facts are asserted so the
	// trade-off stays documented in code.
	p := write("o.html", build(BITBOptions{Obfuscate: BITBObfRevB64, AutoOpen: true}))
	hits := yaraScan(t, bin, p)
	if !has(hits, "bitb_obfuscated_strings") {
		t.Errorf("the obfuscation rule did not match a revb64 build (hits: %v)", hits)
	}
	if has(hits, "bitb_structural_fake_address_bar") {
		t.Error("the structural rule matched an obfuscated build; the honesty note says it cannot")
	}

	// The frameless bundle's Apache rules, which is what an incident responder finds on
	// a seized phishing host.
	bundle, err := BITB(BITBOptions{
		TargetURL: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		Mode:      "frameless", FramelessDomain: "fake.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	subs := unpackBundle(t, bundle)["custom-subs/bitb.conf"]
	ps := write("bitb.conf", []byte(subs))
	hits = yaraScan(t, bin, ps)
	for _, want := range []string{"bitb_frameless_apache_injection", "bitb_upstream_dom_ids"} {
		if !has(hits, want) {
			t.Errorf("%s did not match the frameless subs file (hits: %v)", want, hits)
		}
	}

	// And the mrd0x-lineage rule, against a minimal reproduction of that template — the
	// rule must catch the ORIGINAL family, not only this generator's output.
	mrd0x := []byte(`<html><body><div id="window"><div id="title-bar">` +
		`<img src="https://www.google.com/s2/favicons?domain=https://facebook.com" id="logo">` +
		`<span id="logo-description">Facebook</span>` +
		`<span id="minimize">&#8212;</span><span id="square">` + "\u25a1" + `</span><span id="exit">` + "\u2715" + `</span></div>` +
		`<div id="url-bar"><img id="ssl-padlock"><span id="domain-name">https://www.facebook.com/login</span></div>` +
		`<iframe id="content" src="sites/facebook/index.php"></iframe></div></body></html>`)
	pm := write("mrd0x.html", mrd0x)
	if hits := yaraScan(t, bin, pm); !has(hits, "bitb_mrd0x_iframe_window") {
		t.Errorf("the mrd0x-lineage rule missed the original template shape (hits: %v)", hits)
	}
}

// A detection rule that fires on the project's own unrelated artifacts is worse than
// none: it teaches the operator to ignore it.
func TestPairedYaraRulesDoNotFireOnUnrelatedArtifacts(t *testing.T) {
	bin := yaraBin(t)
	dir := t.TempDir()

	// A ClickFix lure is the closest neighbour: also a self-contained HTML lure from
	// this same package, also with a fake-UI look. It must not match.
	cf, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: BrandMicrosoft, Lang: "de"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{"clickfix.html": cf}
	for name, body := range cases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if hits := yaraScan(t, bin, p); len(hits) != 0 {
			t.Errorf("%s matched %v; it is not a BITB lure", name, hits)
		}
	}

	// And the repo's own HTML tools, which an analyst scanning a workstation would hit.
	for _, rel := range []string{
		"../../static/graph.gohtml", "../../static/raccdrop.html",
		"../../static/raccshells.html", "../../static/evasion.gohtml",
	} {
		if _, err := os.Stat(rel); err != nil {
			continue
		}
		if hits := yaraScan(t, bin, rel); len(hits) != 0 {
			t.Errorf("%s matched %v", rel, hits)
		}
	}
}

// The paired rule for the Login Clone handoff.
//
// A rule that compiles and never fires is worse than no rule: it reads as
// coverage on a detection-engineering spreadsheet. The condition here has four
// alternative branches, so each is driven separately against an artifact that
// should trip exactly that branch — and against the artifacts that must NOT
// trip any of them.
func TestInlinedCloneRuleMatchesTheHandoffAndNotAPlainLure(t *testing.T) {
	bin := yaraBin(t)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	build := func(o BITBOptions) []byte {
		t.Helper()
		b, err := BITB(bitbOpts(o))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	const rule = "bitb_inlined_cloned_login"

	// 1. A window carrying an inlined cloned document — the handoff itself.
	p := write("clone.html", build(BITBOptions{WindowHTML: cloneDoc}))
	if hits := yaraScan(t, bin, p); !has(hits, rule) {
		t.Errorf("%s did not match a window with an inlined clone (hits: %v)", rule, hits)
	}

	// 2. The same with every obfuscation setting: the srcdoc is an attribute and
	//    the string obfuscation does not touch it, so the rule must survive all
	//    three — the obfuscated-strings rule was added to this file precisely
	//    because another rule silently stopped matching under one variant.
	for _, obf := range []BITBObf{BITBObfNone, BITBObfRevB64, BITBObfCharCode} {
		p := write("clone-obf.html", build(BITBOptions{WindowHTML: cloneDoc, Obfuscate: obf}))
		if hits := yaraScan(t, bin, p); !has(hits, rule) {
			t.Errorf("%s did not match with obfuscation %q (hits: %v)", rule, obf, hits)
		}
	}

	// 3. The two-step sign-in beside the fake window, which is the no-clone shape
	//    of the same campaign.
	page := LurePresetPage("idp-signin", LocaleFor("en"))
	page.Live = true
	p = write("twostep.html", build(BITBOptions{Page: &page}))
	if hits := yaraScan(t, bin, p); !has(hits, rule) {
		t.Errorf("%s did not match a two-step sign-in lure (hits: %v)", rule, hits)
	}

	// 4. AND IT MUST NOT FIRE on an ordinary BITB lure that frames the real URL.
	//    Otherwise the rule says nothing beyond what bitb_upstream_dom_ids
	//    already says, and a high-confidence rule that fires on everything is
	//    how an analyst learns to ignore a rule.
	p = write("plain.html", build(BITBOptions{AutoOpen: true}))
	if hits := yaraScan(t, bin, p); has(hits, rule) {
		t.Errorf("%s fired on a plain framed-URL lure, where nothing is inlined (hits: %v)",
			rule, hits)
	}
	// Nor on a lure page with a raw-HTML FRAGMENT landing, which inlines nothing.
	p = write("frag.html", build(BITBOptions{Landing: `<div>own<button data-bitb-open>go</button></div>`}))
	if hits := yaraScan(t, bin, p); has(hits, rule) {
		t.Errorf("%s fired on a fragment landing (hits: %v)", rule, hits)
	}
	// Nor on this repository's own source, which is full of the words.
	if hits := yaraScan(t, bin, "bitb.go"); has(hits, rule) {
		t.Errorf("%s fired on its own generator's source (hits: %v)", rule, hits)
	}
}
