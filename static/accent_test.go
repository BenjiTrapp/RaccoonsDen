package static

// THE ACCENT FROM SETTINGS MUST ACTUALLY DOMINATE.
//
// Green (#00ff88) is the base, and Settings offers six presets plus a colour
// picker. `applyPrefs()` pushes the choice into `--accent`, `--accent-dim`,
// `--accent-mid`, `--signin-glow-rgb` and `--secondary` on :root, so everything
// derived from those follows it.
//
// EVERYTHING WRITTEN AS A LITERAL DOES NOT. And nothing reports that: a
// hard-coded `#00ff88` is valid CSS, renders perfectly, and looks exactly like a
// themed colour until the operator picks a different one. MEASURED before this
// was fixed: with the accent set to magenta, **79** class/property combinations
// still painted the base green. After converting 108 literals to the variables:
// **16**, and those are the semantic greens plus two scoped palettes.
//
// WHY THIS LINT IS STATIC, AND WHAT THAT COSTS.
//
// The obvious test is a browser probe: set a magenta accent, scan the page, fail
// on anything still green. It was written, and it does not work in this harness.
// Two measurements killed it:
//
//   - IN ONE EVALUATION, Chrome does not re-resolve `var()` after a custom
//     property changes on an inline style. Measured: the same element reported
//     `--accent: #ff00aa` and `color: rgb(0, 255, 136)` from the SAME
//     CSSStyleDeclaration, and `.tab.active`'s only matching rule is
//     `color: var(--accent)`. Reading offsetHeight did not settle it. That
//     produced 26 findings, every one false.
//   - IN TWO EVALUATIONS, the second Runtime.evaluate blocks until its deadline,
//     reproducibly, at 21s against 20-40ms for the same work in one call. A
//     timeout is neither a pass nor a fail.
//
// A lint that cannot measure what it claims is worse than none, so the browser
// version was deleted rather than tuned until it went green. This reads the
// stylesheet instead: deterministic, fast, and blind to exactly one thing —
// inline styles written by JavaScript. That gap is stated here and checked by
// hand against the live console, whose result is in docs/E2E_TESTLOG.md.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// greenLiteral matches the project's two brand greens in any notation.
var greenLiteral = regexp.MustCompile(`(?i)#00ff88\b|#00ffcc\b|rgba?\(\s*0,\s*255,\s*136`)

// customPropertyDef matches a line that DEFINES a custom property. Those keep
// their literals on purpose: they are the values the page renders with before
// applyPrefs() has run, and a page that flashes unstyled is worse than one whose
// fallback is spelled out.
var customPropertyDef = regexp.MustCompile(`^\s*--[a-z0-9-]+\s*:`)

// varWithFallback matches `var(--x, <green>)`. The fallback only applies when
// the variable is missing, so it is not a colour that ignores the setting.
var varWithFallback = regexp.MustCompile(`(?i)var\(\s*--[a-z0-9-]+\s*,\s*(?:#00ff88|#00ffcc|rgba?\([^)]*\))\s*\)`)

// scopedPalettes are selectors that deliberately carry their own colours rather
// than the console's accent, with the reason. An entry is a claim that this
// subtree is a port of another tool's palette and is meant to look like it.
var scopedPalettes = map[string]string{
	"#tlsi-card": "the Traffic Bender is a port of pkg/tlsview's own app.css and " +
		"keeps that tool's palette, so its greens are not this console's branding",
}

// knownGreenLiterals is the DEBT LIST, on the same terms as knownUnstyled: a
// ratchet. Anything not here fails; an entry that stops occurring fails too, so
// the list cannot rot into a permanent exemption.
var knownGreenLiterals = map[string]string{}

// styleBlocks returns the <style> contents of one page.
func styleBlocks(html []byte) []string {
	return regexp.MustCompile(`(?s)<style[^>]*>(.*?)</style>`).
		FindAllString(string(html), -1)
}

// EVERY BRAND GREEN IN THE CONSOLE'S CSS COMES FROM A VARIABLE.
func TestNoGreenLiteralsOutsideTheAccentVariables(t *testing.T) {
	pages := map[string][]byte{
		"graph.gohtml": GraphHTML,
	}
	for name, html := range pages {
		blocks := styleBlocks(html)
		if len(blocks) == 0 {
			t.Fatalf("%s has no <style> block, so this lint read nothing and a pass "+
				"would mean nothing", name)
		}
		var checked int
		var findings []string
		for _, block := range blocks {
			for n, line := range strings.Split(block, "\n") {
				checked++
				if !greenLiteral.MatchString(line) {
					continue
				}
				if customPropertyDef.MatchString(line) {
					continue
				}
				// Strip the legitimate fallbacks and look again.
				if !greenLiteral.MatchString(varWithFallback.ReplaceAllString(line, "")) {
					continue
				}
				var scoped bool
				for sel := range scopedPalettes {
					if strings.Contains(line, sel) {
						scoped = true
						break
					}
				}
				if scoped {
					continue
				}
				findings = append(findings,
					fmt.Sprintf("%s:%d  %s", name, n+1, strings.TrimSpace(line)))
			}
		}
		if checked < 1000 {
			t.Fatalf("%s: only %d lines of CSS were read; the lint is not seeing the "+
				"stylesheet", name, checked)
		}
		sort.Strings(findings)
		for _, f := range findings {
			if _, known := knownGreenLiterals[f]; known {
				continue
			}
			t.Errorf("GREEN LITERAL: %s\n    The accent chosen in Settings cannot "+
				"reach this, so it stays green while everything around it changes "+
				"colour. Use var(--accent) / rgba(var(--signin-glow-rgb), x), or add "+
				"the selector to scopedPalettes if the subtree deliberately carries "+
				"another tool's palette, or defer it in knownGreenLiterals", f)
		}
		// The debt list must not rot.
		have := map[string]bool{}
		for _, f := range findings {
			have[f] = true
		}
		for f, why := range knownGreenLiterals {
			if !strings.HasPrefix(f, name+":") {
				continue
			}
			if !have[f] {
				t.Errorf("knownGreenLiterals lists %q (%s) and the lint no longer "+
					"finds it. Either it now uses a variable — delete the line — or "+
					"the line moved and the exemption is silently covering something "+
					"else", f, why)
			}
		}
	}
}

// THE SECOND BRAND COLOUR IS DERIVED, NOT DECLARED.
//
// --secondary was the literal #00ffcc, so it ignored the setting entirely:
// measured, with a magenta accent applied, every .px-chip and .rx-sec stayed
// teal. It is now a +16° hue rotation of the accent, which is exactly the
// relationship the two literals had — #00ff88 is hsl(152,100%,50%) and #00ffcc
// is hsl(168,100%,50%) — so the default palette is unchanged and any other
// accent keeps its own two-tone pair.
func TestTheSecondaryColourIsDerivedFromTheAccent(t *testing.T) {
	src := string(GraphHTML)

	i := strings.Index(src, "function applyPrefs()")
	if i < 0 {
		t.Fatal("applyPrefs is gone")
	}
	body := src[i:]
	if j := strings.Index(body, "\n}"); j > 0 {
		body = body[:j]
	}
	for what, want := range map[string]string{
		"the accent itself":    "'--accent', prefs.accent",
		"the dim variant":      "'--accent-dim'",
		"the mid variant":      "'--accent-mid'",
		"the glow triple":      "'--signin-glow-rgb'",
		"the second brand hue": "'--secondary', hueShift(prefs.accent",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("applyPrefs does not set %s (no %q), so that part of the "+
				"palette ignores the colour chosen in Settings", what, want)
		}
	}
	if !strings.Contains(src, "function hueShift(") {
		t.Error("hueShift is gone, so --secondary cannot be derived from the accent")
	}
}

// GREEN IS THE BASE, and it is the base in the one place that decides.
func TestGreenIsTheDefaultAccent(t *testing.T) {
	src := string(GraphHTML)
	i := strings.Index(src, "const DEFAULT_PREFS")
	if i < 0 {
		t.Fatal("DEFAULT_PREFS is gone")
	}
	body := src[i : i+400]
	if !strings.Contains(body, "accent: '#00ff88'") {
		t.Errorf("the default accent in DEFAULT_PREFS is not the base green "+
			"#00ff88:\n%s", body[:200])
	}
	// And the first preset offered is that same green, so "reset to default" and
	// "pick the first swatch" agree.
	j := strings.Index(src, "ACCENT_PRESETS")
	if j < 0 {
		t.Fatal("ACCENT_PRESETS is gone")
	}
	presets := src[j : j+160]
	if !strings.Contains(presets, "'#00ff88'") {
		t.Errorf("the base green is not among the Settings presets: %s", presets[:120])
	}
	if !strings.HasPrefix(strings.TrimSpace(
		strings.TrimPrefix(presets[strings.Index(presets, "["):], "[")), "'#00ff88'") {
		t.Errorf("the base green is not the FIRST preset, so the swatch row does "+
			"not start where the default is: %s", presets[:120])
	}
}

// EVERY EXEMPTION CARRIES A REASON.
func TestEveryAccentExemptionHasAReason(t *testing.T) {
	for sel, why := range scopedPalettes {
		if len(strings.TrimSpace(why)) < 20 {
			t.Errorf("scopedPalettes[%q] = %q does not say whose palette it is or "+
				"why it should not follow the accent", sel, why)
		}
	}
	for f, why := range knownGreenLiterals {
		if len(strings.TrimSpace(why)) < 8 {
			t.Errorf("knownGreenLiterals[%q] = %q does not say which area it belongs "+
				"to", f, why)
		}
	}
}
