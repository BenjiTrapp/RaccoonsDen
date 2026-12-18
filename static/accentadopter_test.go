package static

// The console's Settings colour picker writes the operator's accent into
// localStorage['raccden-prefs']. An iframe inherits no custom properties from
// its parent, so each embedded page has to pull the accent itself: an
// applyAccent() that reads that key and writes --primary, --success and
// --primary-rgb onto its own document element. Five embeds carry one, and
// three copies agreeing is the interface, so these lints hold all five to the
// same shape.
//
// Static text analysis only: no browser, so these run under -short.

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// adopterEmbeds are the embeds that declare --primary, computed from their
// :root blocks rather than listed, so a sixth embed that declares one is held
// to the same shape without anyone remembering to add it here.
func adopterEmbeds(t *testing.T) []string {
	t.Helper()
	var out []string
	for file, props := range templatePalettes() {
		if file == "graph.gohtml" {
			continue // the console writes the accent; it does not adopt it
		}
		if _, ok := props["--primary"]; ok {
			out = append(out, file)
		}
	}
	sort.Strings(out)
	for _, must := range []string{"topology.gohtml", "smbbrowser.gohtml"} {
		found := false
		for _, f := range out {
			found = found || f == must
		}
		if !found {
			t.Fatalf("%s no longer declares --primary; the adopter lint would skip it silently", must)
		}
	}
	return out
}

var (
	prefsKeyLiteral   = regexp.MustCompile(`PREFS_KEY\s*=\s*'raccden-prefs'`)
	accentValidation  = regexp.MustCompile(`/\^#\[0-9a-f\]\{6\}\$/i\.test\(`)
	storageKeyGuard   = regexp.MustCompile(`addEventListener\(\s*'storage'\s*,\s*function\s*\(\s*e\s*\)\s*\{\s*if\s*\(\s*e\.key\s*===\s*PREFS_KEY\s*\)`)
	adopterOnLoadCall = regexp.MustCompile(`\}\s*applyAccent\(\);\s*window\.addEventListener`)
)

// accentAdopter returns the source of the page's adopter IIFE, from the
// PREFS_KEY declaration to the storage listener that ends it.
func accentAdopter(t *testing.T, file string) string {
	t.Helper()
	src := string(templateSources()[file])
	start := strings.Index(src, "var PREFS_KEY")
	if start < 0 {
		t.Fatalf("%s has no `var PREFS_KEY`; it does not adopt the operator's accent", file)
	}
	end := strings.Index(src[start:], "})();")
	if end < 0 {
		t.Fatalf("%s: the adopter starting at `var PREFS_KEY` never closes its IIFE", file)
	}
	return src[start : start+end]
}

func TestEveryEmbedThatDeclaresPrimaryAdoptsTheAccent(t *testing.T) {
	for _, file := range adopterEmbeds(t) {
		src := string(templateSources()[file])
		if !prefsKeyLiteral.MatchString(src) {
			t.Errorf("%s does not declare PREFS_KEY as the literal 'raccden-prefs'", file)
		}
		if strings.Count(src, "raccden-prefs") != strings.Count(src, "PREFS_KEY =") {
			t.Errorf("%s spells 'raccden-prefs' outside its PREFS_KEY declaration", file)
		}
		if !strings.Contains(src, "var PREFS_KEY") {
			continue // already reported above; the adopter body cannot be sliced
		}
		body := accentAdopter(t, file)
		if !storageKeyGuard.MatchString(src) {
			t.Errorf("%s: its storage listener is not guarded on e.key === PREFS_KEY", file)
		}
		if !accentValidation.MatchString(body) {
			t.Errorf("%s: the adopter does not validate the stored accent as /^#[0-9a-f]{6}$/i", file)
		}
		for _, prop := range []string{"--primary", "--success", "--primary-rgb"} {
			if !strings.Contains(body, "setProperty('"+prop+"'") {
				t.Errorf("%s: the adopter never calls setProperty('%s', ...)", file, prop)
			}
		}
		if !strings.Contains(body, "document.documentElement.style") {
			t.Errorf("%s: the adopter does not write onto document.documentElement", file)
		}
		if !adopterOnLoadCall.MatchString(body + "})();") {
			t.Errorf("%s: the adopter is never called on load, before its storage listener", file)
		}
	}
}

// parseGuardedByTry reports whether the adopter's JSON.parse sits between a
// `try {` and a `catch (e) { return; }`, with no write between them: a catch
// that fell through would carry on into setProperty with an undefined accent.
func parseGuardedByTry(body string) bool {
	parse := strings.Index(body, "JSON.parse(localStorage.getItem(PREFS_KEY)")
	if parse < 0 {
		return false
	}
	try := strings.LastIndex(body[:parse], "try {")
	if try < 0 || strings.Contains(body[try:parse], "setProperty(") {
		return false
	}
	catch := regexp.MustCompile(`\}\s*catch\s*\(\s*e\s*\)\s*\{\s*return;\s*\}`).FindStringIndex(body[parse:])
	return catch != nil && !strings.Contains(body[parse:parse+catch[0]], "setProperty(")
}

// A corrupt prefs value (a half-written string, someone's hand edit) must leave
// the page on its declared defaults. JSON.parse throws on it; uncaught, that
// exception abandons the rest of the inline script it sits in, which for the
// topology and SMB pages is the whole page.
func TestACorruptPrefsValueLeavesThePageOnItsDefaults(t *testing.T) {
	for _, file := range adopterEmbeds(t) {
		if !strings.Contains(string(templateSources()[file]), "var PREFS_KEY") {
			t.Errorf("%s has no adopter to check", file)
			continue
		}
		body := accentAdopter(t, file)
		if !parseGuardedByTry(body) {
			t.Errorf("%s: JSON.parse of the stored prefs is not inside a try whose catch returns", file)
		}
		// A non-string or non-#rrggbb accent must write nothing: the validation
		// has to gate the write, not merely exist somewhere in the function.
		valid := strings.Index(body, "accent = s.accent")
		write := strings.Index(body, "setProperty(")
		if valid < 0 || write < 0 || valid > write {
			t.Errorf("%s: the accent is not validated into a local before the first setProperty", file)
		}
		if !strings.Contains(body, "if (!accent) return;") {
			t.Errorf("%s: an absent or rejected accent does not return before writing", file)
		}
	}
}

func TestAStorageEventForAnotherKeyIsIgnored(t *testing.T) {
	for _, file := range adopterEmbeds(t) {
		src := string(templateSources()[file])
		if !strings.Contains(src, "var PREFS_KEY") {
			t.Errorf("%s has no adopter to check", file)
			continue
		}
		if !storageKeyGuard.MatchString(src) {
			t.Errorf("%s: its storage listener does not begin with an e.key === PREFS_KEY guard", file)
		}
		if n := strings.Count(src, "addEventListener('storage'"); n != 1 {
			t.Errorf("%s registers %d storage listeners; the accent adopter must be the only one acting on prefs", file, n)
		}
	}
}

// topology.gohtml has a three-theme switcher that predates the accent: setTheme
// puts theme-cyberpunk, theme-ocean or theme-sunset on <body>, each redeclaring
// --primary, and 'neon' is the empty class because the neon palette is :root.
// The accent adopter writes onto <html>.
//
// Which of the two wins is the cascade's call, not a line of code's: custom
// properties inherit, so the nearest ancestor declaring --primary wins, and
// <body> is nearer to every descendant than <html>. With a theme class on body
// the theme wins; with neon, nothing on body declares --primary, the value
// inherits from <html>, and the operator's accent shows. That is the intended
// behaviour, and it needs no reconciliation code.
//
// A static test cannot observe the cascade, and this one does not claim to. It
// pins the two structural facts the cascade rests on, so that a later change
// moving a theme class onto :root, or the adopter onto <body>, fails here
// instead of silently flipping which colour wins:
//
//  1. the three theme classes are class selectors applied to <body>, never
//     selectors on :root or <html>, and setTheme() puts them on <body>;
//  2. the adopter writes on document.documentElement and not on <body>.
//
// How setTheme edits <body>'s classes is pinned too, and for a second reason.
// It once assigned document.body.className wholesale, with 'neon' as the empty
// string — which also wiped `embedded`, the class the console's Topology card
// relies on to hide the page's own title block. setTheme runs on every load
// (loadSettings applies the stored theme, neon by default), so the card showed
// a duplicate title until that write became a classList edit.
func TestTopologyThemeClassesStillWinOverTheAccent(t *testing.T) {
	src := string(templateSources()["topology.gohtml"])
	css := cssComment.ReplaceAllString(src, "")

	themes := topologyThemes(t, src)
	for _, theme := range themes {
		sel := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
		found := false
		for _, m := range sel.FindAllStringSubmatch(css, -1) {
			selector := strings.TrimSpace(m[1])
			if !strings.Contains(selector, ".theme-"+theme) {
				continue
			}
			found = true
			if !regexp.MustCompile(`(^|[\s,>+~])\.theme-` + theme + `$`).MatchString(selector) {
				t.Errorf("selector %q is not a plain .theme-%s class selector", selector, theme)
			}
			if strings.Contains(selector, ":root") || regexp.MustCompile(`(^|[\s,>+~])html\b`).MatchString(selector) {
				t.Errorf("selector %q puts .theme-%s on the root; it must apply to <body>, so that it is nearer than the adopter's <html> write", selector, theme)
			}
			if !strings.Contains(m[2], "--primary:") {
				t.Errorf(".theme-%s no longer declares --primary; the accent would show through it", theme)
			}
		}
		if !found {
			t.Errorf("topology.gohtml has no .theme-%s rule", theme)
		}
	}

	setTheme := jsFunctionBody(t, src, "function setTheme(theme)")
	if strings.Contains(setTheme, "documentElement") {
		t.Error("setTheme() touches documentElement; the theme must stay on <body> so it is nearer than the adopter")
	}

	// Simulated over every theme the switcher offers, starting from a <body>
	// that carries `embedded` and every theme class: after setTheme(theme) the
	// class list must be `embedded` plus that theme's class — the chosen theme
	// applied, the other themes removed, and nothing else disturbed. 'neon' is
	// the absence of a theme class, since its palette is :root itself.
	start := []string{"embedded"}
	for _, theme := range themes {
		start = append(start, "theme-"+theme)
	}
	for _, theme := range append([]string{"neon"}, themes...) {
		got, err := setThemeClassList(setTheme, start, theme)
		if err != nil {
			t.Fatalf("setTheme(%q): %v", theme, err)
		}
		if !got["embedded"] {
			t.Errorf("setTheme(%q) leaves <body> without `embedded`. setTheme runs on every load, "+
				"so inside the console's Topology card the page would show its own title block under "+
				"the card head that already carries it, and body.embedded #header would never apply", theme)
		}
		for _, other := range themes {
			want := other == theme
			if got["theme-"+other] != want {
				t.Errorf("setTheme(%q): theme-%s is %v on <body>, want %v", theme, other, got["theme-"+other], want)
			}
		}
		if want := 1 + boolToInt(theme != "neon"); len(got) != want {
			t.Errorf("setTheme(%q) leaves <body> with %d classes (%v); want the %d that are `embedded` "+
				"plus the chosen theme's class", theme, len(got), sortedKeys(got), want)
		}
	}

	adopter := accentAdopter(t, "topology.gohtml")
	if !strings.Contains(adopter, "document.documentElement.style") {
		t.Error("topology's accent adopter does not write on document.documentElement")
	}
	if strings.Contains(adopter, "document.body") {
		t.Error("topology's accent adopter writes on <body>, where it would override the theme classes")
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// topologyThemes returns the themes topology's switcher offers besides neon,
// read from the data-theme attributes of its theme options rather than listed.
func topologyThemes(t *testing.T, src string) []string {
	t.Helper()
	var themes []string
	for _, m := range regexp.MustCompile(`data-theme="([a-z]+)"`).FindAllStringSubmatch(src, -1) {
		if m[1] != "neon" {
			themes = append(themes, m[1])
		}
	}
	if len(themes) == 0 {
		t.Fatal("the theme switcher offers no theme besides neon; every check over the themes would pass vacuously")
	}
	return themes
}

// jsFunctionBody returns the body of a JS function, located by counting braces
// from the one that opens it. The previous version of this matched the closing
// brace by its eight-space indent, so a reformat turned "setTheme changed" into
// "topology.gohtml has no setTheme" — a fatal that reads like the function was
// deleted.
func jsFunctionBody(t *testing.T, src, signature string) string {
	t.Helper()
	i := strings.Index(src, signature)
	if i < 0 {
		t.Fatalf("no %q in the source; there is nothing to inspect", signature)
	}
	rest := src[i+len(signature):]
	open := strings.Index(rest, "{")
	if open < 0 {
		t.Fatalf("%q is never followed by a body", signature)
	}
	body := jsBlockBody(rest[open+1:])
	if strings.TrimSpace(body) == "" {
		t.Fatalf("%q has an empty body; every check over it would pass vacuously", signature)
	}
	return body
}

// jsBlockBody is blockBody for JavaScript: it counts braces and skips strings,
// AND it skips comments.
//
// WHY A SECOND FUNCTION INSTEAD OF TEACHING blockBody ABOUT COMMENTS. blockBody
// reads CSS, where `//` is not a comment — it is the middle of a URL, and
// graph.gohtml alone holds 68 `http://`/`https://` occurrences. A `//`-to-end-of-
// line rule there would truncate a rule at the first url() and silently shorten
// a palette. All three of blockBody's CSS callers already strip `/* */` before
// calling it (cssComment.ReplaceAllString), so CSS needs nothing more.
//
// The JS caller does not strip, and that is the real hazard this closes:
// blockBody treats an apostrophe as opening a string. setTheme's comment contains
// two, which invert the quote state and cancel, so extraction has been correct by
// ARITHMETIC ACCIDENT. A third apostrophe — one more possessive in one more
// comment — would leave the state open at the end of the comment, swallow the
// braces after it, and either truncate the body or run past its end. Either way
// the checks over that body would then pass on text that is not the function.
//
// Backticks count as a string delimiter here because they are one in JS; `${}`
// inside a template literal is skipped with the rest of the literal, which is
// correct for brace counting even though it is not a full parse.
func jsBlockBody(s string) string {
	depth, quote := 1, byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			if end := strings.Index(s[i+2:], "*/"); end >= 0 {
				i += 2 + end + 1
			} else {
				return s // an unterminated comment: refuse to guess where the block ends
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

// TestTheJSBodyExtractorSkipsCommentsAndStrings: the extractor decides which text
// every setTheme check then reads, so a wrong answer here does not fail — it
// makes those checks pass on the wrong text. Each case is a brace or a quote in a
// place where it must not count.
func TestTheJSBodyExtractorSkipsCommentsAndStrings(t *testing.T) {
	for _, c := range []struct {
		name string
		in   string
		want string
	}{
		{"plain", `a; }`, `a; `},
		{"nested braces", `if (x) { y; } z; }`, `if (x) { y; } z; `},
		{"brace in a string", `s = "}"; }`, `s = "}"; `},
		{"brace in a single-quoted string", `s = '}'; }`, `s = '}'; `},
		{"brace in a template literal", "s = `}`; }", "s = `}`; "},
		// the recorded hazard: one apostrophe in a line comment, which the
		// CSS-shaped extractor would read as opening a string.
		{"apostrophe in a line comment", "// the page's own\na; }", "// the page's own\na; "},
		{"three apostrophes in comments", "// it's the page's own\n// don't\na; }", "// it's the page's own\n// don't\na; "},
		{"brace in a line comment", "// } not the end\na; }", "// } not the end\na; "},
		{"brace in a block comment", "/* } */ a; }", "/* } */ a; "},
		{"apostrophe in a block comment", "/* the page's */ a; }", "/* the page's */ a; "},
		{"quote char inside a line comment", `// "unclosed` + "\na; }", `// "unclosed` + "\na; "},
	} {
		if got := jsBlockBody(c.in); got != c.want {
			t.Errorf("%s: jsBlockBody(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	// And the CSS-shaped extractor must still be the one that gets URLs right,
	// which is the reason the two are separate.
	if got := blockBody(`background: url(https://x/y.png); }`); got != `background: url(https://x/y.png); ` {
		t.Errorf("blockBody mangled a URL: %q", got)
	}
}

var (
	bodyClassWholesale = regexp.MustCompile(`body\.className\s*=|body\.setAttribute\(\s*['"]class['"]`)
	bodyClassRemove    = regexp.MustCompile(`document\.body\.classList\.remove\(([^)]*)\)`)
	bodyClassAddTheme  = regexp.MustCompile(`if\s*\(\s*theme\s*!==\s*'neon'\s*\)\s*document\.body\.classList\.add\(\s*'theme-'\s*\+\s*theme\s*\)`)
	quotedLiteral      = regexp.MustCompile(`'([^']*)'`)
)

// setThemeClassList applies to a starting class list the operations setTheme's
// source performs on <body>'s classes, and returns the result. It models the
// two it is allowed to use — a classList.remove() of theme-class literals and a
// classList.add('theme-' + theme) guarded on the neon default — and refuses
// anything else, so a rewrite this cannot model fails loudly instead of being
// simulated wrongly. A wholesale write of className is refused by name: that is
// the shape that silently dropped `embedded`.
func setThemeClassList(fnBody string, start []string, theme string) (map[string]bool, error) {
	if m := bodyClassWholesale.FindString(fnBody); m != "" {
		return nil, fmt.Errorf("setTheme writes %q. Assigning the class attribute wholesale replaces "+
			"every class on <body>, so any class another part of the page put there — `embedded` — is "+
			"discarded on every theme change and on every load. Use classList.add/remove", strings.TrimSpace(m))
	}
	rm := bodyClassRemove.FindStringSubmatch(fnBody)
	if rm == nil {
		return nil, errors.New("setTheme makes no document.body.classList.remove(...) call, so a previously " +
			"chosen theme's class would stay on <body>")
	}
	if !bodyClassAddTheme.MatchString(fnBody) {
		return nil, errors.New("setTheme has no `if (theme !== 'neon') document.body.classList.add('theme-' + theme)`; " +
			"neon is the absence of a theme class, so the add has to be guarded on it")
	}
	out := map[string]bool{}
	for _, c := range start {
		out[c] = true
	}
	for _, a := range quotedLiteral.FindAllStringSubmatch(rm[1], -1) {
		delete(out, a[1])
	}
	if theme != "neon" {
		out["theme-"+theme] = true
	}
	return out, nil
}
