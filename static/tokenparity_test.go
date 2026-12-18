package static

// The console and the five pages it frames came from different generations of
// CSS custom properties. This file holds the helper that reads each template's
// default palette out of its source, and the lints that compare palettes.
//
// Static text analysis only: no browser, so these run under -short.

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// templateSources is every template that carries a :root palette — the console
// and the five pages it frames in iframes.
//
// It is the iteration set of every lint in this file and in contrast_test.go,
// which is why TestEveryTemplateOnDiskIsInTheLintsIterationSet holds it against
// the *.gohtml files that actually exist: a seventh template added to data.go
// and left out of this map would be covered by nothing, and no failure would
// say so.
func templateSources() map[string][]byte {
	return map[string][]byte{
		"graph.gohtml":       GraphHTML,
		"evasion.gohtml":     EvasionHTML,
		"filebrowser.gohtml": FileBrowserHTML,
		"topology.gohtml":    TopologyHTML,
		"rly.gohtml":         RlyHTML,
		"smbbrowser.gohtml":  SmbBrowserHTML,
	}
}

// consoleTemplate is the operator console itself: the palette the embeds are
// compared against, and the one page that is not an embed.
const consoleTemplate = "graph.gohtml"

// embedTemplates is templateSources() minus the console: the pages the console
// frames. Computed, not listed, so a sixth embed is held to every lint over
// "the embeds" without anyone remembering to extend a list — and the same set
// is used by all of them, instead of the same five names restated in three
// different orders.
func embedTemplates(t *testing.T) []string {
	t.Helper()
	var out []string
	for name := range templateSources() {
		if name != consoleTemplate {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	// Every lint over this set compares embeds with each other or with the
	// console. One embed, or none, makes all of them pass having compared
	// nothing.
	if len(out) < 2 {
		t.Fatalf("templateSources holds %d embed(s) besides %s; every comparison across the embeds "+
			"would pass vacuously", len(out), consoleTemplate)
	}
	return out
}

// The lints in this file and in contrast_test.go all iterate templateSources(),
// so a template missing from it is invisible to every one of them while they
// keep reporting clean. The expectation is the *.gohtml files on disk, which is
// what static/data.go embeds.
func TestEveryTemplateOnDiskIsInTheLintsIterationSet(t *testing.T) {
	files, err := filepath.Glob("*.gohtml")
	if err != nil {
		t.Fatalf("globbing *.gohtml: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no *.gohtml found in this package; the ratchet has nothing to hold the map against")
	}
	onDisk := map[string]bool{}
	for _, f := range files {
		onDisk[filepath.Base(f)] = true
	}
	sources := templateSources()
	for name := range onDisk {
		if _, ok := sources[name]; !ok {
			t.Errorf("%s exists but templateSources() does not list it, so every lint over the "+
				"templates skips it silently: the token vocabulary, the surface values, the var() "+
				"resolution, the mono stacks and the four contrast lints all pass without reading it",
				name)
		}
	}
	for name := range sources {
		if !onDisk[name] {
			t.Errorf("templateSources() lists %s, which is not a *.gohtml in this package; the entry "+
				"is stale", name)
		}
	}
}

var (
	cssComment  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	rootOpen    = regexp.MustCompile(`:root\s*\{`)
	customProps = regexp.MustCompile(`(--[A-Za-z0-9_-]+)\s*:\s*([^;]+);`)
)

// templatePalettes returns, per template filename, the custom properties its
// first :root block declares (name, with the leading "--", to value).
//
// Only the FIRST :root block is read. topology.gohtml's .theme-* classes
// redeclare several of the same properties as a deliberate three-theme
// switcher; they are not the default palette and must not be folded into it.
// graph.gohtml is included because it is the palette the others are compared
// against.
func templatePalettes() map[string]map[string]string {
	out := map[string]map[string]string{}
	for name, src := range templateSources() {
		out[name] = firstRootProps(src)
	}
	return out
}

func firstRootProps(src []byte) map[string]string {
	props := map[string]string{}
	stripped := cssComment.ReplaceAllString(string(src), "")
	loc := rootOpen.FindStringIndex(stripped)
	if loc == nil {
		return props
	}
	for _, p := range customProps.FindAllStringSubmatch(blockBody(stripped[loc[1]:]), -1) {
		props[p[1]] = strings.TrimSpace(p[2])
	}
	return props
}

// blockBody returns the text up to the brace that closes a block whose opening
// brace has just been consumed. It counts nesting and skips quoted strings, so
// a value that contains a brace (a quoted string, an url()) cannot end the
// block early and silently truncate the palette.
func blockBody(s string) string {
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
		case c == '"' || c == '\'':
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

// A page that writes var(--mono, monospace) without declaring --mono renders
// the browser's generic monospace, not the console's font stack, and nothing
// looks broken — the fallback hides it. So a reference needs a declaration.
func TestEveryReferencedMonoTokenIsDeclared(t *testing.T) {
	palettes := templatePalettes()
	names := make([]string, 0, len(palettes))
	for name := range palettes {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		sites := strings.Count(string(templateSources()[name]), "var(--mono")
		if sites == 0 {
			continue
		}
		if _, ok := palettes[name]["--mono"]; !ok {
			t.Errorf("%s references var(--mono) at %d site(s) but its :root never declares --mono",
				name, sites)
		}
	}
}

// The spec called typography the dominant seam and measured it: six distinct
// monospace stacks across the five embeds, including one that was the console's
// stack minus 'Monaco' and one that was the bare keyword `monospace`. The
// difference is a different glyph width in a column of hex, in a page framed
// next to the console — and nothing in the source looks wrong, because every
// one of those stacks is a valid font-family.
//
// So a monospace stack is written once, as --mono, and referenced. Since
// 2026-11-25 that holds for the `body` typeface too: rly, smbbrowser and
// topology used to name a sans-serif stack there (system-ui pairs and 'Inter'),
// and the owner chose one typeface across the console and its embeds. Measured
// after the change: zero sans-serif stacks in any embed and zero in the console.
// TestNoEmbedDeclaresASansSerifStack holds that.
//
// var(--mono) and var(--mono, monospace) both pass: a var() expression is
// removed from the value before it is read, so only what the page spells out
// itself is judged. That the referenced token exists is
// TestEveryReferencedMonoTokenIsDeclared's job.
var (
	fontFamilyDecl = regexp.MustCompile(`font-family\s*:\s*([^;}\n]+)`)
	cssVarExpr     = regexp.MustCompile(`var\(\s*--[A-Za-z0-9_-]+\s*(?:,[^()]*)?\)`)
)

// monoFamilyWords are the words that make a font-family value a monospace
// stack. "mono" covers the keyword, ui-monospace, 'SF Mono', 'JetBrains Mono'
// and 'SFMono-Regular'; the rest are mono families that can appear without it.
var monoFamilyWords = []string{"mono", "menlo", "consolas", "courier", "cascadia code", "fira code"}

// sansFamilyRe matches a font-family value that names a sans-serif stack: the
// generic keyword, the two system stacks these pages used (-apple-system with
// BlinkMacSystemFont, and system-ui), and the families they listed by name.
// Word-bounded rather than substring, because "inter" and "arial" are short
// enough to appear inside unrelated words and a detector that over-matches is
// as useless as one that under-matches.
var sansFamilyRe = regexp.MustCompile(`(?i)(sans-serif|-apple-system|blinkmacsystemfont|system-ui|segoe ui|\broboto\b|\binter\b|\bhelvetica\b|\barial\b|\bverdana\b|\btahoma\b)`)

// sansFontFamilies returns every font-family value in a source that names a
// sans-serif stack. var() expressions are stripped first for the same reason
// literalMonoFontFamilies strips them: what --mono itself resolves to is not
// what this reads.
func sansFontFamilies(src []byte) []string {
	var out []string
	for _, m := range fontFamilyDecl.FindAllStringSubmatch(string(src), -1) {
		value := strings.TrimSpace(m[1])
		spelled := cssVarExpr.ReplaceAllString(value, "")
		if sansFamilyRe.MatchString(spelled) {
			out = append(out, value)
		}
	}
	return out
}

// literalMonoFontFamilies returns every font-family value in a source that
// spells out a monospace stack itself instead of referencing a token.
func literalMonoFontFamilies(src []byte) []string {
	var out []string
	for _, m := range fontFamilyDecl.FindAllStringSubmatch(string(src), -1) {
		value := strings.TrimSpace(m[1])
		spelled := strings.ToLower(cssVarExpr.ReplaceAllString(value, ""))
		for _, w := range monoFamilyWords {
			if strings.Contains(spelled, w) {
				out = append(out, value)
				break
			}
		}
	}
	return out
}

func TestNoEmbedDeclaresALiteralMonospaceStack(t *testing.T) {
	sources := templateSources()
	for _, file := range embedTemplates(t) {
		if n := len(fontFamilyDecl.FindAllString(string(sources[file]), -1)); n == 0 {
			t.Fatalf("%s has no font-family declaration at all; this lint read nothing in it", file)
		}
		if !strings.Contains(string(sources[file]), "var(--mono") {
			t.Errorf("%s references var(--mono) nowhere, so either it has no monospace text or it "+
				"spells a stack out; the mono stack belongs to --mono", file)
		}
		literals := literalMonoFontFamilies(sources[file])
		if len(literals) == 0 {
			continue
		}
		seen := map[string]int{}
		for _, v := range literals {
			seen[v]++
		}
		stacks := make([]string, 0, len(seen))
		for v, n := range seen {
			stacks = append(stacks, fmt.Sprintf("%q (%d site(s))", v, n))
		}
		sort.Strings(stacks)
		t.Errorf("%s spells out %d monospace font-family value(s) across %d distinct stack(s) instead "+
			"of using var(--mono):\n  %s", file, len(literals), len(seen), strings.Join(stacks, "\n  "))
	}
}

// The detector has to be able to say yes and no, or the lint above passes by
// reading nothing: "mono" is a substring of several sans-serif names in no
// palette here, but the var() stripping is the part that could silently swallow
// every value.
func TestTheLiteralMonoStackDetectorSeesAStackAndIgnoresAToken(t *testing.T) {
	for _, c := range []struct {
		value string
		want  bool
	}{
		{"var(--mono)", false},
		{"var(--mono, monospace)", false},
		{"inherit", false},
		{"'Inter', -apple-system, BlinkMacSystemFont, sans-serif", false},
		{"-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif", false},
		{"monospace", true},
		{"ui-monospace, monospace", true},
		{"'JetBrains Mono', monospace", true},
		{"'SF Mono', 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace", true},
		{"ui-monospace, Menlo, monospace", true},
		{"Consolas", true},
		{"var(--mono), Courier", true},
	} {
		got := literalMonoFontFamilies([]byte(".x { font-family: " + c.value + "; }"))
		if (len(got) > 0) != c.want {
			t.Errorf("font-family: %s — reported %v, want literal=%v", c.value, got, c.want)
		}
	}
}

// TestNoEmbedDeclaresASansSerifStack: the console and all five embeds use one
// typeface. Until 2026-11-25 three of them did not — rly and smbbrowser named a
// system sans pair for `body` and topology named 'Inter' — so a tool opened
// inside a monospace console rendered its prose in another face, which is the
// loudest seam a reader notices and the last one this strand had left. The owner
// chose one typeface against a mockup of both.
//
// Measured after the change: zero sans-serif stacks across the embeds, and zero
// in graph.gohtml. This holds that at zero rather than trusting it to stay.
//
// It is the exact mirror of TestNoEmbedDeclaresALiteralMonospaceStack, including
// the blind-run guard: a file with no font-family declaration at all would make
// "no sans stacks" true by saying nothing.
func TestNoEmbedDeclaresASansSerifStack(t *testing.T) {
	sources := templateSources()
	for _, file := range embedTemplates(t) {
		if n := len(fontFamilyDecl.FindAllString(string(sources[file]), -1)); n == 0 {
			t.Fatalf("%s has no font-family declaration at all; this lint read nothing in it", file)
		}
		sans := sansFontFamilies(sources[file])
		if len(sans) == 0 {
			continue
		}
		seen := map[string]int{}
		for _, v := range sans {
			seen[v]++
		}
		stacks := make([]string, 0, len(seen))
		for v, n := range seen {
			stacks = append(stacks, fmt.Sprintf("%q (%d site(s))", v, n))
		}
		sort.Strings(stacks)
		t.Errorf("%s names %d sans-serif font-family value(s) across %d distinct stack(s); the "+
			"console and its embeds use one typeface, var(--mono):\n  %s",
			file, len(sans), len(seen), strings.Join(stacks, "\n  "))
	}
}

// The sans detector has to say yes AND no too. The cases that matter are the
// three stacks actually removed on 2026-11-25, that var(--mono) is not mistaken
// for a sans stack, and that the short names are word-bounded — "arial" inside
// "Arialish" or "inter" inside "Interstate" must not count, or the lint would
// report the mono pages it is meant to leave alone.
func TestTheSansStackDetectorSeesAStackAndIgnoresMono(t *testing.T) {
	for _, c := range []struct {
		value string
		want  bool
	}{
		{"var(--mono)", false},
		{"var(--mono, monospace)", false},
		{"monospace", false},
		{"'SF Mono', 'Cascadia Code', 'Fira Code', 'Consolas', 'Monaco', monospace", false},
		{"inherit", false},
		{"'Interstate Mono', monospace", false},
		{"'Arialish Mono', monospace", false},
		{"'Inter', -apple-system, BlinkMacSystemFont, sans-serif", true},
		{"-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif", true},
		{`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`, true},
		{"system-ui, sans-serif", true},
		{"Helvetica, Arial, sans-serif", true},
		{"sans-serif", true},
	} {
		got := sansFontFamilies([]byte(".x { font-family: " + c.value + "; }"))
		if (len(got) > 0) != c.want {
			t.Errorf("font-family: %s — reported %v, want sans=%v", c.value, got, c.want)
		}
	}
}

func TestFirstRootPropsReadsOnlyTheFirstRoot(t *testing.T) {
	src := []byte(`<style>
		:root { /* Theme: default; { braces } in a comment */
			--a: #111;
			--font: 'X', monospace;
		}
		.theme-alt { --a: #222; --b: #333; }
		:root { --a: #444; --c: #555; }
	</style>`)
	got := firstRootProps(src)
	want := map[string]string{"--a": "#111", "--font": "'X', monospace"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// A value that contains a brace must not end the :root block early: the
// comparison lints read this palette, and a truncated one drops every later
// property without a failure (the non-empty check still passes).
func TestFirstRootPropsSurvivesABraceInsideAValue(t *testing.T) {
	src := []byte(`<style>
		:root {
			--a: #111;
			--quoted: "}{";
			--apos: '}';
			--z: #999;
		}
		.later { --a: #222; }
	</style>`)
	got := firstRootProps(src)
	want := map[string]string{"--a": "#111", "--quoted": `"}{"`, "--apos": `'}'`, "--z": "#999"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// graph.gohtml is in the map because it is the console: the palette the embeds'
// surface values are compared against (TestEverySurfaceTokenMatchesTheConsole).
// Every page must yield a palette, or the comparisons that read it pass
// vacuously.
func TestTemplatePalettesCoversEveryPageIncludingTheConsole(t *testing.T) {
	palettes := templatePalettes()
	if _, ok := palettes["graph.gohtml"]; !ok {
		t.Fatal("graph.gohtml must be in templatePalettes: it is the palette the others are compared to")
	}
	for name, props := range palettes {
		if len(props) == 0 {
			t.Errorf("%s: no custom properties parsed from its first :root block", name)
		}
	}
}

// The embeds share one token vocabulary: the names in sharedVocabulary below.
// A page may declare one of those names, or a name owned by exactly that page
// (ownTo), and nothing else. A page on its own names (smbbrowser once used
// --bg, --fg, --accent...) cannot take a shared rule that writes var(--primary),
// and a lint comparing token values across embeds would need a per-file name
// map.
//
// The vocabulary is a declared list, not the union of what the embeds declare:
// a set derived from the pages being checked contains every name they declare
// by construction, so a new token added to any one of them would pass. The
// console cannot be the reference either, since it names the same roles
// differently (--accent, --bg-raised). The list is a convention, and is
// written down as one. Its other half is the ratchet at the end of the test:
// a name that no embed declares any more is reported, so the list cannot rot
// into a description of pages that no longer exist.
//
// Only :root names are inspected here, not var() call sites. A renamed
// declaration with a missed call site is caught by
// TestEveryVarReferenceResolvesToAPropertyTheSamePageDeclares, which checks
// that every var(--x) in a template resolves to a declaration in that same
// template.
func TestEveryEmbedUsesTheSameTokenVocabulary(t *testing.T) {
	sharedVocabulary := []string{
		"--accent", "--bg-dark", "--bg-input", "--bg-medium", "--bg-panel",
		"--border", "--border-light", "--danger", "--mono", "--primary",
		"--primary-rgb", "--secondary", "--success", "--text", "--text-dim",
		"--text-muted", "--warning",
	}
	// Names that exactly one embed may declare, and that no other may.
	ownTo := map[string]string{
		"--smb":            "smbbrowser.gohtml", // smbbrowser's domain colour
		"--falcon-red-rgb": "filebrowser.gohtml",
		// topology's page-gradient far stop, redeclared by its three-theme switcher.
		// A wash colour, not a raised surface: deliberately not aligned to the
		// console's --bg-raised, and so deliberately not named --bg-medium.
		"--bg-wash": "topology.gohtml",
		// evasion's .sc-axis wash. Declared at the value its own var() fallback
		// already produced, so the page looks identical; it is here rather than in
		// sharedVocabulary because exactly one page references it, and a token no
		// other page can use is not shared vocabulary.
		"--panel-alt": "evasion.gohtml",
	}
	embeds := embedTemplates(t)

	vocab := map[string]bool{}
	for _, name := range sharedVocabulary {
		vocab[name] = true
	}
	// A name in both lists would make ownTo's single-owner rule unenforceable:
	// the owner check runs first and `continue`s, so the shared entry would be
	// dead and a second page declaring the name would be reported for a rule
	// the list says does not apply to it.
	for name := range ownTo {
		if vocab[name] {
			t.Errorf("%s is both in sharedVocabulary and owned by %s; one page cannot own a name "+
				"every page may declare", name, ownTo[name])
		}
	}
	palettes := templatePalettes()

	declaredBy := map[string]map[string]bool{} // name -> files that declare it
	for _, file := range embeds {
		if len(palettes[file]) == 0 {
			t.Fatalf("%s declares no custom properties; every name would pass or fail vacuously", file)
		}
		props := make([]string, 0, len(palettes[file]))
		for prop := range palettes[file] {
			props = append(props, prop)
		}
		sort.Strings(props)
		for _, prop := range props {
			if declaredBy[prop] == nil {
				declaredBy[prop] = map[string]bool{}
			}
			declaredBy[prop][file] = true
			if owner, own := ownTo[prop]; own {
				if file != owner {
					t.Errorf("%s declares %s, which only %s may declare", file, prop, owner)
				}
				continue
			}
			if !vocab[prop] {
				t.Errorf("%s declares %s, which is neither in the shared vocabulary nor owned by this page; "+
					"add it to sharedVocabulary (or ownTo) in this test if it is meant", file, prop)
			}
		}
	}

	for _, name := range sharedVocabulary {
		if len(declaredBy[name]) == 0 {
			t.Errorf("%s is in sharedVocabulary but no embed declares it; remove the entry", name)
		}
	}
	for name, owner := range ownTo {
		if !declaredBy[name][owner] {
			t.Errorf("%s is listed as owned by %s, which no longer declares it; remove the entry", name, owner)
		}
	}
}

// A shared name is not a shared meaning. The vocabulary test above can only
// catch a name outside its list; --accent was declared by three embeds as
// magenta and by smbbrowser as green, so each name passed while the role
// differed. A property that two or more embeds declare must carry the same
// value in all of them.
//
// Embeds against embeds only: graph.gohtml differs from them on purpose today
// (e.g. --border), and aligning the embeds to the console is a separate lint.
//
// Values are compared through normalizeColour, as the surface lint compares
// them: #00FF88 and #00ff88 are one colour, and "rgba(255, 255, 255, 0.06)"
// and "rgba(255,255,255,0.06)" are one value. Raw string equality made the two
// lints disagree about the same pair of palettes — a false failure here, a
// non-event there.
func TestEmbedsDeclaringTheSamePropertyAgreeOnItsValue(t *testing.T) {
	embeds := embedTemplates(t)
	palettes := templatePalettes()

	declared := map[string]map[string]string{} // property -> file -> value
	for _, file := range embeds {
		for prop, val := range palettes[file] {
			if declared[prop] == nil {
				declared[prop] = map[string]string{}
			}
			declared[prop][file] = val
		}
	}

	props := make([]string, 0, len(declared))
	for prop := range declared {
		props = append(props, prop)
	}
	sort.Strings(props)

	shared := 0
	for _, prop := range props {
		byFile := declared[prop]
		if len(byFile) < 2 {
			continue
		}
		shared++
		values := map[string]bool{}
		for _, v := range byFile {
			values[normalizeColour(v)] = true
		}
		if len(values) == 1 {
			continue
		}
		files := make([]string, 0, len(byFile))
		for f := range byFile {
			files = append(files, f)
		}
		sort.Strings(files)
		pairs := make([]string, 0, len(files))
		for _, f := range files {
			pairs = append(pairs, f+"="+byFile[f])
		}
		t.Errorf("%s is declared by %d embeds with different values: %s", prop, len(byFile), strings.Join(pairs, "; "))
	}

	if shared == 0 {
		t.Fatal("no property is declared by two or more embeds; the comparison would pass vacuously")
	}
	t.Logf("%d shared properties compared", shared)
}

// A var(--x) whose property the page never declares computes to nothing: with a
// fallback it silently renders the fallback, without one the whole declaration
// is invalid at computed-value time and the property reverts to its inherited
// or initial value. Either way nothing looks broken in the source. This is the
// call-site half of the vocabulary lint above, which reads declarations only:
// a page may rename a token in its :root and miss a call site, and the rename
// would still pass.
//
// Resolution is checked against the template's own first :root block, because
// an iframe inherits no custom properties from the console. A property the page
// writes onto individual elements (an inline style="--x: ..." or a
// setProperty('--x', ...) call) is also resolved: that is a per-element input,
// not a palette token, and the page is the one setting it.
//
// A write onto the document element does not count. That is where the accent
// adopter writes --primary, --success and --primary-rgb; letting those
// resolve a reference would take the allowed set from the code being
// validated, and a page whose :root lost one of them would still pass while
// rendering it undefined whenever no accent is stored.
var (
	varRef       = regexp.MustCompile(`var\(\s*(--[A-Za-z0-9_-]+)`)
	inlineStyle  = regexp.MustCompile(`style="([^"]*)"`)
	setPropCall  = regexp.MustCompile(`([A-Za-z_$][\w$.]*)\.setProperty\(\s*['"](--[A-Za-z0-9_-]+)['"]`)
	rootStyleVar = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*=\s*document\.documentElement\.style\b`)
	inlineCustom = regexp.MustCompile(`(--[A-Za-z0-9_-]+)\s*:`)
)

// unresolvedVarRefs returns, for one template source, each var() name that
// neither its first :root block declares nor the page sets per element, with
// the number of reference sites.
func unresolvedVarRefs(src []byte) map[string]int {
	stripped := cssComment.ReplaceAllString(string(src), "")
	resolved := firstRootProps(src)
	perElement := map[string]bool{}
	rootStyle := map[string]bool{}
	for _, m := range rootStyleVar.FindAllStringSubmatch(stripped, -1) {
		rootStyle[m[1]] = true
	}
	for _, m := range setPropCall.FindAllStringSubmatch(stripped, -1) {
		if rootStyle[m[1]] || strings.HasSuffix(m[1], "documentElement.style") {
			continue
		}
		perElement[m[2]] = true
	}
	for _, m := range inlineStyle.FindAllStringSubmatch(stripped, -1) {
		for _, p := range inlineCustom.FindAllStringSubmatch(m[1], -1) {
			perElement[p[1]] = true
		}
	}
	out := map[string]int{}
	for _, m := range varRef.FindAllStringSubmatch(stripped, -1) {
		if _, ok := resolved[m[1]]; ok || perElement[m[1]] {
			continue
		}
		out[m[1]]++
	}
	return out
}

// One pre-existing finding, deliberately not fixed here: evasion.gohtml
// references --panel-alt, which no :root declares. The reference carries a
// fallback, so the page renders; what is undecided is what the token should be
// (a value to declare, or a declared token to point the reference at), and
// that is a visual decision for its own change. A name leaves this table when
// it is declared or its references are corrected; the test below fails if an
// entry has gone stale, so the table cannot outlive the defect it records.
// knownUnresolvedVarRefs exempts a var() reference whose token no page declares,
// when leaving it that way is a decision rather than a slip.
//
// It is INTENTIONALLY EMPTY. The last entry was evasion.gohtml's --panel-alt,
// which had a fallback and so rendered rgba(255,255,255,0.03) while the token
// itself was never declared; the owner chose on 2026-11-25 to declare it at that
// same value, so nothing on screen moved and the exemption stopped being true.
//
// An empty map does not weaken anything, which is why the structure stays: this
// map is the ALLOWLIST that TestEveryVarReferenceResolvesToAPropertyTheSamePage
// Declares consults, so empty makes that lint strictly stricter, not blind. The
// ratchet below iterates the map, so with no entries it checks nothing — and
// that is the correct amount of work when there is nothing left to hold.
var knownUnresolvedVarRefs = map[string]map[string]string{}

func TestEveryVarReferenceResolvesToAPropertyTheSamePageDeclares(t *testing.T) {
	embeds := embedTemplates(t)
	palettes := templatePalettes()
	sources := templateSources()

	for _, file := range embeds {
		if len(palettes[file]) == 0 {
			t.Fatalf("%s declares no custom properties; every var() would fail to resolve", file)
		}
		if !varRef.Match(sources[file]) {
			t.Fatalf("%s contains no var() reference; the check would pass vacuously", file)
		}
		unresolved := unresolvedVarRefs(sources[file])
		names := make([]string, 0, len(unresolved))
		for name := range unresolved {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if _, known := knownUnresolvedVarRefs[file][name]; known {
				continue
			}
			t.Errorf("%s references var(%s) at %d site(s) but neither its :root nor the page itself declares %s",
				file, name, unresolved[name], name)
		}
	}
}

func TestKnownUnresolvedVarRefsAreStillUnresolved(t *testing.T) {
	sources := templateSources()
	for file, known := range knownUnresolvedVarRefs {
		unresolved := unresolvedVarRefs(sources[file])
		for name := range known {
			if unresolved[name] == 0 {
				t.Errorf("%s: %s is listed in knownUnresolvedVarRefs but now resolves; remove the entry", file, name)
			}
		}
	}
}

func TestUnresolvedVarRefsReadsDeclarationsAndPerElementInputs(t *testing.T) {
	src := []byte(`<style>
		:root { --a: #111; }
		/* var(--commented) is not a reference */
		.x { color: var(--a); background: var(--missing); border: var( --gone , 1px); mask: var(--inline); left: var(--dyn, 9px); }
	</style>
	<i style="--inline: url(x.svg)"></i>
	<script>el.style.setProperty('--dyn', '4px');</script>`)
	got := unresolvedVarRefs(src)
	if len(got) != 2 || got["--missing"] != 1 || got["--gone"] != 1 {
		t.Fatalf("got %v, want only --missing and --gone", got)
	}
}

// The adopter's own writes must not resolve the names it writes. :root here
// lacks --primary and --primary-rgb, and the page writes both onto the
// document element, directly and through an alias, exactly as the adopters do.
func TestWritesOntoTheDocumentElementDoNotResolveAReference(t *testing.T) {
	src := []byte(`<style>
		:root { --a: #111; }
		.x { color: var(--primary); background: rgba(var(--primary-rgb), .5); border-color: var(--success); left: var(--arrow-x, 9px); }
	</style>
	<script>
		var root = document.documentElement.style;
		root.setProperty('--primary', '#abcdef');
		root.setProperty('--primary-rgb', '1, 2, 3');
		document.documentElement.style.setProperty('--success', '#abcdef');
		balloon.style.setProperty('--arrow-x', '4px');
	</script>`)
	got := unresolvedVarRefs(src)
	if len(got) != 3 || got["--primary"] != 1 || got["--primary-rgb"] != 1 || got["--success"] != 1 {
		t.Fatalf("got %v, want --primary, --primary-rgb and --success reported, --arrow-x resolved", got)
	}
}

// The embeds were built from a second generation of tokens whose surface tones
// and border weight drifted from the console's, so a tool opened in an iframe
// read as a different product: blue-tinted raised surfaces where the console is
// neutral, an opaque border where the console draws a 6% white hairline.
//
// The embeds' names are older than the console's, so the raised surface is
// --bg-medium in an embed and --bg-raised in graph.gohtml. A token an embed
// does not declare is skipped (smbbrowser has no --bg-input); one it declares
// must equal the console's value.
var surfaceTokens = []struct{ embed, console string }{
	{"--bg-medium", "--bg-raised"},
	{"--bg-panel", "--bg-panel"},
	{"--bg-input", "--bg-input"},
	{"--border", "--border"},
}

// surfaceExempt are the embeds that may declare none of the surface tokens.
// Every other embed must declare at least one, so that a page which loses all
// of them is reported rather than skipped.
var surfaceExempt = map[string]string{
	"topology.gohtml": "its page background is a gradient from --bg-dark to --bg-wash, a wash " +
		"colour and not a raised surface (--bg-medium was renamed away from it for that reason), " +
		"so it declares none of the four and has nothing to compare",
}

// surfaceLintBlind is what surfaceDivergences returns, as its only element,
// when it was given nothing it could compare. It is a refusal, not a finding:
// "no divergence" and "nothing looked at" must not read the same, and the
// caller turns it into a failure. This is remainingWord's shape in
// docs/doccontract_test.go.
const surfaceLintBlind = "surface lint is blind: it compared no embed against the console"

func surfaceLintIsBlind(d []string) bool {
	return len(d) == 1 && d[0] == surfaceLintBlind
}

// surfaceDivergences compares every embed in pal (every template but the
// console) against pal["graph.gohtml"] and returns one line per disagreement,
// "file: token is X, want Y". It also reports a non-exempt embed that declared
// no surface token at all, since that embed contributed no comparison.
func surfaceDivergences(pal map[string]map[string]string) []string {
	console, ok := pal["graph.gohtml"]
	if !ok || len(console) == 0 {
		return []string{surfaceLintBlind}
	}
	embeds := make([]string, 0, len(pal))
	for file := range pal {
		if file != "graph.gohtml" {
			embeds = append(embeds, file)
		}
	}
	sort.Strings(embeds)

	var out []string
	compared := 0
	for _, file := range embeds {
		perEmbed := 0
		for _, s := range surfaceTokens {
			found, ok := pal[file][s.embed]
			if !ok {
				continue
			}
			want, ok := console[s.console]
			if !ok {
				out = append(out, fmt.Sprintf("graph.gohtml does not declare %s; there is nothing to compare %s against in %s", s.console, s.embed, file))
				continue
			}
			perEmbed++
			if normalizeColour(found) != normalizeColour(want) {
				out = append(out, fmt.Sprintf("%s: %s is %s, want %s (graph.gohtml %s)", file, s.embed, found, want, s.console))
			}
		}
		compared += perEmbed
		if _, exempt := surfaceExempt[file]; perEmbed == 0 && !exempt {
			out = append(out, fmt.Sprintf("%s: declares none of %s, so nothing was compared for it", file, surfaceTokenNames()))
		}
	}
	if compared == 0 {
		return []string{surfaceLintBlind}
	}
	return out
}

func surfaceTokenNames() string {
	names := make([]string, len(surfaceTokens))
	for i, s := range surfaceTokens {
		names[i] = s.embed
	}
	return strings.Join(names, ", ")
}

func TestEverySurfaceTokenMatchesTheConsole(t *testing.T) {
	divergences := surfaceDivergences(templatePalettes())
	if surfaceLintIsBlind(divergences) {
		t.Fatal(surfaceLintBlind)
	}
	for _, d := range divergences {
		t.Error(d)
	}
}

// normalizeColour drops whitespace and case so "rgba(255, 255, 255, 0.06)" and
// "rgba(255,255,255,0.06)" are the same value.
func normalizeColour(v string) string {
	return strings.ToLower(strings.Join(strings.Fields(v), ""))
}

// A lint that cannot fail is worse than no lint: it reports a defect as
// prevented. So the surface comparison is a function, and this is the control
// that calls it with inputs built to make it fail.
func TestTheTokenParityLintFailsOnADivergentValue(t *testing.T) {
	// A palette in which every page agrees with the console. The console uses
	// its own names for the raised surface.
	clean := func() map[string]map[string]string {
		embed := func() map[string]string {
			return map[string]string{
				"--bg-medium": "#111118", "--bg-panel": "#13131c",
				"--bg-input": "#0c0c12", "--border": "rgba(255,255,255,0.06)",
			}
		}
		return map[string]map[string]string{
			"graph.gohtml": {
				"--bg-raised": "#111118", "--bg-panel": "#13131c",
				"--bg-input": "#0c0c12", "--border": "rgba(255,255,255,0.06)",
			},
			"rly.gohtml":      embed(),
			"evasion.gohtml":  embed(),
			"topology.gohtml": {"--bg-wash": "#1a1a2e"},
		}
	}

	t.Run("agreeing palettes report nothing", func(t *testing.T) {
		// Spacing and case are not a difference.
		pal := clean()
		pal["rly.gohtml"]["--border"] = "RGBA(255, 255, 255, 0.06)"
		if got := surfaceDivergences(pal); len(got) != 0 {
			t.Fatalf("a clean palette set reported %q", got)
		}
	})

	t.Run("a divergent --bg-panel is reported against exactly that file and token", func(t *testing.T) {
		pal := clean()
		pal["rly.gohtml"]["--bg-panel"] = "#202030"
		got := surfaceDivergences(pal)
		if len(got) != 1 {
			t.Fatalf("want exactly one divergence, got %d: %q", len(got), got)
		}
		if !strings.HasPrefix(got[0], "rly.gohtml: --bg-panel is #202030") {
			t.Errorf("the divergence does not name rly.gohtml and --bg-panel with its value: %q", got[0])
		}
		if surfaceLintIsBlind(got) {
			t.Error("a divergence was reported as blindness; the lint would fail for the wrong reason")
		}
	})

	t.Run("an embed that lost every surface token is reported, the exempt one is not", func(t *testing.T) {
		pal := clean()
		pal["evasion.gohtml"] = map[string]string{"--primary": "#00ff88"}
		got := surfaceDivergences(pal)
		if len(got) != 1 || !strings.HasPrefix(got[0], "evasion.gohtml: ") {
			t.Fatalf("want exactly one report, naming evasion.gohtml; got %q", got)
		}
		if strings.Contains(strings.Join(got, "\n"), "topology.gohtml") {
			t.Errorf("topology.gohtml declares no surface token by design and must stay exempt: %q", got)
		}
	})

	t.Run("no templates at all is blind, not clean", func(t *testing.T) {
		for name, pal := range map[string]map[string]map[string]string{
			"nil":                    nil,
			"empty":                  {},
			"console only":           {"graph.gohtml": clean()["graph.gohtml"]},
			"embeds without console": {"rly.gohtml": clean()["rly.gohtml"]},
		} {
			got := surfaceDivergences(pal)
			if !surfaceLintIsBlind(got) {
				t.Errorf("%s: want the blind refusal, got %q; a lint that looked at nothing would pass", name, got)
			}
		}
	})

	t.Run("embeds with no surface token anywhere are blind, not clean", func(t *testing.T) {
		pal := map[string]map[string]string{
			"graph.gohtml": clean()["graph.gohtml"],
			"rly.gohtml":   {"--primary": "#00ff88"},
		}
		got := surfaceDivergences(pal)
		if !surfaceLintIsBlind(got) {
			t.Errorf("want the blind refusal when nothing was compared, got %q", got)
		}
	})
}

// topology.gohtml's three-theme switcher puts .theme-cyberpunk, .theme-ocean or
// .theme-sunset on <body>, and each class redeclares the tokens the page paints
// with. A token the body reads that one class forgets does not fail: that theme
// keeps the neon value from :root, so the gradient is half one theme and half
// another and nothing reports it. This reads which tokens <body>'s background
// uses, and which themes the switcher offers, from the page, and holds every
// theme to redeclaring every one of them.
func TestEveryTopologyThemeRedeclaresTheTokensTheBodyReads(t *testing.T) {
	src := string(templateSources()["topology.gohtml"])
	css := cssComment.ReplaceAllString(src, "")

	bodyRule := regexp.MustCompile(`(?m)^\s*body\s*\{`).FindStringIndex(css)
	if bodyRule == nil {
		t.Fatal("topology.gohtml has no body rule; there is nothing to read the background's tokens from")
	}
	var read []string
	for _, bg := range regexp.MustCompile(`background\s*:\s*([^;]+);`).FindAllStringSubmatch(blockBody(css[bodyRule[1]:]), -1) {
		for _, ref := range varRef.FindAllStringSubmatch(bg[1], -1) {
			read = append(read, ref[1])
		}
	}
	if len(read) == 0 {
		t.Fatal("topology's body background reads no custom property; the pin would pass vacuously")
	}

	// 'neon' is the empty class: its palette is :root, which setTheme leaves
	// body without (TestTopologyThemeClassesStillWinOverTheAccent).
	themes := topologyThemes(t, src)

	// Once per token, not once per token per theme: whether :root declares it
	// has nothing to do with which theme is being checked, and inside the loop
	// the same finding was printed three times.
	root := firstRootProps([]byte(src))
	for _, name := range read {
		if _, ok := root[name]; !ok {
			t.Errorf("body's background reads %s but topology's :root does not declare it", name)
		}
	}

	for _, theme := range themes {
		open := regexp.MustCompile(`\.theme-` + theme + `\s*\{`).FindStringIndex(css)
		if open == nil {
			t.Errorf("the switcher offers %q but topology.gohtml has no .theme-%s rule", theme, theme)
			continue
		}
		declared := map[string]bool{}
		for _, p := range customProps.FindAllStringSubmatch(blockBody(css[open[1]:]), -1) {
			declared[p[1]] = true
		}
		for _, name := range read {
			if !declared[name] {
				t.Errorf(".theme-%s does not redeclare %s, which body's background reads; that theme would keep the neon value", theme, name)
			}
		}
	}
}
