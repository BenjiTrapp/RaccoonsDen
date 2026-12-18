package static

// Regression guard for a whole class of web-UI breakage: a single stray
// character in one inline-JS string literal takes down the ENTIRE operator
// console. The console ships as one ~900 KB <script> block served as raw
// bytes; if it fails to parse, the browser runs none of it, so the D3
// topology, the peer node rendering, the command palette — everything — goes
// dark while the mesh underneath is perfectly healthy.
//
// The concrete bug this was written for: a commandRegistry `desc: '...'` entry
// contained the straight apostrophe in "MatheuZSecurity's" (and "the blog's").
// Because desc strings are single-quoted, that apostrophe closed the string
// early; the following `s Elastic/Falco...` was then parsed as code
// ("Unexpected identifier") and the whole block died. The rest of that same
// prose deliberately uses the curly apostrophe (implant’s, target’s, won’t),
// so only the two straight ones slipped through. With an EVEN number of stray
// apostrophes on the line the quote parity still balances, so a naive
// count-the-quotes check would miss it — you need to notice that a string
// literal is immediately followed by an identifier.
//
// These tests scan every embedded *.gohtml with a small, dependency-free,
// regex-aware JS lexer and fail on exactly that signature (plus the odd-count
// variant: a string that runs to a raw newline). A second, optional test does
// a full-grammar parse via `node` when it is on PATH.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// embeddedPages is every inline-JS-bearing HTML document the controller serves.
func embeddedPages() map[string][]byte {
	return map[string][]byte{
		"graph.gohtml":       GraphHTML,
		"filebrowser.gohtml": FileBrowserHTML,
		"smbbrowser.gohtml":  SmbBrowserHTML,
		"topology.gohtml":    TopologyHTML,
		"evasion.gohtml":     EvasionHTML,
		"rly.gohtml":         RlyHTML,
	}
}

var (
	scriptBlockRe = regexp.MustCompile(`(?is)<script(\b[^>]*)?>(.*?)</script>`)
	srcAttrRe     = regexp.MustCompile(`(?i)\bsrc\s*=`)
	// A <script> is only JavaScript when it has no type, or a JS type. Data
	// blocks (`application/json`, `text/template`, import maps, …) are NOT
	// executed and must not be fed to a JS parser — graph.gohtml carries a
	// `type="application/json"` payload block whose bare `{"k":"v"}` body is a
	// syntax error as a JS *statement*, which is exactly the false failure this
	// guard removes.
	jsTypeAttrRe    = regexp.MustCompile(`(?is)\btype\s*=\s*["']?([^"'\s>]+)`)
	jsTypeAllowedRe = regexp.MustCompile(`(?i)^(text/javascript|application/javascript|application/ecmascript|text/ecmascript|module)$`)
)

// isExecutableJS reports whether a <script>'s attribute string marks a block the
// browser actually runs as JavaScript.
func isExecutableJS(attrs string) bool {
	m := jsTypeAttrRe.FindStringSubmatch(attrs)
	if m == nil {
		return true // no type attribute → classic JS
	}
	return jsTypeAllowedRe.MatchString(strings.TrimSpace(m[1]))
}

// inlineScripts returns the bodies of every <script> element that has no src=
// attribute and whose type marks it as executable JavaScript (i.e. the ones whose
// text is actually run inline).
func inlineScripts(html string) []string {
	var out []string
	for _, m := range scriptBlockRe.FindAllStringSubmatch(html, -1) {
		if srcAttrRe.MatchString(m[1]) {
			continue // external script; nothing inline to lint
		}
		if !isExecutableJS(m[1]) {
			continue // data block (JSON / template), not JavaScript
		}
		out = append(out, m[2])
	}
	return out
}

// ── a compact, regex-aware JS lexer ─────────────────────────────────────────
//
// It is not a full parser; it only tokenizes well enough to (a) never mistake
// a quote inside a comment / regex / template for a string delimiter, and
// (b) recognize the two failure signatures above. That is all we need.

type jtok struct {
	typ  string // "id" | "kw" | "num" | "str" | "tmpl" | "regex" | "punct"
	text string
	line int
}

type jsScanner struct {
	r       []rune
	i       int
	line    int
	toks    []jtok
	interps []string // source of every ${ ... } template interpolation, linted recursively
}

func (p *jsScanner) emit(typ, text string, line int) {
	p.toks = append(p.toks, jtok{typ: typ, text: text, line: line})
}

// jsKeywords are reserved words; jsValueKeywords additionally act like a value
// (so a following `/` is division, not a regex).
var jsKeywords = strMap(`break case catch class const continue debugger default delete do else
	export extends finally for function if import in instanceof new return super switch this
	throw try typeof var void while with yield let static async await of null true false get set`)
var jsValueKeywords = strMap(`this super true false null`)

func strMap(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func isIdentStart(c rune) bool { return c == '_' || c == '$' || unicode.IsLetter(c) }
func isIdentPart(c rune) bool  { return isIdentStart(c) || (c >= '0' && c <= '9') }

// prevAllowsRegex decides, from the last significant token, whether a `/` here
// begins a regex literal (true) or is a division operator (false).
func (p *jsScanner) prevAllowsRegex() bool {
	if len(p.toks) == 0 {
		return true
	}
	last := p.toks[len(p.toks)-1]
	switch last.typ {
	case "num", "str", "tmpl", "regex", "id":
		return false
	case "kw":
		return !jsValueKeywords[last.text]
	case "punct":
		switch last.text {
		case ")", "]", "}":
			return false
		default:
			return true
		}
	}
	return true
}

func (p *jsScanner) scan() error { return p.lexUntil(false) }

// lexUntil tokenizes code. When stopBrace is set it is scanning the inside of a
// `${ ... }` template interpolation and returns once it consumes the matching
// closing brace.
func (p *jsScanner) lexUntil(stopBrace bool) error {
	depth := 0
	n := len(p.r)
	for p.i < n {
		c := p.r[p.i]
		switch {
		case c == '\n':
			p.line++
			p.i++
		case unicode.IsSpace(c):
			p.i++
		case c == '/' && p.i+1 < n && p.r[p.i+1] == '/':
			for p.i < n && p.r[p.i] != '\n' {
				p.i++
			}
		case c == '/' && p.i+1 < n && p.r[p.i+1] == '*':
			p.i += 2
			for p.i+1 < n && !(p.r[p.i] == '*' && p.r[p.i+1] == '/') {
				if p.r[p.i] == '\n' {
					p.line++
				}
				p.i++
			}
			if p.i+1 >= n {
				return fmt.Errorf("unterminated /* */ comment")
			}
			p.i += 2
		case c == '\'' || c == '"':
			if err := p.scanString(c); err != nil {
				return err
			}
		case c == '`':
			if err := p.scanTemplate(); err != nil {
				return err
			}
		case c == '/':
			if p.prevAllowsRegex() {
				if err := p.scanRegex(); err != nil {
					return err
				}
			} else {
				p.emit("punct", "/", p.line)
				p.i++
			}
		case isIdentStart(c):
			p.scanIdent()
		case c >= '0' && c <= '9':
			p.scanNumber()
		case c == '{':
			depth++
			p.emit("punct", "{", p.line)
			p.i++
		case c == '}':
			if depth > 0 {
				depth--
				p.emit("punct", "}", p.line)
				p.i++
			} else if stopBrace {
				p.i++
				return nil
			} else {
				p.emit("punct", "}", p.line)
				p.i++
			}
		default:
			p.emit("punct", string(c), p.line)
			p.i++
		}
	}
	if stopBrace {
		return fmt.Errorf("unterminated ${ } template interpolation at EOF")
	}
	return nil
}

func (p *jsScanner) scanString(q rune) error {
	start := p.line
	p.i++ // opening quote
	n := len(p.r)
	for p.i < n {
		c := p.r[p.i]
		switch c {
		case '\\': // escape (incl. legal `\`+newline line continuation)
			p.i++
			if p.i < n {
				if p.r[p.i] == '\n' {
					p.line++
				}
				p.i++
			}
		case q:
			p.i++
			p.emit("str", string(q), start)
			return nil
		case '\n':
			return fmt.Errorf("line %d: unterminated %c-quoted string (hit a newline) — a stray %c likely closed a string literal early", start, q, q)
		default:
			p.i++
		}
	}
	return fmt.Errorf("line %d: unterminated string literal at end of script", start)
}

func (p *jsScanner) scanTemplate() error {
	start := p.line
	p.i++ // opening backtick
	n := len(p.r)
	for p.i < n {
		c := p.r[p.i]
		switch {
		case c == '\\':
			p.i++
			if p.i < n {
				if p.r[p.i] == '\n' {
					p.line++
				}
				p.i++
			}
		case c == '`':
			p.i++
			p.emit("tmpl", "`", start)
			return nil
		case c == '$' && p.i+1 < n && p.r[p.i+1] == '{':
			// Consume the interpolation with the real code lexer (so its own
			// strings/templates/regex are handled), but keep its tokens OUT of
			// the main stream — otherwise the interpolation's last inner token
			// would sit adjacent to this template's token and trip the
			// string-then-token check. Its source is linted recursively instead.
			p.i += 2
			interpStart := p.i
			savedToks := len(p.toks)
			if err := p.lexUntil(true); err != nil {
				return err
			}
			p.interps = append(p.interps, string(p.r[interpStart:p.i-1])) // exclude closing }
			p.toks = p.toks[:savedToks]
		case c == '\n':
			p.line++
			p.i++
		default:
			p.i++
		}
	}
	return fmt.Errorf("line %d: unterminated template literal", start)
}

func (p *jsScanner) scanRegex() error {
	start := p.line
	p.i++ // opening slash
	n := len(p.r)
	inClass := false
	for p.i < n {
		c := p.r[p.i]
		switch {
		case c == '\\':
			p.i += 2
		case c == '\n':
			return fmt.Errorf("line %d: unterminated regex literal", start)
		case c == '[':
			inClass = true
			p.i++
		case c == ']':
			inClass = false
			p.i++
		case c == '/' && !inClass:
			p.i++
			for p.i < n && isIdentPart(p.r[p.i]) { // flags
				p.i++
			}
			p.emit("regex", "/", start)
			return nil
		default:
			p.i++
		}
	}
	return fmt.Errorf("line %d: unterminated regex literal at end of script", start)
}

func (p *jsScanner) scanIdent() {
	start := p.i
	for p.i < len(p.r) && isIdentPart(p.r[p.i]) {
		p.i++
	}
	text := string(p.r[start:p.i])
	if jsKeywords[text] {
		p.emit("kw", text, p.line)
	} else {
		p.emit("id", text, p.line)
	}
}

func (p *jsScanner) scanNumber() {
	start := p.i
	n := len(p.r)
	for p.i < n {
		c := p.r[p.i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
			c == '.' || c == 'x' || c == 'X' || c == 'o' || c == 'O' || c == 'b' || c == 'B' ||
			c == '_' || c == 'n' {
			p.i++
			continue
		}
		if (c == '+' || c == '-') && p.i > start && (p.r[p.i-1] == 'e' || p.r[p.i-1] == 'E') {
			p.i++
			continue
		}
		break
	}
	p.emit("num", string(p.r[start:p.i]), p.line)
}

// lintInlineJS tokenizes one script body and returns a non-nil error describing
// the first structural problem, or nil if it is clean.
func lintInlineJS(js string) error {
	p := &jsScanner{r: []rune(js), line: 1}
	if err := p.scan(); err != nil {
		return err
	}
	// A string literal that is IMMEDIATELY followed (same line — so ASI cannot
	// rescue it) by an identifier, number, or another string/template is the
	// even-count stray-quote signature: the quote closed a string early and the
	// remaining prose became bare code.
	for i := 0; i+1 < len(p.toks); i++ {
		t, nx := p.toks[i], p.toks[i+1]
		if t.typ != "str" || nx.line != t.line {
			continue
		}
		switch nx.typ {
		case "id", "num", "str", "tmpl":
			return fmt.Errorf("line %d: a string literal is immediately followed by %s %q on the same line — a stray quote almost certainly closed a string early (e.g. a straight apostrophe in a single-quoted desc)", t.line, nx.typ, nx.text)
		}
	}
	// Lint each ${ ... } template interpolation on its own (same rules apply to
	// the expressions inside a template).
	for _, sub := range p.interps {
		if err := lintInlineJS(sub); err != nil {
			return fmt.Errorf("inside a template interpolation: %v", err)
		}
	}
	return nil
}

// TestEmbeddedInlineJSIsWellFormed is the always-on, dependency-free guard.
func TestEmbeddedInlineJSIsWellFormed(t *testing.T) {
	for name, raw := range embeddedPages() {
		scripts := inlineScripts(string(raw))
		if len(scripts) == 0 {
			t.Errorf("%s: no inline <script> block found — extraction regex or page changed?", name)
			continue
		}
		for idx, js := range scripts {
			if err := lintInlineJS(js); err != nil {
				t.Errorf("%s (inline script #%d): %v", name, idx+1, err)
			}
		}
	}
}

// TestLinterCatchesStrayApostrophe proves the guard actually fires on the exact
// historical bug (and on the odd-count variant), so it can't silently rot into
// a no-op.
func TestLinterCatchesStrayApostrophe(t *testing.T) {
	cases := []struct {
		name string
		js   string
	}{
		{
			// Even number of strays: quote parity balances, but a string is
			// followed by an identifier. This is the real MatheuZSecurity bug.
			name: "even-count/desc-with-two-straight-apostrophes",
			js:   `var reg = [ { name: 'run', desc: 'stages via MatheuZSecurity's Elastic bypass and the blog's loader', ok: true } ];`,
		},
		{
			// Odd number of strays: the string runs on to the newline.
			name: "odd-count/unterminated-to-newline",
			js:   "var reg = [ { name: 'run', desc: 'it's broken' },\n { name: 'ps' } ];",
		},
	}
	for _, tc := range cases {
		if err := lintInlineJS(tc.js); err == nil {
			t.Errorf("%s: linter did NOT flag the stray apostrophe — regression guard is ineffective", tc.name)
		}
	}
	// And it must NOT flag legitimate prose that uses the curly apostrophe, nor
	// quotes that live inside regex literals (escHtml et al.).
	clean := []string{
		`var reg = [ { name: 'run', desc: 'the implant’s own evasion; MatheuZSecurity’s bypass' } ];`,
		`function escHtml(s){ return s.replace(/'/g,'&#39;').replace(/"/g,'&quot;').replace(/[&<>"']/g,'x'); }`,
		"const s = `a ${ o['k'] } b ${ f(1) }`; // template interpolation with quotes",
		`if ('id' in obj) { /* string in <operator> is fine */ }`,
	}
	for i, js := range clean {
		if err := lintInlineJS(js); err != nil {
			t.Errorf("false positive on clean snippet #%d: %v\n%s", i+1, err, js)
		}
	}
}

// TestEmbeddedInlineJSParsesWithNode is a stronger, full-grammar check that runs
// only when `node` is available; otherwise it is skipped so CI without a JS
// runtime still passes on the dependency-free lint above.
func TestEmbeddedInlineJSParsesWithNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH — relying on the dependency-free lexer test")
	}
	dir := t.TempDir()
	for name, raw := range embeddedPages() {
		js := strings.Join(inlineScripts(string(raw)), "\n;\n")
		f := filepath.Join(dir, strings.ReplaceAll(name, ".", "_")+".js")
		if err := os.WriteFile(f, []byte(js), 0o600); err != nil {
			t.Fatalf("write temp js: %v", err)
		}
		out, err := exec.Command(node, "--check", f).CombinedOutput()
		if err != nil {
			t.Errorf("%s: node --check failed:\n%s", name, out)
		}
	}

	// rga.js is served as its own script rather than inlined, so the loop
	// above does not see it — and a syntax error in it would take out the
	// report editor's co-editing while the rest of the console looked fine.
	f := filepath.Join(dir, "rga.js")
	if err := os.WriteFile(f, RGAJS, 0o600); err != nil {
		t.Fatalf("write rga.js: %v", err)
	}
	if out, err := exec.Command(node, "--check", f).CombinedOutput(); err != nil {
		t.Errorf("rga.js: node --check failed:\n%s", out)
	}
}

// A <script type="application/json"> (or a template block) is data, not code.
// Feeding it to node --check produced a false failure on graph.gohtml's
// `ia-embed-src` payload; this locks the distinction.
func TestInlineScriptsSkipsNonJSTypes(t *testing.T) {
	html := `<script>var a = 1;</script>` +
		`<script type="application/json" id="d">{"k":"v"}</script>` +
		`<script type="text/template"><div>{{x}}</div></script>` +
		`<script type="module">export const b = 2;</script>` +
		`<script type="text/javascript">var c = 3;</script>` +
		`<script src="x.js"></script>`
	got := inlineScripts(html)
	want := []string{"var a = 1;", "export const b = 2;", "var c = 3;"}
	if len(got) != len(want) {
		t.Fatalf("inlineScripts returned %d blocks (%q), want %d (%q)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("block %d = %q, want %q", i, got[i], want[i])
		}
	}
}
