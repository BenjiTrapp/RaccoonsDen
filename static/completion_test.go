package static

// Tab completion in the web REPL is the one feature whose failure mode is "nothing
// happens" — indistinguishable, from the outside, from completion being broken. A
// screenshot cannot tell the two apart, so the shipped helpers are extracted from
// graph.gohtml and executed in node against the real commandRegistry.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// registryLiteral pulls the whole `const commandRegistry = [ … ];` out of the page so the
// completion helpers run against the REAL metadata, not a fixture that could diverge.
func registryLiteral(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "const commandRegistry = [")
	if start < 0 {
		t.Fatal("commandRegistry is gone")
	}
	// The literal ends at the first "];" that begins a line.
	rest := page[start:]
	end := regexp.MustCompile(`(?m)^\];`).FindStringIndex(rest)
	if end == nil {
		t.Fatal("could not find the end of commandRegistry")
	}
	return rest[:end[1]]
}

func TestWebFlagCompletion(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	src.WriteString(registryLiteral(t) + "\n")
	for _, fn := range []string{"escHtml", "cmdEntry", "cmdFlagArgs", "completeFlags", "usageHint"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}

	type result struct {
		Value    string `json:"value"`
		Handled  bool   `json:"handled"`
		Appended string `json:"appended"`
	}
	run := func(line string) result {
		t.Helper()
		arg, _ := json.Marshal(line)
		const stub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
var appended = '';
function appendOutput(h) { appended += h; }
`
		script := stub + src.String() + `
var line = ` + string(arg) + `;
var input = { value: line };
var parts = line.trim().split(/\s+/);
var handled = completeFlags(input, parts);
console.log(JSON.stringify({ value: input.value, handled: handled, appended: appended }));
`
		f := filepath.Join(t.TempDir(), "c.js")
		if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("completion threw for %q: %s", line, out)
		}
		var r result
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		return r
	}

	// A unique prefix completes in place and leaves a trailing space to keep typing fluid.
	r := run("winrm h u p --ht")
	if !r.Handled {
		t.Fatalf("a flag token was not handled: %+v", r)
	}
	if r.Value != "winrm h u p --https " {
		t.Errorf("value = %q, want %q", r.Value, "winrm h u p --https ")
	}

	// Dashes are matched literally. `sign` documents `-path` with ONE dash, so `--pa`
	// matches nothing — completing it anyway would hand the operator a token the command
	// does not accept.
	if r := run("sign -pa"); !r.Handled || r.Value != "sign -path " {
		t.Errorf("single-dash flag did not complete: %+v", r)
	}
	if r := run("sign --pa"); !r.Handled || !strings.Contains(r.Appended, "No flag of") {
		t.Errorf("--pa must not complete to the single-dash -path: %+v", r)
	}

	// A flag already on the line is not offered again.
	r = run("winrm h u p --https --h")
	if strings.Contains(r.Value, "--https --https") || strings.Contains(r.Appended, "--https") {
		t.Errorf("an already-used flag was offered again: %+v", r)
	}

	// A command with no documented flags must NOT swallow the Tab, so the caller can fall
	// through to peer-ID or subcommand completion.
	if r := run("peers -x"); r.Handled {
		t.Errorf("a flagless command swallowed the Tab: %+v", r)
	}

	// An ambiguous prefix lists the candidates WITH their descriptions — the whole point
	// of deriving from the registry rather than keeping a bare name list.
	r = run("winrm h u p --")
	if !r.Handled || !strings.Contains(r.Appended, "Flags:") {
		t.Fatalf("an ambiguous prefix neither completed nor listed: %+v", r)
	}
	for _, want := range []string{"--shell", "--https", "Remote interpreter"} {
		if !strings.Contains(r.Appended, want) {
			t.Errorf("the flag list is missing %q:\n%s", want, r.Appended)
		}
	}

	// A prefix matching nothing says so rather than looking broken.
	r = run("winrm h u p --zzzz")
	if !r.Handled || !strings.Contains(r.Appended, "No flag of") {
		t.Errorf("a non-matching prefix was silent: %+v", r)
	}

	// Output is escaped on this path too.
	r = run("winrm h u p --<img src=x>")
	if strings.Contains(r.Appended, "<img src=x") {
		t.Error("the flag completer did not escape the operator's text")
	}
}

func TestWebUsageHint(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	src.WriteString(registryLiteral(t) + "\n")
	for _, fn := range []string{"escHtml", "cmdEntry", "cmdFlagArgs", "usageHint"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}
	run := func(cmd string) (string, bool) {
		t.Helper()
		arg, _ := json.Marshal(cmd)
		const stub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
var appended = '';
function appendOutput(h) { appended += h; }
`
		script := stub + src.String() + `
var shown = usageHint(` + string(arg) + `);
console.log(JSON.stringify({ shown: shown, appended: appended }));
`
		f := filepath.Join(t.TempDir(), "u.js")
		if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("usageHint threw for %q: %s", cmd, out)
		}
		var r struct {
			Shown    bool   `json:"shown"`
			Appended string `json:"appended"`
		}
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		return r.Appended, r.Shown
	}

	// A command with parameters: synopsis, the required/optional convention, and each
	// parameter's own description.
	html, shown := run("sign")
	if !shown {
		t.Fatal("no hint for a registered command")
	}
	for _, want := range []string{"sign &lt;key&gt;", "[-path]", "cli-req", "Ed25519"} {
		if !strings.Contains(html, want) {
			t.Errorf("the hint for `sign` is missing %q:\n%s", want, html)
		}
	}
	// A command with no parameters says so, instead of rendering an empty list.
	html, shown = run("peers")
	if !shown || !strings.Contains(html, "takes no parameters") {
		t.Errorf("the hint for a parameterless command is wrong:\n%s", html)
	}
	// An unknown command shows nothing and reports that, so the caller can stay silent.
	if html, shown = run("definitely-not-a-command"); shown || html != "" {
		t.Errorf("an unknown command produced a hint: %q", html)
	}
}

// Flag completion must be reachable from the Tab handler, before the per-command cases —
// otherwise it only ever applies to whatever the first matching branch happens to be.
func TestFlagCompletionIsWiredBeforeTheSpecialCases(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "autoComplete")
	flagAt := strings.Index(fn, "completeFlags(input, parts)")
	subAt := strings.Index(fn, "subcommands[cmd]")
	hintAt := strings.Index(fn, "usageHint(cmd)")
	if flagAt < 0 {
		t.Fatal("autoComplete never calls completeFlags")
	}
	if subAt < 0 || flagAt > subAt {
		t.Error("flag completion runs after the subcommand case, so it is not generic")
	}
	if hintAt < 0 || hintAt < flagAt {
		t.Error("the usage hint must be the last resort, after every completion attempt")
	}
}

// A trailing space means "I am done with that word, show me the next one". Every
// trailing-space check in autoComplete used to be made against the TRIMMED line, so none
// could ever be true: Tab after a completed command re-completed the command name to
// itself and nothing visible happened. This runs the real autoComplete to pin the fix.
func TestTabAfterACompletedWordMovesOn(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	src.WriteString(registryLiteral(t) + "\n")
	for _, fn := range []string{"escHtml", "cmdEntry", "cmdFlagArgs", "completeFlags", "usageHint", "autoComplete"} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}

	run := func(line string) (string, string) {
		t.Helper()
		arg, _ := json.Marshal(line)
		const stub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
var appended = '';
function appendOutput(h) { appended += h; }
var peerList = [];
globalThis.window = {};
function doArmoryComplete() {}
function doSourceComplete() {}
function fetch() { return { then: function () { return this; } }; }
`
		script := stub + src.String() + `
var input = { value: ` + string(arg) + ` };
autoComplete(input);
console.log(JSON.stringify({ value: input.value, appended: appended }));
`
		f := filepath.Join(t.TempDir(), "a.js")
		if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("autoComplete threw for %q: %s", line, out)
		}
		var r struct {
			Value    string `json:"value"`
			Appended string `json:"appended"`
		}
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("harness output %q: %v", out, err)
		}
		return r.Value, r.Appended
	}

	// A command with a parameter surface and no subcommands: Tab shows what it takes.
	// This is the Sliver behaviour the whole change is about.
	if _, html := run("winrm "); !strings.Contains(html, "cli-req") || !strings.Contains(html, "&lt;host&gt;") {
		t.Errorf("Tab after `winrm ` showed no usage hint:\n%s", html)
	}

	// A command WITH subcommands lists them instead of re-completing its own name.
	if _, html := run("armory "); !strings.Contains(html, "Subcommands:") || !strings.Contains(html, "refresh") {
		t.Errorf("Tab after `armory ` did not list subcommands:\n%s", html)
	}

	// Still typing the command name: that completes, and must NOT show a hint.
	if v, html := run("winr"); v != "winrm " || html != "" {
		t.Errorf("completing a command name regressed: value=%q out=%q", v, html)
	}

	// A parameterless command says so rather than leaving Tab silent.
	if _, html := run("peers "); !strings.Contains(html, "takes no parameters") {
		t.Errorf("Tab after a parameterless command was silent:\n%s", html)
	}
}
