package static

// The web REPL's output colouring used to be decided in THREE places — the live
// terminal, the context-menu exec and the async queue viewer — each with a
// different subset of the formatters. They had drifted: the REPL knew ten commands,
// the context menu one, the queue four. A peer's `ls` returning asynchronously
// therefore came back as grey text even though a colourising formatter existed.
//
// These tests pin the consolidation: ONE dispatch, reached from every path, and the
// shape-based fallbacks conservative enough not to mangle prose. The dispatch is
// extracted from graph.gohtml and executed in node, because an off-by-one in a
// routing table is invisible in a screenshot — the output still appears, just grey.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// formatterCallRe finds a CALL to one of the output formatters. The invariant is not
// "no command comparisons anywhere" — the live REPL legitimately still branches on the
// verb to run SIDE EFFECTS (refresh the peer list after `peers`, re-check auth after
// `sign`), and those must not be replayed when a queued result is viewed. The invariant
// is that the formatters themselves are reached ONLY through the one dispatch.
var formatterCallRe = regexp.MustCompile(
	`\brender(?:Peers|Radar|Scan|Recon|Addrs|Connect|ConnectList|Sign|Armory|Ls|Privesc|DylibScan|DLLHunt)Cli\(|` +
		`\brenderProcessList\(|\brenderKeyValueCli\(|\brenderEnvCli\(`)

// jsFuncDefRe matches a formatter's own definition, which is not a call.
var jsFuncDefRe = regexp.MustCompile(`(?m)^function `)

// There must be exactly ONE place that maps a command to a formatter. A second one is
// how the drift started, and it stays invisible until an operator notices their output
// is grey on one path and coloured on another.
func TestSingleOutputDispatch(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "renderCommandOutput")
	if !strings.Contains(fn, "case 'ls':") || !strings.Contains(fn, "case 'info':") {
		t.Fatal("renderCommandOutput does not look like the dispatch")
	}
	var stray []string
	for _, line := range strings.Split(page, "\n") {
		if !formatterCallRe.MatchString(line) || jsFuncDefRe.MatchString(line) {
			continue
		}
		if strings.Contains(fn, strings.TrimSpace(line)) {
			continue // inside the dispatch
		}
		stray = append(stray, strings.TrimSpace(line))
	}
	if len(stray) > 0 {
		t.Errorf("%d formatter call(s) bypass renderCommandOutput:\n  %s",
			len(stray), strings.Join(stray, "\n  "))
	}
	// Every path must go through it.
	for _, caller := range []string{
		"appendOutput(renderCommandOutput(cmdText, data.output, data.type))",
		"appendBlock(cmd, renderCommandOutput(cmd, data.output, data.type))",
		"return renderCommandOutput(command, output);",
	} {
		if !strings.Contains(page, caller) {
			t.Errorf("an output path does not use the dispatch: %s", caller)
		}
	}
}

func TestOutputDispatchColours(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	// The tokenizer's regex constant first: the dispatch now colours JSON output, and
	// without it rdLooksLikeJSON throws — which the try/catch in renderCommandOutput
	// swallows, so every other formatter silently degrades to grey. That is exactly how
	// this test caught the missing dependency.
	src.WriteString(extractJSConst(t, page, "RD_JSON_TOKEN"))
	src.WriteString("\n")
	for _, fn := range []string{
		"escHtml", "humanSize", "lsNameClass", "renderLsCli", "renderProcessList",
		"looksLikeProcessList", "kvValueClass", "looksLikeKeyValue",
		"rdJsonRuns", "rdJsonHTML", "rdLooksLikeJSON",
		"renderKeyValueCli", "renderEnvCli", "renderCommandOutput",
	} {
		src.WriteString(extractJSFunc(t, page, fn))
		src.WriteString("\n")
	}

	run := func(cmd, out string) string {
		t.Helper()
		argCmd, _ := json.Marshal(cmd)
		argOut, _ := json.Marshal(out)
		// escHtml escapes via a detached div's textContent/innerHTML round-trip, so the
		// real function needs that one DOM behaviour. Stubbed rather than replaced, so
		// the escaping under test is the shipped escaping.
		const domStub = `
globalThis.document = { createElement: function () {
  return { textContent: '', set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); } };
} };
`
		script := domStub + src.String() + "\nconsole.log(JSON.stringify(renderCommandOutput(" +
			string(argCmd) + "," + string(argOut) + ")));"
		f := filepath.Join(t.TempDir(), "d.js")
		if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		o, err := exec.Command(node, f).CombinedOutput()
		if err != nil {
			t.Fatalf("the dispatch threw for %q: %s", cmd, o)
		}
		var html string
		if err := json.Unmarshal(o, &html); err != nil {
			t.Fatalf("harness output %q: %v", o, err)
		}
		return html
	}

	// The exact outputs from a real minimal peer — the ones in the bug report.
	info := "OS/Arch:   linux/arm64\nHostname:  93d5d6163d42\nUsername:\n" +
		"Elevated:  true\nPID:       1\nCWD:       /\nBOFLoader: false\n" +
		"Profile:   minimal\nCaps:      core,bof\n" +
		"SelfSHA256: 66d9f9baf5941b5b6994c5897e7dc90ca04b9f5223450405c6e866d8d335f2d4\n"
	got := run("info", info)
	for _, want := range []string{"kv-table", "kv-key", "kv-elevated", "kv-hash", "kv-path", "kv-num"} {
		if !strings.Contains(got, want) {
			t.Errorf("info output is missing the %q class", want)
		}
	}
	// Elevated:false must not borrow the alarm class.
	if strings.Contains(run("info", "Elevated:  false\nPID: 1\nCWD: /\n"), "kv-elevated") {
		t.Error("Elevated:false was painted as an alarm")
	}
	// An empty value renders a dash, not an empty cell that looks like a bug.
	if !strings.Contains(got, "kv-empty") {
		t.Error("the empty Username value did not render a placeholder")
	}

	env := "HOME=/root\nHOSTNAME=93d5d6163d42\n" +
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin\nRD_WITNESS_BIN=/usr/local/bin/gowitness\n"
	got = run("env", env)
	for _, want := range []string{"env-table", "env-key", "env-pathsep"} {
		if !strings.Contains(got, want) {
			t.Errorf("env output is missing the %q class", want)
		}
	}
	if n := strings.Count(got, "env-pathsep"); n != 2 {
		t.Errorf("%d dimmed PATH separators, want 2", n)
	}

	ls := "MODE       SIZE  NAME\n-rwxr-xr-x 0     .dockerenv\ndrwxr-xr-x -     bin/\n"
	got = run("ls", ls)
	for _, want := range []string{"ls-table", "ls-dir", "ls-hidden"} {
		if !strings.Contains(got, want) {
			t.Errorf("ls output is missing the %q class", want)
		}
	}

	// THE regression: the same ls text replayed from the queue viewer must colour
	// identically. That path used to fall through to grey.
	if run("ls", ls) == "" || !strings.Contains(run("ls /tmp", ls), "ls-table") {
		t.Error("ls with an argument lost its formatter")
	}

	// Unknown command, key/value-shaped output → coloured by the fallback.
	if !strings.Contains(run("whatever", "Alpha: 1\nBeta: 2\nGamma: 3\n"), "kv-table") {
		t.Error("key/value-shaped output from an unknown command was left grey")
	}
	// Unknown command, prose → left alone. Mangling output is worse than grey.
	prose := "we could not reach the host\nand the retry also failed\nso nothing happened\n"
	if g := run("whatever", prose); !strings.Contains(g, "term-output") || strings.Contains(g, "kv-table") {
		t.Errorf("prose was reformatted: %s", g)
	}
	// Empty output must not produce a table shell.
	if g := run("info", ""); !strings.Contains(g, "term-output") {
		t.Errorf("empty output produced %s", g)
	}
	// Operator-controlled text stays escaped on every path.
	if g := run("info", "Key: <img src=x onerror=alert(1)>\nB: 2\nC: 3\n"); strings.Contains(g, "<img src=x") {
		t.Error("the key/value formatter did not escape its value")
	}
	if g := run("env", "A=<script>alert(1)</script>\n"); strings.Contains(g, "<script>alert(1)") {
		t.Error("the env formatter did not escape its value")
	}
}
