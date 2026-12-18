package static

// The privesc report's colouring.
//
// Three failures are possible here and none of them looks like a failure:
//
//   1. The renderer is picked by a switch on the command name. A missing case
//      falls through to escHtml() and the output still appears — just grey. A
//      screenshot does not catch that, because nobody knows what the coloured
//      version was supposed to look like.
//   2. A colour can reference a CSS variable that does not exist. CSS does not
//      complain; the property simply inherits. The LOW severity band shipped
//      exactly like that for one iteration — var(--primary) is an alias defined
//      inside #morph-panel, not a global — and rendered as dim grey text with
//      no border, indistinguishable from a styling oversight.
//   3. The highlighter can forget to escape. Evidence lines carry FILENAMES
//      FROM THE TARGET, so that turns a chosen filename into markup in the
//      operator's console. pePaths() shipped with exactly that hole: it skipped
//      escaping whenever its input already contained a `<span`.
//
// All three are pinned here, the highlighter by running the SHIPPED function in
// node against a real report.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// peReport is a real `privesc scan` report, trimmed: the bands that exist, a
// runnable finding, a non-runnable one, both verdict sentences, an evidence
// line and both arrow forms.
const peReport = `privesc scan — svc-backup@5f538dacbd73 (linux)
  kernel: 6.8.0-117-generic   uid=1000 gid=1000   container=docker
  groups: svc-backup
  17 check(s) in 111ms — 12 finding(s): 4 critical, 5 high

[CRITICAL]
  * sudo rule: /usr/bin/find  (sudo-find) — sudo
      Passwordless sudo on a GTFOBins binary — a one-command root path. The template was run against the real binary in a lab and produced root.
      · (ALL) NOPASSWD: /usr/bin/find, /usr/bin/gawk, /usr/bin/tar
      → exploit: privesc exploit sudo-find [--cmd '<command to run as root>']
  * SUID pyhelper is a copy of python3  (suid-renamed-pyhelper) — suid
      · /usr/local/bin/pyhelper is byte-identical to /usr/bin/python3
      · sha256 2ceb9199570aaf34…
      → exploit: privesc exploit suid-renamed-pyhelper [--cmd '<command to run as root>']
[HIGH]
    file capability on logrotate-helper  (cap-logrotate-helper) — capabilities
      NOT measured against a real binary: no head-less form exists.
      · /usr/local/bin/logrotate-helper — cap_setuid=ep
      → cap_setuid/setgid on an interpreter, or cap_dac_read_search to read /etc/shadow directly
[LOW]
    9 root-owned SUID binary(ies) not in the GTFOBins table  (suid-unmatched) — suid
      · /usr/bin/chfn
`

// runPrivescHL executes the SHIPPED highlighter in node.
func runPrivescHL(t *testing.T, report string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	arg, _ := json.Marshal(report)
	script := `
globalThis.document = { createElement() { return { textContent: '',
  set innerHTML(v) {}, get innerHTML() {
    return String(this.textContent).replace(/&/g,'&amp;').replace(/</g,'&lt;')
      .replace(/>/g,'&gt;').replace(/"/g,'&quot;'); } }; } };
` + extractJSFunc(t, page, "escHtml") + "\n" +
		extractJSFunc(t, page, "peSev") + "\n" +
		extractJSFunc(t, page, "pePaths") + "\n" +
		extractJSFunc(t, page, "peVerdict") + "\n" +
		extractJSFunc(t, page, "pePaintScan") + "\n" +
		extractJSFunc(t, page, "pePaintExploit") + `
const input = ` + string(arg) + `;
console.log(JSON.stringify({ scan: pePaintScan(input), exploit: pePaintExploit(input) }));
`
	f := filepath.Join(t.TempDir(), "pehl.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node failed: %s", out)
	}
	var r struct{ Scan, Exploit string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}
	return r.Scan
}

// Every severity band gets its OWN class, because the whole point is that
// CRITICAL does not read like LOW.
func TestPrivescSeverityBandsAreColouredApart(t *testing.T) {
	html := runPrivescHL(t, peReport)
	for _, want := range []string{
		`class="pe-sev pe-sev-critical"`,
		`class="pe-sev pe-sev-high"`,
		`class="pe-sev pe-sev-low"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("no %s in the rendered report:\n%s", want, html)
		}
	}
	// An unknown band must not go uncoloured — it falls back to info rather
	// than to nothing.
	if got := runPrivescHL(t, "[WEIRD]\n"); !strings.Contains(got, "pe-sev-info") {
		t.Errorf("an unknown severity band was not coloured at all: %q", got)
	}
}

// The runnable marker and the verdict sentence are the two things that say how
// much a finding is worth. They are the reason the Verified field exists.
func TestPrivescMarksRunnableAndVerifiedApartFromReportedOnly(t *testing.T) {
	html := runPrivescHL(t, peReport)

	if !strings.Contains(html, `class="pe-star"`) {
		t.Error("the * that marks a runnable finding was not coloured")
	}
	if !strings.Contains(html, `class="pe-verified"`) {
		t.Errorf("the MEASURED verdict was not coloured — it reads as evidence "+
			"and must not look like the rest of the prose:\n%s", html)
	}
	if !strings.Contains(html, `class="pe-unverified"`) {
		t.Errorf("the NOT-measured verdict was not coloured — it is a warning:\n%s", html)
	}
	// An exploit line and a manual-method line are different claims.
	if !strings.Contains(html, `class="pe-exploit"`) {
		t.Error("the `→ exploit:` line was not coloured")
	}
	if !strings.Contains(html, `class="pe-manual"`) {
		t.Error("the manual-method arrow was not coloured apart from a runnable exploit")
	}
}

// Evidence lines carry filenames from the TARGET. A filename may contain almost
// any byte.
func TestPrivescHighlighterEscapesTargetControlledText(t *testing.T) {
	// A SUID binary whose name is chosen by whoever owns the target, in the two
	// places target text reaches the renderer: an evidence line and a title.
	evil := `[CRITICAL]` + "\n" +
		`  * <img src=x onerror=alert(1)>  (suid-x) — suid` + "\n" +
		`      · /tmp/<span onmouseover="alert(1)">pwn</span> is byte-identical to /bin/sh` + "\n" +
		`      <script>alert(1)</script> The template was run against the real binary in a lab and produced root.` + "\n"
	html := runPrivescHL(t, evil)

	for _, live := range []string{"<img", "<script", `<span onmouseover`} {
		if strings.Contains(html, live) {
			t.Errorf("the highlighter emitted LIVE MARKUP from target-controlled text (%q):\n%s",
				live, html)
		}
	}
	if !strings.Contains(html, "&lt;img") || !strings.Contains(html, "&lt;script") {
		t.Errorf("target text was not escaped at all:\n%s", html)
	}
}

// peClassRe finds every CSS class the privesc renderer emits.
var peClassRe = regexp.MustCompile(`class="(pe-[a-z-]+(?:\s+pe-[a-z-]+)*)"`)

// peRuleVarRe finds a var(--x) reference inside a .pe-* CSS rule.
var peRuleVarRe = regexp.MustCompile(`var\(--([a-z-]+)`)

// A colour that references a variable which does not exist is silently
// inherited. CSS reports nothing, the text simply comes out the wrong colour —
// which is how the LOW band shipped as dim grey with no border for one
// iteration, pointing at var(--primary), an alias that only exists inside
// #morph-panel.
func TestPrivescColoursOnlyUseGloballyDefinedVariables(t *testing.T) {
	page := string(GraphHTML)

	// The :root block, which is the only globally-scoped declaration set.
	i := strings.Index(page, ":root {")
	if i < 0 {
		t.Fatal("no :root block in the page")
	}
	root := page[i : i+strings.Index(page[i:], "\n        }")]
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`--([a-z-]+)\s*:`).FindAllStringSubmatch(root, -1) {
		defined[m[1]] = true
	}
	if len(defined) < 10 {
		t.Fatalf("only %d variables found in :root — the block was not parsed", len(defined))
	}

	// Every .pe-* rule in the sheet.
	var checked int
	for _, line := range strings.Split(page, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, ".pe-") {
			continue
		}
		for _, m := range peRuleVarRe.FindAllStringSubmatch(trimmed, -1) {
			checked++
			if !defined[m[1]] {
				t.Errorf("the rule %q uses var(--%s), which is NOT defined in :root — "+
					"it will silently inherit instead of taking the colour it names",
					trimmed, m[1])
			}
		}
	}
	if checked == 0 {
		t.Error("no var() references found in any .pe-* rule — the scan found nothing to check")
	}
}

// Every class the renderer emits must have a rule. The reverse of the test
// above: a class with no rule is also invisible, and also silent.
func TestEveryPrivescClassEmittedHasACSSRule(t *testing.T) {
	page := string(GraphHTML)
	seen := map[string]bool{}
	for _, m := range peClassRe.FindAllStringSubmatch(page, -1) {
		for _, cls := range strings.Fields(m[1]) {
			seen[cls] = true
		}
	}
	if len(seen) < 8 {
		t.Fatalf("only %d pe-* classes found in the renderer: %v", len(seen), seen)
	}
	for cls := range seen {
		if !strings.Contains(page, "."+cls+" ") && !strings.Contains(page, "."+cls+"{") &&
			!strings.Contains(page, "."+cls+",") {
			t.Errorf("the renderer emits class %q but no CSS rule defines it", cls)
		}
	}
}

// A privesc scan is seconds, not milliseconds: it walks ten directories with a
// 40 000-file budget, runs `getcap -r /`, and shells out to sudo/pkexec/polkit
// for version strings. Without an entry in progressLabels it showed the generic
// "Executing...", which told the operator nothing about which half was slow.
func TestPrivescHasItsOwnProgressLabel(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "const progressLabels = {")
	if i < 0 {
		t.Fatal("progressLabels map not found")
	}
	block := page[i : i+strings.Index(page[i:], "};")]
	if !strings.Contains(block, "'privesc':") {
		t.Errorf("privesc has no progressLabels entry, so it shows the generic "+
			"'Executing...':\n%s", block)
	}
}

// The renderer has to be REACHED. It is selected by a switch on the command
// name, and a missing case falls through to plain escaped text — which looks
// like a styling bug rather than a routing one.
func TestPrivescIsWiredIntoTheOutputDispatch(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, "function renderCommandOutput(")
	if i < 0 {
		t.Fatal("renderCommandOutput not found")
	}
	body := page[i : i+4000]
	if !strings.Contains(body, "case 'privesc':") {
		t.Error("renderCommandOutput has no 'privesc' case — the report renders as grey text")
	}
	if !strings.Contains(body, "renderPrivescCli(") {
		t.Error("the privesc case does not call renderPrivescCli")
	}
}
