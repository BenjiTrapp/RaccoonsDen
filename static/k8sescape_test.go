package static

// A PASTED REPORT IS NOT MARKUP.
//
// The K8s Attack Paths card reasons from a `cloud k8s --deep` report that a
// rascal produced on a pod the operator does not control, and which the
// operator then pastes in. k8sInspect built its header with innerHTML straight
// from that report's kind/namespace/name — so a string from a compromised host,
// a honeypot, or a hand-edited JSON file became HTML in a console that holds
// the operator key and can task the whole mesh.
//
// Two things made it worth fixing rather than arguing about reachability:
//
//   - the attrs loop three lines below the header already used textContent, so
//     this was an inconsistency inside one function, not a considered policy;
//   - with no attacker at all it still loses text. A '<' in any of those fields
//     is swallowed as an unknown tag and the header quietly drops the rest —
//     the same failure as the Tools-menu tooltip whose literal "<lib>" went
//     missing from a regex match, which is what sent me looking here.
//
// Run in node against the SHIPPED function, because the question is what the
// function does with hostile input, and a source-text assertion would pass the
// moment someone adds a second concatenation next to the escaped one.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// k8sInspectHeader runs the real k8sInspect over one graph node and returns
// the HTML it put in the header, plus the text of the attribute rows.
func k8sInspectHeader(t *testing.T, node map[string]any, reach map[string]any) (string, []string) {
	t.Helper()
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)

	var src strings.Builder
	src.WriteString(extractJSFunc(t, page, "escHtml"))
	src.WriteString("\n")
	src.WriteString(extractJSFunc(t, page, "k8sInspect"))
	src.WriteString("\n")

	// The DOM this function needs, and no more. innerHTML stores what is WRITTEN
	// so the test can read it back; when nothing was written it falls back to
	// the escaping round-trip escHtml relies on, which is how the real escaping
	// — not a reimplementation of it — is the thing under test.
	const domStub = `
function mkEl() {
  return {
    _raw: undefined, textContent: '', kids: [],
    appendChild: function (c) { this.kids.push(c); },
    set innerHTML(v) { this._raw = String(v); },
    get innerHTML() {
      if (this._raw !== undefined) return this._raw;
      return String(this.textContent)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    }
  };
}
var BOX = mkEl();
globalThis.document = {
  getElementById: function (id) { return id === 'k8s-inspect' ? BOX : null; },
  createElement: function () { return mkEl(); }
};
`
	nodeJSON, _ := json.Marshal(node)
	reachJSON, _ := json.Marshal(reach)
	script := domStub + src.String() + `
var k8sState = { graph: null, analysis: null, reach: ` + string(reachJSON) + `, rules: null };
k8sInspect(` + string(nodeJSON) + `);
console.log(JSON.stringify({
  header: BOX.kids.length ? BOX.kids[0].innerHTML : '(nothing rendered)',
  rows: BOX.kids.slice(1).map(function (r) { return r.textContent; })
}));
`
	f := filepath.Join(t.TempDir(), "k8s.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(nodeBin, f).CombinedOutput()
	if err != nil {
		t.Fatalf("k8sInspect threw: %s", out)
	}
	var got struct {
		Header string
		Rows   []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("harness output %q: %v", out, err)
	}
	return got.Header, got.Rows
}

func TestTheK8sInspectorDoesNotTurnAReportIntoMarkup(t *testing.T) {
	// Every field the header interpolates, each carrying something that would
	// become an element. `kind` is the realistic one: object NAMES are DNS-1123
	// and cannot hold a '<', but the kind, and any forged or hand-edited
	// report, are under no such rule.
	hostile := map[string]any{
		"id":        "n1",
		"kind":      `<img src=x onerror="alert(1)">`,
		"namespace": `<script>alert(2)</script>`,
		"name":      `<iframe src=javascript:alert(3)>`,
		"risk":      `<b>99</b>`,
		"foothold":  true,
		"attrs": map[string]any{
			`<svg onload=alert(4)>`: `<img src=x onerror=alert(5)>`,
		},
	}
	header, rows := k8sInspectHeader(t, hostile,
		map[string]any{"n1": `<style>@import url(//x)</style>`})

	// THE POINT. Nothing from the report may arrive as an element.
	for _, tag := range []string{"<img", "<script", "<iframe", "<svg", "<style"} {
		if strings.Contains(header, tag) {
			t.Errorf("the header contains a live %s from the report:\n%s", tag, header)
		}
	}
	if strings.Contains(header, "onerror") && !strings.Contains(header, "&lt;img") {
		t.Errorf("an event handler survived into the header:\n%s", header)
	}

	// Escaped is not the same as DELETED. The operator still has to be able to
	// read which object they clicked, odd name and all — dropping the text
	// would "fix" the injection by hiding the evidence.
	for _, want := range []string{"&lt;img src=x", "&lt;script&gt;", "&lt;iframe"} {
		if !strings.Contains(header, want) {
			t.Errorf("the header lost %q entirely; escaping must not mean discarding:\n%s",
				want, header)
		}
	}
	// And the parts that are OURS are still markup, so the header still reads
	// as a header rather than as escaped soup.
	if !strings.Contains(header, "<b>") {
		t.Errorf("the header's own <b> was escaped along with the data:\n%s", header)
	}
	if !strings.Contains(header, "compromised pod") {
		t.Errorf("the foothold note is missing:\n%s", header)
	}

	// The attribute rows were already textContent. Pinned, because they are the
	// other half of the same function and the easy place for the next
	// "let me add a badge here" to undo it.
	if len(rows) != 1 {
		t.Fatalf("expected one attribute row, got %d: %v", len(rows), rows)
	}
	if !strings.Contains(rows[0], "<svg onload=alert(4)>") {
		t.Errorf("the attribute row did not keep its raw text: %q", rows[0])
	}
}

// An ordinary node must still render the way it did. A fix that escapes
// everything including its own markup is a different bug.
func TestTheK8sInspectorStillReadsNormallyForAnOrdinaryNode(t *testing.T) {
	header, rows := k8sInspectHeader(t, map[string]any{
		"id":        "sa/kube-system/default",
		"kind":      "ServiceAccount",
		"namespace": "kube-system",
		"name":      "default",
		"risk":      7,
		"attrs":     map[string]any{"token": "mounted"},
	}, map[string]any{"sa/kube-system/default": 3})

	for _, want := range []string{
		"<b>ServiceAccount kube-system/default</b>",
		"risk 7",
		"effort from the foothold: 3",
	} {
		if !strings.Contains(header, want) {
			t.Errorf("the header is missing %q:\n%s", want, header)
		}
	}
	if strings.Contains(header, "compromised pod") {
		t.Error("a node that is not the foothold claims to be it")
	}
	if strings.Contains(header, "&amp;lt;") || strings.Contains(header, "&lt;b&gt;") {
		t.Errorf("the header's own markup got escaped:\n%s", header)
	}
	if len(rows) != 1 || !strings.Contains(rows[0], "token: mounted") {
		t.Errorf("the attribute rows are wrong: %v", rows)
	}

	// A node with no reach entry has to say so rather than print an empty
	// effort, which would read as "effort zero" — the opposite of the truth.
	header2, _ := k8sInspectHeader(t, map[string]any{
		"id": "x", "kind": "Pod", "name": "p",
	}, map[string]any{})
	if !strings.Contains(header2, "not reachable from the foothold") {
		t.Errorf("an unreachable node does not say so:\n%s", header2)
	}
}
