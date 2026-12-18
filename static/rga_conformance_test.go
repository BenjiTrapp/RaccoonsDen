package static

// The one test that matters for the report editor's CRDT: Go and JavaScript
// must agree.
//
// WHY THIS EXISTS. pkg/rga is tested for convergence against itself, and
// static/rga.js could be too — and both could pass while disagreeing with each
// other. A difference in the sibling order, in how a run expands, or in the
// Unicode handling produces text that is STABLE IN THE BROWSER, STABLE ON THE
// SERVER, AND DIFFERENT BETWEEN THEM. Nothing throws. No replica looks broken.
// Two operators simply see different documents, and the one who saves last
// wins silently — which is exactly the failure the CRDT was chosen to avoid.
//
// So the test drives BOTH implementations over the same randomly generated
// operation sets and compares the rendered text character for character. The
// operations come from the Go side, because it is the one with the Lamport
// clock the server assigns; the JavaScript side has to arrive at the same
// answer from the same input.
//
// It runs the REAL rga.js — the same bytes the browser is served — in a real
// browser, because an ES5 subtlety (Array.from on surrogate pairs, string
// comparison, integer precision) is precisely what a Go-side reimplementation
// of the JS would hide. It skips with a reason under -short and without Chrome;
// a test that silently passes when it could not run is worse than no test.

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/rga"
	"internal/sync-mesh/pkg/tunnel"
)

// rgaBrowser is a page with rga.js loaded and nothing else.
type rgaBrowser struct {
	t   *testing.T
	cdp *tunnel.CDPClient
}

func newRGABrowser(t *testing.T) *rgaBrowser {
	t.Helper()
	if testing.Short() {
		t.Skip("needs a real browser; skipped under -short (CI runs -race -short)")
	}
	if _, err := tunnel.FindChrome(); err != nil {
		t.Skipf("no Chrome/Chromium on this host: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/static/rga.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write(RGAJS)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// A bare page: this test is about the algorithm, not the console.
		_, _ = w.Write([]byte(
			`<!doctype html><html><head><meta charset="utf-8">` +
				`<script src="/static/rga.js"></script></head><body></body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	port, proc, profileDir, err := tunnel.LaunchHeadless("rd-rgatest")
	if err != nil {
		t.Skipf("could not launch headless Chrome: %v", err)
	}
	t.Cleanup(func() {
		if proc != nil {
			_ = proc.Kill()
			_, _ = proc.Wait()
		}
		_ = os.RemoveAll(profileDir)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	cdp := tunnel.NewCDPClient(port)
	if err := cdp.Connect(ctx); err != nil {
		t.Skipf("could not attach to headless Chrome: %v", err)
	}
	t.Cleanup(func() { _ = cdp.Close() })

	b := &rgaBrowser{t: t, cdp: cdp}
	if err := cdp.NavigateTo(ctx, srv.URL+"/"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	b.waitFor(`typeof window.RGA === 'object' && typeof RGA.Doc === 'function'`,
		"rga.js never defined window.RGA — a syntax error in it would do that, "+
			"and TestEmbeddedInlineJSParsesWithNode checks for exactly that")
	return b
}

func (b *rgaBrowser) eval(js string) string {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := b.cdp.Execute(ctx, js)
	if err != nil {
		b.t.Fatalf("eval failed: %v\njs: %.200s", err, js)
	}
	return out
}

func (b *rgaBrowser) waitFor(cond, why string) {
	b.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(b.eval(cond), "true") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.t.Fatalf("condition never became true: %s\n%s", cond, why)
}

// applyInJS feeds an operation batch to a fresh JS replica and returns its
// rendered text. The ops travel as the same JSON the socket carries.
func (b *rgaBrowser) applyInJS(site string, ops []rga.Op) string {
	b.t.Helper()
	raw, err := json.Marshal(ops)
	if err != nil {
		b.t.Fatal(err)
	}
	js := fmt.Sprintf(`(function(){
		var d = new RGA.Doc(%q);
		var ops = %s;
		d.applyAll(ops);
		return JSON.stringify({text: d.text(), pending: d.pending.length, ids: d.ids().length});
	})()`, site, raw)
	return b.eval(js)
}

type jsResult struct {
	Text    string `json:"text"`
	Pending int    `json:"pending"`
	IDs     int    `json:"ids"`
}

func (b *rgaBrowser) parse(out string) jsResult {
	b.t.Helper()
	// CDP returns the value as a JSON string containing our JSON.
	s := strings.TrimSpace(out)
	var inner string
	if err := json.Unmarshal([]byte(s), &inner); err == nil {
		s = inner
	}
	var r jsResult
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		b.t.Fatalf("could not read the JS result %q: %v", out, err)
	}
	return r
}

// THE CONFORMANCE TEST. Random operation sets, each delivered to the Go
// implementation and to the JavaScript one, in several orders. Every rendered
// text must match.
func TestGoAndJSReplicasAgree(t *testing.T) {
	b := newRGABrowser(t)

	for round := 0; round < 12; round++ {
		ops := buildRGAOpLog(t, 4, 60, int64(round))

		goDoc := rga.New("go")
		if err := goDoc.ApplyAll(ops); err != nil {
			t.Fatalf("round %d: go side: %v", round, err)
		}
		want := goDoc.Text()

		got := b.parse(b.applyInJS("js", ops))
		if got.Text != want {
			t.Fatalf("round %d: the two implementations disagree\n  go: %q\n  js: %q",
				round, trunc(want), trunc(got.Text))
		}
		if got.Pending != 0 {
			t.Errorf("round %d: the JS replica parked %d operations forever", round, got.Pending)
		}
		if got.IDs != len([]rune(want)) {
			t.Errorf("round %d: JS ids() has %d entries for %d visible runes — the "+
				"editor maps caret offsets through that", round, got.IDs, len([]rune(want)))
		}

		// And in reverse, which is what a replay from the middle of a log
		// looks like. Order must not matter on either side.
		reversed := make([]rga.Op, len(ops))
		for i := range ops {
			reversed[i] = ops[len(ops)-1-i]
		}
		if rev := b.parse(b.applyInJS("js", reversed)); rev.Text != want {
			t.Fatalf("round %d: the JS replica depends on delivery order\n"+
				"  forward: %q\n  reverse: %q", round, trunc(want), trunc(rev.Text))
		}
	}
}

// The sibling order is the single thing most likely to differ, and a
// difference in it is silent. These are the same vectors pkg/rga pins, checked
// against the JavaScript comparison function.
func TestJSSiblingOrderMatchesGo(t *testing.T) {
	b := newRGABrowser(t)

	cases := []struct{ a, b string }{
		{"alice:5", "alice:4"}, {"alice:4", "alice:5"},
		{"bob:7", "alice:7"}, {"alice:7", "bob:7"},
		{"B:1", "a:1"}, {"a:1", "B:1"},
		{"aa:1", "a:1"}, {"a:2", "aa:1"},
	}
	for _, c := range cases {
		ia, err := rga.ParseID(c.a)
		if err != nil {
			t.Fatal(err)
		}
		ib, err := rga.ParseID(c.b)
		if err != nil {
			t.Fatal(err)
		}
		want := ia.Less(ib)
		out := b.eval(fmt.Sprintf(
			`String(RGA.less(RGA.parseID(%q), RGA.parseID(%q)))`, c.a, c.b))
		got := strings.Contains(out, "true")
		if got != want {
			t.Errorf("less(%s, %s): go=%v js=%v — this disagreement produces text "+
				"that is stable on both sides and different between them",
				c.a, c.b, want, got)
		}
	}
}

// The concurrent-insert vector pkg/rga pins by name, checked in the browser.
// This is the case the Go side got wrong with a per-site counter, so it is the
// one most worth confirming the JS side did not inherit.
func TestJSConcurrentOrderVector(t *testing.T) {
	b := newRGABrowser(t)

	// Built exactly as TestConcurrentOrderVector in pkg/rga does.
	alice := rga.New("alice")
	seed, err := alice.Insert(rga.ID{}, "AB")
	if err != nil {
		t.Fatal(err)
	}
	bob := rga.New("bob")
	if err := bob.Apply(seed); err != nil {
		t.Fatal(err)
	}
	afterA := alice.IDs()[0]
	opA, err := alice.Insert(afterA, "x")
	if err != nil {
		t.Fatal(err)
	}
	opB, err := bob.Insert(afterA, "y")
	if err != nil {
		t.Fatal(err)
	}
	ops := []rga.Op{seed, opA, opB}

	goDoc := rga.New("check")
	if err := goDoc.ApplyAll(ops); err != nil {
		t.Fatal(err)
	}
	if goDoc.Text() != "AyxB" {
		t.Fatalf("the Go vector changed to %q — update both sides deliberately", goDoc.Text())
	}
	if got := b.parse(b.applyInJS("check", ops)); got.Text != "AyxB" {
		t.Errorf("JS produced %q for the pinned concurrent vector, want %q", got.Text, "AyxB")
	}
}

// Unicode must be per RUNE on both sides. JavaScript strings are UTF-16, so a
// naive implementation splits an emoji in half and the two replicas disagree on
// the length of the document — which breaks the caret mapping, not just the
// text.
func TestJSHandlesUnicodePerRune(t *testing.T) {
	b := newRGABrowser(t)

	d := rga.New("a")
	op, err := d.Insert(rga.ID{}, "Größe→✓🦝 ok")
	if err != nil {
		t.Fatal(err)
	}
	got := b.parse(b.applyInJS("a", []rga.Op{op}))
	if got.Text != d.Text() {
		t.Errorf("unicode disagreement:\n  go: %q\n  js: %q", d.Text(), got.Text)
	}
	if got.IDs != d.Len() {
		t.Errorf("rune count disagreement: go=%d js=%d — the caret mapping depends "+
			"on these being identical", d.Len(), got.IDs)
	}
}

// The browser's diff-to-operations step is what turns a textarea into a CRDT
// edit. It has no Go counterpart, so it is checked by APPLYING its output on
// the Go side: whatever the browser decided, the server must arrive at the text
// the operator actually sees.
func TestJSDiffToOpsProducesOperationsGoAccepts(t *testing.T) {
	b := newRGABrowser(t)

	const start = "Der Auftrag begann am Montag."
	edits := []string{
		"Der Auftrag begann am Dienstag.",                  // replace a word
		"Der Auftrag begann am Dienstag",                   // delete the last char
		"PREFIX Der Auftrag begann am Dienstag",            // insert at the front
		"PREFIX Der Auftrag begann am Dienstag und endete", // append
		"",           // select all, delete
		"völlig neu", // type into an empty field
	}

	seed := rga.OpsForText("origin", start)
	goDoc := rga.New("server")
	if err := goDoc.ApplyAll(seed); err != nil {
		t.Fatal(err)
	}
	seedJSON, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}

	// One long-lived JS replica, edited step by step, exactly as the editor
	// does it.
	b.eval(fmt.Sprintf(`window.__d = new RGA.Doc("browser");
		window.__d.applyAll(%s);
		window.__cur = window.__d.text();`, seedJSON))

	for i, next := range edits {
		out := b.eval(fmt.Sprintf(`(function(){
			var ops = RGA.diffToOps(window.__d, window.__cur, %q);
			window.__cur = window.__d.text();
			return JSON.stringify({ops: ops, text: window.__d.text()});
		})()`, next))

		s := strings.TrimSpace(out)
		var inner string
		if err := json.Unmarshal([]byte(s), &inner); err == nil {
			s = inner
		}
		var res struct {
			Ops  []rga.Op `json:"ops"`
			Text string   `json:"text"`
		}
		if err := json.Unmarshal([]byte(s), &res); err != nil {
			t.Fatalf("edit %d: could not read the result %q: %v", i, out, err)
		}

		if res.Text != next {
			t.Fatalf("edit %d: the browser's own replica does not show the edited text\n"+
				"  typed: %q\n  shows: %q", i, next, res.Text)
		}
		if err := goDoc.ApplyAll(res.Ops); err != nil {
			t.Fatalf("edit %d: the server rejected the browser's operations: %v", i, err)
		}
		if goDoc.Text() != next {
			t.Fatalf("edit %d: the server and the browser disagree after the edit\n"+
				"  browser: %q\n  server:  %q", i, next, goDoc.Text())
		}
	}
}

// buildRGAOpLog mirrors pkg/rga's own generator: sites editing independently,
// producing the union of their operations.
func buildRGAOpLog(t *testing.T, sites, edits int, seed int64) []rga.Op {
	t.Helper()
	rnd := rand.New(rand.NewSource(seed))

	base := rga.New("seed")
	seedOp, err := base.Insert(rga.ID{}, "Der Auftrag begann am Montag.")
	if err != nil {
		t.Fatal(err)
	}
	all := []rga.Op{seedOp}

	docs := make([]*rga.Doc, sites)
	for i := range docs {
		docs[i] = rga.New(fmt.Sprintf("s%d", i))
		if err := docs[i].Apply(seedOp); err != nil {
			t.Fatal(err)
		}
	}

	words := []string{" kurz", " laut", "X", ", ", " sehr", "—", "ß", "→"}
	for e := 0; e < edits; e++ {
		d := docs[rnd.Intn(sites)]
		ids := d.IDs()
		if len(ids) == 0 {
			continue
		}
		if rnd.Intn(4) == 0 && len(ids) > 3 {
			start := rnd.Intn(len(ids) - 2)
			n := 1 + rnd.Intn(2)
			op, err := d.Delete(ids[start : start+n])
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, op)
			continue
		}
		after := rga.ID{}
		if rnd.Intn(8) > 0 {
			after = ids[rnd.Intn(len(ids))]
		}
		op, err := d.Insert(after, words[rnd.Intn(len(words))])
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, op)
	}
	return all
}

func trunc(s string) string {
	if len(s) <= 120 {
		return s
	}
	return s[:120] + "…"
}

// THE CARET ANCHOR, which is the one piece with no Go counterpart and the one
// an operator feels immediately when it is wrong.
//
// The offset version this replaced was correct only when every remote edit
// landed strictly before the caret. These cases are the ones it got wrong, and
// each is a situation two people editing one paragraph produce within seconds:
// an insert and a delete in the same batch, a delete that spans the caret, and
// a delete OF the anchored character.
func TestJSCaretAnchorsToCharactersNotOffsets(t *testing.T) {
	b := newRGABrowser(t)

	// A document where the offsets are easy to reason about by hand.
	const start = "0123456789ABCDEFGHIJ"
	seed := rga.OpsForText("origin", start)
	seedJSON, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		// caret is the offset before the remote edit.
		caret int
		// edit is JS that mutates window.__d as a REMOTE operator would,
		// expressed through a second replica so the operations are real.
		edit string
		// wantBefore is the text expected immediately left of the caret after
		// the merge: the character the caret was anchored to must still be
		// immediately to its right, so the text left of it is unchanged in
		// its last characters.
		wantLeftEnds string
	}{
		{
			name:  "remote insert before the caret",
			caret: 10, // between "9" and "A"
			edit: `(function(){
				var r = new RGA.Doc("remote"); r.applyAll(SEED);
				var ids = r.ids();
				var op = r.insert('', 'XX');           // at the very front
				window.__d.applyAll([op]);
			})()`,
			wantLeftEnds: "789",
		},
		{
			name:  "remote delete before the caret",
			caret: 10,
			edit: `(function(){
				var r = new RGA.Doc("remote"); r.applyAll(SEED);
				var ids = r.ids();
				var op = r.remove([ids[0], ids[1]]);   // drop "01"
				window.__d.applyAll([op]);
			})()`,
			wantLeftEnds: "789",
		},
		{
			name: "an insert AND a delete in one batch, which the offset " +
				"version could not get right",
			caret: 10,
			edit: `(function(){
				var r = new RGA.Doc("remote"); r.applyAll(SEED);
				var ids = r.ids();
				var del = r.remove([ids[0], ids[1], ids[2]]);  // drop "012"
				var ins = r.insert('', 'YYYYYYY');             // add 7 at the front
				window.__d.applyAll([del, ins]);
			})()`,
			wantLeftEnds: "789",
		},
		{
			name:  "a remote delete that SPANS the caret",
			caret: 10,
			edit: `(function(){
				var r = new RGA.Doc("remote"); r.applyAll(SEED);
				var ids = r.ids();
				var op = r.remove([ids[8], ids[9], ids[10], ids[11]]); // "89AB"
				window.__d.applyAll([op]);
			})()`,
			// The anchored character ("A", at offset 10) is gone, so the caret
			// falls back to just after the nearest survivor to its left, "7".
			wantLeftEnds: "567",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			js := strings.Replace(c.edit, "SEED", string(seedJSON), -1)
			out := b.eval(fmt.Sprintf(`(function(){
				window.__d = new RGA.Doc("local");
				window.__d.applyAll(%s);
				var a = RGA.anchorAt(window.__d, %d);
				%s;
				var at = RGA.resolveAnchor(window.__d, a);
				var text = window.__d.text();
				return JSON.stringify({at: at, left: text.slice(0, at), text: text});
			})()`, seedJSON, c.caret, js))

			s := strings.TrimSpace(out)
			var inner string
			if err := json.Unmarshal([]byte(s), &inner); err == nil {
				s = inner
			}
			var res struct {
				At   int    `json:"at"`
				Left string `json:"left"`
				Text string `json:"text"`
			}
			if err := json.Unmarshal([]byte(s), &res); err != nil {
				t.Fatalf("could not read the result %q: %v", out, err)
			}
			if !strings.HasSuffix(res.Left, c.wantLeftEnds) {
				t.Errorf("the caret drifted: it sits at %d, after %q — the text "+
					"immediately left of it should end with %q\n  document: %q",
					res.At, res.Left, c.wantLeftEnds, res.Text)
			}
		})
	}
}

// A caret at the very end sits before no character, so it anchors to the last
// one. A remote append must then leave it where it was — not jump it to the
// new end, which is where an offset-based or a naive "stay at the end"
// implementation would put it.
func TestJSCaretAtTheEndStaysWhereItWas(t *testing.T) {
	b := newRGABrowser(t)
	seed := rga.OpsForText("origin", "abc")
	seedJSON, _ := json.Marshal(seed)

	out := b.eval(fmt.Sprintf(`(function(){
		window.__d = new RGA.Doc("local");
		window.__d.applyAll(%s);
		var a = RGA.anchorAt(window.__d, 3);           // after "c"
		var r = new RGA.Doc("remote"); r.applyAll(%s);
		var ids = r.ids();
		var op = r.insert(ids[2], 'XYZ');              // remote append
		window.__d.applyAll([op]);
		return JSON.stringify({at: RGA.resolveAnchor(window.__d, a), text: window.__d.text()});
	})()`, seedJSON, seedJSON))

	s := strings.TrimSpace(out)
	var inner string
	if err := json.Unmarshal([]byte(s), &inner); err == nil {
		s = inner
	}
	var res struct {
		At   int    `json:"at"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(s), &res); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	if res.Text != "abcXYZ" {
		t.Fatalf("the remote append produced %q", res.Text)
	}
	if res.At != 3 {
		t.Errorf("a caret after \"c\" moved to %d when somebody appended; it must "+
			"stay at 3, because the operator was typing after \"c\" and not at the "+
			"end of whatever the document becomes", res.At)
	}
}

// Deleting the whole document must not throw: the anchor's character is gone
// and so is every fallback.
func TestJSCaretSurvivesTheDocumentBeingEmptied(t *testing.T) {
	b := newRGABrowser(t)
	seed := rga.OpsForText("origin", "hello")
	seedJSON, _ := json.Marshal(seed)

	out := b.eval(fmt.Sprintf(`(function(){
		window.__d = new RGA.Doc("local");
		window.__d.applyAll(%s);
		var a = RGA.anchorAt(window.__d, 3);
		var r = new RGA.Doc("remote"); r.applyAll(%s);
		var op = r.remove(r.ids());
		window.__d.applyAll([op]);
		return JSON.stringify({at: RGA.resolveAnchor(window.__d, a), text: window.__d.text()});
	})()`, seedJSON, seedJSON))

	s := strings.TrimSpace(out)
	var inner string
	if err := json.Unmarshal([]byte(s), &inner); err == nil {
		s = inner
	}
	var res struct {
		At   int    `json:"at"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(s), &res); err != nil {
		t.Fatalf("%q: %v", out, err)
	}
	if res.Text != "" || res.At != 0 {
		t.Errorf("emptying the document left the caret at %d in %q", res.At, res.Text)
	}
}
