//go:build !nosqlite

package main

// Live co-editing, driven through REAL WEBSOCKETS against the real handler.
//
// pkg/rga is tested for convergence on its own. What these tests are for is
// everything this layer added around it, which the CRDT cannot make safe:
// whether an operation actually reaches the other editor, whether a reconnect
// replays rather than reloads, whether the rendered text gets written back to
// the store where the compiler can see it, and whether a generated file is as
// read-only here as it is over REST.
//
// Two sockets against one handler, because a single-client test of a
// collaboration feature proves nothing about collaboration.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"internal/sync-mesh/pkg/rga"
)

// liveServer starts the real handler on a test server and returns a dialer.
func liveServer(t *testing.T) (dial func(t *testing.T) *liveClient, closeFn func()) {
	t.Helper()
	mux := http.NewServeMux()
	registerReportLiveAPI(mux)
	srv := httptest.NewServer(mux)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/report"
	return func(t *testing.T) *liveClient {
		t.Helper()
		ws, resp, err := websocket.DefaultDialer.Dial(url, nil)
		if err != nil {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			t.Fatalf("dial: %v (status %d)", err, code)
		}
		return &liveClient{t: t, ws: ws}
	}, srv.Close
}

type liveClient struct {
	t  *testing.T
	ws *websocket.Conn
}

func (c *liveClient) send(msg rwClientMsg) {
	c.t.Helper()
	if err := c.ws.WriteJSON(msg); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// liveFrameDeadline is a HANG DETECTOR, not a latency assertion, and the
// distinction is the whole point of naming it. Frames cross an in-process
// websocket in microseconds, so any number here is arbitrary; what it has to be
// is large enough that a busy machine cannot fail the test and small enough that
// a genuine hang still ends. The `5 * time.Second` literal it replaces was
// neither. It failed three times in one session on this workstation — a parallel
// package run alongside container and garble builds was enough each time — and
// passed on every run where ./controller/ ran alone, which means it was
// measuring the machine rather than the server. Same reasoning, and the same
// shape, as riderstream_test.go's inputDeliveryWindow.
//
// If you want to assert how fast a frame arrives, measure it and say so in a
// test that is about latency. Do not read this number as a budget.
const liveFrameDeadline = 30 * time.Second

// expect reads until a frame of the wanted type arrives, failing on timeout.
// Presence frames interleave with everything, so a test that wanted "opened"
// must not trip over them.
func (c *liveClient) expect(kind string) rwServerMsg {
	c.t.Helper()
	deadline := time.Now().Add(liveFrameDeadline)
	for {
		if err := c.ws.SetReadDeadline(deadline); err != nil {
			c.t.Fatalf("deadline: %v", err)
		}
		var msg rwServerMsg
		if err := c.ws.ReadJSON(&msg); err != nil {
			c.t.Fatalf("waiting for %q: %v", kind, err)
		}
		if msg.Type == kind {
			return msg
		}
		if msg.Type == "error" && kind != "error" {
			c.t.Fatalf("waiting for %q, got error: %s", kind, msg.Error)
		}
	}
}

func (c *liveClient) close() { c.ws.Close() }

// openProject scaffolds a project and returns the path of an authored chapter.
func openProject(t *testing.T) string {
	t.Helper()
	createProject(t, `{"company":"Live GmbH"}`)
	return "content/40-narrative.tex"
}

// An operation typed by one editor must reach the other, and both must end on
// the same text. This is the feature.
func TestLiveEditReachesTheOtherEditor(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	alice := dial(t)
	defer alice.close()
	bob := dial(t)
	defer bob.close()

	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	openedA := alice.expect("opened")
	bob.send(rwClientMsg{Type: "open", Path: path, Site: "bob"})
	openedB := bob.expect("opened")

	if openedA.Text == "" {
		t.Fatal("the session seeded no text from the stored file")
	}
	if openedA.Text != openedB.Text {
		t.Fatalf("two editors opened different text:\n  a: %q\n  b: %q",
			openedA.Text[:40], openedB.Text[:40])
	}
	if openedA.ReadOnly {
		t.Error("an authored chapter was opened read-only")
	}

	// Alice replays the log into a local replica, exactly as the browser does,
	// then types at the very front of the document.
	doc := rga.New("alice")
	if err := doc.ApplyAll(openedA.Ops); err != nil {
		t.Fatalf("replaying the opening log: %v", err)
	}
	if doc.Text() != openedA.Text {
		t.Fatalf("the log and the text disagree:\n  log:  %q\n  text: %q",
			doc.Text()[:60], openedA.Text[:60])
	}
	op, err := doc.Insert(rga.ID{}, "ZZTOP ")
	if err != nil {
		t.Fatal(err)
	}
	alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})

	// Bob must receive it and converge.
	got := bob.expect("ops")
	bobDoc := rga.New("bob")
	if err := bobDoc.ApplyAll(openedB.Ops); err != nil {
		t.Fatal(err)
	}
	if err := bobDoc.ApplyAll(got.Ops); err != nil {
		t.Fatal(err)
	}
	if bobDoc.Text() != doc.Text() {
		t.Errorf("editors diverged:\n  alice: %q\n  bob:   %q",
			first80(doc.Text()), first80(bobDoc.Text()))
	}
	if !strings.HasPrefix(bobDoc.Text(), "ZZTOP ") {
		t.Errorf("bob did not receive the insert: %q", first80(bobDoc.Text()))
	}
}

// The sender must NOT get its own operation back: it applied it locally before
// sending, and a second application would be harmless but the echo would make
// every keystroke cost a round trip of bandwidth for nothing.
func TestSenderDoesNotReceiveItsOwnOps(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	alice := dial(t)
	defer alice.close()
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := alice.expect("opened")

	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	op, _ := doc.Insert(rga.ID{}, "X")
	alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})

	// Nothing of type "ops" may arrive. Presence may.
	_ = alice.ws.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	for {
		var msg rwServerMsg
		if err := alice.ws.ReadJSON(&msg); err != nil {
			break // timeout: nothing echoed, which is what we want
		}
		if msg.Type == "ops" {
			t.Fatalf("the sender received its own operations back: %+v", msg.Ops)
		}
	}
}

// A RECONNECT IS A REPLAY. This is the promise that justified a CRDT over
// operational transformation, so it gets a test: drop the socket, let the other
// editor keep typing, come back with a cursor and merge.
func TestReconnectReplaysInsteadOfReloading(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	bob := dial(t)
	defer bob.close()
	bob.send(rwClientMsg{Type: "open", Path: path, Site: "bob"})
	openedB := bob.expect("opened")

	alice := dial(t)
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	openedA := alice.expect("opened")
	cursor := openedA.Seq

	// Alice's replica, then she goes away.
	aliceDoc := rga.New("alice")
	if err := aliceDoc.ApplyAll(openedA.Ops); err != nil {
		t.Fatal(err)
	}
	alice.close()

	// Bob types twice while she is gone.
	bobDoc := rga.New("bob")
	if err := bobDoc.ApplyAll(openedB.Ops); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"EINS ", "ZWEI "} {
		op, err := bobDoc.Insert(rga.ID{}, s)
		if err != nil {
			t.Fatal(err)
		}
		bob.send(rwClientMsg{Type: "ops", Path: path, Site: "bob", Ops: []rga.Op{op}})
	}
	// Give the server time to persist both.
	time.Sleep(250 * time.Millisecond)

	// Alice comes back with her cursor and asks only for what she missed.
	alice2 := dial(t)
	defer alice2.close()
	alice2.send(rwClientMsg{Type: "open", Path: path, Site: "alice", Since: cursor})
	caught := alice2.expect("opened")

	if len(caught.Ops) == 0 {
		t.Fatal("a reconnect with a cursor replayed nothing — it would have to reload")
	}
	if int64(len(caught.Ops)) >= cursor && cursor > 1 {
		t.Errorf("the reconnect replayed %d ops although only the tail was missing",
			len(caught.Ops))
	}
	if err := aliceDoc.ApplyAll(caught.Ops); err != nil {
		t.Fatal(err)
	}
	if aliceDoc.Text() != bobDoc.Text() {
		t.Errorf("a replayed reconnect did not converge:\n  alice: %q\n  bob:   %q",
			first80(aliceDoc.Text()), first80(bobDoc.Text()))
	}
}

// The rendered text must reach report_files.body, because sync, compile and
// export all read that and would otherwise never see a word that was typed
// collaboratively.
func TestLiveEditsAreWrittenBackToTheStore(t *testing.T) {
	s := withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	alice := dial(t)
	defer alice.close()
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := alice.expect("opened")

	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	op, _ := doc.Insert(rga.ID{}, "MARKER-42 ")
	alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})

	// The write-back is debounced, so poll rather than sleeping once for long
	// enough — a fixed sleep is either flaky or slow.
	deadline := time.Now().Add(6 * time.Second)
	for {
		file, err := s.ReportFile(path)
		if err == nil && strings.Contains(file.Body, "MARKER-42") {
			break
		}
		if time.Now().After(deadline) {
			body := ""
			if err == nil {
				body = first80(file.Body)
			}
			t.Fatalf("the edit never reached report_files.body (saw %q)", body)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// And the operation log holds it, so a later joiner replays the same text.
	n, err := s.ReportOpsCount(path)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Errorf("the log holds %d operations; want the seed plus the edit", n)
	}
}

// A generated file is read-only here for exactly the reason it is over REST:
// the next sync discards the edit, so accepting it would be a lie.
func TestLiveRefusesGeneratedFiles(t *testing.T) {
	withReportEngagement(t)
	createProject(t, "")
	dial, stop := liveServer(t)
	defer stop()

	c := dial(t)
	defer c.close()
	c.send(rwClientMsg{Type: "open", Path: "generated/findings.tex", Site: "alice"})
	opened := c.expect("opened")
	if !opened.ReadOnly {
		t.Error("a generated file was not marked read-only")
	}

	c.send(rwClientMsg{Type: "ops", Path: "generated/findings.tex", Site: "alice",
		Ops: []rga.Op{{Kind: rga.OpInsert, ID: "alice:1", Text: "x"}}})
	err := c.expect("error")
	if !strings.Contains(err.Error, "generated") {
		t.Errorf("the refusal does not say why: %q", err.Error)
	}
}

// An operation must claim the site the socket announced. Not a security
// control — the socket is already trusted — but a client bug that forged
// another site's identifiers would diverge the document in a way that looks
// like a CRDT fault, and those are the hardest to diagnose.
func TestLiveRejectsOpsClaimingAnotherSite(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	c := dial(t)
	defer c.close()
	c.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	c.expect("opened")

	c.send(rwClientMsg{Type: "ops", Path: path, Site: "alice",
		Ops: []rga.Op{{Kind: rga.OpInsert, ID: "bob:1", Text: "x"}}})
	got := c.expect("error")
	if !strings.Contains(got.Error, "claims site") {
		t.Errorf("unexpected refusal: %q", got.Error)
	}
}

// A site label containing a colon could forge another site's identifiers,
// because the colon is the separator in pkg/rga's wire form.
func TestLiveRejectsSiteLabelsWithASeparator(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	c := dial(t)
	defer c.close()
	c.send(rwClientMsg{Type: "open", Path: path, Site: "alice:99"})
	got := c.expect("error")
	if !strings.Contains(got.Error, "site") {
		t.Errorf("unexpected refusal: %q", got.Error)
	}
}

// Presence tells an operator somebody else is in the same chapter BEFORE they
// start typing, which is the mitigation this design has for the one thing a
// CRDT cannot do: converge intent.
func TestPresenceListsTheOtherEditors(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	alice := dial(t)
	defer alice.close()
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	alice.expect("opened")

	bob := dial(t)
	defer bob.close()
	bob.send(rwClientMsg{Type: "open", Path: path, Site: "bob"})
	bob.expect("opened")

	// Alice learns about bob. She gets a presence frame when SHE opens too —
	// listing only herself — so the test waits for the one that has both
	// rather than asserting on the first that arrives.
	var last []rwPeer
	found := false
	for i := 0; i < 6 && !found; i++ {
		last = alice.expect("presence").Peers
		sites := map[string]bool{}
		for _, peer := range last {
			sites[peer.Site] = true
		}
		found = sites["alice"] && sites["bob"]
	}
	if !found {
		t.Fatalf("presence never listed both editors; last was %+v", last)
	}

	// A caret move is broadcast too.
	bob.send(rwClientMsg{Type: "cursor", Path: path, Caret: 17})
	for i := 0; i < 6; i++ {
		last = alice.expect("presence").Peers
		for _, peer := range last {
			if peer.Site == "bob" && peer.Caret == 17 {
				return
			}
		}
	}
	t.Errorf("bob's caret never arrived: %+v", last)
}

// A malformed frame must not kill the socket: an editor whose connection dies
// on one bad message loses the buffer it was typing into.
func TestMalformedFrameDoesNotCloseTheSocket(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	c := dial(t)
	defer c.close()
	if err := c.ws.WriteMessage(websocket.TextMessage, []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	c.expect("error")

	// Still usable.
	c.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	if opened := c.expect("opened"); opened.Text == "" {
		t.Error("the socket survived but the session is unusable")
	}
}

// The seed insert must be PERSISTED, not just applied in memory. Without it a
// second joiner would receive operations referencing identifiers no log
// contains and park them forever.
func TestSeedOperationIsPersisted(t *testing.T) {
	s := withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	c := dial(t)
	c.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	c.expect("opened")
	c.close()

	raw, head, err := s.ReportOpsSince(path, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || head == 0 {
		t.Fatal("opening a file for live editing persisted no seed operation")
	}
	var op rga.Op
	if err := json.Unmarshal([]byte(raw[0]), &op); err != nil {
		t.Fatalf("the persisted seed is not a valid operation: %v", err)
	}
	if op.Kind != rga.OpInsert || op.Text == "" {
		t.Errorf("the seed is not a text insert: %+v", op)
	}
}

func first80(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:80] + "…"
}

// ── log compaction, the rest-gap that actually hurt ──

// Compaction must leave the TEXT identical. That is the whole claim: one insert
// of the current text is an equivalent log because it renders the same thing.
func TestCompactionPreservesTheTextExactly(t *testing.T) {
	s := withReportEngagement(t)
	path := openProject(t)

	// Build a long, messy history through the real socket, with inserts and
	// deletes interleaved, so the compacted text is not trivially the seed.
	dial, stop := liveServer(t)
	alice := dial(t)
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := alice.expect("opened")

	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	// Past the real threshold (rwCompactAbove), not a lowered one: a constant
	// tested at the value it actually has is worth more than a configurable
	// one tested at a convenient value.
	for i := 0; i < 260; i++ {
		ids := doc.IDs()
		var op rga.Op
		var err error
		if i%4 == 3 && len(ids) > 5 {
			op, err = doc.Delete(ids[2:4])
		} else {
			after := rga.ID{}
			if len(ids) > 0 {
				after = ids[i%len(ids)]
			}
			op, err = doc.Insert(after, fmt.Sprintf("<%d>", i))
		}
		if err != nil {
			t.Fatal(err)
		}
		alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})
	}
	want := doc.Text()

	// Wait for the server to have persisted everything, then close the last
	// socket, which is what triggers compaction.
	deadline := time.Now().Add(6 * time.Second)
	for {
		n, err := s.ReportOpsCount(path)
		if err != nil {
			t.Fatal(err)
		}
		if n >= 261 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d operations persisted; the history never grew", n)
		}
		time.Sleep(100 * time.Millisecond)
	}
	before, err := s.ReportOpsCount(path)
	if err != nil {
		t.Fatal(err)
	}
	alice.close()
	stop()

	// Compaction happens on teardown. Poll for it.
	deadline = time.Now().Add(6 * time.Second)
	var after int
	for {
		after, err = s.ReportOpsCount(path)
		if err != nil {
			t.Fatal(err)
		}
		if after == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the log still holds %d operations (was %d); nothing compacted",
				after, before)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if before <= after {
		t.Fatalf("compaction did not shrink the log: %d → %d", before, after)
	}

	// THE TEXT MUST BE IDENTICAL, rebuilt from the compacted log alone.
	raw, _, err := s.ReportOpsSince(path, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := rga.New("check")
	for _, r := range raw {
		var op rga.Op
		if err := json.Unmarshal([]byte(r), &op); err != nil {
			t.Fatal(err)
		}
		if err := rebuilt.Apply(op); err != nil {
			t.Fatal(err)
		}
	}
	if rebuilt.Text() != want {
		t.Errorf("compaction changed the document:\n  before: %q\n  after:  %q",
			first80(want), first80(rebuilt.Text()))
	}
	// And the stored body still matches, because flush runs before compact.
	f, err := s.ReportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Body != want {
		t.Errorf("the stored body and the compacted log disagree:\n  body: %q\n  log:  %q",
			first80(f.Body), first80(want))
	}
}

// A SHORT log is left alone: replacing it buys nothing and only costs a write.
func TestShortLogIsNotCompacted(t *testing.T) {
	s := withReportEngagement(t)
	path := openProject(t)

	dial, stop := liveServer(t)
	c := dial(t)
	c.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := c.expect("opened")
	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	op, _ := doc.Insert(rga.ID{}, "kurz ")
	c.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})
	time.Sleep(300 * time.Millisecond)
	c.close()
	stop()
	time.Sleep(600 * time.Millisecond)

	n, err := s.ReportOpsCount(path)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Errorf("a two-operation log was compacted (%d left); below the threshold "+
			"there is nothing to gain", n)
	}
}

// A CLIENT WHOSE CURSOR WAS COMPACTED AWAY MUST BE TOLD TO START OVER.
//
// This is the one dangerous interaction: the surviving seed carries a HIGHER
// log position than the stale cursor, so a naive server hands it over as "what
// you missed" — and the client merges a full-text insert into a replica that
// already holds that text under different identifiers. The document doubles.
func TestStaleCursorAfterCompactionGetsAReset(t *testing.T) {
	s := withReportEngagement(t)
	path := openProject(t)

	dial, stop := liveServer(t)
	defer stop()

	// Grow the log past the threshold.
	alice := dial(t)
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := alice.expect("opened")
	cursor := opened.Seq
	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		op, err := doc.Insert(rga.ID{}, "x")
		if err != nil {
			t.Fatal(err)
		}
		alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})
	}
	time.Sleep(400 * time.Millisecond)

	// Compact directly, which is what the teardown path does — done here
	// explicitly so the test does not depend on session lifetime timing.
	text := doc.Text()
	if _, err := s.ReportOpsCompact(path, "compact", "test", text); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.ReportOpsCount(path); n != 1 {
		t.Fatalf("compaction left %d operations", n)
	}

	// A client reconnecting with the OLD cursor must be reset, not merged.
	bob := dial(t)
	defer bob.close()
	bob.send(rwClientMsg{Type: "open", Path: path, Site: "bob", Since: cursor})
	back := bob.expect("opened")
	if !back.Reset {
		t.Fatal("a cursor below the log's floor was not reset — merging the seed " +
			"into an existing replica duplicates the whole document")
	}

	// And following the instruction gives the right text, once.
	fresh := rga.New("bob")
	if err := fresh.ApplyAll(back.Ops); err != nil {
		t.Fatal(err)
	}
	if fresh.Text() != text {
		t.Errorf("the reset replay produced different text:\n  want %q\n  got  %q",
			first80(text), first80(fresh.Text()))
	}
	// The failure this guards against is a DOUBLED document, so check the
	// length explicitly rather than only the equality above.
	if len(fresh.Text()) > len(text) {
		t.Errorf("the document grew on reconnect: %d → %d characters",
			len(text), len(fresh.Text()))
	}
	alice.close()
}

// A cursor that is merely BEHIND must still be replayed, not reset: resetting
// everybody who missed a keystroke would throw away the entire reason for the
// log.
func TestCursorThatIsMerelyBehindIsNotReset(t *testing.T) {
	withReportEngagement(t)
	path := openProject(t)
	dial, stop := liveServer(t)
	defer stop()

	alice := dial(t)
	defer alice.close()
	alice.send(rwClientMsg{Type: "open", Path: path, Site: "alice"})
	opened := alice.expect("opened")
	cursor := opened.Seq

	doc := rga.New("alice")
	if err := doc.ApplyAll(opened.Ops); err != nil {
		t.Fatal(err)
	}
	op, _ := doc.Insert(rga.ID{}, "NEU ")
	alice.send(rwClientMsg{Type: "ops", Path: path, Site: "alice", Ops: []rga.Op{op}})
	time.Sleep(250 * time.Millisecond)

	bob := dial(t)
	defer bob.close()
	bob.send(rwClientMsg{Type: "open", Path: path, Site: "bob", Since: cursor})
	back := bob.expect("opened")
	if back.Reset {
		t.Error("a cursor that was merely behind was reset; the log exists precisely " +
			"so that case is a replay")
	}
	if len(back.Ops) == 0 {
		t.Error("the replay delivered nothing although an operation was missed")
	}
}
