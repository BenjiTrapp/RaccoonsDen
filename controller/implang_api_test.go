package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
)

// THE TWO ROUTES. The read route resolves marks; the write route records the
// operator's claim. NEITHER MAY REACH A PEER — the chip exists to read
// knowledge the console already holds, and a route that probed would make the
// drawing of a graph a discovery action on the target.

func implLangAPI(t *testing.T) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	registerImplLangHandlers(mux)
	return mux
}

func getMarks(t *testing.T, mux *http.ServeMux) map[string]implMark {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/impl-marks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/impl-marks: status %d: %s", rec.Code, rec.Body.String())
	}
	var out map[string]implMark
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("GET /api/impl-marks: %v (body %s)", err, rec.Body.String())
	}
	return out
}

func postMark(t *testing.T, mux *http.ServeMux, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/impl-mark", strings.NewReader(body))
	mux.ServeHTTP(rec, req)
	return rec
}

func TestNeitherMarkRouteSendsAnythingToAnyPeer(t *testing.T) {
	resetLangState(t)
	root := hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	setActiveEngagement("alpha")

	// A real IPC socket with a real ControllerClient behind it, so "no send
	// happened" is a measurement rather than a consequence of client == nil —
	// which is the package default and would make the claim true by
	// construction.
	fake := &fakeRascal{}
	startFakeRascal(t, fake)

	// A non-empty peer list, because the way this breaks is a handler that
	// "refreshes" the inventory: refreshBlueCheckInventory loops over peerList
	// and does client.Send("send", peer, "info") for every one (bluecheck.go:150).
	mu.Lock()
	peerList = []string{"12D3KooWMarkPeerA", "12D3KooWMarkPeerB"}
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); peerList = nil; mu.Unlock() })

	// A real audit log, so "no command was dispatched" is checked against the
	// trail the controller actually keeps. /api/node-details writes one row per
	// probe (graph.go:196-198); these routes must write none.
	ap := filepath.Join(root, "audit.jsonl")
	l, err := audit.New(ap)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	auditLog = l
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); auditLog = nil; mu.Unlock() })

	mux := implLangAPI(t)
	getMarks(t, mux)
	postMark(t, mux, `{"peer":"12D3KooWMarkPeerA","lang":"rust"}`)
	getMarks(t, mux)
	postMark(t, mux, `{"peer":"12D3KooWMarkPeerA","lang":""}`)

	if calls := fake.calls(); len(calls) != 0 {
		t.Errorf("the mark routes sent %d command(s) to a peer: %v", len(calls), calls)
	}

	b, err := os.ReadFile(ap)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		if strings.Contains(line, string(audit.EventCommandSent)) {
			t.Errorf("a mark route left a command-sent row in the audit trail: %s", line)
		}
	}
}

func TestTheReadRouteResolvesTheOperatorsClaimOverTheLedger(t *testing.T) {
	resetLangState(t)
	hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	setActiveEngagement("alpha")

	const learned = "12D3KooWLearnedFromTheLedger"
	const claimed = "12D3KooWMarkedByTheOperator"
	const unknown = "12D3KooWNeverSeen"

	if err := recordBuildLang("alpha", testHashA, "rust", "rascal-linux-amd64"); err != nil {
		t.Fatal(err)
	}
	recordPeerSelfHash(learned, testHashA)
	recordPeerSelfHash(claimed, testHashA) // the ledger says rust…

	mux := implLangAPI(t)
	if rec := postMark(t, mux, `{"peer":"`+claimed+`","lang":"go"}`); rec.Code != http.StatusOK {
		t.Fatalf("POST: status %d: %s", rec.Code, rec.Body.String())
	}

	marks := getMarks(t, mux)
	if got := marks[learned]; got.Lang != "rust" || got.How != howBuild || got.At == "" {
		t.Errorf("learned peer = %#v, want rust/%s with a timestamp", got, howBuild)
	}
	// …and the operator says go. The human who looked wins.
	if got := marks[claimed]; got.Lang != "go" || got.How != howOperator {
		t.Errorf("claimed peer = %#v, want go/%s", got, howOperator)
	}
	if _, ok := marks[unknown]; ok {
		t.Errorf("a peer the console never saw got a mark: %#v", marks[unknown])
	}
	// The zero mark must not be shipped as an empty object either: the client
	// draws on presence, so an entry with no language would draw a blank chip.
	for peer, m := range marks {
		if m.Lang == "" {
			t.Errorf("peer %s has an entry with no language: %#v", peer, m)
		}
	}
}

func TestAMarkWithAnUnknownLanguageOrNoPeerIsRefused(t *testing.T) {
	resetLangState(t)
	hermeticEngagements(t)
	mux := implLangAPI(t)

	bad := []string{
		`{"peer":"12D3KooWBad","lang":"zig"}`,
		`{"peer":"12D3KooWBad","lang":"golang"}`,
		`{"peer":"12D3KooWBad","lang":"Rust"}`,
		`{"peer":"","lang":"rust"}`,
		`{"peer":"   ","lang":"rust"}`,
		`not json at all`,
	}
	for _, body := range bad {
		rec := postMark(t, mux, body)
		if rec.Code == http.StatusOK {
			t.Errorf("POST %s was accepted (status %d)", body, rec.Code)
		}
		langMu.RLock()
		n := len(operatorLang)
		langMu.RUnlock()
		if n != 0 {
			t.Fatalf("POST %s stored something: %d claim(s)", body, n)
		}
	}

	// The good shape, and the clear.
	if rec := postMark(t, mux, `{"peer":"12D3KooWGood","lang":"rust"}`); rec.Code != http.StatusOK {
		t.Fatalf("a valid mark was refused: %d %s", rec.Code, rec.Body.String())
	}
	// The answer must say the claim is session-scoped. setPeerNote
	// (main.go:739-763) reports "Note saved" whether or not it persisted; this
	// does not copy that, because the operator layer is the one that wins and so
	// the one whose loss matters most.
	rec := postMark(t, mux, `{"peer":"12D3KooWGood2","lang":"go"}`)
	var answer struct {
		SessionOnly bool `json:"session_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("POST answer does not parse: %v (%s)", err, rec.Body.String())
	}
	if !answer.SessionOnly {
		t.Errorf("the answer does not say the claim is session-scoped: %s", rec.Body.String())
	}

	if rec := postMark(t, mux, `{"peer":"12D3KooWGood","lang":""}`); rec.Code != http.StatusOK {
		t.Fatalf("a clear was refused: %d", rec.Code)
	}
	langMu.RLock()
	_, still := operatorLang["12D3KooWGood"]
	langMu.RUnlock()
	if still {
		t.Error("the clear did not remove the claim")
	}
}

func TestNoPeerIdentifierEverReachesDisk(t *testing.T) {
	// THE DECISION THE WHOLE SMALL FORM HANGS ON, and the only test that holds
	// it. The first design persisted two peer-keyed layers; that would have been
	// the first durable peerID → implant-hash → timestamp table on the
	// operator's box, joinable with bluecheck.json (hash → VT verdict) and
	// audit.jsonl (peer → when). peerBinaryHashes is RAM-only for exactly this
	// reason (bluecheck.go:53-56), and pkg/engagement/close.go:103-116 copies the
	// whole tree into a PLAIN GZIP archive, so scoping would not have bounded it.
	resetLangState(t)
	root := hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	setActiveEngagement("alpha")

	const peerA = "12D3KooWPeerThatMustNotBeOnDisk"
	const peerB = "12D3KooWSecondPeerThatMustNotBeOnDisk"

	mux := implLangAPI(t)
	if rec := postMark(t, mux, `{"peer":"`+peerA+`","lang":"rust"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	recordPeerSelfHash(peerB, testHashA)
	if err := recordBuildLang("alpha", testHashA, "rust", "rascal-linux-amd64"); err != nil {
		t.Fatal(err)
	}
	getMarks(t, mux) // the read path must not persist what it resolved either

	var leaks []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		for _, peer := range []string{peerA, peerB} {
			if strings.Contains(string(b), peer) {
				leaks = append(leaks, p+" contains "+peer)
			}
		}
		return nil
	})
	if len(leaks) != 0 {
		t.Errorf("a peer identifier reached disk:\n  %s", strings.Join(leaks, "\n  "))
	}
}

func TestThisFeatureAddsNoReplVerbThatCouldReachAPeer(t *testing.T) {
	// THE FALLBACK CHANNEL IS WEB-ONLY, BY CONSTRUCTION RATHER THAN BY GUARD.
	//
	// The first design wanted `impl rust` / `impl go` / `impl clear` mirroring
	// `notes`. Measured: `notes` is intercepted at THREE sites —
	// controller/repl.go:64, controller/graph.go:1594 (the req.ID == "" global
	// switch) and controller/graph.go:2052 (peer-scoped, commented "never
	// relayed to the agent"). Everything NOT intercepted reaches
	// controller/graph.go:2075, client.Send("send", req.ID, req.Command), and
	// repl.go:3796-3804 does the same with an audit row.
	//
	// So a verb added at two of the three sites puts the literal string
	// "impl rust" on the wire whenever a peer tab is open — which is the normal
	// case, since the operator is looking at a node. A Rust core would answer
	// NotMine (core-rs/src/commands.rs:265): the console eliciting a
	// differential response for an invented verb, on the target. graph.go's own
	// Ruling R75 (:1531-1537) records this mechanism measured for
	// `persist install`.
	//
	// IF YOU ADD AN `impl` VERB LATER: intercept all three sites in the same
	// change, add a behavioural guard that drives /api/exec with both req.ID ==
	// "" and req.ID == "<peer>" against startFakeRascal asserting zero commands,
	// and only then change this test. It is red on ANY add on purpose.
	for _, f := range []string{"repl.go", "graph.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		norm := strings.Join(strings.Fields(string(b)), " ")
		for _, verb := range []string{`case "impl"`, `== "impl"`, `, "impl"`} {
			if strings.Contains(norm, verb) {
				t.Errorf("%s dispatches on %s — read this test's comment before changing it", f, verb)
			}
		}
	}
}
