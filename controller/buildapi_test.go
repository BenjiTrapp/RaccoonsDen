package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestBuildJobTerminal covers the emit/snapshot terminal semantics the SSE stream
// relies on: a done event flips terminal + records the artifact path.
func TestBuildJobTerminal(t *testing.T) {
	j := &buildJob{id: "t1", createdAt: time.Now()}
	j.emit(buildEvent{Type: "stage", Stage: stageCompile, State: "running"})
	if _, term := j.snapshot(0); term {
		t.Fatal("job should not be terminal after a stage event")
	}
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: "/tmp/x", Artifact: "x"})
	evs, term := j.snapshot(0)
	if !term {
		t.Fatal("job should be terminal after a done event")
	}
	if len(evs) != 2 {
		t.Fatalf("want 2 buffered events, got %d", len(evs))
	}
	if j.artifact != "/tmp/x" {
		t.Fatalf("done event should set artifact path, got %q", j.artifact)
	}
	// A late subscriber starting past the buffer sees nothing new but still terminal.
	if evs2, term2 := j.snapshot(2); len(evs2) != 0 || !term2 {
		t.Fatalf("late snapshot: want (0,true), got (%d,%v)", len(evs2), term2)
	}
}

// TestBuildErrorTerminal: an error event marks the job failed + terminal.
func TestBuildErrorTerminal(t *testing.T) {
	j := &buildJob{id: "t2", createdAt: time.Now()}
	j.emit(buildEvent{Type: "error", Detail: "boom"})
	if !j.terminal || !j.failed {
		t.Fatalf("error event should set terminal+failed, got terminal=%v failed=%v", j.terminal, j.failed)
	}
}

// TestBuildArtifactGate: the artifact endpoint refuses until the job is done and
// serves the file (as an attachment) once it is.
func TestBuildArtifactGate(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "rascal-linux-amd64")
	if err := os.WriteFile(art, []byte("\x7fELFpayload"), 0o644); err != nil {
		t.Fatal(err)
	}
	j := &buildJob{id: "art1", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})

	// Not finished yet → 409.
	rec := httptest.NewRecorder()
	handleBuildArtifact(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/artifact?job=art1", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("pre-done artifact: want 409, got %d", rec.Code)
	}

	// Unknown job → 404.
	rec = httptest.NewRecorder()
	handleBuildArtifact(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/artifact?job=nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown job: want 404, got %d", rec.Code)
	}

	// Finish it → the file is served with an attachment disposition.
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})
	rec = httptest.NewRecorder()
	handleBuildArtifact(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/artifact?job=art1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("post-done artifact: want 200, got %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("want attachment disposition, got %q", cd)
	}
	if !strings.HasPrefix(rec.Body.String(), "\x7fELF") {
		t.Fatalf("served body is not the artifact")
	}
}

// TestBuildStreamDrains: the SSE handler replays buffered events for an already-
// terminal job and returns (does not block).
func TestBuildStreamDrains(t *testing.T) {
	j := &buildJob{id: "s1", createdAt: time.Now()}
	j.emit(buildEvent{Type: "stage", Stage: stageCompile, State: "running"})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Artifact: "x", SHA256: "abc"})
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handleBuildStream(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/stream?job=s1", nil))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream handler did not return for a terminal job")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "\"type\":\"done\"") {
		t.Fatalf("stream should include the terminal done event; got:\n%s", body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("want SSE content type, got %q", ct)
	}
}

// TestRedactLine: a stray private-key line is masked before it reaches the log.
func TestRedactLine(t *testing.T) {
	// A real ed25519 private key is 64 bytes → 88 base64 chars (over the 80-char guard).
	in := "[*] Private Key (operator secret):  MC4CAQAwBQYDK2VwBCIEIABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCCCCC="
	out := redactLine(in)
	if strings.Contains(out, "MC4CAQAw") || !strings.Contains(out, "REDACTED") {
		t.Fatalf("private key not redacted: %q", out)
	}
	// A normal line is untouched.
	if got := redactLine("[*] Checking toolchain..."); got != "[*] Checking toolchain..." {
		t.Fatalf("normal line altered: %q", got)
	}
}

// postBuildStart sends a POST to handleBuildStart with the given body and
// returns the status code and the decoded response map.
func postBuildStart(t *testing.T, body map[string]interface{}) (int, map[string]interface{}) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/evasion/build", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	handleBuildStart(rec, req)
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response body is not JSON: %s", rec.Body.String())
	}
	return rec.Code, out
}

// TestBuildStart_RejectsAnUnknownTransport checks that an unknown transport
// value returns HTTP 400, in the style of the mutateGoal and iatCamouflage
// checks (buildapi.go:248-269).
func TestBuildStart_RejectsAnUnknownTransport(t *testing.T) {
	for _, bad := range []string{"ygg", "quic", "OVL", "tcp+ws", "ovI"} {
		code, out := postBuildStart(t, map[string]interface{}{
			"transport": bad,
			"goos":      "linux",
		})
		if code != http.StatusBadRequest {
			t.Errorf("transport %q: want 400, got %d (body: %v)", bad, code, out)
		}
		if msg, _ := out["error"].(string); !strings.Contains(strings.ToLower(msg), "transport") {
			t.Errorf("transport %q: error message should mention transport, got %q", bad, msg)
		}
	}
}

// TestBuildStart_AcceptsTheFiveTransportsAndDefault checks that each known
// transport ("tcp", "ws", "both", "ovl", "ovl+tcp") and the empty default are
// accepted by the handler's transport check.
//
// It calls validateTransport — the check extracted out of handleBuildStart —
// rather than posting a body, because a POST that PASSES validation starts a
// real build: it reaches os.MkdirTemp, adds to the global buildJobs map and
// launches runBuild in a goroutine. This test used to post all six and leaked
// six rd-evasion-build-* workspaces per `go test ./controller/`. The reject
// half (TestBuildStart_RejectsAnUnknownTransport, immediately above) still goes
// through the handler and returns at the 400, which is what proves the check is
// wired in rather than merely defined.
func TestBuildStart_AcceptsTheFiveTransportsAndDefault(t *testing.T) {
	for _, tr := range []string{"", "tcp", "ws", "both", "ovl", "ovl+tcp"} {
		if err := validateTransport(tr); err != nil {
			t.Errorf("transport %q: validation rejected a valid transport: %v", tr, err)
		}
	}
}

// The HTTP API had the same defect the kitgen CLI did, one entry point over:
// JunkCode was a plain bool, so a request that OMITS the field decoded to false
// and produced a build with no control-flow permutation at all -- measured
// elsewhere at 59 of 41,164,800 bytes of per-build difference. The Builder UI
// always sends the field, so the UI was fine and every other client was not.
//
// Absent now means ON, matching the CLI's default, and an explicit false still
// turns it off.
func TestJunkCodeDefaultsOnWhenTheRequestOmitsIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"omitted", `{"os":"windows","arch":"amd64"}`, true},
		{"explicit true", `{"os":"windows","arch":"amd64","junkCode":true}`, true},
		{"explicit false", `{"os":"windows","arch":"amd64","junkCode":false}`, false},
	} {
		var sr buildStartRequest
		if err := json.Unmarshal([]byte(tc.body), &sr); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		if got := sr.junkCodeOrDefault(); got != tc.want {
			t.Errorf("%s: junkCodeOrDefault() = %v, want %v — an API client that does not know "+
				"about the field must still get a permuted build", tc.name, got, tc.want)
		}
	}
}

// A BUILD REQUEST CANNOT SILENTLY ASK FOR RUST — and now it does not have to ask
// silently at all.
//
// THIS COMMENT DESCRIBED THE DEFECT IN THE PRESENT TENSE for a fortnight after
// it was fixed. Two paragraphs said "a client that posts {"language":"rust"}
// TODAY receives a GO artefact", directly above two more that say the same thing
// correctly in the past tense — so the block contradicted itself, and a reader
// who stopped at the first half would go looking for a live bug. The heading had
// also been welded on after a stray `// /`, a sentence ended mid-phrase
// ("following this handler's own precedent for an unknown"), and two escaped
// `\"` were string-literal leftovers in prose. `docweld_test.go` cannot see any
// of it: the damage is in a comment, not in a document it scans. Review F-I7.
//
// WHAT THIS USED TO PIN: the request had no `language` field, Go's decoder drops
// unknown JSON keys without a word, so a client posting {"language":"rust"}
// received a GO artefact reported as success. The spec's "no silent downgrade"
// anti-goal exactly, and worse than a missing feature because the bytes look
// like what was asked for. The answer then was a 400 that said why.
//
// WHAT IT PINS NOW: the engine has a Rust branch (2026-11-27), so the language
// is ACCEPTED and the downgrade is prevented by ROUTING instead of refusal —
// `buildPathFor` keys on the language before the strategy. The direction is the
// same; only the mechanism changed. An unknown language is still a 400, because
// a typo must not pick a language for the operator.
func TestABuildRequestCannotSilentlyAskForRust(t *testing.T) {
	// THE HANDLER STARTS THE BUILD IN A GOROUTINE, so a POST that is accepted
	// runs a REAL cargo build during the suite — and lands its calls in whatever
	// `rustExec` another test has swapped in. MEASURED 2026-11-27: with this
	// stub absent, TestTheRustBranchRunsCargoThenStampsWithKitgen saw FOUR
	// external calls instead of two and failed in the package run while passing
	// alone. A test whose side effect is a background build is a test that
	// breaks its neighbours.
	defer swapRustExec(func(context.Context, *buildRequest, func(buildEvent), string, ...string) error {
		return nil
	})()

	mux := http.NewServeMux()
	registerBuildHandlers(mux)

	post := func(body string) (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/evasion/build", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Accepted, because something builds it now.
	code, body := post(`{"goos":"linux","goarch":"arm64","language":"rust","rust_target":"aarch64-unknown-linux-musl"}`)
	if code == http.StatusBadRequest {
		t.Errorf("language=rust is refused with %d: the engine has a branch for it, so a "+
			"refusal here leaves the language half-wired\n%s", code, body)
	}

	// AND THE ACCEPTED BUILD IS WAITED OUT, which this test did not do and which
	// made it a hazard to its neighbours rather than only to itself.
	//
	// `handleBuildStart` hands the work to a goroutine and returns at once, while
	// the stub above is restored by `defer` ON TEST RETURN. So the goroutine
	// could reach `rustExec` AFTER the restore and run a REAL cargo build — and
	// `swapRustExec` writes a package global that a live goroutine reads, which
	// is a data race the suite's own `-race` run is not scoped to catch. The
	// accepted POST also left a work directory behind that the five-minute
	// sweeper never reaches, because the test binary exits first: MEASURED
	// 2026-12-08, 33 `rd-evasion-build-*` directories on this host.
	//
	// Waiting until the job is terminal is what makes the stub outlive the
	// goroutine. The reviewer's deeper fix — carrying the runner on the request
	// instead of in a package variable — is the right shape and a larger change;
	// recorded as a slice. Review F-I6.
	waitForJob(t, body)

	// AND THE TARGET TRAVELS. A rust request whose triple is dropped on the way
	// would build for whatever the engine defaults to — the same class of
	// silence this test was written for, one field along.
	var sr buildStartRequest
	if err := json.Unmarshal([]byte(`{"language":"rust","rust_target":"x86_64-pc-windows-gnu"}`), &sr); err != nil {
		t.Fatalf("decoding a rust request: %v", err)
	}
	if sr.RustTarget != "x86_64-pc-windows-gnu" {
		t.Errorf("rust_target decoded as %q, so the chosen triple never reaches the engine",
			sr.RustTarget)
	}

	// An unknown language is still refused, by name.
	code, body = post(`{"goos":"windows","language":"ruby"}`)
	if code != http.StatusBadRequest {
		t.Errorf("an unknown language returned %d, want 400 (%s)", code, body)
	}
	if !strings.Contains(strings.ToLower(body), "ruby") {
		t.Errorf("the refusal does not name what was rejected: %s", body)
	}
}

// THE RUST PATH IS OPEN, AND ROUTED — the same direction this test has always
// checked, now pointing the other way.
//
// WHAT IT USED TO BE: `validateLanguage` refused `rust`, and this test held the
// refusal's REASON to the state of the tree. One half of that reason ("this
// repository carries no rust source") had expired when milestone 4 landed; the
// other ("buildengine.go has no branch for one") was still exactly true. The
// test's last arm failed the moment the engine gained a rust branch and said to
// flip the gate — which is what happened on 2026-11-27, and is why this test is
// rewritten rather than deleted.
//
// WHAT IT IS NOW: the gate is open, so the thing worth checking is that the
// ROUTING replaced it. An accepted language with no engine branch behind it is
// the downgrade the old refusal existed to prevent, and it would be silent: the
// build would succeed and hand back a Go binary.
func TestTheRustPathIsAcceptedAndRouted(t *testing.T) {
	if err := validateLanguage("rust"); err != nil {
		t.Fatalf("language=rust is refused: %v. If the engine branch was removed, restore the "+
			"refusal and its reason rather than leaving the language half-accepted.", err)
	}
	for _, lang := range []string{"", "go"} {
		if err := validateLanguage(lang); err != nil {
			t.Errorf("language %q is refused: %v", lang, err)
		}
	}
	if err := validateLanguage("zig"); err == nil {
		t.Error("an unknown language is accepted, so a typo builds something unasked for")
	}

	root := moduleRootForBuildAPITest(t)
	engine, eerr := os.ReadFile(filepath.Join(root, "controller", "buildengine.go"))
	if eerr != nil {
		t.Fatalf("reading buildengine.go, which must carry the branch: %v", eerr)
	}
	if !strings.Contains(string(engine), "runRustCore") {
		t.Error("the language is accepted and buildengine.go has no runRustCore, so a rust " +
			"request would fall through to the Go strategies and come back as a Go artefact")
	}
	if !strings.Contains(string(engine), "buildPathFor") {
		t.Error("buildengine.go does not route through buildPathFor, so the language is not " +
			"what decides the engine")
	}
}

// moduleRootForBuildAPITest walks up from this test's own directory to the
// module root.
//
// runtime.Caller AND NOT os.Getwd: `go test` runs in the package directory, so
// Getwd would be right here and wrong the moment this helper is reused from a
// subdirectory. The same reason pkg/command's own guards use Caller.
func moduleRootForBuildAPITest(t *testing.T) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed, so this test cannot find the tree it measures")
	}
	dir := filepath.Dir(self)
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("no go.mod above %s", self)
	return ""
}

// waitForJob blocks until the job named in a build-start response is terminal,
// then removes its work directory.
//
// It exists so a test that starts a build cannot outlive it. A background build
// that survives its test lands its calls in whatever `rustExec` the NEXT test
// swapped in — MEASURED 2026-11-27, a neighbour saw four external calls instead
// of two and failed in the package run while passing alone.
func waitForJob(t *testing.T, startBody string) {
	t.Helper()
	var resp struct {
		Job string `json:"job"`
	}
	if err := json.Unmarshal([]byte(startBody), &resp); err != nil || resp.Job == "" {
		t.Fatalf("the build-start response names no job, so this test cannot wait for the "+
			"goroutine it started: %q", startBody)
	}
	job := buildJobs.get(resp.Job)
	if job == nil {
		t.Fatalf("job %q is not in the registry", resp.Job)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		job.mu.Lock()
		done, dir := job.terminal, job.workDir
		job.mu.Unlock()
		if done {
			if dir != "" {
				_ = os.RemoveAll(dir)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %q never reached a terminal state. A test that returns while its "+
				"build runs leaves a goroutine reading a package variable the next test "+
				"writes", resp.Job)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
