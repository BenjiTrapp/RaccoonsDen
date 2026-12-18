package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"internal/sync-mesh/pkg/scanengine"
)

// TestBuildScanScoresTheArtifact drives the Detection Challenge endpoint against
// a finished job. The strongest assertion is that the SHA256 the scanner reports
// is the SHA256 of the file on disk: that is proof it scored the build's own
// artifact and not a stale buffer or an empty read.
func TestBuildScanScoresTheArtifact(t *testing.T) {
	dir := t.TempDir()
	// A minimal ELF header (so the built-in scanner identifies a format) followed
	// by a URL it should pull out as an indicator.
	payload := append([]byte("\x7fELF\x02\x01\x01\x00"), []byte("http://c2.example.invalid/beacon")...)
	art := filepath.Join(dir, "rascal-linux-amd64")
	if err := os.WriteFile(art, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)

	j := &buildJob{id: "scan1", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})

	// Not finished yet → 409, not a scan of a half-written file.
	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scan1", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("pre-done scan: want 409, got %d", rec.Code)
	}

	// Unknown job → 404.
	rec = httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown job: want 404, got %d", rec.Code)
	}

	// Finish it, then scan.
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})
	rec = httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scan1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("post-done scan: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	var got struct {
		Artifact string `json:"artifact"`
		Engine   struct {
			Source string `json:"source"`
		} `json:"engine"`
		Result struct {
			Format string `json:"format"`
			SHA256 string `json:"sha256"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("scan response is not JSON: %v\n%s", err, rec.Body.String())
	}
	// The challenge MUST be the built-in scanner: the vendor *Engine is
	// Windows-only and would make this panel silently empty on every other host.
	if got.Engine.Source != "builtin" {
		t.Errorf("engine source = %q; the challenge must use the built-in scanner", got.Engine.Source)
	}
	if got.Artifact != filepath.Base(art) {
		t.Errorf("artifact = %q, want %q", got.Artifact, filepath.Base(art))
	}
	if got.Result.Format == "" {
		t.Error("result has no format — the scanner did not identify the artifact")
	}
	if want := hex.EncodeToString(sum[:]); got.Result.SHA256 != want {
		t.Errorf("scanned sha256 = %q, want the artifact's %q — the scanner did not read "+
			"the build's file", got.Result.SHA256, want)
	}
}

// TestBuildScanRefusesAFailedBuild: a build that errored has no artifact, and the
// challenge reports that rather than scanning nothing and calling it a verdict.
func TestBuildScanRefusesAFailedBuild(t *testing.T) {
	j := &buildJob{id: "scanfail", createdAt: time.Now()}
	j.emit(buildEvent{Type: "error", Detail: "boom"})
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})

	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scanfail", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("failed build scan: want 409, got %d", rec.Code)
	}
}

// TestBuildScanWithPipelineCheckpointReportsDelta is the two-point scorecard
// added on top of the single-point Detection Challenge above: when
// scanPipelineStage captured a pre-mutate scan (buildengine.go, raw-host +
// Mutate), handleBuildScan must attach it alongside the final scan and their
// scanengine.CompareResults diff — the automated form of
// docs/GO_RUNTIME_FINGERPRINTS.md §3's by-hand table.
func TestBuildScanWithPipelineCheckpointReportsDelta(t *testing.T) {
	dir := t.TempDir()
	// The final artifact: plain text, no findings at all. The pre-mutate
	// checkpoint below is a hand-built Result with one finding the final scan
	// cannot have — this is a test of handleBuildScan's plumbing (does it
	// attach and diff a stored checkpoint), not of the scanner's own
	// heuristics, which pkg/scanengine's own tests already cover.
	art := filepath.Join(dir, "rascal.exe")
	if err := os.WriteFile(art, []byte("plain text artifact, nothing suspicious"), 0o644); err != nil {
		t.Fatal(err)
	}
	preMutate := scanengine.Result{
		Score:   0.3,
		Verdict: scanengine.ScoreToVerdict(0.3),
		Findings: []scanengine.Finding{
			{ID: "synthetic.test_finding", Desc: "only the pre-mutate checkpoint has this", Weight: 0.3},
		},
	}

	j := &buildJob{id: "scanpipe", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})

	// Simulate what scanPipelineStage would have emitted right before mutate.
	j.emit(buildEvent{Type: "scan", Stage: stageCompile, Scan: &preMutate})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})

	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scanpipe", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scan: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	var got struct {
		Pipeline *struct {
			PreMutate struct {
				Score float64 `json:"score"`
			} `json:"preMutate"`
			Delta struct {
				Removed []struct {
					ID string `json:"id"`
				} `json:"removed"`
				ScoreDelta float64 `json:"scoreDelta"`
			} `json:"delta"`
		} `json:"pipeline"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if got.Pipeline == nil {
		t.Fatal("response has no \"pipeline\" key, even though a pre-mutate scan was captured")
	}
	if got.Pipeline.PreMutate.Score != 0.3 {
		t.Errorf("pipeline.preMutate.score = %.4f, want 0.3", got.Pipeline.PreMutate.Score)
	}
	if got.Pipeline.Delta.ScoreDelta >= 0 {
		t.Errorf("pipeline.delta.scoreDelta = %.4f, want negative (the final scan has no findings)",
			got.Pipeline.Delta.ScoreDelta)
	}
	foundRemoved := false
	for _, f := range got.Pipeline.Delta.Removed {
		if f.ID == "synthetic.test_finding" {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Error("pipeline.delta.removed does not list the finding only the pre-mutate side had")
	}
}

// TestBuildScanWithoutPipelineCheckpointOmitsPipelineKey is the backward-
// compatibility half: a build that never ran mutate in-process (no "scan"
// event at stageCompile) must get the exact single-point response shape this
// endpoint always returned — no "pipeline" key at all, not an empty one.
func TestBuildScanWithoutPipelineCheckpointOmitsPipelineKey(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "rascal.exe")
	if err := os.WriteFile(art, []byte("plain text"), 0o644); err != nil {
		t.Fatal(err)
	}
	j := &buildJob{id: "scannopipe", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})

	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scannopipe", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scan: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if _, present := got["pipeline"]; present {
		t.Error("\"pipeline\" key present without a pre-mutate checkpoint; must be entirely absent, not null/empty")
	}
}

// TestBuildScanIncludesConformAxis pins that the "conform" key is always
// present in the response (axis 3 of the four-axis scorecard,
// docs/OBFUSCATION_PIPELINE_BLUEPRINT.md §3), whether or not a population was
// available to compare against — an absent key would read as "not
// implemented", an Unavailable reason reads as "could not be measured, here
// is why".
func TestBuildScanIncludesConformAxis(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "rascal-linux-amd64")
	payload := append([]byte("\x7fELF\x02\x01\x01\x00"), []byte("not a real ELF body")...)
	if err := os.WriteFile(art, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	j := &buildJob{id: "scanconform", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})

	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scanconform", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scan: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, rec.Body.String())
	}
	if _, present := got["conform"]; !present {
		t.Error("response has no \"conform\" key — the axis must always be present, even when Unavailable")
	}
}

// TestBuildScanVendorEngineIsOptIn: without ?engine=, the "vendor" key must be
// entirely absent (axis 4 is opt-in, never run unless asked). With it, a path
// that cannot be opened on this host returns an honest "error" rather than
// silently omitting the key or pretending a score exists.
func TestBuildScanVendorEngineIsOptIn(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "rascal.exe")
	if err := os.WriteFile(art, []byte("plain text"), 0o644); err != nil {
		t.Fatal(err)
	}
	j := &buildJob{id: "scanvendor", workDir: dir, createdAt: time.Now()}
	buildJobs.add(j)
	t.Cleanup(func() {
		buildJobs.mu.Lock()
		delete(buildJobs.jobs, j.id)
		buildJobs.mu.Unlock()
	})
	j.emit(buildEvent{Type: "done", Stage: stagePackage, State: "done", Path: art, Artifact: filepath.Base(art)})

	rec := httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet, "/api/evasion/build/scan?job=scanvendor", nil))
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if _, present := got["vendor"]; present {
		t.Error("\"vendor\" key present without ?engine= — axis 4 must be opt-in")
	}

	rec = httptest.NewRecorder()
	handleBuildScan(rec, httptest.NewRequest(http.MethodGet,
		"/api/evasion/build/scan?job=scanvendor&engine="+filepath.Join(dir, "no-such.dll"), nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	vendor, ok := got["vendor"].(map[string]any)
	if !ok {
		t.Fatal("\"vendor\" key missing or not an object when ?engine= was supplied")
	}
	if _, hasErr := vendor["error"]; !hasErr {
		t.Errorf("expected an honest \"error\" for an engine path that cannot be opened on this host, got %+v", vendor)
	}
}
