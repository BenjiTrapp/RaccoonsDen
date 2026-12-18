package command

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

func TestProbeAllInvariants(t *testing.T) {
	results := ProbeAll()
	if len(results) == 0 {
		t.Fatal("ProbeAll returned no results")
	}
	validRisk := map[string]bool{"low": true, "medium": true, "high": true}
	for _, r := range results {
		if r.Name == "" {
			t.Error("probe result with empty Name")
		}
		if !validRisk[r.RiskLevel] {
			t.Errorf("probe %q has invalid RiskLevel %q", r.Name, r.RiskLevel)
		}
		if r.Reason == "" {
			t.Errorf("probe %q has empty Reason", r.Name)
		}
	}
}

func TestBinaryExists(t *testing.T) {
	// A shell that is present on the test platform.
	present := "sh"
	if runtime.GOOS == "windows" {
		present = "cmd"
	}
	if !binaryExists(present) {
		t.Errorf("expected %q to be found on PATH", present)
	}
	if binaryExists("definitely-not-a-real-binary-xyz-123") {
		t.Error("nonexistent binary reported as present")
	}
}

func TestRenderProbesFormat(t *testing.T) {
	out := RenderProbes(ProbeAll())
	if !strings.Contains(out, "persist probe ("+runtime.GOOS+")") {
		t.Errorf("render missing header, got:\n%s", out)
	}
	// Every rendered technique line uses a ✓ or ✗ mark.
	for _, line := range strings.Split(out, "\n")[1:] {
		if strings.HasPrefix(line, "  Recommended:") {
			continue
		}
		if !strings.Contains(line, "✓") && !strings.Contains(line, "✗") {
			t.Errorf("probe line missing feasibility mark: %q", line)
		}
	}
}

func TestRecommendPrefersLowRisk(t *testing.T) {
	results := []ProbeResult{
		{Name: "high-one", Feasible: true, RiskLevel: "high", Detection: "d1"},
		{Name: "low-one", Feasible: true, RiskLevel: "low", Detection: "d2"},
	}
	rec := recommend(results)
	if !strings.HasPrefix(rec, "low-one") {
		t.Errorf("expected low-risk technique recommended, got %q", rec)
	}
}

func TestRecommendNoneFeasible(t *testing.T) {
	results := []ProbeResult{
		{Name: "a", Feasible: false, RiskLevel: "low"},
		{Name: "b", Feasible: false, RiskLevel: "medium"},
	}
	if rec := recommend(results); rec != "" {
		t.Errorf("expected empty recommendation when nothing feasible, got %q", rec)
	}
}

func TestRecommendFallsBackToFeasible(t *testing.T) {
	results := []ProbeResult{
		{Name: "med-one", Feasible: true, RiskLevel: "medium", Detection: "d"},
		{Name: "high-one", Feasible: true, RiskLevel: "high", Detection: "d"},
	}
	// No low-risk option: recommend the first feasible one.
	if rec := recommend(results); rec != "med-one" {
		t.Errorf("expected first feasible technique, got %q", rec)
	}
}

// TestProbeWireReplyParsesBackToEveryProbedTechnique drives the REAL
// (&PersistCommand{}).Execute through the REAL persistwire.ParseProbeReply
// and compares the recovered name set against ProbeAll()'s — Ruling R52,
// generalised: a wire format invented on one side and re-typed by hand on
// the other is exactly the drift this round trip exists to catch, and two
// mirrored hardcoded fixtures would not be this test.
func TestProbeWireReplyParsesBackToEveryProbedTechnique(t *testing.T) {
	out, err := (&PersistCommand{}).Execute(context.Background(), "probe --wire")
	if err != nil {
		t.Fatalf("persist probe --wire: %v", err)
	}
	platform, got, ok := persistwire.ParseProbeReply(out)
	if !ok {
		t.Fatalf("persist probe --wire output %q does not parse as a probe reply", out)
	}
	if platform != runtime.GOOS {
		t.Errorf("probe --wire's own platform= line = %q, want %q (runtime.GOOS) — the implant must name "+
			"the platform the build tag actually selected, not guess or omit it", platform, runtime.GOOS)
	}

	gotNames := make(map[string]bool, len(got))
	for _, l := range got {
		gotNames[l.Name] = true
	}
	wantNames := make(map[string]bool)
	for _, r := range ProbeAll() {
		wantNames[r.Name] = true
	}
	if len(gotNames) != len(wantNames) {
		t.Fatalf("recovered %d technique names, ProbeAll() has %d", len(gotNames), len(wantNames))
	}
	for name := range wantNames {
		if !gotNames[name] {
			t.Errorf("probe --wire did not carry %q, which ProbeAll() probed", name)
		}
	}
}

// TestPersistProbeWithNoArgumentKeepsHumanOutput pins that the default
// (no flag at all) is unchanged by this task: RenderProbes(ProbeAll())
// byte-for-byte, no wire line anywhere in it.
func TestPersistProbeWithNoArgumentKeepsHumanOutput(t *testing.T) {
	out, err := (&PersistCommand{}).Execute(context.Background(), "probe")
	if err != nil {
		t.Fatalf("persist probe: %v", err)
	}
	if want := RenderProbes(ProbeAll()); out != want {
		t.Errorf("persist probe = %q, want %q", out, want)
	}
}

// TestPersistProbeTypoFlagKeepsHumanOutputNotWireNotError pins the
// deliberate choice (dispatch's own ruling): anything that is not EXACTLY
// "--wire" — including a typo of it — keeps the prose output, byte for
// byte, rather than erroring or silently emitting a wire line. That is
// what lets an old rascal predating this flag degrade honestly: it
// answers an unrecognised "--wire" spelling the same way it would answer
// no flag at all.
func TestPersistProbeTypoFlagKeepsHumanOutputNotWireNotError(t *testing.T) {
	out, err := (&PersistCommand{}).Execute(context.Background(), "probe --wirre")
	if err != nil {
		t.Fatalf("persist probe --wirre: %v", err)
	}
	if want := RenderProbes(ProbeAll()); out != want {
		t.Errorf("persist probe --wirre = %q, want %q (prose, unchanged)", out, want)
	}
	if _, _, ok := persistwire.ParseProbeReply(out); ok {
		t.Error("persist probe --wirre produced output that parses as a wire reply; want prose only")
	}
	if strings.Contains(out, "probe=") {
		t.Errorf("persist probe --wirre output contains a wire line: %q", out)
	}
}
