//go:build !linux && !windows

// These assert the "unsupported platform → Linux-only error, use run --bof"
// behaviour of the reflective-exec stub. That holds on darwin and other
// non-Linux targets, but NOT on Windows, where reflect is supported via the
// reflective PE loader (bof.RunPE) and an ELF input is rejected with a
// "bad MZ magic" error instead. The platform-independent empty-payload
// validation lives in reflect_validation_test.go (which still runs on Windows).

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// TestReflectiveExecUnsupportedPlatform verifies the non-Linux stub fails
// cleanly (no panic, no silent no-op) and points the operator at `run --bof`.
func TestReflectiveExecUnsupportedPlatform(t *testing.T) {
	out, err := reflectiveExec(context.Background(),
		[]byte("\x7fELFwhatever"), []string{"x"}, "x", "")
	if err == nil {
		t.Fatal("expected reflectiveExec to error on a non-Linux platform")
	}
	if out != "" {
		t.Errorf("expected empty output on unsupported platform, got %q", out)
	}
	if !strings.Contains(err.Error(), "Linux-only") || !strings.Contains(err.Error(), "run --bof") {
		t.Errorf("error should name the Linux-only limit and point at run --bof, got: %v", err)
	}
}

// TestRunReflCommandDegradesGracefully drives the exact rascal-side dispatch a
// darwin/windows agent runs on receiving `runrefl`: it must decode, validate,
// and then surface the platform error — not crash the agent.
func TestRunReflCommandDegradesGracefully(t *testing.T) {
	p := reflectPayload{
		ELF:  []byte("\x7fELF\x02\x01\x01\x00fake-but-nonempty"),
		Argv: []string{"kworker/0:1"},
		Name: "kworker/0:1",
	}
	blob, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(blob)

	out, err := (&RunReflCommand{}).Execute(context.Background(), b64)
	if err == nil {
		t.Fatal("expected Execute to error on a non-Linux platform")
	}
	if out != "" {
		t.Errorf("expected empty output, got %q", out)
	}
	if !strings.Contains(err.Error(), "Linux-only") {
		t.Errorf("expected a Linux-only error from the dispatch path, got: %v", err)
	}
}
