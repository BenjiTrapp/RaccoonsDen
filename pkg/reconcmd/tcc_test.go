package reconcmd

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/recon"
)

func TestTCCCommand_Basics(t *testing.T) {
	c := NewTCCCommand()
	if c.Name() != "tcc" {
		t.Errorf("Name() = %q, want tcc", c.Name())
	}
	if c.Description() == "" {
		t.Error("Description() is empty")
	}
}

func TestTCCCommand_Execute_Text(t *testing.T) {
	out, err := NewTCCCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if runtime.GOOS == "darwin" {
		if !strings.Contains(out, "TCC posture") || !strings.Contains(out, "Full Disk Access") {
			t.Errorf("darwin report missing expected sections:\n%s", out)
		}
	} else {
		if !strings.Contains(out, "not applicable") {
			t.Errorf("non-darwin report should say not applicable:\n%s", out)
		}
	}
}

func TestTCCCommand_Execute_JSON(t *testing.T) {
	out, err := NewTCCCommand().Execute(context.Background(), "json")
	if err != nil {
		t.Fatalf("Execute json: %v", err)
	}
	var rep recon.TCCReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	if len(rep.Gates) == 0 {
		t.Error("expected gate table in JSON output")
	}
	if rep.Supported != (runtime.GOOS == "darwin") {
		t.Errorf("Supported = %v on %s", rep.Supported, runtime.GOOS)
	}
}
