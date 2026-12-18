package reconcmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/recon"
)

func TestSprayCommand_Metadata(t *testing.T) {
	c := NewSprayCommand(nil)
	if c.Name() != "spray" {
		t.Errorf("Name = %q, want spray", c.Name())
	}
	if c.Description() == "" {
		t.Error("Description must not be empty")
	}
}

func TestSprayCommand_UsageOnTooFewArgs(t *testing.T) {
	c := NewSprayCommand(nil)
	if _, err := c.Execute(context.Background(), "onlyhost onlyuser"); err == nil {
		t.Error("expected usage error with < 3 tokens")
	}
}

// TestSprayCommand_DryRun exercises the full parse path and confirms dry-run
// plans attempts without any network contact and never leaks the secret.
func TestSprayCommand_DryRun(t *testing.T) {
	c := NewSprayCommand(nil)
	out, err := c.Execute(context.Background(),
		"10.0.0.5,10.0.0.6 alice,bob,carol Winter2026! --domain CORP --dry-run")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	var rep recon.SprayReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.DryRun {
		t.Error("DryRun should be true")
	}
	if rep.Targets != 2 || rep.Users != 3 {
		t.Errorf("targets=%d users=%d, want 2/3", rep.Targets, rep.Users)
	}
	if rep.Attempts != 0 {
		t.Errorf("dry-run attempts = %d, want 0", rep.Attempts)
	}
	if len(rep.Results) != 6 {
		t.Errorf("planned results = %d, want 6", len(rep.Results))
	}
	if rep.Domain != "CORP" {
		t.Errorf("domain = %q, want CORP", rep.Domain)
	}
	// The candidate secret must never appear in the operator-facing report.
	if strings.Contains(out, "Winter2026!") {
		t.Error("report leaked the spray password")
	}
}

func TestSprayCommand_RejectsUnsupportedProtocol(t *testing.T) {
	c := NewSprayCommand(nil)
	_, err := c.Execute(context.Background(), "h u p --protocol ldap --dry-run")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Errorf("expected unsupported-protocol error, got %v", err)
	}
}

func TestSprayCommand_RejectsUnknownFlag(t *testing.T) {
	c := NewSprayCommand(nil)
	if _, err := c.Execute(context.Background(), "h u p --bogus"); err == nil {
		t.Error("expected unknown-flag error")
	}
}
