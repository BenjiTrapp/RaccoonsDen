package reconcmd

import (
	"context"
	"strings"
	"testing"
)

func TestReconCommand_Metadata(t *testing.T) {
	c := NewReconCommand(nil)
	if c.Name() != "recon" {
		t.Errorf("Name = %q, want recon", c.Name())
	}
	if c.Description() == "" {
		t.Error("Description must not be empty")
	}
}

func TestReconCommand_Usage(t *testing.T) {
	c := NewReconCommand(nil)
	// Missing subcommand / too few tokens.
	if _, err := c.Execute(context.Background(), "smb 10.0.0.5"); err == nil {
		t.Error("expected usage error with too few tokens")
	}
	// Wrong subcommand.
	if _, err := c.Execute(context.Background(), "ldap 10.0.0.5 user pass"); err == nil {
		t.Error("expected error for non-smb subcommand")
	}
}

func TestReconCommand_UnknownFlag(t *testing.T) {
	c := NewReconCommand(nil)
	if _, err := c.Execute(context.Background(), "smb h u p --bogus"); err == nil {
		t.Error("expected unknown-flag error")
	}
}

// TestReconCommand_UnreachableTargetsReport drives the full command against
// unroutable targets (TEST-NET-1, RFC 5737) so the live backends fail fast; the
// command must still emit a well-formed report with rest-gaps and no secret.
func TestReconCommand_UnreachableTargetsReport(t *testing.T) {
	if testing.Short() {
		t.Skip("network probe in short mode")
	}
	c := NewReconCommand(nil)
	// --no-local keeps the test hermetic (no local process enumeration).
	out, err := c.Execute(context.Background(),
		"smb 192.0.2.1,192.0.2.2 svc_test S3cret! --domain CORP --no-local")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if strings.Contains(out, "S3cret!") {
		t.Error("report leaked the credential")
	}
	if !strings.Contains(out, "rest_gaps") {
		t.Error("report must include rest_gaps (honesty contract)")
	}
	if !strings.Contains(out, "192.0.2.1") || !strings.Contains(out, "192.0.2.2") {
		t.Error("report should list both targets")
	}
}
