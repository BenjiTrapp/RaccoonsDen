package reconcmd

import (
	"context"
	"strings"
	"testing"
)

func TestLDAPCommandMetadata(t *testing.T) {
	c := NewLDAPCommand(nil)
	if c.Name() != "ldap" {
		t.Errorf("name = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestLDAPCommandUsage(t *testing.T) {
	c := NewLDAPCommand(nil)
	if _, err := c.Execute(context.Background(), "onlyhost user"); err == nil {
		t.Error("expected usage error for too few args")
	}
}

func TestLDAPCommandUnknownFlag(t *testing.T) {
	c := NewLDAPCommand(nil)
	// A secret is present in the args; the validation error must fire before any
	// dial AND must not echo the secret.
	_, err := c.Execute(context.Background(), "dc.corp.local admin S3cr3tP@ss --bogus")
	if err == nil {
		t.Fatal("expected unknown-flag error")
	}
	if !strings.Contains(err.Error(), "--bogus") {
		t.Errorf("error should name the bad flag: %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: error message contains the password: %v", err)
	}
}

func TestLDAPPresetsList(t *testing.T) {
	c := NewLDAPCommand(nil)
	out, err := c.Execute(context.Background(), "--presets")
	if err != nil {
		t.Fatalf("--presets should list locally: %v", err)
	}
	if !strings.Contains(out, "dcs") || !strings.Contains(out, "presets") {
		t.Errorf("preset list missing expected content:\n%s", out)
	}
}

func TestLDAPQueryPresetMutuallyExclusive(t *testing.T) {
	c := NewLDAPCommand(nil)
	_, err := c.Execute(context.Background(), "dc.corp.local admin S3cr3tP@ss --query (objectClass=*) --preset users")
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutual-exclusion error, got %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: %v", err)
	}
}

func TestLDAPViaRequiresNode(t *testing.T) {
	c := NewLDAPCommand(nil) // no node
	_, err := c.Execute(context.Background(), "dc.corp.local admin S3cr3tP@ss --via somepeer")
	if err == nil || !strings.Contains(err.Error(), "mesh node") {
		t.Fatalf("expected node-required error, got %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: %v", err)
	}
}

func TestLDAPCommandSimpleBindRequiresTLS(t *testing.T) {
	c := NewLDAPCommand(nil)
	// --simple-bind over plaintext must be rejected before dialing (no network).
	_, err := c.Execute(context.Background(), "dc.corp.local admin S3cr3tP@ss --simple-bind")
	if err == nil || !strings.Contains(err.Error(), "cleartext") {
		t.Fatalf("simple-bind without TLS should be rejected: %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: %v", err)
	}
}
