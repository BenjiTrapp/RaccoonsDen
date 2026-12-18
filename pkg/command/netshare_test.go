//go:build !nocap_lateral

package command

import (
	"context"
	"strings"
	"testing"
)

func TestNetshareCommandMetadata(t *testing.T) {
	c := NewNetshareSearchCommand(nil)
	if c.Name() != "netshare-search" {
		t.Errorf("Name() = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("Description() empty")
	}
}

func TestParseNetshareArgs_Defaults(t *testing.T) {
	// No flags, no pattern -> default action "shares".
	a, err := parseNetshareArgs("10.0.0.5 admin Passw0rd")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.host != "10.0.0.5" || a.creds.User != "admin" || a.creds.Password != "Passw0rd" {
		t.Errorf("positional parse wrong: %+v", a)
	}
	if a.action != "shares" {
		t.Errorf("default action = %q, want shares", a.action)
	}
	if a.port != 445 || a.depth != 4 || a.max != 500 {
		t.Errorf("defaults wrong: port=%d depth=%d max=%d", a.port, a.depth, a.max)
	}
	if len(a.creds.Hash) != 0 {
		t.Error("plaintext password should not yield a hash")
	}
}

func TestParseNetshareArgs_PatternInfersSearch(t *testing.T) {
	a, err := parseNetshareArgs("host user pass --pattern *.kdbx")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if a.action != "search" {
		t.Errorf("action = %q, want search (inferred from --pattern)", a.action)
	}
	if a.pattern != "*.kdbx" {
		t.Errorf("pattern = %q", a.pattern)
	}
}

func TestParseNetshareArgs_PassTheHash(t *testing.T) {
	nt := "aad3b435b51404eeaad3b435b51404ee"
	a, err := parseNetshareArgs("host user " + nt + " --action shares --domain CORP --port 4445")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if a.creds.Password != "" || len(a.creds.Hash) != 16 {
		t.Errorf("expected pass-the-hash: pass=%q hashlen=%d", a.creds.Password, len(a.creds.Hash))
	}
	if a.creds.Domain != "CORP" || a.port != 4445 || a.action != "shares" {
		t.Errorf("flag parse wrong: %+v", a)
	}
}

func TestParseNetshareArgs_PathNormalised(t *testing.T) {
	a, err := parseNetshareArgs(`host user pass --share C$ --path \Users\Public\ --action ls`)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if a.share != "C$" {
		t.Errorf("share = %q", a.share)
	}
	if a.path != "Users/Public" {
		t.Errorf("path = %q, want Users/Public (normalised)", a.path)
	}
}

func TestParseNetshareArgs_Errors(t *testing.T) {
	bad := []string{
		"",                          // nothing
		"onlyhost",                  // too few
		"host user",                 // too few
		"host user pass --bogus",    // unknown flag
		"host user pass --port abc", // bad int
		"host user pass --depth x",  // bad int
		"host user pass --port",     // missing value
	}
	for _, in := range bad {
		if _, err := parseNetshareArgs(in); err == nil {
			t.Errorf("parseNetshareArgs(%q) = nil error, want error", in)
		}
	}
}

// TestExecute_ValidationBeforeNetwork checks that per-action argument validation
// fails fast without opening any SMB connection.
func TestExecute_ValidationBeforeNetwork(t *testing.T) {
	c := NewNetshareSearchCommand(nil)
	ctx := context.Background()
	cases := []string{
		"host user pass --action ls",            // ls needs --share
		"host user pass --action cat --share X", // cat needs --path
		"host user pass --action get --share X", // get needs --path
		"host user pass --action tree",          // tree needs --share
		"host user pass --action frobnicate",    // unknown action
	}
	for _, in := range cases {
		out, err := c.Execute(ctx, in)
		if err == nil {
			t.Errorf("Execute(%q) = nil error (out=%q), want validation error", in, out)
		}
		if strings.Contains(err.Error(), "dial") || strings.Contains(err.Error(), "session setup") {
			t.Errorf("Execute(%q) hit the network before validating: %v", in, err)
		}
	}
}
