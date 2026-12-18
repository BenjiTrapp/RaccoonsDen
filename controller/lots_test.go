package main

import (
	"strings"
	"testing"
)

func TestLotsBackendFor(t *testing.T) {
	cases := []struct {
		kind, resource, wantName string
	}{
		{"slack", "C123", "slack:C123"},
		{"sheets", "sheet1", "sheets:sheet1"},
		{"notion", "block1", "notion:block1"},
		{"msgraph", "-", "msgraph:rd"},
		{"msgraph", "ops", "msgraph:ops"},
		{"dropbox", "-", "dropbox:/rd"},
		{"dropbox", "x", "dropbox:/x"},
	}
	for _, c := range cases {
		be, err := lotsBackendFor(c.kind, c.resource, "tok")
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.kind, err)
			continue
		}
		if be.Name() != c.wantName {
			t.Errorf("%s: Name() = %q, want %q", c.kind, be.Name(), c.wantName)
		}
	}

	// s3 takes its credentials from the token as ACCESS:SECRET and its resource
	// as region/bucket[/prefix].
	be, err := lotsBackendFor("s3", "us-east-1/mybucket/logs", "AKID:SECRET")
	if err != nil {
		t.Errorf("s3: unexpected error %v", err)
	} else if be.Name() != "s3:mybucket/logs/" {
		t.Errorf("s3: Name() = %q, want %q", be.Name(), "s3:mybucket/logs/")
	}
	// s3 without a colon-delimited token is rejected.
	if _, err := lotsBackendFor("s3", "us-east-1/mybucket", "tok"); err == nil {
		t.Error("expected error for s3 token without ACCESS:SECRET form")
	}
	// s3 with a malformed resource is rejected.
	if _, err := lotsBackendFor("s3", "onlyregion", "AKID:SECRET"); err == nil {
		t.Error("expected error for s3 resource without region/bucket")
	}

	if _, err := lotsBackendFor("ftp", "x", "tok"); err == nil {
		t.Error("expected error for unknown backend kind")
	}
}

func TestRunLotsOp_ArgAndEnvValidation(t *testing.T) {
	// Too few args, checked before any env access.
	if _, err := runLotsOp([]string{"send"}); err == nil {
		t.Error("expected usage error for too few args")
	}

	// Missing PSK.
	t.Setenv("MESH_PSK", "")
	t.Setenv("LOTS_TOKEN", "tok")
	if _, err := runLotsOp([]string{"recv", "slack", "C1"}); err == nil {
		t.Error("expected error when MESH_PSK is unset")
	}

	// Missing token.
	t.Setenv("MESH_PSK", "psk")
	t.Setenv("LOTS_TOKEN", "")
	if _, err := runLotsOp([]string{"recv", "slack", "C1"}); err == nil {
		t.Error("expected error when LOTS_TOKEN is unset")
	}

	// With secrets present: unknown backend, unknown action, and send-arity are
	// all rejected before any network I/O.
	t.Setenv("MESH_PSK", "psk")
	t.Setenv("LOTS_TOKEN", "tok")
	if _, err := runLotsOp([]string{"recv", "ftp", "x"}); err == nil {
		t.Error("expected error for unknown backend")
	}
	if _, err := runLotsOp([]string{"frobnicate", "slack", "C1"}); err == nil {
		t.Error("expected error for unknown action")
	}
	if _, err := runLotsOp([]string{"send", "slack", "C1"}); err == nil {
		t.Error("expected error for send with no agent/command")
	}
}

func TestRandCmdID(t *testing.T) {
	a, b := randCmdID(), randCmdID()
	if len(a) != 12 {
		t.Errorf("randCmdID len = %d, want 12 hex chars", len(a))
	}
	if a == b {
		t.Errorf("randCmdID returned identical ids %q", a)
	}
	if strings.ContainsAny(a, "ghijklmnopqrstuvwxyz") {
		t.Errorf("randCmdID = %q, want lowercase hex", a)
	}
}
