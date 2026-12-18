// Tests for the core --via plumbing: parseVia is in via_dialer.go and carries NO
// build tag, so these must run in EVERY capability configuration.
//
// They used to sit in a file tagged !nocap_recon together with a table that
// also exercised netshare-search — which is in the LATERAL group, not recon.
// The comment there asserted it was "core". It is not, and the mismatch meant
// a build that kept recon while gating lateral failed to COMPILE this file,
// which fails the whole test binary: all 123 tests in pkg/command stopped
// existing, not just the affected one. `--caps recon` is a request an operator
// can make, so this was reachable, not theoretical.
package command

import (
	"testing"
)

// TestParseVia_EmptyIsDirect confirms an empty --via list means a direct
// connection (no hops, no error) even without a mesh node.
func TestParseVia_EmptyIsDirect(t *testing.T) {
	hops, err := parseVia(nil, "")
	if err != nil {
		t.Fatalf("parseVia(nil, \"\") err = %v, want nil", err)
	}
	if len(hops) != 0 {
		t.Errorf("hops = %d, want 0", len(hops))
	}
}

// TestParseVia_NodeRequired confirms a non-empty --via list without a mesh node
// is a clear error rather than a nil-deref: the command layer always injects the
// node, so nil only happens in unit tests / non-mesh contexts.
func TestParseVia_NodeRequired(t *testing.T) {
	if _, err := parseVia(nil, "12D3KooWFake"); err == nil {
		t.Fatal("expected error when --via is set but node is nil")
	}
}
