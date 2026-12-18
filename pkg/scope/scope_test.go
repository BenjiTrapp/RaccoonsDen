package scope

import "testing"

// The guard is a P5 primitive: default-deny, no wildcards, CIDR or literal host
// only. These tests live with the primitive now that it no longer sits inside
// pkg/lateral (pkg/lateral/deploy_test.go keeps its own coverage through the
// compatibility aliases).

func TestNewGuard_DefaultDeny(t *testing.T) {
	if _, err := NewGuard(nil); err == nil {
		t.Error("an empty scope must be an error (default-deny), not an allow-all guard")
	}
	if _, err := NewGuard([]string{"  ", ""}); err == nil {
		t.Error("a whitespace-only scope must be an error")
	}
	if _, err := NewGuard([]string{"10.0.*.*"}); err == nil {
		t.Error("wildcards must be rejected — every target is named or inside a CIDR")
	}
	if _, err := NewGuard([]string{"10.0.0.0/33"}); err == nil {
		t.Error("a malformed CIDR must be rejected")
	}
}

func TestGuard_Allows(t *testing.T) {
	g, err := NewGuard([]string{"10.0.0.0/24", "web.internal", "192.168.5.9"})
	if err != nil {
		t.Fatal(err)
	}
	in := []string{"10.0.0.5", "10.0.0.5:445", "WEB.INTERNAL", "192.168.5.9", "[10.0.0.7]:139"}
	for _, target := range in {
		if !g.Allows(target) {
			t.Errorf("Allows(%q) = false, want true", target)
		}
	}
	out := []string{"10.0.1.5", "db.internal", "192.168.5.10", "", "notanip"}
	for _, target := range out {
		if g.Allows(target) {
			t.Errorf("Allows(%q) = true, want false", target)
		}
	}
}

// A hostname cannot be range-matched, so an unlisted name is denied even when it
// resolves into an allowed CIDR — the guard never resolves.
func TestGuard_DoesNotResolveNames(t *testing.T) {
	g, err := NewGuard([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if g.Allows("localhost") {
		t.Error("Allows(\"localhost\") = true — the guard must not resolve names")
	}
}
