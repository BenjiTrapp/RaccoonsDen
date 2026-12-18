package opchat

import (
	"testing"
	"time"

	"internal/sync-mesh/pkg/signing"
)

func TestResolveHandle_VerifiedFromKey(t *testing.T) {
	// Unregistered KID → self-reported handle, unverified.
	if name, verified := resolveHandle("unregistered-kid-000", "self-said"); name != "self-said" || verified {
		t.Fatalf("unregistered: got (%q,%v), want (self-said,false)", name, verified)
	}
	// Registered KID → the key-bound label wins, verified — even if a different
	// self-reported name is supplied.
	_, kid := newTrustedOperator(t)
	signing.AddOperatorLabel(kid, "alice")
	if name, verified := resolveHandle(kid, "not-alice"); name != "alice" || !verified {
		t.Fatalf("registered: got (%q,%v), want (alice,true)", name, verified)
	}
}

func TestResolvedName_FollowsSignIn(t *testing.T) {
	priv, kid := newTrustedOperator(t)
	signing.AddOperatorLabel(kid, "bob")

	// Signed in with a labelled key → the verified label, regardless of --op-name.
	oc := &OpChat{name: "free-form", keyFn: func() string { return priv }}
	if n, v := oc.ResolvedName(); n != "bob" || !v {
		t.Fatalf("signed-in labelled: got (%q,%v), want (bob,true)", n, v)
	}
	// Not signed in → fall back to the free-form handle, unverified.
	oc2 := &OpChat{name: "free-form", keyFn: func() string { return "" }}
	if n, v := oc2.ResolvedName(); n != "free-form" || v {
		t.Fatalf("not signed in: got (%q,%v), want (free-form,false)", n, v)
	}
}

// TestRosterResolvesVerifiedHandle_DefeatsDisplayImpersonation pins M1: a message
// whose self-reported Name claims a colleague's handle still DISPLAYS under the
// label bound to its authenticated KID, so the impersonation is defeated at the
// display layer regardless of what rode the wire.
func TestRosterResolvesVerifiedHandle_DefeatsDisplayImpersonation(t *testing.T) {
	_, kidBob := newTrustedOperator(t)
	signing.AddOperatorLabel(kidBob, "bob")

	oc := &OpChat{seen: map[string]int64{}, roster: map[string]Presence{}}
	// A presence authored under bob's KID but self-reporting the handle "alice".
	oc.integrate(Msg{Kind: kindPresence, ID: "imp1", Op: "nodeX", KID: kidBob, Name: "alice", TS: time.Now().Unix()}, false)

	oc.mu.Lock()
	roster := oc.rosterLocked(time.Now().Unix())
	oc.mu.Unlock()

	if len(roster) != 1 {
		t.Fatalf("roster size %d, want 1", len(roster))
	}
	if roster[0].Name != "bob" || !roster[0].Verified {
		t.Fatalf("display impersonation not defeated: got (%q, verified=%v), want (bob,true)", roster[0].Name, roster[0].Verified)
	}
}
