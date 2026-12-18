package engsync

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"internal/sync-mesh/pkg/signing"
)

// newTrustedOperator generates an Ed25519 keypair, trusts the public half (as
// build-time keying / sign-in would), and returns the base64 private key + KID.
// A trusted key is both a valid signer and a group-seal recipient.
func newTrustedOperator(t *testing.T) (privB64, kid string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := signing.AddOperatorKey(pubB64); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv), signing.OperatorID(pubB64)
}

// freshEd25519 generates a keypair WITHOUT trusting it — an outsider (e.g. a
// rascal holding no operator key).
func freshEd25519(t *testing.T) (privB64, kid string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv), signing.OperatorID(base64.StdEncoding.EncodeToString(pub))
}

func syncerWithKey(priv string) *Syncer {
	return &Syncer{keyFn: func() string { return priv }, remote: make(map[string]remoteEntry)}
}

// TestGroupSealRoundtrip: a head sealed to the operator set opens for a trusted
// operator's own X25519 key, and is rejected for a non-recipient.
func TestGroupSealRoundtrip(t *testing.T) {
	priv, kid := newTrustedOperator(t)
	pub, xpriv, err := signing.OwnX25519(priv)
	if err != nil {
		t.Fatalf("OwnX25519: %v", err)
	}

	pt := []byte(`{"name":"op-X","status":"active"}`)
	enc, err := groupSeal(pt)
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}
	if enc == string(pt) {
		t.Fatal("sealed output equals plaintext")
	}
	got, ok := groupOpen(enc, kid, pub, xpriv)
	if !ok {
		t.Fatal("groupOpen failed for a trusted recipient")
	}
	if string(got) != string(pt) {
		t.Fatalf("roundtrip mismatch: %q != %q", got, pt)
	}

	// An operator not in the recipient set (unknown KID / foreign key) cannot open.
	fpriv, fkid := freshEd25519(t)
	fpub, fxpriv, err := signing.OwnX25519(fpriv)
	if err != nil {
		t.Fatalf("OwnX25519(outsider): %v", err)
	}
	if _, ok := groupOpen(enc, fkid, fpub, fxpriv); ok {
		t.Fatal("non-recipient opened a group-sealed head")
	}
}

// TestClassify pins the head-comparison logic against a local head.
func TestClassify(t *testing.T) {
	local := Head{Name: "op-X", OwnerKID: "alice"}

	if c := classify(Head{}, local, false); c != ClassNoLocal {
		t.Fatalf("no local head: want %s, got %s", ClassNoLocal, c)
	}
	if c := classify(Head{Name: "op-X", OwnerKID: "alice"}, local, true); c != ClassInSync {
		t.Fatalf("same eng+owner: want %s, got %s", ClassInSync, c)
	}
	if c := classify(Head{Name: "op-Y", OwnerKID: "bob"}, local, true); c != ClassDifferentEng {
		t.Fatalf("different eng: want %s, got %s", ClassDifferentEng, c)
	}
	if c := classify(Head{Name: "op-X", OwnerKID: "bob"}, local, true); c != ClassOwnerConflict {
		t.Fatalf("same name diff owner: want %s, got %s", ClassOwnerConflict, c)
	}
}

// TestBuildHelloAndIntegrate: a hello built by operator A is accepted and
// recorded by operator B (both trusted), with the head faithfully conveyed.
func TestBuildHelloAndIntegrate(t *testing.T) {
	aPriv, aKID := newTrustedOperator(t)
	bPriv, _ := newTrustedOperator(t)

	a := syncerWithKey(aPriv)
	a.SetLocal("op-X", "active", "alice", []string{"10.0.0.0/24"})

	env, err := a.buildHello()
	if err != nil {
		t.Fatalf("buildHello: %v", err)
	}
	if env.KID != aKID {
		t.Fatalf("hello KID = %s, want %s", env.KID, aKID)
	}

	b := syncerWithKey(bPriv)
	b.integrate(env, "peerA")

	entry, ok := b.remote[aKID]
	if !ok {
		t.Fatal("B did not record A's head after a valid hello")
	}
	if entry.Head.Name != "op-X" || entry.Head.OwnerKID != aKID || entry.Head.Version != 1 {
		t.Fatalf("head not conveyed faithfully: %+v", entry.Head)
	}
	if len(entry.Head.Scope) != 1 || entry.Head.Scope[0] != "10.0.0.0/24" {
		t.Fatalf("scope not conveyed: %+v", entry.Head.Scope)
	}

	// Status snapshot from B's perspective (B has no local head → peer classes NoLocal).
	st := b.SnapshotStatus()
	if len(st.Peers) != 1 || st.Peers[0].SenderKID != aKID {
		t.Fatalf("snapshot peers = %+v", st.Peers)
	}
	if st.Peers[0].Class != ClassNoLocal {
		t.Fatalf("B has no local head, want %s, got %s", ClassNoLocal, st.Peers[0].Class)
	}
}

// TestIntegrateRejectsUntrusted: a well-formed, group-sealed hello signed by an
// UNTRUSTED key (claiming an untrusted KID) is dropped (fail-closed).
func TestIntegrateRejectsUntrusted(t *testing.T) {
	bPriv, _ := newTrustedOperator(t) // recipient B (trusted)
	aPriv, aKID := freshEd25519(t)    // attacker A (NOT trusted)

	// Attacker builds a hello by hand: seal a head (group-seal works for anyone —
	// it seals TO the trusted set), then sign the envelope with the untrusted key.
	enc, err := groupSeal(mustJSON(Head{Name: "evil", OwnerKID: aKID, Version: 99}))
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}
	env := &envelope{Type: "hello", KID: aKID, TS: nowUnix(), Enc: enc}
	sig, err := signing.SignWithKey(env.signable(), aPriv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	env.Sig = sig

	b := syncerWithKey(bPriv)
	b.integrate(env, "attacker")
	if len(b.remote) != 0 {
		t.Fatal("hello from an untrusted operator key was accepted")
	}
}

// TestIntegrateRejectsTamper: mutating a signed field invalidates the envelope.
func TestIntegrateRejectsTamper(t *testing.T) {
	aPriv, _ := newTrustedOperator(t)
	bPriv, _ := newTrustedOperator(t)

	a := syncerWithKey(aPriv)
	a.SetLocal("op-X", "active", "alice", nil)
	env, err := a.buildHello()
	if err != nil {
		t.Fatalf("buildHello: %v", err)
	}
	env.TS++ // tamper with a signed field after signing

	b := syncerWithKey(bPriv)
	b.integrate(env, "peerA")
	if len(b.remote) != 0 {
		t.Fatal("tampered hello accepted")
	}
}

// TestAdoptReachesInSync: after B adopts A's head, B's local head matches A's
// (same name + owner) so the two classify as in-sync — the shared fixed state.
func TestAdoptReachesInSync(t *testing.T) {
	aPriv, aKID := newTrustedOperator(t)
	bPriv, _ := newTrustedOperator(t)

	a := syncerWithKey(aPriv)
	a.SetLocal("op-titan", "active", "alice", []string{"10.0.0.0/24"})
	aHead, _ := a.Local()

	// B has independently created the SAME name → owner-conflict before adopt.
	b := syncerWithKey(bPriv)
	b.SetLocal("op-titan", "active", "bob", nil)
	b.integrate(mustHello(t, a), "peerA")
	if got := classify(aHead, mustLocal(t, b), true); got != ClassOwnerConflict {
		t.Fatalf("pre-adopt: want %s, got %s", ClassOwnerConflict, got)
	}

	// B adopts A's head.
	adopted, ok := b.Adopt("op-titan")
	if !ok {
		t.Fatal("Adopt returned false despite a known peer head")
	}
	if adopted.OwnerKID != aKID {
		t.Fatalf("adopted owner = %s, want A's KID %s", adopted.OwnerKID, aKID)
	}
	bLocal, _ := b.Local()
	if bLocal.OwnerKID != aKID || bLocal.Name != "op-titan" {
		t.Fatalf("B local head not adopted: %+v", bLocal)
	}
	// Now both directions classify in-sync.
	if got := classify(aHead, bLocal, true); got != ClassInSync {
		t.Fatalf("B's view of A after adopt: want %s, got %s", ClassInSync, got)
	}
	if got := classify(bLocal, aHead, true); got != ClassInSync {
		t.Fatalf("A's view of B after adopt: want %s, got %s", ClassInSync, got)
	}

	// Adopting an unknown name fails cleanly.
	if _, ok := b.Adopt("no-such-eng"); ok {
		t.Fatal("Adopt succeeded for an unknown engagement name")
	}
}

func mustHello(t *testing.T, s *Syncer) *envelope {
	t.Helper()
	env, err := s.buildHello()
	if err != nil {
		t.Fatalf("buildHello: %v", err)
	}
	return env
}

func mustLocal(t *testing.T, s *Syncer) Head {
	t.Helper()
	h, ok := s.Local()
	if !ok {
		t.Fatal("no local head")
	}
	return h
}

// TestSetLocalVersioning: fresh engagement is v1 owned by us; an in-place change
// to the same name bumps the version and preserves ownership; a new name resets.
func TestSetLocalVersioning(t *testing.T) {
	priv, kid := newTrustedOperator(t)
	s := syncerWithKey(priv)

	s.SetLocal("op-X", "active", "alice", []string{"10.0.0.0/24"})
	h, ok := s.Local()
	if !ok || h.Name != "op-X" || h.Version != 1 || h.OwnerKID != kid {
		t.Fatalf("initial head wrong: %+v ok=%v", h, ok)
	}

	// Same name, no change → no version bump.
	s.SetLocal("op-X", "active", "alice", []string{"10.0.0.0/24"})
	if h2, _ := s.Local(); h2.Version != 1 {
		t.Fatalf("unchanged SetLocal bumped version to %d", h2.Version)
	}

	// Same name, changed scope → version bumps, owner preserved.
	s.SetLocal("op-X", "active", "alice", []string{"10.0.0.0/24", "10.0.1.0/24"})
	h3, _ := s.Local()
	if h3.Version != 2 || h3.OwnerKID != kid {
		t.Fatalf("in-place change: want v2 same owner, got %+v", h3)
	}

	// Different name → fresh v1.
	s.SetLocal("op-Y", "active", "alice", nil)
	if h4, _ := s.Local(); h4.Version != 1 || h4.Name != "op-Y" {
		t.Fatalf("new engagement not reset to v1: %+v", h4)
	}

	// Empty name clears.
	s.SetLocal("", "", "", nil)
	if _, ok := s.Local(); ok {
		t.Fatal("empty name did not clear local head")
	}
}
