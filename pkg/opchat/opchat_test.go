package opchat

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/signing"
)

// newTrustedOperator generates an Ed25519 keypair, registers the public half as a
// trusted operator key (as build-time tooling / sign-in would), and returns the
// base64 private key for signing plus that key's OperatorID (KID) — the
// authenticated identity a signed message must now carry (see H1 fix).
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

// freshEd25519 generates a keypair WITHOUT trusting it — an outsider / non-recipient
// (e.g. a rascal that holds no operator key). Returns (privB64, kid).
func freshEd25519(t *testing.T) (privB64, kid string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv), signing.OperatorID(base64.StdEncoding.EncodeToString(pub))
}

func TestSealOpenRoundtrip(t *testing.T) {
	oc := &OpChat{sealed: true, sealKey: keyderiv.Key32("hunter2", "opchat")}
	pt := []byte(`{"k":"chat","t":"hello mesh"}`)

	sealed, err := oc.seal(pt)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if string(sealed) == string(pt) {
		t.Fatal("sealed output equals plaintext")
	}
	got, ok := oc.open(sealed)
	if !ok {
		t.Fatal("open failed on our own seal")
	}
	if string(got) != string(pt) {
		t.Fatalf("roundtrip mismatch: %q != %q", got, pt)
	}

	// A different PSK must not open it.
	other := &OpChat{sealed: true, sealKey: keyderiv.Key32("different", "opchat")}
	if _, ok := other.open(sealed); ok {
		t.Fatal("payload opened under the wrong PSK-derived key")
	}
	// Garbage / too-short input is rejected, not a panic.
	if _, ok := oc.open([]byte("short")); ok {
		t.Fatal("open accepted truncated input")
	}
}

// TestSecurity_IdentityBindingRejectsCrossKeyForgery pins the H1 fix (see
// docs/MULTI_OPERATOR.md §3a): per-operator identity binding. valid() now verifies a
// message's signature against the ONE trusted key whose OperatorID == m.KID
// (signing.VerifyBy), not merely "any trusted key". So a holder of one operator key
// can no longer author under another operator's identity: forging a message that
// claims the VICTIM's KID while signed with the ATTACKER's key must be REJECTED.
// (This test replaces the earlier PoC that documented the pre-fix weakness.)
func TestSecurity_IdentityBindingRejectsCrossKeyForgery(t *testing.T) {
	attackerPriv, _ := newTrustedOperator(t) // the ONLY key the attacker controls
	_, victimKID := newTrustedOperator(t)    // victim's key: trusted, but attacker lacks the private half
	oc := &OpChat{}

	enc, err := groupSeal([]byte("approved: exfil the DB"))
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}

	// Attacker forges a well-formed wire chat impersonating the victim — claiming the
	// victim's KID (and node id) — but can only sign with their OWN key.
	forged := &Msg{
		Kind: kindChat, ID: "forge1",
		Op:   "12D3KooWVictimNodeIdentity",
		KID:  victimKID, // claim the victim's authenticated identity...
		Name: "victim",
		Enc:  enc,
		TS:   time.Now().Unix(),
	}
	if err := oc.sign(forged, attackerPriv); err != nil { // ...but sign with attacker's key
		t.Fatalf("sign: %v", err)
	}
	if oc.valid(forged) {
		t.Fatal("cross-identity forgery ACCEPTED: a message claiming another operator's " +
			"KID but signed with a different key must be rejected (H1 identity binding)")
	}

	// Sanity: the attacker CAN still author honestly under their own identity — but to
	// do so they must claim their own KID, which the forgery above did not.
	honest := &Msg{Kind: kindChat, ID: "ok1", Op: "attackerNode", Enc: enc, TS: time.Now().Unix()}
	honest.KID, _ = signing.OperatorIDForPrivate(attackerPriv)
	if err := oc.sign(honest, attackerPriv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !oc.valid(honest) {
		t.Fatal("honestly-signed message under the author's own KID was rejected")
	}
}

func TestValidRequiresTrustedSignature(t *testing.T) {
	priv, kid := newTrustedOperator(t)
	oc := &OpChat{}

	enc, err := groupSeal([]byte("hi"))
	if err != nil {
		t.Fatalf("groupSeal: %v", err)
	}
	// A chat on the wire carries its body encrypted in Enc, with Text empty.
	m := &Msg{Kind: kindChat, ID: "abc", Op: "op1", KID: kid, Name: "alice", Enc: enc, TS: time.Now().Unix()}
	if err := oc.sign(m, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !oc.valid(m) {
		t.Fatal("validly-signed message rejected")
	}

	// Tampering with any signed field invalidates it.
	tampered := *m
	tampered.Name = "mallory"
	if oc.valid(&tampered) {
		t.Fatal("tampered name still validated")
	}

	// Unsigned message is rejected (fail-closed).
	unsigned := *m
	unsigned.Sig = ""
	if oc.valid(&unsigned) {
		t.Fatal("unsigned message accepted")
	}

	// Missing KID is rejected (identity binding requires it).
	noKID := *m
	noKID.KID = ""
	if oc.valid(&noKID) {
		t.Fatal("message without a KID accepted")
	}

	// A KID not matching the signing key is rejected (no trusted key has that id, or
	// the signature won't verify under the claimed one).
	wrongKID := *m
	wrongKID.KID = "deadbeefdeadbeef"
	if oc.valid(&wrongKID) {
		t.Fatal("message with a mismatched KID accepted")
	}

	// H2 wire shape: a chat MUST carry an encrypted body and MUST NOT smuggle a
	// plaintext Text. Both violations are rejected (even with an otherwise-valid sig
	// they can't be, since signable() covers Enc/Text — this pins the shape guard).
	noEnc := &Msg{Kind: kindChat, ID: "ne", Op: "op1", KID: kid, Name: "alice", TS: time.Now().Unix()}
	_ = oc.sign(noEnc, priv)
	if oc.valid(noEnc) {
		t.Fatal("chat without an encrypted body accepted")
	}
	plainSmuggle := &Msg{Kind: kindChat, ID: "ps", Op: "op1", KID: kid, Name: "alice", Enc: enc, Text: "leak", TS: time.Now().Unix()}
	_ = oc.sign(plainSmuggle, priv)
	if oc.valid(plainSmuggle) {
		t.Fatal("chat carrying plaintext Text on the wire accepted")
	}

	// Unknown kind / empty fields rejected.
	if oc.valid(&Msg{Kind: "bogus", ID: "x", Op: "y", KID: kid, Sig: m.Sig}) {
		t.Fatal("unknown kind accepted")
	}

	// Stale/replayed far in the past is rejected even with a good sig.
	old := &Msg{Kind: kindChat, ID: "old", Op: "op1", KID: kid, Name: "alice", Enc: enc, TS: time.Now().Add(-2 * pastSkew).Unix()}
	_ = oc.sign(old, priv)
	if oc.valid(old) {
		t.Fatal("stale message accepted (replay guard failed)")
	}
}

func TestIntegrateDedupAndRoster(t *testing.T) {
	oc := &OpChat{seen: map[string]int64{}, roster: map[string]Presence{}}
	now := time.Now().Unix()

	m := Msg{Kind: kindChat, ID: "m1", Op: "opA", KID: "kidA", Name: "alice", Text: "one", TS: now}
	oc.integrate(m, false)
	oc.integrate(m, false) // duplicate id — must be ignored

	// Read the backing state directly: Snapshot() needs a live node (node.ID()),
	// which this node-less unit test deliberately does not construct.
	if got := len(oc.log); got != 1 {
		t.Fatalf("dedup failed: want 1 message, got %d", got)
	}

	// Presence from another operator populates the roster without adding a chat line.
	oc.integrate(Msg{Kind: kindPresence, ID: "p1", Op: "opB", KID: "kidB", Name: "bob", TS: now}, false)
	if len(oc.log) != 1 {
		t.Fatalf("presence leaked into chat log: %d messages", len(oc.log))
	}
	// roster: kidA (from chat) + kidB (from presence) — keyed by authenticated identity.
	if len(oc.roster) != 2 {
		t.Fatalf("roster want 2 operators, got %d", len(oc.roster))
	}
	if oc.roster["kidB"].Name != "bob" {
		t.Fatalf("roster name mismatch: %+v", oc.roster["kidB"])
	}
}

// TestRosterKeyedByIdentity pins that the roster is keyed by KID, not the
// self-declared node id: two beacons carrying the SAME operator identity but
// different Op values occupy ONE slot (the latest wins), so an operator cannot
// inflate their presence or squat multiple roster rows by rotating node ids.
func TestRosterKeyedByIdentity(t *testing.T) {
	oc := &OpChat{seen: map[string]int64{}, roster: map[string]Presence{}}
	now := time.Now().Unix()

	oc.integrate(Msg{Kind: kindPresence, ID: "p1", Op: "nodeX", KID: "kidA", Name: "alice", TS: now}, false)
	oc.integrate(Msg{Kind: kindPresence, ID: "p2", Op: "nodeY", KID: "kidA", Name: "alice", TS: now + 1}, false)

	if len(oc.roster) != 1 {
		t.Fatalf("same identity split across roster slots: want 1, got %d", len(oc.roster))
	}
	if oc.roster["kidA"].Op != "nodeY" {
		t.Fatalf("latest beacon did not win: %+v", oc.roster["kidA"])
	}
}

func TestRosterTTLPruning(t *testing.T) {
	oc := &OpChat{seen: map[string]int64{}, roster: map[string]Presence{}}
	now := time.Now().Unix()
	oc.roster["fresh"] = Presence{Op: "fresh", Name: "f", LastSeen: now}
	oc.roster["stale"] = Presence{Op: "stale", Name: "s", LastSeen: now - int64(presenceTTL/time.Second) - 10}

	live := oc.rosterLocked(now)
	if len(live) != 1 || live[0].Op != "fresh" {
		t.Fatalf("TTL pruning failed: %+v", live)
	}
	if _, ok := oc.roster["stale"]; ok {
		t.Fatal("stale entry not removed from backing map")
	}
}

func TestNameAccessor(t *testing.T) {
	// Name() exposes the resolved handle used to attribute notes/audit entries.
	if got := (&OpChat{name: "alice"}).Name(); got != "alice" {
		t.Fatalf("Name() = %q, want alice", got)
	}
	// shortID (the blank --op-name fallback New applies) yields a compact, non-empty
	// handle derived from the node id.
	full := "12D3KooWLongPeerIdentifierThatWouldBeUnwieldyAsAHandle"
	sh := shortID(full)
	if sh == "" || len(sh) >= len(full) {
		t.Fatalf("shortID(%q) = %q, want a shorter non-empty handle", full, sh)
	}
}

func TestLogRingCap(t *testing.T) {
	oc := &OpChat{seen: map[string]int64{}, roster: map[string]Presence{}}
	now := time.Now().Unix()
	for i := 0; i < logCap+50; i++ {
		oc.integrate(Msg{Kind: kindChat, ID: randID(), Op: "opA", Name: "a", Text: "x", TS: now}, false)
	}
	if len(oc.log) != logCap {
		t.Fatalf("log ring not capped: want %d, got %d", logCap, len(oc.log))
	}
}
