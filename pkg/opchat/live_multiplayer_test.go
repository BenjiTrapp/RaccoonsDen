package opchat

import (
	"context"
	"testing"
	"time"

	"internal/sync-mesh/pkg/signing"

	"github.com/libp2p/go-libp2p/core/peer"
)

// TestLive_SealRotationFollowsAcrossMesh is the end-to-end proof of M2 over REAL
// libp2p GossipSub: the operator-chat outer seal key follows a live mesh PSK
// rotation, honouring the grace window, WITHOUT re-joining the (PSK-derived) topic.
//
// Two operators boot on the same PSK (same derived topic + seal key) and chat. Then
// bob applies a rotation (RotateSeal) — exactly what the protocol rotation callback
// does on a live rotate-psk. Because the topic is NOT re-derived (the documented
// rest-gap), the mesh stays connected, and:
//   - while alice has NOT yet rotated, her frames still seal under the OUTGOING key;
//     bob decrypts them via his grace (previous) key → chat keeps flowing;
//   - once alice rotates too, her frames seal under the NEW key; bob decrypts via his
//     current key.
//
// This is the wire-level companion to the unit test TestRotateSeal_FollowsRotationWithGrace.
func TestLive_SealRotationFollowsAcrossMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("live libp2p mesh test skipped in -short")
	}

	alicePriv, _ := liveOperator(t)
	bobPriv, bobKID := liveOperator(t)

	na := liveNode(t)
	nb := liveNode(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := na.Host().Connect(ctx, peer.AddrInfo{ID: nb.ID(), Addrs: nb.Host().Addrs()}); err != nil {
		t.Fatalf("connect a->b: %v", err)
	}

	const psk1, psk2 = "rotation-live-psk-1", "rotation-live-psk-2"
	alice := New(na, psk1, "alice", func() string { return alicePriv })
	bob := New(nb, psk1, "bob", func() string { return bobPriv })
	if alice.Topic() != bob.Topic() {
		t.Fatalf("topic mismatch: %q / %q", alice.Topic(), bob.Topic())
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if err := alice.Start(runCtx); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	if err := bob.Start(runCtx); err != nil {
		t.Fatalf("bob start: %v", err)
	}

	// Wait for the topic mesh to form (presence delivered) before publishing chat —
	// GossipSub drops publishes made before the topic's peering is established.
	waitFor(t, "bob sees alice in roster (topic mesh formed)", 12*time.Second, func() bool {
		for _, p := range bob.Snapshot().Roster {
			if p.Name == "alice" {
				return true
			}
		}
		return false
	})

	// Baseline: a pre-rotation chat crosses under the original seal key.
	if err := alice.SendChat("before rotation"); err != nil {
		t.Fatalf("alice SendChat pre: %v", err)
	}
	waitFor(t, "bob receives the pre-rotation chat", 10*time.Second, func() bool {
		return bobHasText(bob, "before rotation")
	})

	// Bob applies the rotation with a generous grace window (as protocol.applyRotation
	// → RotateSeal would). Alice has NOT rotated yet — she still seals under psk1.
	bob.RotateSeal(psk2, time.Now(), 2*time.Minute)

	// Alice (still on the OUTGOING key) posts. Bob must decrypt it via his GRACE key —
	// the topic did not change, so the message still arrives; only the seal key differs.
	if err := alice.SendChat("during grace (alice not yet rotated)"); err != nil {
		t.Fatalf("alice SendChat during grace: %v", err)
	}
	waitFor(t, "bob decrypts alice's outgoing-key chat via the grace window", 10*time.Second, func() bool {
		return bobHasText(bob, "during grace (alice not yet rotated)")
	})

	// Now alice rotates too: both are on the NEW key. Her next frame seals under psk2 and
	// bob decrypts it with his CURRENT key.
	alice.RotateSeal(psk2, time.Now(), 2*time.Minute)
	if err := alice.SendChat("after rotation"); err != nil {
		t.Fatalf("alice SendChat post: %v", err)
	}
	waitFor(t, "bob decrypts alice's new-key chat via the current key", 10*time.Second, func() bool {
		return bobHasText(bob, "after rotation")
	})

	// Sanity: bob is still a live, correctly-attributed operator throughout (his own
	// identity is unchanged by the seal rotation).
	if kid, err := signing.OperatorIDForPrivate(bobPriv); err != nil || kid != bobKID {
		t.Fatalf("bob KID drifted: got %q err %v want %q", kid, err, bobKID)
	}
}

// TestLive_VerifiedLabelsAcrossMesh is the end-to-end proof of M1: a key-bound
// operator label (signing.OperatorLabel) OVERRIDES the self-reported --op-name over
// the wire, so a peer displays the VERIFIED handle for an authenticated KID — not
// whatever name the sender put on the wire.
//
// Both operators run with a self-reported handle that DIFFERS from their registered
// label; the receiver must resolve each to the label and mark it verified, in both
// the roster and the chat log.
func TestLive_VerifiedLabelsAcrossMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("live libp2p mesh test skipped in -short")
	}

	alicePriv, aliceKID := liveOperator(t)
	bobPriv, bobKID := liveOperator(t)
	// Register key-bound labels that DIFFER from the self-reported handles below.
	signing.AddOperatorLabel(aliceKID, "alice-verified")
	signing.AddOperatorLabel(bobKID, "bob-verified")

	na := liveNode(t)
	nb := liveNode(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := na.Host().Connect(ctx, peer.AddrInfo{ID: nb.ID(), Addrs: nb.Host().Addrs()}); err != nil {
		t.Fatalf("connect a->b: %v", err)
	}

	const psk = "verified-labels-live-psk"
	// Self-reported names that a naive display would show — and that M1 must override.
	alice := New(na, psk, "alice-selfreport", func() string { return alicePriv })
	bob := New(nb, psk, "bob-selfreport", func() string { return bobPriv })

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if err := alice.Start(runCtx); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	if err := bob.Start(runCtx); err != nil {
		t.Fatalf("bob start: %v", err)
	}

	// Roster: bob must see alice under her VERIFIED label, marked verified — even though
	// alice self-reported "alice-selfreport" on the wire.
	waitFor(t, "bob sees alice's verified label in the roster", 12*time.Second, func() bool {
		for _, p := range bob.Snapshot().Roster {
			if p.KID == aliceKID {
				if p.Name != "alice-verified" || !p.Verified {
					return false
				}
				return true
			}
		}
		return false
	})

	// Chat log: an authored message is likewise displayed under the verified label.
	if err := alice.SendChat("labelled chat"); err != nil {
		t.Fatalf("alice SendChat: %v", err)
	}
	waitFor(t, "bob receives the chat under alice's verified label", 10*time.Second, func() bool {
		for _, m := range bob.Snapshot().Messages {
			if m.Text == "labelled chat" && m.KID == aliceKID {
				if m.Name != "alice-verified" || !m.Verified {
					t.Fatalf("chat displayed under %q (verified=%v), want alice-verified/true", m.Name, m.Verified)
				}
				return true
			}
		}
		return false
	})
}

// TestLive_SnapshotResolvesAndScrubs pins the Snapshot poll payload the UI/controller
// reads: it must (a) drop the signature and ciphertext from every message (noise /
// never leak the sealed body), (b) resolve each author's DISPLAY handle from the
// authenticated KID (M1), recomputing Verified so a value smuggled on the wire is
// ignored, and (c) stamp "me" with this node's own authenticated KID + verified label
// when signed in. A single node is enough — Snapshot reads local state, no mesh.
func TestLive_SnapshotResolvesAndScrubs(t *testing.T) {
	if testing.Short() {
		t.Skip("live libp2p node test skipped in -short")
	}

	selfPriv, selfKID := liveOperator(t)
	signing.AddOperatorLabel(selfKID, "self-label")
	_, peerKID := liveOperator(t)
	signing.AddOperatorLabel(peerKID, "peer-label")

	n := liveNode(t)
	oc := New(n, "snapshot-live-psk", "self-selfreport", func() string { return selfPriv })

	// Integrate a chat from a peer whose Sig/Enc are populated and whose self-reported
	// Name lies ("impostor"); integrate() does not validate (that is consume's job) — we
	// exercise Snapshot's resolution/scrub layer directly.
	oc.integrate(Msg{
		Kind: kindChat, ID: "sc1", Op: "peerNode", KID: peerKID,
		Name: "impostor", Text: "decrypted body", Enc: "should-be-scrubbed",
		Sig: "should-be-scrubbed", TS: time.Now().Unix(),
	}, false)

	snap := oc.Snapshot()

	if !snap.Signed {
		t.Fatal("Snapshot.Signed should be true for a signed-in operator")
	}
	// "me" carries this node's own authenticated identity + verified label.
	if snap.Me.KID != selfKID {
		t.Fatalf("Me.KID = %q, want %q", snap.Me.KID, selfKID)
	}
	if snap.Me.Name != "self-label" || !snap.Me.Verified {
		t.Fatalf("Me resolved to (%q, verified=%v), want (self-label, true)", snap.Me.Name, snap.Me.Verified)
	}

	if len(snap.Messages) != 1 {
		t.Fatalf("want 1 message in snapshot, got %d", len(snap.Messages))
	}
	m := snap.Messages[0]
	if m.Sig != "" || m.Enc != "" {
		t.Fatalf("snapshot leaked sig/enc: sig=%q enc=%q", m.Sig, m.Enc)
	}
	if m.Text != "decrypted body" {
		t.Fatalf("snapshot dropped the plaintext body: %q", m.Text)
	}
	// The peer's self-reported "impostor" handle must be overridden by its verified label.
	if m.Name != "peer-label" || !m.Verified {
		t.Fatalf("message resolved to (%q, verified=%v), want (peer-label, true)", m.Name, m.Verified)
	}
}

// bobHasText reports whether bob's chat log contains a message with the given text.
func bobHasText(bob *OpChat, text string) bool {
	for _, m := range bob.Snapshot().Messages {
		if m.Text == text {
			return true
		}
	}
	return false
}
