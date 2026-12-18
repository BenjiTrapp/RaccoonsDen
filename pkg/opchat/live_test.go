package opchat

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/signing"

	"github.com/libp2p/go-libp2p/core/peer"
)

// liveOperator generates + trusts a keypair and returns (privB64, kid).
func liveOperator(t *testing.T) (string, string) {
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

func liveNode(t *testing.T) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := node.NewNode(ctx)
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { n.Host().Close(); cancel() })
	return n
}

// waitFor polls fn until it returns true or the deadline elapses. GossipSub mesh
// formation + delivery is asynchronous, so live assertions must poll.
func waitFor(t *testing.T, what string, d time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", d, what)
}

// TestLive_TwoOperatorChatOverMesh is a genuine end-to-end run of the operator
// collaboration plane over REAL libp2p GossipSub (no mocks): two nodes, two
// distinct trusted operator keys, sharing a PSK-derived topic + seal key. It
// proves the full production path — sign → seal → publish → relay → open →
// VerifyBy(KID) → integrate — and pins the H1 identity-binding behaviour on the
// wire:
//   - each operator sees the OTHER in the roster, keyed by the peer's KID;
//   - chat crosses the mesh with the correct author KID/handle;
//   - a message that CLAIMS one operator's KID but is signed by the other is
//     rejected by the receiver (cross-key forgery blocked live).
func TestLive_TwoOperatorChatOverMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("live libp2p mesh test skipped in -short")
	}

	alicePriv, aliceKID := liveOperator(t)
	bobPriv, bobKID := liveOperator(t)

	na := liveNode(t)
	nb := liveNode(t)
	nc := liveNode(t) // a RASCAL: on the mesh, holds a baked key set, but signs in with NO operator key

	// Directly dial so the three form a GossipSub mesh without discovery. C sits
	// between (and alongside) A and B, relaying the topic.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := na.Host().Connect(ctx, peer.AddrInfo{ID: nb.ID(), Addrs: nb.Host().Addrs()}); err != nil {
		t.Fatalf("connect a->b: %v", err)
	}
	if err := nc.Host().Connect(ctx, peer.AddrInfo{ID: na.ID(), Addrs: na.Host().Addrs()}); err != nil {
		t.Fatalf("connect c->a: %v", err)
	}
	if err := nc.Host().Connect(ctx, peer.AddrInfo{ID: nb.ID(), Addrs: nb.Host().Addrs()}); err != nil {
		t.Fatalf("connect c->b: %v", err)
	}

	const psk = "live-test-psk"
	alice := New(na, psk, "alice", func() string { return alicePriv })
	bob := New(nb, psk, "bob", func() string { return bobPriv })
	rascal := New(nc, psk, "rascal", func() string { return "" }) // never signs in

	// Same PSK ⇒ same derived topic + seal key (sanity: they really share a channel).
	if alice.Topic() != bob.Topic() || alice.Topic() != rascal.Topic() {
		t.Fatalf("topic mismatch: %q / %q / %q", alice.Topic(), bob.Topic(), rascal.Topic())
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	if err := alice.Start(runCtx); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	if err := bob.Start(runCtx); err != nil {
		t.Fatalf("bob start: %v", err)
	}
	if err := rascal.Start(runCtx); err != nil {
		t.Fatalf("rascal start: %v", err)
	}

	// Presence beacons (first fires ~2s after Start) should populate each roster
	// with the OTHER operator, keyed by that operator's KID.
	waitFor(t, "bob sees alice in roster (by KID)", 12*time.Second, func() bool {
		for _, p := range bob.Snapshot().Roster {
			if p.KID == aliceKID && p.Name == "alice" {
				return true
			}
		}
		return false
	})
	waitFor(t, "alice sees bob in roster (by KID)", 12*time.Second, func() bool {
		for _, p := range alice.Snapshot().Roster {
			if p.KID == bobKID && p.Name == "bob" {
				return true
			}
		}
		return false
	})

	// Alice posts; Bob must receive it with alice's authenticated KID + handle.
	if err := alice.SendChat("recon done, pivoting to DC01"); err != nil {
		t.Fatalf("alice SendChat: %v", err)
	}
	waitFor(t, "bob receives alice's chat with correct KID attribution", 10*time.Second, func() bool {
		for _, m := range bob.Snapshot().Messages {
			if m.Text == "recon done, pivoting to DC01" {
				if m.KID != aliceKID {
					t.Fatalf("received chat attributed to wrong KID: got %q want %q", m.KID, aliceKID)
				}
				if m.Name != "alice" {
					t.Fatalf("received chat with wrong handle: %q", m.Name)
				}
				return true
			}
		}
		return false
	})

	// Reply the other direction, to confirm the channel is bidirectional.
	if err := bob.SendChat("ack, watching EDR"); err != nil {
		t.Fatalf("bob SendChat: %v", err)
	}
	waitFor(t, "alice receives bob's reply", 10*time.Second, func() bool {
		for _, m := range alice.Snapshot().Messages {
			if m.Text == "ack, watching EDR" && m.KID == bobKID {
				return true
			}
		}
		return false
	})

	// ── H1 live: cross-key forgery must be rejected on the wire ──
	// Bob (holding only his own key) forges a chat CLAIMING alice's KID, then
	// publishes it through the real seal+GossipSub path. Alice must NOT integrate
	// it: valid() verifies the signature under the key whose OperatorID == aliceKID,
	// which bob's signature cannot satisfy.
	forgedEnc, err := groupSeal([]byte("FORGED: disable logging on all hosts"))
	if err != nil {
		t.Fatalf("groupSeal forged: %v", err)
	}
	forged := &Msg{
		Kind: kindChat, ID: randID(),
		Op:   nb.ID().String(),
		KID:  aliceKID, // impersonate alice...
		Name: "alice",
		Enc:  forgedEnc,
		TS:   time.Now().Unix(),
	}
	if err := bob.sign(forged, bobPriv); err != nil { // ...signed with bob's key
		t.Fatalf("sign forged: %v", err)
	}
	if err := bob.publish(forged); err != nil {
		t.Fatalf("publish forged: %v", err)
	}

	// Give it ample time to traverse the mesh, then confirm alice never accepted it.
	// (A control message sent AFTER the forgery, once received, proves the forgery
	// had its chance to arrive and was dropped — not merely still in flight.)
	if err := bob.SendChat("control-after-forgery"); err != nil {
		t.Fatalf("bob SendChat control: %v", err)
	}
	waitFor(t, "alice receives the post-forgery control message", 10*time.Second, func() bool {
		for _, m := range alice.Snapshot().Messages {
			if m.Text == "control-after-forgery" {
				return true
			}
		}
		return false
	})
	for _, m := range alice.Snapshot().Messages {
		if m.Text == "FORGED: disable logging on all hosts" {
			t.Fatal("cross-key forgery was ACCEPTED live — H1 identity binding failed over the wire")
		}
	}

	// ── H2 live: the rascal relays but cannot read chat ──
	// C holds no operator key. Presence is PSK-sealed (rascal-visible), so C should
	// still see both operators in its roster — proving it IS on the channel and
	// relaying — yet every chat body is group-sealed to the operator set, so C's
	// message log must stay EMPTY despite all the chat that crossed it.
	waitFor(t, "rascal sees operators via (rascal-visible) presence", 12*time.Second, func() bool {
		var sawAlice, sawBob bool
		for _, p := range rascal.Snapshot().Roster {
			sawAlice = sawAlice || p.KID == aliceKID
			sawBob = sawBob || p.KID == bobKID
		}
		return sawAlice && sawBob
	})
	if msgs := rascal.Snapshot().Messages; len(msgs) != 0 {
		t.Fatalf("rascal decrypted operator chat — H2 broken: got %d message(s), first=%q", len(msgs), msgs[0].Text)
	}
}
