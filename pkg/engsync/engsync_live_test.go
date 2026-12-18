package engsync

import (
	"context"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/peer"
)

// liveNode spins up a real, ephemeral libp2p node (no PSK ⇒ both peers derive
// the same default engsync protocol id) and tears it down at test end.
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

// waitFor polls fn until it returns true or the deadline elapses. Stream dials
// and the reconcile tick are asynchronous, so live assertions must poll.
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

func peerStatusFor(st Status, kid string) (PeerStatus, bool) {
	for _, p := range st.Peers {
		if p.SenderKID == kid {
			return p, true
		}
	}
	return PeerStatus{}, false
}

// TestLive_HeadSyncAndAdoptOverMesh is an end-to-end run of the engagement-sync
// plane over REAL libp2p streams (no mocks): two nodes, two distinct trusted
// operator keys, directly connected. It proves the full production path —
// SetLocal → event push → dial → NewStream(ProtocolID) → writeFrame → peer
// handleStream → integrate → reply → integrate — and then that Adopt drives the
// two operators to the shared in-sync fixed state, live:
//
//   - alice sets a head; bob (no local engagement) sees it over the mesh,
//     classified no-local, owned by alice's KID;
//   - bob adopts it (inheriting alice's owner) and both directions converge to
//     in-sync with mismatch cleared.
func TestLive_HeadSyncAndAdoptOverMesh(t *testing.T) {
	if testing.Short() {
		t.Skip("live libp2p stream test skipped in -short")
	}

	alicePriv, aliceKID := newTrustedOperator(t)
	bobPriv, bobKID := newTrustedOperator(t)

	na := liveNode(t)
	nb := liveNode(t)

	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dcancel()
	if err := na.Host().Connect(dctx, peer.AddrInfo{ID: nb.ID(), Addrs: nb.Host().Addrs()}); err != nil {
		t.Fatalf("connect a->b: %v", err)
	}

	alice := New(na, func() string { return alicePriv }, func() []peer.ID { return []peer.ID{nb.ID()} })
	bob := New(nb, func() string { return bobPriv }, func() []peer.ID { return []peer.ID{na.ID()} })

	// Both ends must derive the SAME stream protocol id or NewStream never opens.
	if alice.ProtocolID() != bob.ProtocolID() {
		t.Fatalf("protocol id mismatch: %q vs %q", alice.ProtocolID(), bob.ProtocolID())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := alice.Start(ctx); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	if err := bob.Start(ctx); err != nil {
		t.Fatalf("bob start: %v", err)
	}

	// Alice activates an engagement; the event push dials bob immediately (the
	// 3s reconcile tick is the backstop). Bob has none — a one-directional
	// advertisement (bob can't build a hello with no local head).
	alice.SetLocal("op-live", "active", "alice", []string{"10.0.0.0/24"})

	waitFor(t, "bob sees alice's head over the mesh", 15*time.Second, func() bool {
		p, ok := peerStatusFor(bob.SnapshotStatus(), aliceKID)
		return ok && p.Engagement == "op-live" && p.OwnerKID == aliceKID && p.Class == ClassNoLocal
	})

	// Bob adopts alice's engagement — inherits her owner, reaching the fixed state.
	adopted, ok := bob.Adopt("op-live")
	if !ok {
		t.Fatal("bob.Adopt(op-live) returned false despite a known peer head")
	}
	if adopted.OwnerKID != aliceKID {
		t.Fatalf("adopted owner = %s, want alice %s", adopted.OwnerKID, aliceKID)
	}

	// Both directions converge to in-sync: bob now advertises the adopted head,
	// so alice sees bob in-sync, and bob classifies alice in-sync too.
	waitFor(t, "alice sees bob in-sync after adopt", 15*time.Second, func() bool {
		st := alice.SnapshotStatus()
		p, ok := peerStatusFor(st, bobKID)
		return ok && p.Class == ClassInSync && !st.Mismatch && st.InSync >= 1
	})
	waitFor(t, "bob classifies alice in-sync after adopt", 15*time.Second, func() bool {
		st := bob.SnapshotStatus()
		p, ok := peerStatusFor(st, aliceKID)
		return ok && p.Class == ClassInSync && !st.Mismatch
	})
}
