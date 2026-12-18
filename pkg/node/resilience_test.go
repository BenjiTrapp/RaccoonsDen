package node

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	"github.com/multiformats/go-multiaddr"
)

// newTestNode builds a real libp2p-backed node on a random TCP port with no
// discovery, for exercising the mesh-resilience surface (bridge tagging,
// partition detection, relay candidate selection).
func newTestNode(t *testing.T) (*Node, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	n, err := NewNode(ctx, NodeConfig{})
	if err != nil {
		cancel()
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() {
		n.Host().Close()
		cancel()
	})
	return n, cancel
}

// ── Sprint 1.2: bridge pinning ────────────────────────────────────────────

func TestBridge_MarkUnmark(t *testing.T) {
	n, _ := newTestNode(t)
	p := peer.ID("bridge-peer-1")

	if n.IsBridge(p) {
		t.Fatal("peer should not be a bridge initially")
	}
	n.MarkBridge(p)
	if !n.IsBridge(p) {
		t.Fatal("peer should be a bridge after MarkBridge")
	}
	if got := n.Bridges(); len(got) != 1 || got[0] != p {
		t.Fatalf("Bridges() = %v, want [%s]", got, p)
	}
	// ConnManager should carry the weight tag.
	if ti := n.Host().ConnManager().GetTagInfo(p); ti == nil || ti.Tags[bridgeTag] != bridgeWeight {
		t.Fatalf("expected ConnManager tag %s=%d, got %+v", bridgeTag, bridgeWeight, ti)
	}

	n.UnmarkBridge(p)
	if n.IsBridge(p) {
		t.Fatal("peer should not be a bridge after UnmarkBridge")
	}
	if len(n.Bridges()) != 0 {
		t.Fatal("Bridges() should be empty after unmark")
	}
}

func TestBridge_Idempotent(t *testing.T) {
	n, _ := newTestNode(t)
	p := peer.ID("bridge-peer-2")
	n.MarkBridge(p)
	n.MarkBridge(p)
	if len(n.Bridges()) != 1 {
		t.Fatalf("duplicate MarkBridge should not double-count, got %d", len(n.Bridges()))
	}
}

func TestBridge_IgnoresSelf(t *testing.T) {
	n, _ := newTestNode(t)
	n.MarkBridge(n.ID())
	if len(n.Bridges()) != 0 {
		t.Fatal("marking self as a bridge should be a no-op")
	}
}

func TestBridge_MarkAddr(t *testing.T) {
	n, _ := newTestNode(t)
	// A well-formed /p2p/ multiaddr with a valid (other) peer ID.
	addr := "/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWGQmdpzHXCqLwtktnybpccQrarLDW2AS2GxWkAV7DBoVP"
	pid, err := n.MarkBridgeAddr(addr)
	if err != nil {
		t.Fatalf("MarkBridgeAddr: %v", err)
	}
	if !n.IsBridge(pid) {
		t.Fatal("peer from MarkBridgeAddr should be pinned")
	}
	if _, err := n.MarkBridgeAddr("not-a-multiaddr"); err == nil {
		t.Fatal("MarkBridgeAddr should reject a malformed address")
	}
}

// ── Sprint 1.3: partition detection + healing ──────────────────────────────

func TestPartition_DetectsIsolation(t *testing.T) {
	n, _ := newTestNode(t)
	h := NewPartitionHealer(n, 1)
	// A fresh node with zero connected peers is, by definition, partitioned.
	if !h.Partitioned() {
		t.Fatal("a node with no peers should be reported partitioned")
	}
}

func TestPartition_HealAfterConfirm(t *testing.T) {
	n, _ := newTestNode(t)
	h := NewPartitionHealer(n, 1)

	var healed int
	h.AddHealer(func(context.Context) { healed++ })

	ctx := context.Background()
	// First observation: suspected, below the confirm threshold — no heal yet.
	h.check(ctx)
	if healed != 0 {
		t.Fatalf("heal fired too early after %d check(s)", 1)
	}
	// Second observation confirms the partition and fires healers.
	h.check(ctx)
	if healed != 1 {
		t.Fatalf("expected 1 heal after confirm, got %d", healed)
	}
}

func TestPartition_RecoveryResetsCounter(t *testing.T) {
	a, _ := newTestNode(t)
	b, _ := newTestNode(t)

	h := NewPartitionHealer(a, 1)
	// Isolated: one suspected observation accrues.
	h.check(context.Background())
	if h.consecutive != 1 {
		t.Fatalf("expected consecutive=1 while isolated, got %d", h.consecutive)
	}

	// Connect a to b so a now has a live peer and is no longer partitioned.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Host().Connect(ctx, peer.AddrInfo{ID: b.ID(), Addrs: b.Host().Addrs()}); err != nil {
		t.Fatalf("connect a->b: %v", err)
	}
	if h.Partitioned() {
		t.Fatal("node with a connected peer should not be partitioned")
	}
	// A healthy check resets the debounce counter.
	h.check(context.Background())
	if h.consecutive != 0 {
		t.Fatalf("expected consecutive reset to 0 after recovery, got %d", h.consecutive)
	}
}

// ── Sprint 1.1: relay candidate selection ──────────────────────────────────

func TestRelayFinder_NilHostYieldsNothing(t *testing.T) {
	rf := newRelayFinder()
	ch := rf.peerSource(context.Background(), 4)
	if _, ok := <-ch; ok {
		t.Fatal("peerSource with no host should yield a closed, empty channel")
	}
}

func TestRelayFinder_OffersHopCapablePeers(t *testing.T) {
	n, _ := newTestNode(t)
	rf := newRelayFinder()
	rf.setHost(n.Host())

	// A peer with a relay-hop protocol and an address is a candidate.
	relay := peer.ID("relay-peer")
	ma, _ := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	n.Host().Peerstore().AddAddr(relay, ma, peerstore.PermanentAddrTTL)
	if err := n.Host().Peerstore().AddProtocols(relay, protocol.ID(proto.ProtoIDv2Hop)); err != nil {
		t.Fatalf("AddProtocols: %v", err)
	}
	// A non-relay peer must not be offered.
	plain := peer.ID("plain-peer")
	n.Host().Peerstore().AddAddr(plain, ma, peerstore.PermanentAddrTTL)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got := map[peer.ID]bool{}
	for ai := range rf.peerSource(ctx, 8) {
		got[ai.ID] = true
	}
	if !got[relay] {
		t.Fatal("hop-capable peer should be offered as a relay candidate")
	}
	if got[plain] {
		t.Fatal("non-relay peer should not be offered")
	}
}

func TestRelayFinder_RespectsNumLimit(t *testing.T) {
	n, _ := newTestNode(t)
	rf := newRelayFinder()
	rf.setHost(n.Host())
	ma, _ := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	for _, id := range []peer.ID{"r1", "r2", "r3"} {
		n.Host().Peerstore().AddAddr(id, ma, peerstore.PermanentAddrTTL)
		_ = n.Host().Peerstore().AddProtocols(id, protocol.ID(proto.ProtoIDv2Hop))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	count := 0
	for range rf.peerSource(ctx, 2) {
		count++
	}
	if count > 2 {
		t.Fatalf("peerSource yielded %d, want <= 2", count)
	}
}
