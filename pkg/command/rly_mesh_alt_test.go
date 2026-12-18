//go:build relayalt && !nocap_lateral

package command

// THE REAL THING: a plain-TCP parent and an ACTUAL rly+tcp node on one host,
// meeting over 127.0.0.1.
//
// rly_mesh_test.go's untagged half can only use a second TCP node, because
// pkg/node refuses to build a relay mode without the relayalt tag. Here the
// sibling is the transport mode it will really run in — the bridge posture,
// with both legs — and it dials its parent over the loopback address
// pickLoopbackAddr chose, which is the exact sequence `rly deliver` sets up.
//
// THE MESH IS A ZERO *rlymesh.Mesh, and its limits are the ones pkg/node's own
// relayalt tests record for the same fixture: a real one needs a TURN
// allocation on public relay infrastructure and a credential fetch, neither of
// which belongs in a unit test. A zero Mesh answers Addr with "no allocation",
// which is exactly what a burst reports before its first Open — so what is
// under test here is the bridge's TCP leg reaching its parent while the relay
// leg is idle, which is the state the sibling is in for the first moments of
// its life and the state the pairing has to work in. The relay leg's own proof
// is pkg/rlymesh's live test, which stands up two real allocations.
//
// WHAT THIS ADDS over the untagged half: the sibling here is a node whose
// transport set really contains the relay transport, built the way the kit
// builds it, and the parent still needs nothing. If a future change made the
// bridge mode drop its TCP leg, or made a relay node refuse a loopback
// address, this test is what goes red — the untagged half cannot see either.

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
)

// zeroRlyMesh is the builder the sibling node is handed. It ignores the
// identity it is given, which a real builder must not do; nothing a zero Mesh
// answers depends on a key.
func zeroRlyMesh(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) {
	return &rlymesh.Mesh{}, nil
}

func TestRlyTCPSiblingJoinsATCPOnlyParentOverLoopback(t *testing.T) {
	// The multiaddr protocol is registered once per process, under a name
	// derived from the PSK. A repeat under the same PSK is benign; anything
	// else means another test in this binary registered its own.
	if err := rlymesh.Register(loopbackPSK); err != nil && !strings.Contains(err.Error(), "already") {
		t.Fatalf("rlymesh.Register: %v", err)
	}

	parent := tcpNode(t, loopbackPSK)
	addr, err := pickLoopbackAddr(parent.FullAddrs())
	if err != nil {
		t.Fatalf("pickLoopbackAddr(%v): %v", parent.FullAddrs(), err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sibling, err := node.NewNode(ctx, node.NodeConfig{
		Transport:   node.TransportRlyTCP,
		PSK:         loopbackPSK,
		RlyMeshFunc: zeroRlyMesh,
	})
	if err != nil {
		t.Fatalf("NewNode(rly+tcp): %v", err)
	}
	t.Cleanup(func() { _ = sibling.Host().Close() })

	// The bridge really did bind a TCP leg, or the loopback pairing below
	// would be testing nothing: a relay-ONLY node has no TCP transport at all,
	// which is why `rly deliver` forces -transport rly+tcp rather than
	// trusting the kit's bake.
	tcp := false
	for _, a := range sibling.Host().Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			tcp = true
		}
	}
	if !tcp {
		t.Fatalf("the rly+tcp sibling bound no TCP address (%v) — it could never meet its parent", sibling.Host().Addrs())
	}

	if err := sibling.Connect(context.Background(), addr); err != nil {
		t.Fatalf("the rly+tcp sibling could not join its TCP-only parent over %s: %v", addr, err)
	}
	waitConnected(t, sibling, parent)
	waitConnected(t, parent, sibling)

	if parent.Config().Transport != node.TransportTCP {
		t.Errorf("the parent's transport is %v, want plain TCP: delivery must need no change to it",
			parent.Config().Transport)
	}
	if parent.Config().RlyMeshFunc != nil {
		t.Error("the parent holds a relay mesh builder — it must need no relay capability at all")
	}
}
