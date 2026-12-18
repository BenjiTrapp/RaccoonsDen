//go:build !nocap_lateral

package command

// The loopback pairing, against a REAL libp2p mesh.
//
// This is the claim that the whole delivery design rests on: the sibling and
// the agent that launched it meet on the local mesh over 127.0.0.1, and the
// parent needs no change and no relay capability to let that happen. It is not
// a new bridging concept — rly+tcp is the bridge posture that already shipped —
// which is precisely why it can be proved here with ordinary nodes.
//
// WHAT THIS FILE DOES AND DOES NOT PROVE, stated rather than left to be
// discovered. Untagged, the second node is a plain-TCP node, because an rly+tcp
// node cannot be built at all in a build without the relayalt tag (pkg/node
// calls rlymesh.Register, which answers ErrNotCompiled there). So this half
// proves the pairing mechanism — the address pickLoopbackAddr chooses is one a
// second process on this host really can dial, under the same PSK, with the
// parent untouched — and it does NOT prove anything about the relay leg.
// rly_mesh_alt_test.go builds the real rly+tcp node and dials the same way; the
// relay leg itself has its own live test in pkg/rlymesh. Untagged is also the
// only run CI performs, which is why this half exists at all rather than only
// the tagged one.

import (
	"context"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/node"
)

// loopbackPSK is the private network both nodes in these tests share. The
// sibling inherits the real one through the environment; here it is a constant
// because what is under test is the address, not the secret's route.
const loopbackPSK = "command-test-loopback-psk"

// tcpNode builds a plain-TCP node on a random port and tears it down.
func tcpNode(t *testing.T, psk string) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := node.NewNode(ctx, node.NodeConfig{Transport: node.TransportTCP, PSK: psk})
	if err != nil {
		t.Fatalf("NewNode(tcp): %v", err)
	}
	t.Cleanup(func() { _ = n.Host().Close() })
	return n
}

// waitConnected polls until a is connected to b, or fails.
func waitConnected(t *testing.T, a, b *node.Node) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, c := range a.Host().Network().Conns() {
			if c.RemotePeer() == b.ID() {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("%s never connected to %s", a.ID(), b.ID())
}

// TestSiblingJoinsTheLocalMeshOverLoopback: the parent is an ordinary TCP node,
// the address handed to the sibling is the one pickLoopbackAddr chooses from
// what the parent itself reports, and the pairing happens with the parent's
// configuration untouched.
//
// FALSIFICATION: make pickLoopbackAddr return the first address the node
// reports instead of the loopback one and this test still passes on a host with
// loopback first in the list — which is why TestLoopbackMeshAddrPrefersLoopback
// pins the CHOICE separately, with a routable address deliberately placed
// first. Neither test alone is the assertion.
func TestSiblingJoinsTheLocalMeshOverLoopback(t *testing.T) {
	parent := tcpNode(t, loopbackPSK)

	before := parent.Config()
	addr, err := pickLoopbackAddr(parent.FullAddrs())
	if err != nil {
		t.Fatalf("pickLoopbackAddr(%v): %v", parent.FullAddrs(), err)
	}
	if !strings.HasPrefix(addr, "/ip4/127.0.0.1/tcp/") && !strings.HasPrefix(addr, "/ip6/::1/tcp/") {
		t.Fatalf("the sibling would be told to dial %q, which is not loopback", addr)
	}

	// The stand-in for the sibling: a second process's node, same PSK, told
	// nothing but the address above.
	sibling := tcpNode(t, loopbackPSK)
	if err := sibling.Connect(context.Background(), addr); err != nil {
		t.Fatalf("the sibling could not join over %s: %v", addr, err)
	}
	waitConnected(t, sibling, parent)
	waitConnected(t, parent, sibling)

	// NO CHANGE TO THE PARENT. This is the part that justifies delivery rather
	// than a rebuild: the agent that launched the sibling is still the plain
	// TCP node it was, with the transport it started with.
	after := parent.Config()
	if after.Transport != node.TransportTCP {
		t.Errorf("the parent's transport changed to %v; the whole point is that it needs none", after.Transport)
	}
	if after.Transport != before.Transport || after.PSK != before.PSK {
		t.Errorf("the parent's config changed across the pairing: %+v → %+v", before, after)
	}
	if after.RlyMeshFunc != nil {
		t.Error("the parent acquired a relay mesh builder — it must need no relay capability at all")
	}
}

// A second node that does NOT share the PSK must not join, or the test above
// would prove nothing about the private network the pairing happens on: pnet
// is what makes the loopback rendezvous a mesh join rather than an open port.
func TestLoopbackPairingStillNeedsThePSK(t *testing.T) {
	parent := tcpNode(t, loopbackPSK)
	addr, err := pickLoopbackAddr(parent.FullAddrs())
	if err != nil {
		t.Fatalf("pickLoopbackAddr: %v", err)
	}
	stranger := tcpNode(t, "a-different-psk-entirely")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := stranger.Connect(ctx, addr); err == nil {
		// Connect may return before the pnet handshake fails, so the
		// assertion is on the connection, not only on the error.
		for _, c := range stranger.Host().Network().Conns() {
			if c.RemotePeer() == parent.ID() {
				t.Fatal("a node with the wrong PSK joined the parent's mesh over loopback")
			}
		}
	}
}
