//go:build meshalt

package node

// THE HUB HAS TO SEE THE AGENTS THAT DIALLED IT.
//
// Measured on a three-node loopback overlay before the fix: hub plus two
// agents, every Yggdrasil link up (`ovl: Connected inbound` twice, addresses in
// 200::/7), both agents reporting `Peer connected` to the hub — and the hub's
// own peer list EMPTY. `/api/peers` returned [], the console header read
// "Peers: 0" and the topology panel drew one lonely node. The operator was
// blind to the mesh they were running.
//
// The cause was not in the overlay at all. The libp2p notifier registered only
// DisconnectedF, so a peer entered the PeerManager solely through one of our
// own outbound Connect calls. mDNS hid that for tcp/ws: both sides discover each
// other and both dial, so both register. The overlay deliberately runs without
// mDNS, and the peering lives on the AGENT — so the hub dialled nobody and
// therefore knew nobody.
//
// These tests pin the hub's side specifically, because the agent's side was
// already green and that is exactly why the hole survived.

import (
	"encoding/hex"
	"strconv"
	"testing"
	"time"
)

// hubAndAgents is the shape an operator actually runs: one node that only
// LISTENS on an overlay link, and agents that carry the pinned peering. No
// mDNS, no bootstrap, no TCP — the hub's only route to knowing its agents is
// the connection they opened.
func hubAndAgents(t *testing.T, agents int) (*Node, []*Node) {
	t.Helper()
	port := strconv.Itoa(freeTCPPort(t))
	hPath, hPub := identityFile(t)
	hub := startNode(t, NodeConfig{
		Transport:    TransportYgg,
		IdentityPath: hPath,
		YggListen:    []string{"tls://127.0.0.1:" + port},
	})
	peering := "tls://127.0.0.1:" + port + "?key=" + hex.EncodeToString(hPub)

	out := make([]*Node, 0, agents)
	for i := 0; i < agents; i++ {
		out = append(out, startNode(t, NodeConfig{
			Transport: TransportYgg,
			YggPeers:  []string{peering},
		}))
	}
	return hub, out
}

func TestTheHubListsTheAgentsThatDialledIt(t *testing.T) {
	hub, agents := hubAndAgents(t, 2)

	// First the precondition, so a failure below cannot be blamed on a link
	// that never came up: the agents dial the hub themselves (pinPeerings).
	for i, a := range agents {
		i, a := i, a
		waitFor(t, 30*time.Second, "agent "+strconv.Itoa(i)+" connected to the hub",
			func() bool { return connected(a, hub) })
	}

	// The agent's own view was never broken — pinPeerings adds the hub after a
	// successful Connect. Asserted anyway, so the test says which side it is
	// about if the other one ever regresses.
	for i, a := range agents {
		if !a.PeerManager().Has(hub.ID()) {
			t.Errorf("agent %d does not list the hub it dialled", i)
		}
	}

	// THE POINT. The hub dialled nobody; it only accepted. Before ConnectedF
	// this list was empty and the operator console drew an empty graph.
	for i, a := range agents {
		i, a := i, a
		waitFor(t, 20*time.Second, "the hub lists agent "+strconv.Itoa(i),
			func() bool { return hub.PeerManager().Has(a.ID()) })
	}
	if got := hub.PeerManager().Count(); got != len(agents) {
		t.Errorf("the hub counts %d peer(s), want %d", got, len(agents))
	}
}

// Accepting a connection must not double-count a peer we also dialled, or the
// cap would be reached at half the real peer count.
func TestAPeerIsCountedOnceHoweverTheConnectionBegan(t *testing.T) {
	hub, agents := hubAndAgents(t, 1)
	agent := agents[0]

	waitFor(t, 30*time.Second, "the agent connected to the hub",
		func() bool { return connected(agent, hub) })
	waitFor(t, 20*time.Second, "the hub learned the agent",
		func() bool { return hub.PeerManager().Has(agent.ID()) })

	// The agent both dialled the hub (pinPeerings) and is dialled back by
	// nothing — but on its side the hub arrived through Connect AND through
	// ConnectedF. One entry either way.
	if got := agent.PeerManager().Count(); got != 1 {
		t.Errorf("the agent counts %d peer(s) for one hub, want 1", got)
	}
	if got := hub.PeerManager().Count(); got != 1 {
		t.Errorf("the hub counts %d peer(s) for one agent, want 1", got)
	}
}

// Losing the connection must still clear the entry. ConnectedF would be a leak
// if DisconnectedF no longer balanced it.
func TestAnAcceptedPeerIsDroppedWhenItGoesAway(t *testing.T) {
	hub, agents := hubAndAgents(t, 1)
	agent := agents[0]

	waitFor(t, 30*time.Second, "the hub learned the agent",
		func() bool { return hub.PeerManager().Has(agent.ID()) })

	id := agent.ID()
	agent.Host().Close()

	waitFor(t, 30*time.Second, "the hub dropped the agent",
		func() bool { return !hub.PeerManager().Has(id) })
}
