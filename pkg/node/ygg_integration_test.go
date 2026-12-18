//go:build meshalt

package node

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/keyderiv"
)

// bridgeMesh is one mesh under one PSK: A and B reach only the overlay, T
// reaches only TCP, and H runs both and is the only thing joining them. A and B
// each peer with H's overlay listener; T dials H's TCP listener, pinning it as
// rascal does a -bootstrap peer.
type bridgeMesh struct {
	a, b, h, t *Node
	hTCP       string
}

func startBridgeMesh(t *testing.T) *bridgeMesh {
	t.Helper()
	port := strconv.Itoa(freeTCPPort(t))
	hPath, hPub := identityFile(t)
	h := startNode(t, NodeConfig{Transport: TransportYggTCP, IdentityPath: hPath,
		YggListen: []string{"tls://127.0.0.1:" + port}})
	peering := "tls://127.0.0.1:" + port + "?key=" + hex.EncodeToString(hPub)
	a := startNode(t, NodeConfig{Transport: TransportYgg, YggPeers: []string{peering}})
	b := startNode(t, NodeConfig{Transport: TransportYgg, YggPeers: []string{peering}})
	tn := startNode(t, NodeConfig{Transport: TransportTCP})

	m := &bridgeMesh{a: a, b: b, h: h, t: tn, hTCP: tcpFullAddr(t, h)}
	if _, err := tn.MarkBridgeAddr(m.hTCP); err != nil {
		t.Fatalf("MarkBridgeAddr: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tn.Connect(ctx, m.hTCP); err != nil {
		t.Fatalf("T could not dial H over TCP: %v", err)
	}
	// A and B dial H themselves: pinPeerings.
	waitFor(t, 30*time.Second, "A connected to H", func() bool { return connected(a, h) })
	waitFor(t, 30*time.Second, "B connected to H", func() bool { return connected(b, h) })
	return m
}

func connected(x, y *Node) bool {
	return len(x.Host().Network().ConnsToPeer(y.ID())) > 0
}

// waitFor polls cond, the condition the caller actually needs, until it holds
// or the deadline passes.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for: %s", timeout, what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func joinTopic(t *testing.T, n *Node, topic string) {
	t.Helper()
	if _, err := n.PubSub().Join(topic); err != nil {
		t.Fatalf("Join %s: %v", topic, err)
	}
}

func waitTopicPeer(t *testing.T, n *Node, topic string, p *Node, what string) {
	t.Helper()
	waitFor(t, 20*time.Second, what, func() bool {
		return slices.Contains(n.PubSub().ListPeers(topic), p.ID())
	})
}

func overlayOnlyConns(t *testing.T, n *Node, p peer.ID) {
	t.Helper()
	conns := n.Host().Network().ConnsToPeer(p)
	if len(conns) == 0 {
		t.Fatalf("no connection to %s", p)
	}
	for _, c := range conns {
		ma := c.RemoteMultiaddr()
		if !leadsWithOverlay(ma) {
			t.Errorf("connection to %s is over %s, want the overlay", p, ma)
		}
		// leadsWithOverlay accepts a circuit through an overlay relay too, so
		// a relayed connection is ruled out here, not by relay's default.
		if _, err := ma.ValueForProtocol(multiaddr.P_CIRCUIT); err == nil || c.Stat().Limited {
			t.Errorf("connection to %s is relayed (%s), want a direct one", p, ma)
		}
	}
}

func TestOneMeshAcrossTheBridge(t *testing.T) {
	m := startBridgeMesh(t)
	psk := yggTestPSK

	// A<->B direct over the overlay: B is not told anything; A dials its
	// overlay address, which the overlay routes through H's links.
	proto := protocol.ID(DeriveProtocolID(psk, "sync", "/app/sync/1.0.0"))
	m.b.Host().SetStreamHandler(proto, func(s network.Stream) {
		defer s.Close()
		_, _ = io.Copy(s, s)
	})
	bAddr, ok := m.b.YggAddr()
	if !ok {
		t.Fatal("B has no overlay address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := m.a.Connect(ctx, bAddr); err != nil {
		t.Fatalf("A could not dial B over the overlay: %v", err)
	}
	overlayOnlyConns(t, m.a, m.b.ID())
	s, err := m.a.Host().NewStream(ctx, m.b.ID(), proto)
	if err != nil {
		t.Fatalf("NewStream A->B on %s: %v", proto, err)
	}
	_ = s.SetDeadline(time.Now().Add(10 * time.Second))
	want := []byte("one mesh, not two")
	if _, err := s.Write(want); err != nil {
		t.Fatal(err)
	}
	_ = s.CloseWrite()
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("A->B echo = %q, want %q", got, want)
	}
	_ = s.Close()

	// The two halves: A reaches H only over the overlay, T only over TCP,
	// and A and T hold no connection to each other.
	overlayOnlyConns(t, m.a, m.h.ID())
	for _, c := range m.t.Host().Network().ConnsToPeer(m.h.ID()) {
		if hasOverlay(c.RemoteMultiaddr()) {
			t.Errorf("T reaches H over %s", c.RemoteMultiaddr())
		}
	}
	if connected(m.a, m.t) || connected(m.t, m.a) {
		t.Fatal("A and T are connected directly; the bridge would prove nothing")
	}

	// One GossipSub mesh. The node's GossipSub publishes to mesh peers only
	// (no flood publish), and mesh membership is not visible through the
	// node's API, so a publish has to wait for the mesh edges A-H and H-T
	// themselves, not for a heartbeat to have come round. They are made
	// deterministic: a router grafts every topic peer it already knows at
	// Join, and each peer's pubsub control traffic arrives in order on one
	// stream, so a subscription to a later barrier topic seen by the receiver
	// proves the earlier messages from that peer were handled too.
	topic := DeriveTopic(psk, "update/feed/1.0.0")
	// DeriveTopic names one topic per PSK whatever its label, so the
	// barriers are derived from the PSK under labels of their own.
	barrier1 := "feed/" + keyderiv.IDHex(psk, "topic:barrier1", 16)
	barrier2 := "feed/" + keyderiv.IDHex(psk, "topic:barrier2", 16)
	if barrier1 == topic || barrier2 == topic || barrier1 == barrier2 {
		t.Fatal("the barrier topics are not distinct from the topic and each other")
	}

	// A and T subscribe to the topic first, then to both barriers.
	for _, n := range []*Node{m.a, m.t} {
		joinTopic(t, n, topic)
		joinTopic(t, n, barrier1)
		joinTopic(t, n, barrier2)
	}
	sub := m.t.PubSub().Subscription(topic)

	// H seeing A and T on barrier1 means it has their topic subscriptions.
	joinTopic(t, m.h, barrier1)
	waitTopicPeer(t, m.h, barrier1, m.a, "H sees A's subscriptions")
	waitTopicPeer(t, m.h, barrier1, m.t, "H sees T's subscriptions")

	// H's Join grafts A and T into its mesh and sends each a GRAFT. A seeing
	// H on barrier2 means A has handled that GRAFT and holds H in its mesh.
	joinTopic(t, m.h, topic)
	if got := m.h.PubSub().ListPeers(topic); !slices.Contains(got, m.a.ID()) || !slices.Contains(got, m.t.ID()) {
		t.Fatalf("H's topic peers %v, want A and T", got)
	}
	joinTopic(t, m.h, barrier2)
	waitTopicPeer(t, m.a, barrier2, m.h, "A has handled H's GRAFT")
	waitTopicPeer(t, m.t, barrier2, m.h, "T has handled H's GRAFT")
	if slices.Contains(m.a.PubSub().ListPeers(topic), m.t.ID()) {
		t.Fatal("T is among A's topic peers, so A and T are neighbours")
	}

	msg := []byte("from the overlay to tcp")
	if err := m.a.PubSub().Publish(topic, msg); err != nil {
		t.Fatalf("A publish: %v", err)
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	recv, err := sub.Next(rctx)
	if err != nil {
		t.Fatalf("T never received A's message: %v", err)
	}
	if !bytes.Equal(recv.Data, msg) {
		t.Fatalf("T received %q, want %q", recv.Data, msg)
	}
	if recv.GetFrom() != m.a.ID() {
		t.Errorf("message origin %s, want A %s", recv.GetFrom(), m.a.ID())
	}
	if recv.ReceivedFrom != m.h.ID() {
		t.Errorf("T received it from %s, want the bridge H %s", recv.ReceivedFrom, m.h.ID())
	}
}

func TestBridgeNodeIsPinnedOnBothSides(t *testing.T) {
	m := startBridgeMesh(t)

	// The overlay side pins H because it is a peering remote; the TCP side
	// because H is its bootstrap peer.
	for _, side := range []struct {
		name string
		n    *Node
	}{{"A (ovl)", m.a}, {"T (tcp)", m.t}} {
		if !side.n.IsBridge(m.h.ID()) {
			t.Errorf("%s does not pin H as a bridge (bridges: %v)", side.name, side.n.Bridges())
		}
		if !side.n.Host().ConnManager().IsProtected(m.h.ID(), bridgeProtect) {
			t.Errorf("%s's connection manager does not protect H", side.name)
		}
		if !slices.Contains(side.n.ConnectedBridges(), m.h.ID()) {
			t.Errorf("%s holds no live connection to its bridge H", side.name)
		}
	}
}

func TestYggOnlyNodeNeverLearnsTheBridgeTCPAddress(t *testing.T) {
	m := startBridgeMesh(t)

	// H's identify carries all its listen addresses, TCP included. Wait for
	// it to have run on every A-H connection before looking.
	ids, ok := m.a.Host().(interface{ IDService() identify.IDService })
	if !ok {
		t.Fatalf("host %T exposes no identify service", m.a.Host())
	}
	conns := m.a.Host().Network().ConnsToPeer(m.h.ID())
	for _, c := range conns {
		select {
		case <-ids.IDService().IdentifyWait(c):
		case <-time.After(20 * time.Second):
			t.Fatal("A never identified H")
		}
	}

	var hTCP bool
	for _, a := range m.h.Addrs() {
		if _, err := a.ValueForProtocol(multiaddr.P_TCP); err == nil {
			hTCP = true
		}
	}
	if !hTCP {
		t.Fatalf("H has no TCP address to leak: %v", m.h.Addrs())
	}
	ps := m.a.Host().Peerstore()
	for _, p := range ps.PeersWithAddrs() {
		for _, a := range ps.Addrs(p) {
			if !leadsWithOverlay(a) {
				t.Errorf("A's peerstore holds %s for %s", a, p)
			}
		}
	}
	for _, p := range m.a.KnownPeerAddrs() {
		for _, a := range p.Addrs {
			if !isOverlayAddrString(a) {
				t.Errorf("A would hand on %s", a)
			}
		}
	}
	overlayOnlyConns(t, m.a, m.h.ID())
}
