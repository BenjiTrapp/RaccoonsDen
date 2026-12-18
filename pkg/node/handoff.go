package node

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"

	pubsublib "github.com/libp2p/go-libp2p-pubsub"
)

// Graceful bridge handoff (blueprint Sprint 1.4).
//
// When a node leaves the mesh cleanly (operator shutdown, TTL expiry) it is a
// bridge for *someone*: its neighbours may only know about the wider mesh
// through it. Left to time out, those neighbours would rediscover each other
// only after health-checks and reconnect loops eventually churn — a window in
// which the mesh is silently split. A departing node instead broadcasts the
// multiaddrs of its current neighbours on a control topic, so every survivor
// learns about every other survivor and can cross-connect immediately, closing
// the hole the departure would otherwise open.
//
// The message travels on the same PSK-private GossipSub as everything else, so
// it is confined to the mesh and carries no framework-identifying content.

type handoffMsg struct {
	Type  string   `json:"t"`     // "bye"
	Peers []string `json:"peers"` // dialable /p2p/ multiaddrs of the sender's neighbours
	TS    int64    `json:"ts"`    // unix seconds (freshness)
}

const handoffTypeBye = "bye"

// ResilienceGossip publishes and consumes mesh-control messages (currently just
// graceful-departure handoffs) on a dedicated control topic.
type ResilienceGossip struct {
	node    *Node
	topic   string
	onPeers func([]string) // fed peer multiaddrs learned from a departing neighbour
}

// NewResilienceGossip wires the control channel. topic should be PSK-derived by
// the caller (e.g. node.DeriveTopic(psk, "mesh-control")). onPeers is invoked
// with dialable multiaddrs harvested from a neighbour's departure broadcast;
// typically it feeds them into bootstrap discovery.
func NewResilienceGossip(n *Node, topic string, onPeers func([]string)) *ResilienceGossip {
	return &ResilienceGossip{node: n, topic: topic, onPeers: onPeers}
}

// Start joins the control topic and consumes departure broadcasts in the
// background until ctx is cancelled.
func (r *ResilienceGossip) Start(ctx context.Context) error {
	sub, err := r.node.PubSub().Join(r.topic)
	if err != nil {
		return fmt.Errorf("resilience gossip: join %s: %w", r.topic, err)
	}
	safego.Go("resilience-gossip", func() { r.consume(ctx, sub) })
	return nil
}

func (r *ResilienceGossip) consume(ctx context.Context, sub *pubsublib.Subscription) {
	self := r.node.ID()
	for {
		msg, err := sub.Next(ctx)
		if err != nil {
			return // context cancelled or subscription closed
		}
		if msg.GetFrom() == self {
			continue // ignore our own broadcasts
		}
		r.handle(msg.GetData())
	}
}

func (r *ResilienceGossip) handle(data []byte) {
	var hm handoffMsg
	if err := json.Unmarshal(data, &hm); err != nil {
		return
	}
	if hm.Type != handoffTypeBye {
		return
	}
	// On an overlay-only node, only overlay addresses are passed on; on a
	// relay-only node, only relay addresses. Both filters run, in sequence,
	// because a mode is one or the other and each is a no-op for the other's
	// mode — composing them beats a mode switch that would have to be kept in
	// step with two enums.
	peers := r.node.FilterRlyPeerAddrs(r.node.FilterPeerAddrs(hm.Peers))
	if len(peers) == 0 {
		return
	}
	logger.Info("Handoff received: %d peer(s) from a departing neighbour", len(peers))
	if r.onPeers != nil {
		r.onPeers(peers)
	}
}

// AnnounceDeparture broadcasts this node's current neighbours on the control
// topic so survivors can cross-connect. It blocks briefly (bounded by timeout)
// to give GossipSub a chance to flush the message before the process exits.
func (r *ResilienceGossip) AnnounceDeparture(timeout time.Duration) {
	peers := r.node.neighbourAddrs()
	if len(peers) == 0 {
		return // nothing to hand off
	}
	msg := handoffMsg{Type: handoffTypeBye, Peers: peers, TS: time.Now().Unix()}
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	if err := r.node.PubSub().Publish(r.topic, data); err != nil {
		logger.Debug("handoff: publish failed: %v", err)
		return
	}
	logger.Info("Handoff announced: %d neighbour(s) to survivors", len(peers))
	// GossipSub publish is asynchronous; give it a moment to propagate before
	// the caller tears the host down.
	time.Sleep(timeout)
}

// neighbourAddrs returns dialable /p2p/ multiaddrs for every peer we currently
// hold a connection to. These are the addresses a survivor can use to reach the
// sender's other neighbours directly.
func (n *Node) neighbourAddrs() []string {
	self := n.host.ID()
	seen := make(map[string]bool)
	var out []string
	for _, c := range n.host.Network().Conns() {
		p := c.RemotePeer()
		if p == self {
			continue
		}
		full := fmt.Sprintf("%s/p2p/%s", c.RemoteMultiaddr().String(), p.String())
		if !seen[full] {
			seen[full] = true
			out = append(out, full)
		}
	}
	return out
}
