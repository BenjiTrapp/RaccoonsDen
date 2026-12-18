package node

import (
	"internal/sync-mesh/pkg/logger"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"
)

// Bridge-peer prioritization (blueprint Sprint 1.2).
//
// Some peers are articulation points of the mesh: bootstrap nodes, relays, and
// peers that stitch otherwise-separate segments together. If the ConnManager
// trims one of those under connection pressure, a whole segment can be cut off
// (a self-inflicted partition). We defend the topology two ways:
//
//   - TagPeer with a high weight so the trim algorithm ranks bridges above
//     ordinary peers and prunes them last; and
//   - Protect so a bridge is never trimmed at all while it is pinned.
//
// Both are idempotent and cheap. Designation is explicit (bootstrap/relay peers,
// or operator-marked peers) rather than inferred, so the pinning stays honest:
// we pin what we *know* connects us to the wider mesh, not a guess.
const (
	bridgeTag     = "rd-bridge" // ConnManager weight tag
	bridgeWeight  = 100         // ordinary peers are untagged (weight 0)
	bridgeProtect = "rd-bridge" // Protect tag (Unprotect uses the same string)
)

// MarkBridge pins a peer as a mesh bridge: high ConnManager weight + protection
// from trimming. Safe to call repeatedly.
func (n *Node) MarkBridge(p peer.ID) {
	if p == "" || p == n.host.ID() {
		return
	}
	n.bridgeMu.Lock()
	_, existed := n.bridges[p]
	n.bridges[p] = struct{}{}
	n.bridgeMu.Unlock()

	cm := n.host.ConnManager()
	cm.TagPeer(p, bridgeTag, bridgeWeight)
	cm.Protect(p, bridgeProtect)
	if !existed {
		logger.Debug("Bridge peer pinned: %s", p.String())
	}
}

// UnmarkBridge removes a bridge pin, allowing the peer to be trimmed normally.
func (n *Node) UnmarkBridge(p peer.ID) {
	n.bridgeMu.Lock()
	_, existed := n.bridges[p]
	delete(n.bridges, p)
	n.bridgeMu.Unlock()
	if !existed {
		return
	}
	cm := n.host.ConnManager()
	cm.UntagPeer(p, bridgeTag)
	cm.Unprotect(p, bridgeProtect)
	logger.Debug("Bridge peer unpinned: %s", p.String())
}

// IsBridge reports whether a peer is currently pinned as a bridge.
func (n *Node) IsBridge(p peer.ID) bool {
	n.bridgeMu.Lock()
	defer n.bridgeMu.Unlock()
	_, ok := n.bridges[p]
	return ok
}

// Bridges returns the set of pinned bridge peers.
func (n *Node) Bridges() []peer.ID {
	n.bridgeMu.Lock()
	defer n.bridgeMu.Unlock()
	out := make([]peer.ID, 0, len(n.bridges))
	for p := range n.bridges {
		out = append(out, p)
	}
	return out
}

// MarkBridgeAddr pins the peer identified by a /p2p/ multiaddr string as a
// bridge. Used to promote bootstrap peers (learned as multiaddrs, before any
// connection exists) to articulation-point status. Returns the parsed peer.ID.
func (n *Node) MarkBridgeAddr(addrStr string) (peer.ID, error) {
	ma, err := multiaddr.NewMultiaddr(addrStr)
	if err != nil {
		return "", err
	}
	pi, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil {
		return "", err
	}
	n.MarkBridge(pi.ID)
	return pi.ID, nil
}

// ConnectedBridges returns the bridge peers we currently hold a live connection
// to. Zero connected bridges (while some are pinned) is a strong partition
// signal — see PartitionHealer.
func (n *Node) ConnectedBridges() []peer.ID {
	bridges := n.Bridges()
	if len(bridges) == 0 {
		return nil
	}
	var connected []peer.ID
	for _, p := range bridges {
		if len(n.host.Network().ConnsToPeer(p)) > 0 {
			connected = append(connected, p)
		}
	}
	return connected
}
