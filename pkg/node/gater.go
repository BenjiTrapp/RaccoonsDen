package node

import (
	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/multiformats/go-multiaddr"

	utlstransport "internal/sync-mesh/pkg/transport"
)

type connGater struct {
	maxConns    int
	pm          *PeerManager
	overlayOnly bool
	rlyOnly     bool
}

func newConnGater(maxConns int, pm *PeerManager) *connGater {
	return &connGater{maxConns: maxConns, pm: pm}
}

func (g *connGater) InterceptPeerDial(_ peer.ID) bool { return true }

// InterceptAddrDial refuses, on an overlay-only node, every address that does
// not lead with the overlay component, and on a relay-only node every address
// the relay transport could not carry: see ygg.go and rly.go for why either
// node must not dial TCP/WS.
//
// The relay half asks the transport's own predicate rather than a second one
// written here, so the gater cannot admit an address CanDial would then
// refuse; rly.go records the two measured ways a looser predicate gets that
// wrong. The two flags are never both set — a mode is one or the other — so
// the order of the two tests says nothing.
func (g *connGater) InterceptAddrDial(_ peer.ID, a multiaddr.Multiaddr) bool {
	if g.overlayOnly && !leadsWithOverlay(a) {
		return false
	}
	if g.rlyOnly && !utlstransport.IsRlyAddr(a) {
		return false
	}
	return true
}

// InterceptAccept runs BEFORE the security handshake — we don't know the
// remote peer ID yet.  Never reject here; let ConnManager handle pruning.
func (g *connGater) InterceptAccept(addrs network.ConnMultiaddrs) bool {
	return true
}

// InterceptSecured runs AFTER the handshake.  Reject only if PeerManager
// is full AND this is a peer we don't already track (allow reconnects).
func (g *connGater) InterceptSecured(dir network.Direction, p peer.ID, _ network.ConnMultiaddrs) bool {
	if g.pm == nil {
		return true
	}
	// Always allow already-known peers to reconnect
	if g.pm.Has(p) {
		return true
	}
	// Reject new peers only if we're at capacity
	if g.pm.IsFull() {
		return false
	}
	return true
}

func (g *connGater) InterceptUpgraded(_ network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}
