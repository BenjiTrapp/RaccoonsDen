//go:build !relayalt

package transport

import (
	"context"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/rlymesh"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// The constructor has the signature of its counterpart in rly.go and yields
// rlymesh.ErrNotCompiled, so libp2p.New fails with it at startup rather than
// with fx rejecting a stub that is not a transport.Transport. This is
// ygg_off.go's shape, for the sibling overlay transport, and for the same
// reason.

// RlyTransport has no members here. Its methods exist because libp2p.Transport
// requires a transport.Transport: without them libp2p.New would fail with an fx
// type error before the constructor could return ErrNotCompiled.
type RlyTransport struct{}

func NewRlyTransportConstructor(*rlymesh.Mesh, string) func(transport.Upgrader, network.ResourceManager) (*RlyTransport, error) {
	return func(transport.Upgrader, network.ResourceManager) (*RlyTransport, error) {
		return nil, rlymesh.ErrNotCompiled
	}
}

func (*RlyTransport) Dial(context.Context, ma.Multiaddr, peer.ID) (transport.CapableConn, error) {
	return nil, rlymesh.ErrNotCompiled
}

func (*RlyTransport) CanDial(ma.Multiaddr) bool { return false }

func (*RlyTransport) Listen(ma.Multiaddr) (transport.Listener, error) {
	return nil, rlymesh.ErrNotCompiled
}

func (*RlyTransport) Protocols() []int { return nil }

func (*RlyTransport) Proxy() bool { return false }

// IsRlyAddr says NO TO EVERY ADDRESS here, and that is the only safe answer
// rather than an arbitrary one. pkg/node uses it to decide what an exclusive
// relay node may dial and keep; in a build with no relay transport there is no
// address this node could reach over one, so every address is a non-relay
// address. A stub answering true would hand an exclusive node a peerstore full
// of addresses nothing can dial.
//
// A relay mode is refused long before this matters — Register and the
// constructor above both answer ErrNotCompiled — so in practice nothing in this
// build is ever exclusive. This is what the answer would be if something were.
func IsRlyAddr(ma.Multiaddr) bool { return false }
