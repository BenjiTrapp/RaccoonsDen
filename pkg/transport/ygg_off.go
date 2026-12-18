//go:build !meshalt

package transport

import (
	"context"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/yggmesh"
)

// The overlay transport is NOT compiled into this build (no -tags meshalt).
// The constructor has the signature of its counterpart in ygg.go and yields
// yggmesh.ErrNotCompiled, so libp2p.New fails with it at startup.

// YggTransport has no members here. Its methods exist because libp2p.Transport
// requires a transport.Transport: without them libp2p.New would fail with an fx
// type error before the constructor could return ErrNotCompiled.
type YggTransport struct{}

func NewYggTransportConstructor(*yggmesh.Mesh) func(transport.Upgrader, network.ResourceManager) (*YggTransport, error) {
	return func(transport.Upgrader, network.ResourceManager) (*YggTransport, error) {
		return nil, yggmesh.ErrNotCompiled
	}
}

func (*YggTransport) Dial(context.Context, ma.Multiaddr, peer.ID) (transport.CapableConn, error) {
	return nil, yggmesh.ErrNotCompiled
}

func (*YggTransport) CanDial(ma.Multiaddr) bool { return false }

func (*YggTransport) Listen(ma.Multiaddr) (transport.Listener, error) {
	return nil, yggmesh.ErrNotCompiled
}

func (*YggTransport) Protocols() []int { return nil }

func (*YggTransport) Proxy() bool { return false }
