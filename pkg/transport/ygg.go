//go:build meshalt

package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"

	iwt "github.com/Arceliar/ironwood/types"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"internal/sync-mesh/pkg/yggmesh"
)

// YggTransport carries libp2p over the Yggdrasil overlay. The mesh hands it
// reliable byte streams, so it hands them to libp2p's standard upgrader the
// way the uTLS transport hands it TCP: pnet (the mesh PSK), Noise and yamux
// all still apply. That is why this transport keeps the PSK where libp2p's own
// QUIC transport refuses one.
//
// Protocols and CanDial assume yggmesh.Register has already run. The caller
// (pkg/node) calls it once at startup; this transport never does, because a
// late Register racing a multiaddr parse is a map race in go-multiaddr's
// unsynchronised protocol tables.
//
// The mesh is borrowed, not owned: its lifetime is the ctx given to
// yggmesh.New, and nothing here closes it.
type YggTransport struct {
	upgrader transport.Upgrader
	rcmgr    network.ResourceManager
	mesh     *yggmesh.Mesh
}

func NewYggTransportConstructor(m *yggmesh.Mesh) func(transport.Upgrader, network.ResourceManager) (*YggTransport, error) {
	return func(upgrader transport.Upgrader, rcmgr network.ResourceManager) (*YggTransport, error) {
		if m == nil {
			return nil, errors.New("ovl: transport needs a mesh")
		}
		return &YggTransport{upgrader: upgrader, rcmgr: rcmgr, mesh: m}, nil
	}
}

func (t *YggTransport) Dial(ctx context.Context, raddr ma.Multiaddr, p peer.ID) (transport.CapableConn, error) {
	key, err := yggmesh.KeyFromMultiaddr(raddr)
	if err != nil {
		return nil, err
	}
	remote, err := yggComponent(key)
	if err != nil {
		return nil, err
	}
	local, err := yggComponent(t.mesh.PublicKey())
	if err != nil {
		return nil, err
	}

	connScope, err := t.rcmgr.OpenConnection(network.DirOutbound, true, raddr)
	if err != nil {
		return nil, err
	}
	if err := connScope.SetPeer(p); err != nil {
		connScope.Done()
		return nil, err
	}

	conn, err := t.mesh.DialContext(ctx, key)
	if err != nil {
		connScope.Done()
		return nil, err
	}

	c, err := t.upgrader.Upgrade(ctx, t, newYggConn(conn, local, remote), network.DirOutbound, p, connScope)
	if err != nil {
		connScope.Done()
		return nil, err
	}
	return c, nil
}

func (t *YggTransport) CanDial(addr ma.Multiaddr) bool {
	return isYggAddr(addr)
}

// Listen accepts only this node's own address: the mesh delivers every
// inbound stream for its one key, so there is nothing else to bind.
func (t *YggTransport) Listen(laddr ma.Multiaddr) (transport.Listener, error) {
	key, err := yggmesh.KeyFromMultiaddr(laddr)
	if err != nil {
		return nil, err
	}
	if !key.Equal(t.mesh.PublicKey()) {
		return nil, errors.New("ovl: listen address is not this node's key")
	}
	local, err := yggComponent(key)
	if err != nil {
		return nil, err
	}

	ln := &yggMaListener{inner: t.mesh.Listener(), local: local}
	gated := t.upgrader.GateMaListener(ln)
	return t.upgrader.UpgradeGatedMaListener(t, gated), nil
}

func (t *YggTransport) Protocols() []int {
	return []int{yggmesh.ProtocolCode}
}

func (t *YggTransport) Proxy() bool {
	return false
}

// isYggAddr reports whether addr is a mesh address, optionally with /p2p.
func isYggAddr(addr ma.Multiaddr) bool {
	switch {
	case len(addr) == 1:
	case len(addr) == 2 && addr[1].Code() == ma.P_P2P:
	default:
		return false
	}
	return addr[0].Code() == yggmesh.ProtocolCode
}

// yggComponent is /<name>/<hex key> under the registered protocol name.
func yggComponent(key ed25519.PublicKey) (ma.Multiaddr, error) {
	p := ma.ProtocolWithCode(yggmesh.ProtocolCode)
	if p.Code == 0 {
		return nil, errors.New("ovl: multiaddr protocol is not registered")
	}
	c, err := ma.NewComponent(p.Name, hex.EncodeToString(key))
	if err != nil {
		return nil, fmt.Errorf("ovl: address from key: %w", err)
	}
	return c.Multiaddr(), nil
}

type yggMaListener struct {
	inner net.Listener
	local ma.Multiaddr
}

func (l *yggMaListener) Accept() (manet.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		// The session layer verified this key against the peer's
		// certificate; a stream without one is not ours to upgrade.
		ra, ok := conn.RemoteAddr().(iwt.Addr)
		if !ok {
			conn.Close()
			continue
		}
		remote, err := yggComponent(ed25519.PublicKey(ra))
		if err != nil {
			conn.Close()
			continue
		}
		return newYggConn(conn, l.local, remote), nil
	}
}

func (l *yggMaListener) Close() error {
	return l.inner.Close()
}

func (l *yggMaListener) Addr() net.Addr {
	return yggNetAddr{l.local}
}

func (l *yggMaListener) Multiaddr() ma.Multiaddr {
	return l.local
}

// yggConn is a mesh stream with its multiaddrs, the manet.Conn the upgrader
// takes. Its net.Addrs are synthesised from them: the overlay's own address
// type names its key encoding as its network.
type yggConn struct {
	net.Conn
	local, remote ma.Multiaddr
}

func newYggConn(c net.Conn, local, remote ma.Multiaddr) *yggConn {
	return &yggConn{Conn: c, local: local, remote: remote}
}

func (c *yggConn) LocalMultiaddr() ma.Multiaddr  { return c.local }
func (c *yggConn) RemoteMultiaddr() ma.Multiaddr { return c.remote }
func (c *yggConn) LocalAddr() net.Addr           { return yggNetAddr{c.local} }
func (c *yggConn) RemoteAddr() net.Addr          { return yggNetAddr{c.remote} }

type yggNetAddr struct{ m ma.Multiaddr }

func (a yggNetAddr) Network() string { return a.m[0].Protocol().Name }
func (a yggNetAddr) String() string  { return a.m.String() }
