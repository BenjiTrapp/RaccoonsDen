package transport

import (
	"context"
	"net"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"internal/sync-mesh/pkg/stealth"
)

// GatekeeperConfig holds the configuration for stealth transport features.
type GatekeeperConfig struct {
	PSK              string // Pre-shared key for knock authentication and wire obfuscation
	CoverSite        string // Cover site target: "" or "static" for built-in, URL for reverse proxy
	EnableGatekeeper bool   // Enable knock + cover site (active-probing resistance)
	EnableObfs       bool   // Enable AES-CTR wire obfuscation (eliminates protocol patterns)
}

type UTLSTransport struct {
	upgrader transport.Upgrader
	rcmgr    network.ResourceManager
	wrapper  *TLSWrapper
}

func NewUTLSTransportConstructor(sni string, gkCfg ...GatekeeperConfig) func(upgrader transport.Upgrader, rcmgr network.ResourceManager) (*UTLSTransport, error) {
	return func(upgrader transport.Upgrader, rcmgr network.ResourceManager) (*UTLSTransport, error) {
		w, err := NewTLSWrapper(sni)
		if err != nil {
			return nil, err
		}

		if len(gkCfg) > 0 && gkCfg[0].PSK != "" {
			if gkCfg[0].EnableGatekeeper {
				gk := stealth.NewGatekeeper(gkCfg[0].PSK, gkCfg[0].CoverSite)
				w.SetGatekeeper(gk)
				w.SetKnockKey(gk.GetKnockKey())
			}
			if gkCfg[0].EnableObfs {
				w.SetObfsKey(stealth.ObfsKey(gkCfg[0].PSK))
			}
		}

		return &UTLSTransport{
			upgrader: upgrader,
			rcmgr:    rcmgr,
			wrapper:  w,
		}, nil
	}
}

func (t *UTLSTransport) Dial(ctx context.Context, raddr ma.Multiaddr, p peer.ID) (transport.CapableConn, error) {
	connScope, err := t.rcmgr.OpenConnection(network.DirOutbound, true, raddr)
	if err != nil {
		return nil, err
	}

	conn, err := manet.Dial(raddr)
	if err != nil {
		connScope.Done()
		return nil, err
	}

	tlsConn, err := t.wrapper.WrapClient(conn)
	if err != nil {
		connScope.Done()
		return nil, err
	}

	maConn, err := manet.WrapNetConn(tlsConn)
	if err != nil {
		tlsConn.Close()
		connScope.Done()
		return nil, err
	}

	c, err := t.upgrader.Upgrade(ctx, t, maConn, network.DirOutbound, p, connScope)
	if err != nil {
		connScope.Done()
		return nil, err
	}
	return c, nil
}

func (t *UTLSTransport) CanDial(addr ma.Multiaddr) bool {
	return hasTCPComponent(addr)
}

func (t *UTLSTransport) Listen(laddr ma.Multiaddr) (transport.Listener, error) {
	ln, err := manet.Listen(laddr)
	if err != nil {
		return nil, err
	}

	tlsLn := &utlsMaListener{
		inner:   ln,
		wrapper: t.wrapper,
	}

	gated := t.upgrader.GateMaListener(tlsLn)
	return t.upgrader.UpgradeGatedMaListener(t, gated), nil
}

func (t *UTLSTransport) Protocols() []int {
	return []int{ma.P_TCP}
}

func (t *UTLSTransport) Proxy() bool {
	return false
}

type utlsMaListener struct {
	inner   manet.Listener
	wrapper *TLSWrapper
}

func (l *utlsMaListener) Accept() (manet.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}

		tlsConn, err := l.wrapper.WrapServer(conn)
		if err != nil {
			// If knock failed, connection was handed to cover site.
			// Don't close — just accept the next one.
			continue
		}

		mc, err := manet.WrapNetConn(tlsConn)
		if err != nil {
			tlsConn.Close()
			return nil, err
		}
		return mc, nil
	}
}

func (l *utlsMaListener) Close() error {
	return l.inner.Close()
}

func (l *utlsMaListener) Addr() net.Addr {
	return l.inner.Addr()
}

func (l *utlsMaListener) Multiaddr() ma.Multiaddr {
	return l.inner.Multiaddr()
}

func hasTCPComponent(addr ma.Multiaddr) bool {
	for _, p := range addr.Protocols() {
		if p.Code == ma.P_TCP {
			return true
		}
	}
	return false
}
