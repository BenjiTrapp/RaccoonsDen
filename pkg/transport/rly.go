//go:build relayalt

package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	ma "github.com/multiformats/go-multiaddr"
	mafmt "github.com/multiformats/go-multiaddr-fmt"
	manet "github.com/multiformats/go-multiaddr/net"

	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
)

// RlyTransport carries libp2p over a TURN allocation on a public relay. The
// mesh hands it reliable byte streams, so it hands them to libp2p's standard
// upgrader the way the uTLS transport hands it TCP: pnet (the mesh PSK), Noise
// and yamux all still apply, and nothing above the transport — socks, screen
// streaming, clipboard, file transfer — changes at all. That is why this
// transport keeps the PSK where libp2p's own QUIC transport refuses one.
//
// Protocols and CanDial assume rlymesh.Register has already run. The caller
// (pkg/node) calls it once at startup; this transport never does, because a
// late Register racing a multiaddr parse is a map race in go-multiaddr's
// unsynchronised protocol tables.
//
// The mesh is borrowed, not owned: its lifetime is the ctx given to
// rlymesh.New, and nothing here closes it — see relayMesh, which cannot.
type RlyTransport struct {
	upgrader transport.Upgrader
	rcmgr    network.ResourceManager
	mesh     relayMesh

	// psk derives one thing here and one only: the partner's rendezvous
	// label, with rlysig.Label. It is not used to seal anything, and it is
	// never logged.
	//
	// It arrives as a constructor argument because rlysig.Label is the single
	// derivation point for a label and *rlymesh.Mesh deliberately does not
	// hand its own PSK back out. rlymesh.Config.SelfLabel is the same decision
	// seen from the other side: the caller holds the PSK and the peer IDs, so
	// the caller derives both ends of every pairing.
	psk string
}

// relayMesh is the whole of *rlymesh.Mesh this transport uses. Three methods,
// and what it leaves out is the point of writing it down:
//
//   - There is NO Close. The mesh is borrowed and outlives the libp2p host, so
//     a transport that could close it could close it by mistake. Here that is
//     not a rule to be remembered, it is unrepresentable.
//   - There is no Signaled and no Learned. The ruling is that libp2p's raddr is
//     authoritative for where to dial and the cache answers only whether
//     signaling has run; Mesh.Dial already asks that question and pre-warms
//     behind itself, so a transport that could read the cache would only be
//     able to misuse it. Learned exists for whatever feeds libp2p's peerstore,
//     which is not this.
//
// It is an interface for a second reason, which is testability and is worth
// stating because it shapes what the tests here can be. A real allocation needs
// a relay, and the loopback TURN server that pkg/rlymesh's own tests use is
// reachable only through rlymesh.Config's unexported rootCAs; no file outside
// that package can trust its certificate. Without a stand-in, Listen's
// comparison, the listener adapter and the libp2p upgrade would all be
// untestable here.
type relayMesh interface {
	// Addr is this node's relayed address, and whether there is one. It never
	// blocks: a burst before its first Open and a gated mesh legitimately have
	// none.
	Addr() (*net.UDPAddr, bool)

	// Dial opens a stream to the peer holding key, at raddr. label names the
	// rendezvous and answers only whether signaling has run for it.
	Dial(ctx context.Context, label string, raddr *net.UDPAddr, key ed25519.PublicKey) (net.Conn, error)

	// Listener is the inbound half, from any peer. Closing it does not close
	// the mesh.
	Listener() net.Listener
}

// NewRlyTransportConstructor is the libp2p.Transport constructor. psk is the
// deployment secret the rendezvous labels are derived from; see RlyTransport.
func NewRlyTransportConstructor(m *rlymesh.Mesh, psk string) func(transport.Upgrader, network.ResourceManager) (*RlyTransport, error) {
	return func(upgrader transport.Upgrader, rcmgr network.ResourceManager) (*RlyTransport, error) {
		// Checked as the concrete type, before it becomes an interface value:
		// a nil *rlymesh.Mesh inside a relayMesh is not a nil interface, and
		// would reach the first dial as a panic instead of as this error.
		if m == nil {
			return nil, errors.New("rly: transport needs a mesh")
		}

		return newRlyTransport(m, psk, upgrader, rcmgr)
	}
}

func newRlyTransport(m relayMesh, psk string, upgrader transport.Upgrader, rcmgr network.ResourceManager) (*RlyTransport, error) {
	if m == nil {
		return nil, errors.New("rly: transport needs a mesh")
	}
	// Without a PSK every rendezvous label would be derived from the empty
	// string — the same label in every deployment, for every peer — so this is
	// refused here rather than discovered at the first dial.
	if psk == "" {
		return nil, errors.New("rly: transport needs the deployment PSK to derive a rendezvous label")
	}

	return &RlyTransport{upgrader: upgrader, rcmgr: rcmgr, mesh: m, psk: psk}, nil
}

func (t *RlyTransport) Dial(ctx context.Context, raddr ma.Multiaddr, p peer.ID) (transport.CapableConn, error) {
	remote, err := canCarry(raddr)
	if err != nil {
		return nil, err
	}
	key, err := rlyPeerKey(p)
	if err != nil {
		return nil, err
	}
	// The partner's rendezvous, derived exactly as the wiring derives its own.
	// Both peers compute it from the same PSK and the same peer ID, so no
	// handshake is needed to agree on it.
	label := rlysig.Label(t.psk, p.String())

	connScope, err := t.rcmgr.OpenConnection(network.DirOutbound, true, raddr)
	if err != nil {
		return nil, err
	}
	if err := connScope.SetPeer(p); err != nil {
		connScope.Done()

		return nil, err
	}

	// remote is what libp2p asked for and is the only thing that says where to
	// dial. The mesh's signaling cache is consulted inside this call for one
	// question — whether the rendezvous has been signalled at all — and a
	// never-signalled one comes back as rlymesh.ErrNotSignaled with a pre-warm
	// running beside it, so libp2p retries rather than holding a swarm worker
	// for the length of a dead-drop read.
	conn, err := t.mesh.Dial(ctx, label, remote, key)
	if err != nil {
		connScope.Done()

		return nil, err
	}

	// Our own relayed address, read after the dial rather than before it: a
	// burst allocates on its first pre-warm, so asking for an address first
	// would turn the first dial of a cold burst into ErrNoAllocation and never
	// start the exchange that fixes it.
	local, ok := t.mesh.Addr()
	if !ok {
		_ = conn.Close()
		connScope.Done()

		return nil, fmt.Errorf("rly: dial %s: %w", raddr, rlymesh.ErrNoAllocation)
	}
	c, err := newRlyConn(conn, local, remote)
	if err != nil {
		_ = conn.Close()
		connScope.Done()

		return nil, err
	}

	cc, err := t.upgrader.Upgrade(ctx, t, c, network.DirOutbound, p, connScope)
	if err != nil {
		connScope.Done()

		return nil, err
	}

	return cc, nil
}

// CanDial, the dialer and everything above this package share one predicate,
// so "the dialer can use anything CanDial accepts" is structural rather than
// two checks that happen to agree. See IsRlyAddr for the third caller.
func (t *RlyTransport) CanDial(addr ma.Multiaddr) bool {
	return IsRlyAddr(addr)
}

// IsRlyAddr reports whether addr is one this transport can carry. It is
// canCarry's answer with the address thrown away, and it is EXPORTED for the
// exclusivity checks in pkg/node: the connection gater, the peer-exchange
// filter and the peerstore all have to refuse exactly what the dialer would
// refuse.
//
// Sharing this predicate rather than re-deriving one up there is not tidiness.
// rlymesh.IsRelayAddr is the obvious thing to reach for and its own doc records
// why it is the wrong thing: it is component-presence only, so it says yes to
// /ip4/A/udp/P/quic-v1/<flag>, where the ip4/udp pair belongs to another
// transport's inner layer, and to a port of 0. A gater built on it would admit
// addresses into an exclusive node's peerstore that this transport then refuses
// to dial — an address kept and handed on (KnownPeerAddrs) that nothing can
// ever use. canCarry makes the ordered-shape and port checks that close both.
func IsRlyAddr(addr ma.Multiaddr) bool {
	_, err := canCarry(addr)

	return err == nil
}

// Listen accepts only this node's own relayed address, as ygg.go does for its
// own key: the allocation delivers every inbound stream for its one address,
// so there is nothing else to bind.
func (t *RlyTransport) Listen(laddr ma.Multiaddr) (transport.Listener, error) {
	want, err := canCarry(laddr)
	if err != nil {
		return nil, err
	}
	mine, ok := t.mesh.Addr()
	if !ok {
		return nil, fmt.Errorf("rly: listen on %s: %w", laddr, rlymesh.ErrNoAllocation)
	}
	if !sameRelayed(want, mine) {
		return nil, fmt.Errorf("rly: listen address %s is not this node's relayed address %s", laddr, mine)
	}

	ln, err := newRlyMaListener(t, mine)
	if err != nil {
		return nil, err
	}
	gated := t.upgrader.GateMaListener(ln)

	return t.upgrader.UpgradeGatedMaListener(t, gated), nil
}

func (t *RlyTransport) Protocols() []int {
	return []int{rlymesh.ProtocolCode}
}

func (t *RlyTransport) Proxy() bool {
	return false
}

// rlyDialMatcher is the exact ordered shape of a relayed address:
// /ip4/<addr>/udp/<port>/<flag>, and nothing else. mafmt's pattern requires
// the whole address to be consumed, so it is order-sensitive and refuses
// trailing components by construction.
//
// Matching the shape rather than looking up values is what libp2p's own QUIC
// transport does (its dialMatcher is mafmt.And(mafmt.IP, mafmt.Base(P_UDP),
// mafmt.Base(P_QUIC_V1))), and here it is not a style choice. ValueForProtocol
// returns the first match and is order-insensitive, which for a layered
// address is not lenient but wrong: /ip4/A/udp/P/quic-v1/<flag> reads as
// A:P — some other transport's inner layer — and rlymesh.Multiaddr then
// rebuilds it as /ip4/A/udp/P/<flag>, silently unlayered and not the address
// that arrived. Measured, not inferred; rlymesh.IsRelayAddr's own doc records
// the same two results.
//
// /ip4 rather than mafmt.IP because the relay allocates IPv4 relayed transport
// addresses, and an address shape nothing produces is one nothing has tested.
var rlyDialMatcher = mafmt.And(
	mafmt.Base(ma.P_IP4),
	mafmt.Base(ma.P_UDP),
	mafmt.Base(rlymesh.ProtocolCode),
)

// canCarry is the one predicate CanDial, Dial and Listen all go through, and
// the relayed address it returns is the one the caller then uses. It makes
// three checks, in this order:
//
//  1. The exact shape above, with at most one trailing /p2p/<id>. The /p2p is
//     tolerated deliberately: stock libp2p transports do not, but
//     rlymesh.FullMultiaddr produces one and an operator pasting that address
//     is the normal way a relayed address is handed over here.
//  2. The port. rlymesh.RelayedFromMultiaddr reads it with strconv.Atoi and
//     does not range-check it, so /ip4/A/udp/0/<flag> parses; a port of 0 means
//     "any port" to a listener and names nothing a dialer can reach, and no
//     TURN allocation is ever port 0. Refusing it loses nothing reachable and
//     stops CanDial from accepting an address rlymesh.Multiaddr would then
//     refuse to rebuild.
//  3. The IP form, normalised to four bytes. The v4-in-v6 form is what a parse
//     hands back (a 16-byte IP with the v4-mapped prefix), and the two forms
//     are one address that nothing below here should be able to see as two.
//     pion's permission map happens to key on IP.String() and so cannot today
//     hold two entries for one peer — but that is a dependency's
//     implementation detail, and a duplicated permission would present as the
//     silent inbound discard RFC 8656 §9 prescribes, which is the failure
//     Alloc.Permit's own doc says cost a day to diagnose.
func canCarry(addr ma.Multiaddr) (*net.UDPAddr, error) {
	if len(addr) == 0 {
		return nil, errors.New("rly: empty multiaddr")
	}
	shape := addr
	if last := addr[len(addr)-1]; last.Code() == ma.P_P2P {
		shape = addr[:len(addr)-1]
	}
	if !rlyDialMatcher.Matches(shape) {
		return nil, fmt.Errorf("rly: %s is not a relayed address: want /ip4/<addr>/udp/<port>/<flag> in that order, with at most a trailing /p2p/<id>", addr)
	}

	relayed, err := rlymesh.RelayedFromMultiaddr(addr)
	if err != nil {
		return nil, err
	}
	if relayed.Port <= 0 || relayed.Port > 65535 {
		return nil, fmt.Errorf("rly: %s has port %d, which no relay allocates and nothing can reach", addr, relayed.Port)
	}
	ip4 := relayed.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("rly: %s is not an IPv4 relayed address", addr)
	}

	return &net.UDPAddr{IP: ip4, Port: relayed.Port}, nil
}

// sameRelayed compares two relayed addresses. IP.Equal rather than bytes.Equal
// because the two IP forms of one address must compare equal here even though
// canCarry has already normalised one of them: the other side of this
// comparison comes from the mesh, and a comparison that depended on both being
// normalised would break silently the first time one was not.
func sameRelayed(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}

	return a.Port == b.Port && a.IP.Equal(b.IP)
}

// rlyPeerKey is the peer's Ed25519 key, read out of its own peer ID. An
// Ed25519 identity embeds its key inline, so no lookup is needed — the mirror
// of what ygg.go:52 does in the other direction, and it keeps a resolver off
// the Mesh.
//
// The consequence, stated rather than hidden: this transport cannot dial a peer
// whose ID is a hashed multihash. Every identity in this mesh is Ed25519
// (pkg/node wires crypto.UnmarshalEd25519PrivateKey), so the assumption holds
// here and the error says what to look at if it ever stops holding.
func rlyPeerKey(p peer.ID) (ed25519.PublicKey, error) {
	pub, err := p.ExtractPublicKey()
	if err != nil {
		return nil, fmt.Errorf("rly: peer %s does not carry its key inline, so there is nobody to dial: %w", p, err)
	}
	raw, err := pub.Raw()
	if err != nil {
		return nil, fmt.Errorf("rly: peer %s: %w", p, err)
	}
	// Both checks: the type is the statement, and the length is what the
	// session layer actually compares the peer's certificate against.
	if pub.Type() != crypto.Ed25519 || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("rly: peer %s has a %d-byte key of type %v, want a %d-byte Ed25519 one", p, len(raw), pub.Type(), ed25519.PublicKeySize)
	}

	return ed25519.PublicKey(raw), nil
}

// rlyMaListener is the mesh's listener with multiaddrs on it, the
// manet.Listener the upgrader gates.
type rlyMaListener struct {
	inner net.Listener
	mesh  relayMesh

	// local is the relayed address Listen was given, and the multiaddr form of
	// it. It is FIXED for the life of the listener: libp2p's swarm keys its
	// listener bookkeeping on the string Multiaddr() returns, so a value that
	// changed underneath it would leave the swarm unable to match the listener
	// it registered.
	local   *net.UDPAddr
	localMa ma.Multiaddr
}

func newRlyMaListener(t *RlyTransport, local *net.UDPAddr) (*rlyMaListener, error) {
	localMa, err := rlymesh.Multiaddr(local)
	if err != nil {
		return nil, err
	}

	return &rlyMaListener{inner: t.mesh.Listener(), mesh: t.mesh, local: local, localMa: localMa}, nil
}

// Accept returns the next inbound stream with its two multiaddrs.
func (l *rlyMaListener) Accept() (manet.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		// The session layer verified the peer's key against its certificate;
		// what it cannot give is a relayed address for a stream that arrived
		// without one, and a stream we cannot name the far end of is not ours
		// to upgrade.
		remote, ok := conn.RemoteAddr().(*net.UDPAddr)
		if !ok {
			_ = conn.Close()

			continue
		}
		c, err := newRlyConn(conn, l.arrivedOn(), remote)
		if err != nil {
			_ = conn.Close()

			continue
		}

		return c, nil
	}
}

// arrivedOn is the relayed address this stream actually came in on. It is read
// from the mesh per accept rather than taken from the listener, because the
// credential ceiling swaps one allocation for another under a listener that
// deliberately follows it: a conn accepted after the swap arrived on the new
// relayed address, and labelling it with the old one would describe it as
// having arrived somewhere that no longer exists. The Listen-time address is
// the fallback, for the window in which the mesh is between allocations.
func (l *rlyMaListener) arrivedOn() *net.UDPAddr {
	if a, ok := l.mesh.Addr(); ok {
		return a
	}

	return l.local
}

func (l *rlyMaListener) Close() error {
	return l.inner.Close()
}

func (l *rlyMaListener) Addr() net.Addr {
	return l.local
}

func (l *rlyMaListener) Multiaddr() ma.Multiaddr {
	return l.localMa
}

// rlyConn is a mesh stream with its multiaddrs, the manet.Conn the upgrader
// takes.
//
// All four of its addresses are built from the same pair of relayed addresses,
// rather than passing the underlying stream's own through. The stream's
// LocalAddr is the local UDP socket under the allocation — a private address
// on this host, which no peer can send to and which says nothing about where
// this node is reachable. The relayed address is the one that answers that
// question, and it is the one LocalMultiaddr has to carry, so LocalAddr says
// the same thing.
type rlyConn struct {
	net.Conn
	local, remote     *net.UDPAddr
	localMa, remoteMa ma.Multiaddr
}

func newRlyConn(c net.Conn, local, remote *net.UDPAddr) (*rlyConn, error) {
	localMa, err := rlymesh.Multiaddr(local)
	if err != nil {
		return nil, err
	}
	remoteMa, err := rlymesh.Multiaddr(remote)
	if err != nil {
		return nil, err
	}

	return &rlyConn{Conn: c, local: local, remote: remote, localMa: localMa, remoteMa: remoteMa}, nil
}

func (c *rlyConn) LocalMultiaddr() ma.Multiaddr  { return c.localMa }
func (c *rlyConn) RemoteMultiaddr() ma.Multiaddr { return c.remoteMa }
func (c *rlyConn) LocalAddr() net.Addr           { return c.local }
func (c *rlyConn) RemoteAddr() net.Addr          { return c.remote }
