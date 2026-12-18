package node

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/record"
	"github.com/libp2p/go-libp2p/p2p/host/peerstore/pstoremem"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/safego"
	"internal/sync-mesh/pkg/yggmesh"
)

// The overlay modes (TransportYgg, TransportYggTCP) carry libp2p over the
// Yggdrasil overlay. TransportYgg is exclusive at the transport set, not just
// at the listen address: a node in that mode must not be able to dial any
// TCP/WS address it learns from peer exchange, a dead drop, -bootstrap or
// identify, nor keep one. That is enforced in four places:
//
//  1. NewNode builds the host with libp2p.NoTransports plus the overlay
//     transport alone;
//  2. connGater.InterceptAddrDial refuses any address that does not lead with
//     the overlay component;
//  3. FilterPeerAddrs drops every non-overlay address before it is kept:
//     peer exchange applies it here, and pkg/discovery's BootstrapDiscovery
//     (-bootstrap, dead drops, partition healing) applies it on intake.
//     Connect refuses the same addresses before the peerstore, for any
//     caller that does not filter;
//  4. overlayPeerstore drops them on the way into the peerstore, for what
//     no caller filters: identify hands over a peer's whole listen set.
//
// TransportYggTCP is the bridge between the two roads and keeps both,
// unfiltered.

var (
	errOverlayTLSMimic = errors.New("ovl: -tls-mimic takes the whole transport set and cannot carry the overlay; " +
		"to make the overlay's links look like TLS, peer over wss://host/path or tls://host:port?sni=<name> instead")
	errOverlayDiscovery = errors.New("ovl: DHT discovery cannot reach peers in the overlay's address space; " +
		"peers come from peering URIs, dead drops and peer exchange")
	// errNotOverlayAddr and errUnparseableAddr are deliberately without the
	// address, and wrap nothing: go-multiaddr's string parser quotes its whole
	// input in its errors, and callers log them.
	errNotOverlayAddr  = errors.New("ovl: not an overlay address")
	errUnparseableAddr = errors.New("ovl: unparseable peer address")
)

func isOverlayMode(m TransportMode) bool {
	return m == TransportYgg || m == TransportYggTCP
}

// validateTransport checks the mode and the flags it cannot be combined with.
// It is NewNode's one gate, for every mode: the relay modes' own checks are
// reached through it (validateRlyTransport) rather than from a second call in
// NewNode, so a caller that validates a config cannot accidentally validate
// half of one. The -transport string itself is parsed by the caller.
func validateTransport(cfg NodeConfig) error {
	if cfg.Transport < 0 || int(cfg.Transport) >= len(transportNames) {
		return fmt.Errorf("unknown transport mode %d", cfg.Transport)
	}
	if isRelayMode(cfg.Transport) {
		return validateRlyTransport(cfg)
	}
	if !isOverlayMode(cfg.Transport) {
		return nil
	}
	if cfg.PSK == "" {
		return yggmesh.ErrNoPSK
	}
	if cfg.TLSSni != "" {
		return errOverlayTLSMimic
	}
	if cfg.Transport == TransportYgg && cfg.Discovery != DiscoveryMDNS {
		return errOverlayDiscovery
	}
	return nil
}

// startOverlay starts the mesh under the node's own identity, so the node's
// peer.ID and its overlay address are two encodings of one key. The mesh lives
// as long as ctx, which is NewNode's. It returns the listen address and the
// full (/p2p/) address.
func startOverlay(ctx context.Context, cfg NodeConfig, priv crypto.PrivKey) (*yggmesh.Mesh, multiaddr.Multiaddr, string, error) {
	if priv.Type() != crypto.Ed25519 {
		return nil, nil, "", errors.New("ovl: the node identity is not an ed25519 key")
	}
	raw, err := priv.Raw()
	if err != nil {
		return nil, nil, "", fmt.Errorf("ovl: node identity: %w", err)
	}
	mesh, err := yggmesh.New(ctx, yggmesh.Config{
		PrivKey:     ed25519.PrivateKey(raw),
		PSK:         cfg.PSK,
		Peers:       cfg.YggPeers,
		Listen:      cfg.YggListen,
		Allow:       cfg.YggAllow,
		SessionIdle: cfg.YggSessionIdle,
	})
	if err != nil {
		return nil, nil, "", err
	}
	la, err := yggmesh.Multiaddr(mesh.PublicKey(), cfg.PSK)
	if err != nil {
		_ = mesh.Close()
		return nil, nil, "", err
	}
	full, err := yggmesh.FullMultiaddr(mesh.PublicKey(), cfg.PSK)
	if err != nil {
		_ = mesh.Close()
		return nil, nil, "", err
	}
	return mesh, la, full.String(), nil
}

// YggAddr returns this node's full overlay multiaddr (with /p2p/), and false
// when the node does not run the overlay.
func (n *Node) YggAddr() (string, bool) {
	return n.yggAddr, n.yggAddr != ""
}

func (n *Node) overlayOnly() bool { return n.cfg.Transport == TransportYgg }

// FilterPeerAddrs returns the addresses among addrs this node may dial. On an
// overlay-only node that is the overlay addresses alone; an address that does
// not parse is dropped silently, never logged. Every other mode returns addrs
// unchanged.
func (n *Node) FilterPeerAddrs(addrs []string) []string {
	if !n.overlayOnly() {
		return addrs
	}
	var out []string
	for _, s := range addrs {
		if isOverlayAddrString(s) {
			out = append(out, s)
		}
	}
	return out
}

// IsOverlayAddr reports whether a multiaddr STRING names an overlay address.
//
// Exported for the topology payload, which has only the address strings
// GetPeerConnections hands back. Matching is on the protocol CODE, never the
// name: ProtocolName derives the name from the PSK, so a deployment's overlay
// component is not called the same thing twice and a literal would match
// nothing in the field.
func IsOverlayAddr(s string) bool { return isOverlayAddrString(s) }

// isOverlayAddrString discards the parse error unread: it quotes s.
func isOverlayAddrString(s string) bool {
	m, err := multiaddr.NewMultiaddr(s)
	return err == nil && leadsWithOverlay(m)
}

// leadsWithOverlay requires the overlay component first: one buried behind
// /ip4/…/tcp/… would still be a TCP dial. A circuit relayed by an overlay
// peer (/<ovl>/<key>/p2p/R/p2p-circuit) leads with it too.
func leadsWithOverlay(m multiaddr.Multiaddr) bool {
	return len(m) > 0 && m[0].Code() == yggmesh.ProtocolCode
}

// overlayPeerstore keeps every non-overlay address out of an overlay-only
// node's peerstore, whichever path offers it. Identify hands over a peer's
// whole listen set, so without it a bridge's TCP addresses would be learnt and
// handed on (KnownPeerAddrs) even though the gater refuses to dial them.
type overlayPeerstore struct {
	peerstore.Peerstore
	cab peerstore.CertifiedAddrBook
}

func newOverlayPeerstore() (*overlayPeerstore, error) {
	ps, err := pstoremem.NewPeerstore()
	if err != nil {
		return nil, err
	}
	return &overlayPeerstore{Peerstore: ps, cab: ps}, nil
}

func overlayAddrs(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	var out []multiaddr.Multiaddr
	for _, a := range addrs {
		if leadsWithOverlay(a) {
			out = append(out, a)
		}
	}
	return out
}

func (ps *overlayPeerstore) AddAddr(p peer.ID, a multiaddr.Multiaddr, ttl time.Duration) {
	ps.AddAddrs(p, []multiaddr.Multiaddr{a}, ttl)
}

func (ps *overlayPeerstore) AddAddrs(p peer.ID, addrs []multiaddr.Multiaddr, ttl time.Duration) {
	ps.Peerstore.AddAddrs(p, overlayAddrs(addrs), ttl)
}

func (ps *overlayPeerstore) SetAddr(p peer.ID, a multiaddr.Multiaddr, ttl time.Duration) {
	ps.SetAddrs(p, []multiaddr.Multiaddr{a}, ttl)
}

func (ps *overlayPeerstore) SetAddrs(p peer.ID, addrs []multiaddr.Multiaddr, ttl time.Duration) {
	ps.Peerstore.SetAddrs(p, overlayAddrs(addrs), ttl)
}

// ConsumePeerRecord stores a signed record whole only when every address in
// it is an overlay address; a record cannot be trimmed without breaking its
// signature, so otherwise only its overlay addresses are kept.
func (ps *overlayPeerstore) ConsumePeerRecord(env *record.Envelope, ttl time.Duration) (bool, error) {
	r, err := env.Record()
	if err != nil {
		return false, err
	}
	rec, ok := r.(*peer.PeerRecord)
	if !ok || len(overlayAddrs(rec.Addrs)) == len(rec.Addrs) {
		return ps.cab.ConsumePeerRecord(env, ttl)
	}
	if !rec.PeerID.MatchesPublicKey(env.PublicKey) {
		return false, errors.New("signing key does not match PeerID in PeerRecord")
	}
	ps.AddAddrs(rec.PeerID, rec.Addrs, ttl)
	return false, nil
}

func (ps *overlayPeerstore) GetPeerRecord(p peer.ID) *record.Envelope {
	return ps.cab.GetPeerRecord(p)
}

func closeMesh(m *yggmesh.Mesh) {
	if m != nil {
		_ = m.Close()
	}
}

const (
	peeringDialTimeout = 30 * time.Second
	peeringRedialDelay = time.Second
)

// pinPeerings marks every peering remote as a bridge, since a peering is an
// articulation point, and dials it over the overlay. Its address goes into the
// peerstore permanently, so the reconnect loop keeps the link up after that.
//
// The dial is retried until peeringDialTimeout: at startup the overlay may not
// yet have a route to the peer, and a session handshake sent before it has
// one gives up after a few seconds. Left to the reconnect loop, the peering
// would wait out reconnectInterval instead.
//
// This is a bounded startup retry, not a supervisor. GoOnce runs fn once, in
// one goroutine per peering, and does not restart it; the loop ends at the
// first successful Connect or when peeringDialTimeout (or the node's context)
// runs out. After that the reconnect loop (attemptReconnects, every
// reconnectInterval) is the only thing that redials. It is not the
// redial-forever shape that f7840b8 removed from discovery: do not turn it
// into one, and do not drop the timeout.
func (n *Node) pinPeerings() {
	for _, id := range n.mesh.PeeringPeerIDs() {
		n.MarkBridge(id)
		addr, err := overlayAddrOf(id, n.cfg.PSK)
		if err != nil {
			logger.Debug("ovl: peering %s: %v", id, err)
			continue
		}
		n.host.Peerstore().AddAddr(id, addr, peerstore.PermanentAddrTTL)
		safego.GoOnce("ovl-peering-dial", func() {
			ctx, cancel := context.WithTimeout(n.ctx, peeringDialTimeout)
			defer cancel()
			for {
				err := n.host.Connect(ctx, peer.AddrInfo{ID: id})
				if err == nil {
					n.peerMgr.Add(id)
					return
				}
				select {
				case <-ctx.Done():
					logger.Debug("ovl: peering %s not reached yet: %v", id, err)
					return
				case <-time.After(peeringRedialDelay):
				}
			}
		})
	}
}

// overlayAddrOf is the overlay address of id: the key is the same one.
func overlayAddrOf(id peer.ID, psk string) (multiaddr.Multiaddr, error) {
	pub, err := id.ExtractPublicKey()
	if err != nil {
		return nil, err
	}
	raw, err := pub.Raw()
	if err != nil {
		return nil, err
	}
	return yggmesh.Multiaddr(ed25519.PublicKey(raw), psk)
}
