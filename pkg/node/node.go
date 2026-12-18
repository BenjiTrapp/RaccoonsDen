package node

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/pnet"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	relayv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2pws "github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/pubsub"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/safego"
	utlstransport "internal/sync-mesh/pkg/transport"
	"internal/sync-mesh/pkg/yggmesh"
)

const (
	LowWater    = 6 // >= GossipSub D to avoid starving the mesh
	HighWater   = 12
	GracePeriod = 30 * time.Second // give new connections time before pruning
)

type TransportMode int

const (
	TransportTCP    TransportMode = iota // TCP only (default, current behavior)
	TransportWS                          // WebSocket only (port 443 blending)
	TransportBoth                        // TCP + WebSocket
	TransportYgg                         // overlay only: no TCP/WS transport at all
	TransportYggTCP                      // overlay + TCP: a bridge between the two
	TransportRly                         // relay only: no TCP/WS transport at all
	TransportRlyTCP                      // relay + TCP: a bridge between the two
)

// transportNames is indexed by TransportMode; append with the enum.
var transportNames = []string{"tcp", "ws", "tcp+ws", "ovl", "ovl+tcp", "rly", "rly+tcp"}

type DiscoveryMode int

const (
	DiscoveryMDNS DiscoveryMode = iota // mDNS only (default, LAN)
	DiscoveryDHT                       // Kademlia DHT only (WAN via IPFS)
	DiscoveryBoth                      // mDNS + DHT
)

type Protocol interface {
	HandleStream(network.Stream)
}

type NodeConfig struct {
	ListenPort       int
	EnableRelay      bool
	AutoRelay        bool     // Reserve circuits on relay-capable mesh peers when AutoNAT reports we're unreachable (Sprint 1.1)
	ForceRelay       bool     // With AutoRelay: assume private reachability regardless of AutoNAT — always reserve a circuit and advertise only the relayed address (never expose a direct dial). Posture for a node behind a boundary peers cannot dial directly.
	StaticRelays     []string // With ForceRelay: reserve on these known relay multiaddrs directly (e.g. the bootstrap/bridge peer) instead of waiting on discovery. Skips the identify/protocol race across a split segment.
	Transport        TransportMode
	Discovery        DiscoveryMode
	WSPort           int    // WebSocket listen port (default 443)
	PSK              string // Pre-shared key for private network isolation
	TLSSni           string // TLS SNI for uTLS fingerprint mimicry (empty = disabled)
	IdentityPath     string // Path to persist node identity (empty = ephemeral)
	EnableGatekeeper bool   // Enable active-probing resistance (requires PSK + TLSSni)
	CoverSite        string // Cover site for gatekeeper: "" = static, URL = reverse proxy
	EnableObfs       bool   // Enable AES-CTR wire obfuscation (requires PSK + TLSSni)
	ForwardSecrecy   bool   // Per-direct-stream forward secrecy: ephemeral X25519 handshake per stream (requires PSK; v4-10.3)

	// Overlay (TransportYgg / TransportYggTCP). Both need PSK.
	YggPeers       []string      // peering URIs; each must pin its remote with ?key=<hex>
	YggListen      []string      // overlay link listen URIs (e.g. tls://0.0.0.0:443)
	YggAllow       []string      // hex keys admitted to an inbound peering; empty = anyone holding the PSK
	YggSessionIdle time.Duration // overlay session idle timeout (0 = transport default)

	// RlyMeshFunc builds the relay mesh a relay mode (TransportRly /
	// TransportRlyTCP) carries libp2p over. NewNode calls it exactly once,
	// after it has this node's identity and before it needs a listen address.
	//
	// IT IS A BUILDER AND NOT A FINISHED MESH, and the reason is the identity.
	// rlymesh.New puts the key it is given into the QUIC session certificate,
	// and pkg/transport/rly.go verifies a partner's certificate against the
	// key derived from its peer.ID — so a node's mesh key must BE its libp2p
	// identity key, or nothing it dials will accept it. The identity is this
	// package's: loadOrGenerateIdentity owns it, NodeConfig carries only a
	// path to it, and the default is a fresh keypair per process with no disk
	// artefact. A caller holding a finished mesh would have had to hold the
	// key too, which would mean either a persisted key on every relay kit or a
	// new way for a private key to enter NodeConfig. Neither is a trade this
	// transport is worth. So the node keeps the key and hands it to the
	// caller's builder — the same shape startOverlay already has for the
	// sibling overlay, generalised to a function because rlymesh.Config needs
	// a rlysig.Signaler and a CredsFunc from packages this one cannot import.
	//
	// The mesh it returns is BORROWED: the caller closes it, and it outlives
	// this host. See rly.go for what a nil builder means and why nothing here
	// closes what the builder returns.
	RlyMeshFunc RlyMeshFunc
}

type Node struct {
	host      host.Host
	ctx       context.Context
	cfg       NodeConfig
	peerMgr   *PeerManager
	ps        *pubsub.PubSub
	protocol  Protocol
	protoLock sync.RWMutex

	// Mesh-resilience state (blueprint Sprint 1).
	relayFinder *relayFinder // feeds AutoRelay candidate relays (nil when AutoRelay off)

	reachMu sync.RWMutex
	reach   network.Reachability // latest AutoNAT verdict (drives relay/partition logic)

	bridgeMu sync.Mutex
	bridges  map[peer.ID]struct{} // peers pinned as mesh articulation points

	mesh    *yggmesh.Mesh // nil unless an overlay mode; lives as long as ctx
	yggAddr string        // full overlay multiaddr, "" without the overlay
}

func NewNode(ctx context.Context, cfgs ...NodeConfig) (*Node, error) {
	var cfg NodeConfig
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	}

	if err := validateTransport(cfg); err != nil {
		return nil, err
	}
	// Before anything in this process parses a multiaddr: go-multiaddr's
	// protocol tables are unsynchronised globals that the parser reads
	// lock-free, so a late Register racing a parse is a fatal map race.
	if isOverlayMode(cfg.Transport) {
		if err := yggmesh.Register(cfg.PSK); err != nil {
			return nil, err
		}
	}
	if isRelayMode(cfg.Transport) {
		// rlymesh.Register refuses EVERY repeat, where yggmesh.Register
		// returns nil for a repeat under the same PSK. The sentinel is the
		// difference: it is returned only when the name derived here is the
		// one already in the table, so treating it as success is a second
		// libp2p host in this process finding the protocol it wanted already
		// registered — and a repeat under a DIFFERENT PSK, which is the case
		// that would leave the two sides of a dial spelling the flag
		// component differently, is not the sentinel and fails here.
		if err := rlymesh.Register(cfg.PSK); err != nil && !errors.Is(err, rlymesh.ErrAlreadyRegistered) {
			return nil, err
		}
	}

	priv, err := loadOrGenerateIdentity(cfg.IdentityPath)
	if err != nil {
		return nil, err
	}

	cm, err := connmgr.NewConnManager(LowWater, HighWater, connmgr.WithGracePeriod(GracePeriod))
	if err != nil {
		return nil, err
	}

	var listenAddrs []string

	// TCP listen address
	if cfg.Transport == TransportTCP || cfg.Transport == TransportBoth || cfg.Transport == TransportYggTCP || cfg.Transport == TransportRlyTCP {
		if cfg.ListenPort > 0 {
			listenAddrs = append(listenAddrs, fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", cfg.ListenPort))
		} else {
			listenAddrs = append(listenAddrs, "/ip4/0.0.0.0/tcp/0")
		}
	}

	// WebSocket listen address — blends with HTTPS on port 443
	if cfg.Transport == TransportWS || cfg.Transport == TransportBoth {
		wsPort := cfg.WSPort
		if wsPort == 0 {
			wsPort = 443
		}
		listenAddrs = append(listenAddrs, fmt.Sprintf("/ip4/0.0.0.0/tcp/%d/ws", wsPort))
	}

	// Overlay listen address: exactly one, since every listener on a mesh
	// reads the same inbound queue.
	var mesh *yggmesh.Mesh
	var yggAddr string
	if isOverlayMode(cfg.Transport) {
		var la multiaddr.Multiaddr
		if mesh, la, yggAddr, err = startOverlay(ctx, cfg, priv); err != nil {
			return nil, err
		}
		listenAddrs = append(listenAddrs, la.String())
	}

	// Relay mesh and relay listen address. The mesh is built by the caller's
	// RlyMeshFunc with the identity above, which is the one thing the caller
	// cannot supply — see rly.go — and it has to happen here, before the
	// listen address, because the listen address IS the allocation's relayed
	// address. See rlyListenAddrs for why "none" is a normal answer.
	var rlyMesh *rlymesh.Mesh
	if isRelayMode(cfg.Transport) {
		if rlyMesh, err = startRlyMesh(ctx, cfg, priv); err != nil {
			return nil, err
		}
	}
	listenAddrs = append(listenAddrs, rlyListenAddrs(cfg, rlyMesh)...)

	// Fallback: if nothing was configured, default to TCP random port.
	// NOT for TransportRly: its transport set has no TCP transport to bind
	// one with, so the fallback would at best fail libp2p.New with an address
	// nobody asked for and at worst — if the set ever grew — put an exclusive
	// relay node on a TCP listener. A relay-only node with no allocation yet
	// listens on nothing, which is what a burst before its first Open is.
	if len(listenAddrs) == 0 && cfg.Transport != TransportRly {
		listenAddrs = append(listenAddrs, "/ip4/0.0.0.0/tcp/0")
	}

	pm := NewPeerManager(HighWater)
	gater := newConnGater(HighWater, pm)
	gater.overlayOnly = cfg.Transport == TransportYgg
	gater.rlyOnly = cfg.Transport == TransportRly

	opts := []libp2p.Option{
		libp2p.Identity(priv),
		libp2p.ListenAddrStrings(listenAddrs...),
		libp2p.Security(noise.ID, noise.New),
		libp2p.EnableNATService(),
		libp2p.ConnectionManager(cm),
		libp2p.ConnectionGater(gater),
	}
	// An overlay-only or relay-only node has no port to map.
	if cfg.Transport != TransportYgg && cfg.Transport != TransportRly {
		opts = append(opts, libp2p.NATPortMap())
	}

	var ops *overlayPeerstore // overlay-only: the peerstore that keeps TCP/WS out
	switch cfg.Transport {
	case TransportYgg:
		// NoTransports first: it empties the set, and without it the host
		// would fall back to DefaultPrivateTransports (TCP+WS).
		opts = append(opts, libp2p.NoTransports, libp2p.Transport(utlstransport.NewYggTransportConstructor(mesh)))
		if ops, err = newOverlayPeerstore(); err != nil {
			closeMesh(mesh)
			return nil, err
		}
		opts = append(opts, libp2p.Peerstore(ops))
	case TransportBoth:
		// Naming any transport drops libp2p's DefaultPrivateTransports
		// fallback (it only fires when cfg.Transports == nil).  Name the
		// full private set explicitly so both TCP and WebSocket are
		// registered — same pattern as TransportYggTCP below.
		opts = append(opts, libp2p.DefaultPrivateTransports)
	case TransportYggTCP:
		// Naming any transport drops libp2p's defaults, so the TCP road is
		// named explicitly: the same set a PSK'd TCP node gets by default.
		opts = append(opts, libp2p.DefaultPrivateTransports, libp2p.Transport(utlstransport.NewYggTransportConstructor(mesh)))
	}

	if cfg.TLSSni != "" {
		opts = append(opts, libp2p.NoTransports)
		var gkCfg []utlstransport.GatekeeperConfig
		if (cfg.EnableGatekeeper || cfg.EnableObfs) && cfg.PSK != "" {
			gkCfg = append(gkCfg, utlstransport.GatekeeperConfig{
				PSK:              cfg.PSK,
				CoverSite:        cfg.CoverSite,
				EnableGatekeeper: cfg.EnableGatekeeper,
				EnableObfs:       cfg.EnableObfs,
			})
			if cfg.EnableGatekeeper {
				logger.Debug("Gatekeeper enabled (cover=%q)", cfg.CoverSite)
			}
			if cfg.EnableObfs {
				logger.Debug("Wire obfuscation enabled")
			}
		}
		opts = append(opts, libp2p.Transport(utlstransport.NewUTLSTransportConstructor(cfg.TLSSni, gkCfg...)))
		logger.Debug("TLS fingerprint mimicry enabled (sni=%s)", cfg.TLSSni)
	}

	// The relay transport goes on AFTER the cfg.TLSSni branch above, and the
	// order is load-bearing rather than tidy: that branch appends
	// libp2p.NoTransports, which CLEARS every transport named before it, so a
	// relay transport registered in the switch further up would be silently
	// wiped and the node would come up carrying uTLS alone. The combination is
	// refused outright in validateRlyTransport — whichever of the two were
	// named second, the operator would be running a transport set they did not
	// ask for — and this placement is the second half of that same fact, kept
	// so that the refusal is not the only thing standing between the two.
	var rps *rlyPeerstore // relay-only: the peerstore that keeps TCP/WS out
	switch cfg.Transport {
	case TransportRly:
		// NoTransports FIRST, and it is belt-and-braces today rather than the
		// load-bearing line it looks like. Measured: dropping it changes
		// nothing, because libp2p's DefaultPrivateTransports fallback fires
		// only when cfg.Transports is nil (defaults.go:159-166) and naming the
		// relay transport below already makes it non-nil. What it actually
		// does is CLEAR transports named by earlier options
		// (options.go:470-477), of which a relay mode has none — the first
		// switch's branches and the pure-WS branch are all mutually exclusive
		// with this one. It stays for two reasons: it states the exclusivity
		// at the one place that configures it, and it is what keeps that true
		// if an unconditional libp2p.Transport ever appears above. No test
		// here discriminates its presence, and the report for this task says
		// so rather than claiming otherwise.
		//
		// See rly.go for why a relay-only node must not merely decline to
		// dial TCP but be unable to.
		opts = append(opts, libp2p.NoTransports,
			libp2p.Transport(utlstransport.NewRlyTransportConstructor(rlyMesh, cfg.PSK)))
		if rps, err = newRlyPeerstore(); err != nil {
			return nil, err
		}
		opts = append(opts, libp2p.Peerstore(rps))
	case TransportRlyTCP:
		// Naming any transport drops libp2p's defaults, so the TCP road is
		// named explicitly: the same set a PSK'd TCP node gets by default.
		// TransportBoth and TransportYggTCP above carry the same note; this is
		// the third place the same trap applies.
		opts = append(opts, libp2p.DefaultPrivateTransports,
			libp2p.Transport(utlstransport.NewRlyTransportConstructor(rlyMesh, cfg.PSK)))
	}

	// Add WebSocket transport when needed.  TransportBoth already has WS
	// via DefaultPrivateTransports above; only the pure-WS mode needs it here.
	if cfg.Transport == TransportWS {
		opts = append(opts, libp2p.Transport(libp2pws.New))
	}

	if cfg.PSK != "" {
		key := derivePSK(cfg.PSK)
		opts = append(opts, libp2p.PrivateNetwork(key))
		logger.Debug("Private network enabled (pnet/PSK)")
	}

	// Relay posture (Sprint 1.1). AutoRelay keeps the relay *client* on and lets
	// the node reserve a circuit on a relay-capable mesh peer when AutoNAT reports
	// it is unreachable (NAT/firewalled) — so a rascal that loses its direct path
	// can still be reached over the mesh instead of going dark. A publicly
	// reachable node never reserves. Candidate relays are drawn from the mesh
	// itself (see relayFinder), so no static relay infrastructure is required.
	var rf *relayFinder
	switch {
	case cfg.AutoRelay:
		rf = newRelayFinder()
		opts = append(opts, libp2p.EnableRelay())
		// Relay-candidate source: known static relays (ForceRelay) take precedence
		// over mesh discovery. When we already KNOW the peer that bridges us (our
		// bootstrap/bridge peer), reserving on it directly skips the identify /
		// hop-protocol propagation race that stalls discovery across an isolated
		// segment (AutoNAT there wrongly sees us as public, so nothing is offered).
		staticRelays := parseAddrInfos(cfg.StaticRelays)
		if cfg.ForceRelay && len(staticRelays) > 0 {
			opts = append(opts, libp2p.EnableAutoRelayWithStaticRelays(staticRelays,
				autorelay.WithMinInterval(relayMinInterval)))
			logger.Debug("autorelay: %d static relay(s) configured (force-relay)", len(staticRelays))
		} else {
			opts = append(opts, libp2p.EnableAutoRelayWithPeerSource(rf.peerSource,
				autorelay.WithMinInterval(relayMinInterval)))
		}
		if cfg.EnableRelay {
			// Also act as a relay for others (hop service), not just a client.
			opts = append(opts, libp2p.EnableRelayService())
		}
		if cfg.ForceRelay {
			// Skip the AutoNAT wait and assume we are unreachable: reserve a
			// circuit immediately and advertise only the relayed address. Used
			// when peers genuinely cannot dial us directly (e.g. we sit behind a
			// boundary a relay peer bridges) but AutoNAT — probed from our own
			// segment — would wrongly conclude we are public.
			opts = append(opts, libp2p.ForceReachabilityPrivate())
		}
	case cfg.EnableRelay:
		if cfg.ForceRelay {
			// Dedicated relay (hop service, no client AutoRelay). Two overrides:
			//  1. The circuit-v2 hop service only starts once the host believes it
			//     is publicly reachable — but AutoNAT may never converge to that on
			//     a private (pnet) or isolated segment where too few peers can dial
			//     us back. Assume public so the hop service starts immediately and
			//     downstream nodes can reserve a circuit through us.
			//  2. Lift the per-circuit relay limits (default 128 KiB / 2 min), which
			//     are fine for control traffic but sever any sustained data stream
			//     (a pivoted SOCKS/VNC/file transfer). An operator running a
			//     dedicated pivot has opted into carrying that traffic.
			opts = append(opts,
				libp2p.EnableRelay(),
				libp2p.EnableRelayService(relayv2.WithInfiniteLimits()),
				libp2p.ForceReachabilityPublic(),
			)
		} else {
			opts = append(opts, libp2p.EnableRelay(), libp2p.EnableRelayService())
		}
	default:
		opts = append(opts, libp2p.DisableRelay())
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		if ops != nil {
			_ = ops.Close()
		}
		if rps != nil {
			_ = rps.Close()
		}
		closeMesh(mesh)
		return nil, err
	}

	ps, err := pubsub.New(ctx, h)
	if err != nil {
		h.Close()
		closeMesh(mesh)
		return nil, err
	}

	n := &Node{
		host:        h,
		ctx:         ctx,
		cfg:         cfg,
		peerMgr:     pm,
		ps:          ps,
		relayFinder: rf,
		reach:       network.ReachabilityUnknown,
		bridges:     make(map[peer.ID]struct{}),
		mesh:        mesh,
		yggAddr:     yggAddr,
	}

	// AutoRelay's PeerSource needs the running host to enumerate relay
	// candidates; wire it in now that the host exists (see relayFinder).
	if rf != nil {
		rf.setHost(h)
		// Track AutoNAT reachability so bridge/partition logic and the operator
		// can see whether this node is public, private (relayed), or unknown.
		safego.GoOnce("reachability-watch", n.watchReachability)
	}

	h.Network().Notify(&network.NotifyBundle{
		// A peer that dialled US is a peer. Without this the PeerManager was
		// filled only by our own outbound Connect calls (Node.Connect,
		// reconnectLoop, pinPeerings), which mDNS hid: both sides discover
		// each other and both dial, so both register.
		//
		// The overlay has no mDNS — on purpose, a node that multicasts on the
		// LAN announces itself to the segment the overlay exists to avoid — and
		// agents carry the peering, not the hub. So the hub dialled nobody and
		// registered nobody: `peers` was empty and the operator console drew an
		// empty graph while its agents were connected and answering. The
		// operator was blind to the mesh they were running.
		//
		// Add is idempotent and capped, so a peer we dialled ourselves is not
		// counted twice and the cap still bounds the table. No filtering on
		// relayed/limited connections, to stay symmetric with DisconnectedF
		// below: this file nowhere else distinguishes them, and a one-sided
		// distinction would be a new concept in a single spot.
		ConnectedF: func(_ network.Network, c network.Conn) {
			n.peerMgr.Add(c.RemotePeer())
		},
		DisconnectedF: func(_ network.Network, c network.Conn) {
			p := c.RemotePeer()
			// Only remove from PeerManager if there are no remaining connections.
			// libp2p may maintain multiple connections to the same peer.
			if len(h.Network().ConnsToPeer(p)) == 0 {
				n.peerMgr.Remove(p)
			}
		},
	})

	// Start periodic peer health check to evict zombie peers
	safego.GoOnce("health-check", n.healthCheckLoop)

	// Start reconnect loop to re-establish lost peer connections
	safego.GoOnce("reconnect-loop", n.reconnectLoop)

	if mesh != nil {
		n.pinPeerings()
	}

	discoveryNames := []string{"mdns", "dht", "mdns+dht"}
	tName := transportNames[cfg.Transport]
	dName := discoveryNames[cfg.Discovery]
	logger.Debug("Node created on %v (transport=%s, discovery=%s, relay=%v, limits: low=%d high=%d)", listenAddrs, tName, dName, cfg.EnableRelay, LowWater, HighWater)
	return n, nil
}

func (n *Node) SetProtocol(p Protocol) {
	n.protoLock.Lock()
	n.protocol = p
	n.protoLock.Unlock()
}

func (n *Node) Config() NodeConfig {
	return n.cfg
}

func (n *Node) Host() host.Host {
	return n.host
}

func (n *Node) ID() peer.ID {
	return n.host.ID()
}

func (n *Node) Addrs() []multiaddr.Multiaddr {
	return n.host.Addrs()
}

func (n *Node) Context() context.Context {
	return n.ctx
}

func (n *Node) PeerManager() *PeerManager {
	return n.peerMgr
}

func (n *Node) PubSub() *pubsub.PubSub {
	return n.ps
}

// Connect dials a peer by multiaddr string (e.g. "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooW...")
func (n *Node) Connect(ctx context.Context, addrStr string) error {
	if n.overlayOnly() && !isOverlayAddrString(addrStr) {
		return errNotOverlayAddr
	}
	if n.rlyOnly() && !isRlyAddrString(addrStr) {
		return errNotRelayAddr
	}
	ma, err := multiaddr.NewMultiaddr(addrStr)
	if err != nil {
		if isOverlayMode(n.cfg.Transport) {
			return errUnparseableAddr
		}
		if isRelayMode(n.cfg.Transport) {
			return errUnparseableRelayAddr
		}
		return fmt.Errorf("invalid multiaddr: %w", err)
	}

	pi, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil {
		return fmt.Errorf("invalid peer address: %w", err)
	}

	if pi.ID == n.host.ID() {
		return fmt.Errorf("cannot connect to self")
	}

	if err := n.host.Connect(ctx, *pi); err != nil {
		return fmt.Errorf("connect failed: %w", err)
	}

	n.peerMgr.Add(pi.ID)
	return nil
}

// FullAddrs returns this node's full multiaddrs including the peer ID (for sharing with others).
func (n *Node) FullAddrs() []string {
	hostAddr, _ := multiaddr.NewMultiaddr(fmt.Sprintf("/p2p/%s", n.host.ID()))
	var addrs []string
	for _, a := range n.host.Addrs() {
		addrs = append(addrs, a.Encapsulate(hostAddr).String())
	}
	return addrs
}

// KnownPeerAddrs returns all peers in the Peerstore with their multiaddrs and connection status.
// Useful for enumerating connectable peers.
type PeerAddrInfo struct {
	ID        string   `json:"id"`
	Addrs     []string `json:"addrs"`
	Connected bool     `json:"connected"`
}

func (n *Node) KnownPeerAddrs() []PeerAddrInfo {
	store := n.host.Peerstore()
	connected := make(map[peer.ID]bool)
	for _, c := range n.host.Network().Conns() {
		connected[c.RemotePeer()] = true
	}

	var result []PeerAddrInfo
	for _, p := range store.PeersWithAddrs() {
		if p == n.host.ID() {
			continue // skip self
		}
		addrs := store.Addrs(p)
		if len(addrs) == 0 {
			continue
		}
		addrStrs := make([]string, len(addrs))
		for i, a := range addrs {
			addrStrs[i] = fmt.Sprintf("%s/p2p/%s", a.String(), p.String())
		}
		result = append(result, PeerAddrInfo{
			ID:        p.String(),
			Addrs:     addrStrs,
			Connected: connected[p],
		})
	}
	return result
}

func (n *Node) ListPeers() string {
	peers := n.peerMgr.List()
	if len(peers) == 0 {
		logger.Debugln("No connected peers")
		return "No connected peers"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Connected peers (%d/%d):\n", len(peers), HighWater))
	for _, p := range peers {
		sb.WriteString(fmt.Sprintf("  - %s\n", p.String()))
	}

	result := sb.String()
	logger.Debug("%s", result)
	return result
}

func (n *Node) GetPeerConnections() map[string][]string {
	peerAddrs := make(map[string][]string)

	for _, conn := range n.host.Network().Conns() {
		peerID := conn.RemotePeer().String()
		remoteAddrs := conn.RemoteMultiaddr().String()
		if remoteAddrs != "" {
			peerAddrs[peerID] = append(peerAddrs[peerID], remoteAddrs)
		}
	}

	ownID := n.host.ID().String()
	for _, addr := range n.host.Addrs() {
		peerAddrs[ownID] = append(peerAddrs[ownID], addr.String())
	}

	return peerAddrs
}

// loadOrGenerateIdentity loads a persisted Ed25519 identity from path, or
// generates a new one. If path is non-empty and doesn't exist yet, the newly
// generated key is saved there for future restarts.
func loadOrGenerateIdentity(path string) (crypto.PrivKey, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil {
			priv, err := crypto.UnmarshalPrivateKey(data)
			if err != nil {
				return nil, fmt.Errorf("invalid identity file %s: %w", path, err)
			}
			logger.Info("Loaded persistent identity from %s", path)
			return priv, nil
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("cannot read identity file %s: %w", path, err)
		}
		// File doesn't exist yet — will be created below
	}

	// Generate a fresh keypair
	priv, _, err := crypto.GenerateKeyPairWithReader(crypto.Ed25519, 2048, rand.Reader)
	if err != nil {
		return nil, err
	}

	// Persist if a path was given
	if path != "" {
		raw, err := crypto.MarshalPrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal identity: %w", err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			logger.Warn("Failed to save identity to %s: %v (continuing with ephemeral key)", path, err)
		} else {
			logger.Info("Saved new identity to %s", path)
		}
	}

	return priv, nil
}

const (
	healthCheckInterval = 45 * time.Second // how often to check peers
	healthCheckTimeout  = 10 * time.Second // per-peer probe timeout
)

// healthCheckLoop periodically probes all peers by opening a minimal libp2p
// stream. Peers that fail the probe are evicted from the PeerManager and
// disconnected at the transport level — this catches zombie peers whose TCP
// connections appear open but are actually unreachable (VM suspend, silent
// firewall drop, frozen process).
func (n *Node) healthCheckLoop() {
	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.probeAllPeers()
		}
	}
}

func (n *Node) probeAllPeers() {
	peers := n.peerMgr.List()
	for _, p := range peers {
		if err := n.probePeer(p); err != nil {
			if n.peerMgr.RecordFailure(p) {
				logger.Info("Health check failed %d times for %s: %v — evicting", maxHealthFailures, p.String(), err)
				n.peerMgr.Remove(p)
				if err := n.host.Network().ClosePeer(p); err != nil {
					logger.Debug("Failed to close connection to %s: %v", p.String(), err)
				}
			} else {
				logger.Debug("Health check failed for %s: %v (will retry)", p.String(), err)
			}
		}
	}
}

// probePeer opens and immediately closes a stream to detect dead connections.
func (n *Node) probePeer(p peer.ID) error {
	ctx, cancel := context.WithTimeout(n.ctx, healthCheckTimeout)
	defer cancel()

	// Use the libp2p ping protocol — it's lightweight and always registered.
	s, err := n.host.NewStream(ctx, p, "/ipfs/ping/1.0.0")
	if err != nil {
		return fmt.Errorf("stream open failed: %w", err)
	}
	s.Close()
	n.peerMgr.Touch(p) // peer is alive
	return nil
}

const reconnectInterval = 30 * time.Second

// reconnectLoop periodically checks for known peers in the peerstore that
// we're not currently connected to, and attempts to reconnect. This keeps
// the mesh stable across transient network disruptions.
func (n *Node) reconnectLoop() {
	ticker := time.NewTicker(reconnectInterval)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.attemptReconnects()
		}
	}
}

func (n *Node) attemptReconnects() {
	store := n.host.Peerstore()
	connected := make(map[peer.ID]bool)
	for _, c := range n.host.Network().Conns() {
		connected[c.RemotePeer()] = true
	}

	for _, p := range store.PeersWithAddrs() {
		if p == n.host.ID() {
			continue
		}
		if connected[p] {
			continue
		}
		if n.peerMgr.IsFull() {
			return
		}

		addrs := store.Addrs(p)
		if len(addrs) == 0 {
			continue
		}

		go func(id peer.ID) {
			ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
			defer cancel()
			if err := n.host.Connect(ctx, n.host.Peerstore().PeerInfo(id)); err != nil {
				logger.Debug("Reconnect to %s failed: %v", id.String()[:12], err)
				return
			}
			n.peerMgr.Add(id)
			logger.Info("Reconnected to %s", id.String()[:12])
		}(p)
	}
}

// derivePSK derives the libp2p private-network swarm key from the secret. It is
// routed through the central key schedule (argon2id + HKDF) with a "swarm" label
// so it is both key-stretched and domain-separated from every other derived key —
// previously it was an unlabelled, unstretched SHA-256 of the secret (blueprint
// M4).
func derivePSK(secret string) pnet.PSK {
	k := keyderiv.Key32(secret, "swarm")
	return pnet.PSK(k[:])
}

// DeriveProtocolID returns a PSK-derived, framework-neutral libp2p protocol
// identifier for the given label, or defaultID when psk is empty (no-PSK dev
// fallback preserving backward compatibility).
//
// The static defaults ("/app/sync/1.0.0", "/app/stream/1.0.0",
// "/app/file/1.0.0") are shared across every deployment and embed the "app"
// framework marker, so a network observer can both attribute the framework and
// correlate distinct deployments by the identical protocol string (blueprint
// IOC-R1/R2 class). Both dial and listen sides share the PSK, so deriving from
// it yields the same value on both ends while removing the shared literal. The
// label provides domain separation so the sync/stream/file channels do not
// collapse onto one identifier.
func DeriveProtocolID(psk, label, defaultID string) string {
	if psk == "" {
		return defaultID
	}
	return "/" + keyderiv.IDHex(psk, "proto:"+label, 16) + "/1.0.0"
}

// DeriveTopic returns a PSK-derived GossipSub topic, or defaultTopic when psk
// is empty. Like DeriveProtocolID this removes the shared static topic
// ("update/feed/1.0.0") that would otherwise let an observer correlate
// deployments by a common mesh topic.
func DeriveTopic(psk, defaultTopic string) string {
	if psk == "" {
		return defaultTopic
	}
	return "feed/" + keyderiv.IDHex(psk, "topic", 16)
}
