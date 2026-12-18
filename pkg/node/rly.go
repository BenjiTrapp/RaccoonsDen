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
	"internal/sync-mesh/pkg/rlymesh"
	utlstransport "internal/sync-mesh/pkg/transport"
)

// The relay modes (TransportRly, TransportRlyTCP) carry libp2p over a TURN
// allocation on public relay infrastructure. TransportRly is exclusive at the
// transport set, not just at the listen address: a node in that mode must not
// be able to dial any TCP/WS address it learns from peer exchange, a dead drop,
// -bootstrap or identify, nor keep one. That is enforced in four places, the
// same four and in the same order as the sibling overlay's in ygg.go:
//
//  1. NewNode builds the host with libp2p.NoTransports plus the relay
//     transport alone — and does so AFTER the cfg.TLSSni branch, because
//     libp2p.NoTransports clears every transport named before it and that
//     branch names one. That ordering is why -tls-mimic with a relay mode is
//     refused below rather than warned about: whichever of the two were named
//     second, the operator would be running a transport set they did not ask
//     for;
//  2. connGater.InterceptAddrDial refuses any address the relay transport
//     could not carry;
//  3. FilterRlyPeerAddrs drops every non-relay address before it is kept:
//     peer exchange applies it in handoff.go, and pkg/discovery's
//     BootstrapDiscovery (-bootstrap, dead drops, partition healing) applies
//     it on intake. Connect refuses the same addresses before the peerstore,
//     for any caller that does not filter;
//  4. rlyPeerstore drops them on the way into the peerstore, for what no
//     caller filters: identify hands over a peer's whole listen set, so
//     without it a bridge's TCP addresses would be learnt and handed on
//     (KnownPeerAddrs) even though the gater refuses to dial them.
//
// TransportRlyTCP is the bridge between the two roads and keeps both,
// unfiltered.
//
// ONE PREDICATE, AND IT IS THE TRANSPORT'S OWN. Places 2, 3 and 4 all go
// through utlstransport.IsRlyAddr, which is CanDial's predicate exported. The
// tempting alternative, rlymesh.IsRelayAddr, is component-presence only and its
// own doc records the two measured ways it is weaker: it says yes to a relay
// flag buried behind another transport's /ip4//udp pair, and to a port of 0.
// A gater or a peerstore built on it would admit addresses the dialer then
// refuses — kept, handed on to other peers, and useful to nobody.
//
// THE MESH IS THE CALLER'S, AND SO IS ITS LIFETIME — BUT NOT ITS KEY.
// NewNode starts the overlay itself (startOverlay) because yggmesh.Config is a
// few strings and a duration; rlymesh.Config is not. It needs a
// rlysig.Signaler and a CredsFunc, and both come from packages that import
// pkg/transport — pkg/rlyback for the four signaling backends, pkg/rlycreds
// for the credential fetch — which is the import cycle pkg/rlymesh's own
// package doc exists to keep open. The wiring holds both sides.
//
// What the wiring does NOT hold is the identity, and that is why
// NodeConfig.RlyMeshFunc is a builder and not a finished *rlymesh.Mesh.
// rlymesh.New puts the key it is handed into the QUIC session certificate and
// pkg/transport/rly.go verifies a partner's certificate against the key
// derived from its peer.ID, so a node's mesh key must BE its libp2p identity
// key. That key is loadOrGenerateIdentity's, it is a fresh keypair per process
// unless -identity says otherwise, and no private key enters NodeConfig. So
// the node builds the mesh with its own key through the caller's function, at
// the same point and in the same shape startOverlay already occupies.
//
// Two consequences follow from the mesh being borrowed and neither is
// incidental: nothing here closes it (it outlives the host, and closing it on
// a host teardown would take down a transport the caller may hand to another
// host), and a relay mode with no builder — or a builder that answers neither
// a mesh nor an error — is a wiring mistake refused where an operator can read
// it rather than a nil dereference at the first dial.

// RlyMeshFunc builds a relay mesh for the identity this node runs as. See
// NodeConfig.RlyMeshFunc for why the key travels this way round, and this
// file's header for the import wall that puts the construction in the caller.
//
// ctx is the node's own context, so a mesh built through it lives as long as
// the node does; the caller still owns closing it, because it may outlive the
// host that borrowed it.
type RlyMeshFunc func(ctx context.Context, self ed25519.PrivateKey) (*rlymesh.Mesh, error)

var (
	// errRelayNoPSK says all three things the PSK is about to be needed for.
	// It is declared here rather than reused from rlymesh (whose own ErrNoPSK
	// speaks only for the signaling seal) because this is the one place that
	// knows all three are about to be needed at once.
	errRelayNoPSK = errors.New("rly: a PSK is required: it seals every signaling frame, derives both ends of " +
		"every rendezvous label, and names the multiaddr protocol this transport's addresses are written under")
	errRelayTLSMimic = errors.New("rly: -tls-mimic takes the whole transport set and cannot carry the relay; " +
		"the relay already rides 443 to the public relay front end, so there is nothing for a TLS fingerprint to blend into here")
	errRelayDiscovery = errors.New("rly: DHT discovery cannot reach a peer whose address is a relay allocation; " +
		"peers come from the signaling rendezvous, dead drops and peer exchange")
	errRelayNoMesh = errors.New("rly: a relay mode needs a mesh builder in NodeConfig.RlyMeshFunc; " +
		"the wiring supplies it, because its signaling backend and credential fetch live in packages this one cannot import")
	// errRelayMeshBuilderGaveNothing is the builder answering (nil, nil).
	// Separate from errRelayNoMesh because the two are different mistakes: no
	// builder is a wiring that forgot, and a builder that answers nothing is a
	// wiring that decided against it and did not say so.
	errRelayMeshBuilderGaveNothing = errors.New("rly: the mesh builder in NodeConfig.RlyMeshFunc returned no mesh and no error")
	// errRelayIdentityNotEd25519 is unreachable from any configuration the
	// rascal can produce — loadOrGenerateIdentity generates Ed25519 and
	// nothing else — but a loaded -identity file carries whatever it carries,
	// and the failure it would otherwise cause is a QUIC session certificate
	// every partner silently refuses, three layers away from the file.
	errRelayIdentityNotEd25519 = errors.New("rly: this transport's session identity must be the node's own Ed25519 key, " +
		"because a partner verifies the session certificate against the key inside its peer ID")
	// errNotRelayAddr and errUnparseableRelayAddr are deliberately without the
	// address, and wrap nothing: go-multiaddr's string parser quotes its whole
	// input in its errors, and callers log them.
	errNotRelayAddr         = errors.New("rly: not a relay address")
	errUnparseableRelayAddr = errors.New("rly: unparseable peer address")
)

func isRelayMode(m TransportMode) bool {
	return m == TransportRly || m == TransportRlyTCP
}

// validateRlyTransport checks a relay mode and the flags it cannot be combined
// with. It is reached through validateTransport, which is NewNode's one gate
// and has already range-checked the mode.
func validateRlyTransport(cfg NodeConfig) error {
	if !isRelayMode(cfg.Transport) {
		return nil
	}
	if cfg.PSK == "" {
		return errRelayNoPSK
	}
	if cfg.TLSSni != "" {
		return errRelayTLSMimic
	}
	if cfg.RlyMeshFunc == nil {
		return errRelayNoMesh
	}
	// Only the exclusive mode. The bridge keeps its TCP leg and the DHT can
	// run over it, exactly as TransportYggTCP does.
	if cfg.Transport == TransportRly && cfg.Discovery != DiscoveryMDNS {
		return errRelayDiscovery
	}
	return nil
}

// startRlyMesh builds the relay mesh with this node's own identity key.
//
// It is the relay half of what startOverlay does for the overlay, and the one
// difference is where the construction happens: the overlay's mesh is built
// here, the relay's is built by the caller's function, for the import reason
// in this file's header. What this function owns is the identity — pulling the
// Ed25519 private key out of libp2p's wrapper, refusing anything that is not
// one, and refusing a builder that answers neither a mesh nor an error.
//
// priv.Raw() is the 64-byte Ed25519 private key, which is exactly what
// ed25519.PrivateKey is. The concrete type is checked as well, because Raw is
// declared on every key type and a 64-byte answer from some other one would
// convert without complaint.
func startRlyMesh(ctx context.Context, cfg NodeConfig, priv crypto.PrivKey) (*rlymesh.Mesh, error) {
	if _, ok := priv.(*crypto.Ed25519PrivateKey); !ok {
		return nil, errRelayIdentityNotEd25519
	}
	raw, err := priv.Raw()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRelayIdentityNotEd25519, err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, errRelayIdentityNotEd25519
	}
	mesh, err := cfg.RlyMeshFunc(ctx, ed25519.PrivateKey(raw))
	if err != nil {
		return nil, err
	}
	if mesh == nil {
		return nil, errRelayMeshBuilderGaveNothing
	}
	return mesh, nil
}

func (n *Node) rlyOnly() bool { return n.cfg.Transport == TransportRly }

// rlyListenAddrs is the relay listen address, or nothing.
//
// Nothing is a legitimate answer and not a failure: a burst mesh holds no
// allocation until its first Open, and a mesh outside an explicitly set
// work-hours window has released the one it had. Either way there is no
// relayed address to bind, and NewNode comes up with no relay listener rather
// than refusing to come up — the same choice rlymesh.New makes for the same
// reason, and the only one that leaves the kit able to come back.
//
// The mesh is a parameter rather than a field of cfg, because by the time
// NewNode reaches here it is the mesh startRlyMesh built and cfg carries only
// the builder that built it.
func rlyListenAddrs(cfg NodeConfig, mesh *rlymesh.Mesh) []string {
	if !isRelayMode(cfg.Transport) || mesh == nil {
		return nil
	}
	relayed, ok := mesh.Addr()
	if !ok {
		return nil
	}
	m, err := rlymesh.Multiaddr(relayed)
	if err != nil {
		// Never the address: this is reached in a build with no relay
		// transport, where Multiaddr answers ErrNotCompiled, and from a
		// Register that did not run.
		logger.Debug("rly: no relay listen address: %v", err)
		return nil
	}
	return []string{m.String()}
}

// FilterRlyPeerAddrs returns the addresses among addrs this node may dial. On a
// relay-only node that is the relay addresses alone; an address that does not
// parse is dropped silently, never logged. Every other mode returns addrs
// unchanged.
func (n *Node) FilterRlyPeerAddrs(addrs []string) []string {
	if !n.rlyOnly() {
		return addrs
	}
	var out []string
	for _, s := range addrs {
		if isRlyAddrString(s) {
			out = append(out, s)
		}
	}
	return out
}

// isRlyAddrString discards the parse error unread: it quotes s.
func isRlyAddrString(s string) bool {
	m, err := multiaddr.NewMultiaddr(s)
	return err == nil && utlstransport.IsRlyAddr(m)
}

// rlyPeerstore keeps every non-relay address out of a relay-only node's
// peerstore, whichever path offers it. It is the sibling of ygg.go's
// overlayPeerstore with one difference, the predicate, so the predicate is a
// field here. ygg.go's is deliberately left as it is: it is merged, documented
// and tested, and rewriting it in terms of this would be churn in a file this
// task only had to read.
type rlyPeerstore struct {
	peerstore.Peerstore
	cab  peerstore.CertifiedAddrBook
	keep func(multiaddr.Multiaddr) bool
}

func newRlyPeerstore() (*rlyPeerstore, error) {
	ps, err := pstoremem.NewPeerstore()
	if err != nil {
		return nil, err
	}
	return &rlyPeerstore{Peerstore: ps, cab: ps, keep: utlstransport.IsRlyAddr}, nil
}

func (ps *rlyPeerstore) kept(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	var out []multiaddr.Multiaddr
	for _, a := range addrs {
		if ps.keep(a) {
			out = append(out, a)
		}
	}
	return out
}

func (ps *rlyPeerstore) AddAddr(p peer.ID, a multiaddr.Multiaddr, ttl time.Duration) {
	ps.AddAddrs(p, []multiaddr.Multiaddr{a}, ttl)
}

func (ps *rlyPeerstore) AddAddrs(p peer.ID, addrs []multiaddr.Multiaddr, ttl time.Duration) {
	ps.Peerstore.AddAddrs(p, ps.kept(addrs), ttl)
}

func (ps *rlyPeerstore) SetAddr(p peer.ID, a multiaddr.Multiaddr, ttl time.Duration) {
	ps.SetAddrs(p, []multiaddr.Multiaddr{a}, ttl)
}

func (ps *rlyPeerstore) SetAddrs(p peer.ID, addrs []multiaddr.Multiaddr, ttl time.Duration) {
	ps.Peerstore.SetAddrs(p, ps.kept(addrs), ttl)
}

// ConsumePeerRecord stores a signed record whole only when every address in it
// is a relay address; a record cannot be trimmed without breaking its
// signature, so otherwise only its relay addresses are kept.
func (ps *rlyPeerstore) ConsumePeerRecord(env *record.Envelope, ttl time.Duration) (bool, error) {
	r, err := env.Record()
	if err != nil {
		return false, err
	}
	rec, ok := r.(*peer.PeerRecord)
	if !ok || len(ps.kept(rec.Addrs)) == len(rec.Addrs) {
		return ps.cab.ConsumePeerRecord(env, ttl)
	}
	if !rec.PeerID.MatchesPublicKey(env.PublicKey) {
		return false, errors.New("signing key does not match PeerID in PeerRecord")
	}
	ps.AddAddrs(rec.PeerID, rec.Addrs, ttl)
	return false, nil
}

func (ps *rlyPeerstore) GetPeerRecord(p peer.ID) *record.Envelope {
	return ps.cab.GetPeerRecord(p)
}
