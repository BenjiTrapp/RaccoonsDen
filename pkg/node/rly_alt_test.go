//go:build relayalt

package node

// THE POSITIVE HALF OF THE FOUR PLACES, plus place 1 itself.
//
// Everything here needs a relay multiaddr, which needs the flag protocol in
// go-multiaddr's table, which needs rlymesh.Register — and that answers
// ErrNotCompiled in a build without this tag. rly_test.go holds the negatives
// that can be asserted either way, and says there why neither half is the whole
// assertion.
//
// THE MESH IS A ZERO *rlymesh.Mesh, deliberately and with its limits named. A
// real one needs a TURN allocation on a public relay and a credential fetch,
// neither of which belongs in this package's tests; pkg/transport's own tests
// use a stand-in behind an interface, which is not available here because
// NewRlyTransportConstructor takes the concrete type (it does so for a reason
// recorded in pkg/transport/rly.go). What a zero Mesh has to survive is
// exactly one call: Addr, which reports no allocation — the same answer a
// burst gives before its first Open. Nothing here reaches Dial or Listener,
// because with no relayed address there is no relay listen address and libp2p
// never asks the transport to bind one. If a future change makes NewNode call
// anything else on the mesh, these tests will panic rather than quietly assert
// something else, which is the failure mode to want.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/transport"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/rlymesh"
)

// registerRly puts the flag protocol in the table and returns its name.
//
// A REPEAT UNDER THIS PSK IS BENIGN AND ANYTHING ELSE IS FATAL, including a
// repeat under a different one. The sentinel is the only thing that says which:
// it is matched with errors.Is and NOT with a substring of the message, because
// rlymesh.Register's differing-name refusal reads "is registered as %q and
// cannot also be registered as %q" and contains no "already registered" — a
// substring valve written against the old wording Fatalf'd in precisely the
// case it was written to tolerate.
//
// Fatal, not skipped, for the differing-PSK case, and that is a deliberate
// divergence from registerOverlay in isoverlayaddr_test.go: every relay test in
// this package registers the one rlyTestPSK constant, and the only NewNode here
// that is handed another PSK is refused and so registers nothing. A different
// name in the table can therefore only be a test newly added that registered
// its own — a test-suite bug — and skipping on it would silently delete this
// file's whole relay coverage while reading as a tolerated environment. The
// overlay sibling skips because yggmesh.Register returns nil for a same-PSK
// repeat and errors only on a differing one, so there the skip is reachable
// through no fault of the suite.
func registerRly(t *testing.T, psk string) string {
	t.Helper()
	if err := rlymesh.Register(psk); err != nil && !errors.Is(err, rlymesh.ErrAlreadyRegistered) {
		t.Fatalf("rlymesh.Register(%q): %v", psk, err)
	}
	// The post-condition, asserted rather than tolerated: after a nil or a
	// sentinel return the derived name IS in go-multiaddr's table, and every
	// address built below depends on it.
	name := rlymesh.ProtocolName(psk)
	if got := multiaddr.ProtocolWithName(name).Code; got != rlymesh.ProtocolCode {
		t.Fatalf("rlymesh.Register(%q) returned no error this test treats as failure, but the table "+
			"gives %q code 0x%X, want 0x%X: nothing here can build a relay address", psk, name, got, rlymesh.ProtocolCode)
	}
	return name
}

// rlyAddrString is a relayed address in the form rlymesh.Multiaddr produces.
func rlyAddrString(t *testing.T, port int) string {
	t.Helper()
	registerRly(t, rlyTestPSK)
	m, err := rlymesh.Multiaddr(&net.UDPAddr{IP: net.IPv4(52, 113, 194, 132), Port: port})
	if err != nil {
		t.Fatalf("rlymesh.Multiaddr: %v", err)
	}
	return m.String()
}

// transportLookup is the swarm's own dial-time transport table. Asking it is
// the direct assertion for place 1: it answers which transport libp2p would
// use for an address, independently of the gater, the filters and the
// peerstore, so a host whose transport set is wrong cannot be hidden by one of
// the other three being right.
type transportLookup interface {
	TransportForDialing(multiaddr.Multiaddr) transport.Transport
}

func rlyNode(t *testing.T, cfg NodeConfig) *Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := NewNode(ctx, cfg)
	if err != nil {
		t.Fatalf("NewNode(%s): %v", transportNames[cfg.Transport], err)
	}
	t.Cleanup(func() { _ = n.Host().Close() })
	return n
}

func lookup(t *testing.T, n *Node) transportLookup {
	t.Helper()
	tl, ok := n.Host().Network().(transportLookup)
	if !ok {
		t.Fatalf("host network %T has no TransportForDialing", n.Host().Network())
	}
	return tl
}

// PLACE 1. libp2p.NoTransports empties the transport set and the relay
// transport is the only thing named after it, so there is no TCP or WebSocket
// transport to dial with at all — not merely a gater that says no.
//
// Falsified by dropping libp2p.NoTransports from the TransportRly branch: the
// host then falls back to DefaultPrivateTransports and TransportForDialing
// answers non-nil for the TCP address.
func TestRlyOnlyHasNoTCPTransport(t *testing.T) {
	registerRly(t, rlyTestPSK)
	n := rlyNode(t, rlyCfg(TransportRly))
	tl := lookup(t, n)

	for _, s := range []string{
		"/ip4/127.0.0.1/tcp/4001",
		"/ip4/127.0.0.1/tcp/443/ws",
		"/ip4/10.0.0.1/udp/4001/quic-v1",
	} {
		if got := tl.TransportForDialing(mustAddr(t, s)); got != nil {
			t.Errorf("a relay-only host has a transport for %s: %T", s, got)
		}
	}
	// And the relay transport IS there, or the test above would be satisfied
	// by a host with no transports whatsoever.
	rly := mustAddr(t, rlyAddrString(t, 54321))
	if got := tl.TransportForDialing(rly); got == nil {
		t.Errorf("a relay-only host has no transport for its own address form %s", rly)
	}
}

// A relay-only node advertises no TCP address either: with no relayed address
// yet (a burst before its first Open, or a gated mesh) it listens on nothing
// at all, rather than falling through to NewNode's /ip4/0.0.0.0/tcp/0 default.
//
// Falsified by restoring the unconditional fallback: the host then holds a TCP
// listen address, and in a mode whose transport set cannot bind one.
func TestRlyOnlyFallsBackToNoListenAddressRatherThanTCP(t *testing.T) {
	registerRly(t, rlyTestPSK)
	n := rlyNode(t, rlyCfg(TransportRly))
	for _, a := range n.Host().Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			t.Errorf("a relay-only host advertises %s", a)
		}
	}
}

// PLACE 1, the bridge. Naming any transport drops libp2p's
// DefaultPrivateTransports fallback (it only fires when cfg.Transports is
// nil), so the bridge names the full private set explicitly — the same trap
// TransportBoth and TransportYggTCP already document.
//
// Falsified by dropping libp2p.DefaultPrivateTransports from the
// TransportRlyTCP branch: TransportForDialing answers nil for TCP and the host
// cannot bind the /tcp/ address it asked for.
func TestRlyTCPBridgeNamesDefaultPrivateTransports(t *testing.T) {
	registerRly(t, rlyTestPSK)
	n := rlyNode(t, rlyCfg(TransportRlyTCP))
	tl := lookup(t, n)

	for _, s := range []string{"/ip4/127.0.0.1/tcp/4001", "/ip4/127.0.0.1/tcp/443/ws"} {
		if tl.TransportForDialing(mustAddr(t, s)) == nil {
			t.Errorf("the bridge has no transport for %s", s)
		}
	}
	if tl.TransportForDialing(mustAddr(t, rlyAddrString(t, 54321))) == nil {
		t.Error("the bridge has no relay transport")
	}
	// And it actually bound the TCP leg, which is the consequence the
	// DefaultPrivateTransports trap took away last time it was missed.
	tcp := false
	for _, a := range n.Host().Addrs() {
		if strings.Contains(a.String(), "/tcp/") {
			tcp = true
		}
	}
	if !tcp {
		t.Errorf("the bridge advertises no /tcp/ address: %v", n.Host().Addrs())
	}
}

// PLACE 2, the positive half. Without this the negative in rly_test.go would
// be satisfied by a gater that refuses every address.
func TestRlyOnlyGaterAllowsARelayAddr(t *testing.T) {
	g := newConnGater(HighWater, NewPeerManager(HighWater))
	g.rlyOnly = true

	full := rlyAddrString(t, 54321)
	for _, s := range []string{
		full,
		full + "/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW",
	} {
		if !g.InterceptAddrDial("", mustAddr(t, s)) {
			t.Errorf("relay-only gater refused %s", s)
		}
	}
	// A relay flag that is NOT the whole shape is still refused: the predicate
	// is the transport's own, so the gater cannot admit an address CanDial
	// would then reject.
	name := registerRly(t, rlyTestPSK)
	for _, s := range []string{
		// The ip4/udp pair belongs to QUIC's inner layer, not to us.
		"/ip4/52.113.194.132/udp/54321/quic-v1/" + name,
		// Port 0 names nothing a dialer can reach.
		"/ip4/52.113.194.132/udp/0/" + name,
	} {
		if g.InterceptAddrDial("", mustAddr(t, s)) {
			t.Errorf("relay-only gater allowed %s, which the transport's CanDial refuses", s)
		}
	}
}

// PLACE 3, the positive half.
func TestFilterRlyPeerAddrsKeepsRelayAddrs(t *testing.T) {
	n := &Node{cfg: rlyCfg(TransportRly)}
	keep := rlyAddrString(t, 54321) + "/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW"
	in := []string{"/ip4/127.0.0.1/tcp/4001", keep, "not-a-multiaddr"}

	got := n.FilterRlyPeerAddrs(in)
	if len(got) != 1 || got[0] != keep {
		t.Errorf("FilterRlyPeerAddrs(%v) = %v, want [%s]", in, got, keep)
	}
}

// PLACE 3 at its other call site, the positive half: a relay address in a
// departing neighbour's set IS taken.
func TestHandoffKeepsRelayPeersOnARelayOnlyNode(t *testing.T) {
	var got []string
	r := &ResilienceGossip{
		node:    &Node{cfg: rlyCfg(TransportRly)},
		onPeers: func(p []string) { got = append(got, p...) },
	}
	keep := rlyAddrString(t, 54321) + "/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW"
	msg, err := json.Marshal(handoffMsg{Type: handoffTypeBye, Peers: []string{
		"/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW",
		keep,
	}})
	if err != nil {
		t.Fatal(err)
	}
	r.handle(msg)
	if len(got) != 1 || got[0] != keep {
		t.Errorf("handoff gave the node %v, want [%s]", got, keep)
	}
}

// PLACE 4 AT ITS INSTALLATION SITE, which is a different property from the one
// below: rlyPeerstore filtering is one thing, NewNode actually giving it to the
// host is another, and only this one is on identify's path. Identify calls
// AddAddrs on the host's peerstore with a peer's whole listen set, so that is
// the call made here.
//
// Falsified by dropping libp2p.Peerstore(rps) from the TransportRly branch:
// the host then holds a stock pstoremem and keeps the TCP address. That
// falsification is the reason this test exists — the type-level test below
// passed while the wiring was gone.
func TestARelayOnlyHostInstallsTheFilteringPeerstore(t *testing.T) {
	registerRly(t, rlyTestPSK)
	n := rlyNode(t, rlyCfg(TransportRly))

	p, err := peer.Decode("12D3KooWHErx7z3sek1SLvHYvnmSMR7gLPo7eBKZXJkECrYzsKUz")
	if err != nil {
		t.Fatal(err)
	}
	keep := mustAddr(t, rlyAddrString(t, 54321))
	n.Host().Peerstore().AddAddrs(p, []multiaddr.Multiaddr{
		mustAddr(t, "/ip4/127.0.0.1/tcp/4001"),
		mustAddr(t, "/ip4/127.0.0.1/tcp/443/ws"),
		keep,
	}, peerstore.PermanentAddrTTL)

	got := n.Host().Peerstore().Addrs(p)
	if len(got) != 1 || !got[0].Equal(keep) {
		t.Errorf("a relay-only host's peerstore holds %v, want [%s]", got, keep)
	}
}

// The bridge gets a stock peerstore and keeps both: it has a TCP transport to
// use them with, and stripping them would make it the exclusive mode under
// another name.
func TestTheBridgeHostKeepsTCPAddrsInItsPeerstore(t *testing.T) {
	registerRly(t, rlyTestPSK)
	n := rlyNode(t, rlyCfg(TransportRlyTCP))

	p, err := peer.Decode("12D3KooWHErx7z3sek1SLvHYvnmSMR7gLPo7eBKZXJkECrYzsKUz")
	if err != nil {
		t.Fatal(err)
	}
	n.Host().Peerstore().AddAddrs(p, []multiaddr.Multiaddr{
		mustAddr(t, "/ip4/127.0.0.1/tcp/4001"),
		mustAddr(t, rlyAddrString(t, 54321)),
	}, peerstore.PermanentAddrTTL)
	if got := n.Host().Peerstore().Addrs(p); len(got) != 2 {
		t.Errorf("the bridge's peerstore holds %v, want both addresses", got)
	}
}

// PLACE 4, the positive half.
func TestRlyPeerstoreKeepsRelayAddrs(t *testing.T) {
	ps, err := newRlyPeerstore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ps.Close() })

	p, err := peer.Decode("12D3KooWGRYbjhhAQw6rTmEcSrMbqHHDvrdCCDVdtmSLqNvDmNkW")
	if err != nil {
		t.Fatal(err)
	}
	keep := mustAddr(t, rlyAddrString(t, 54321))
	ps.AddAddrs(p, []multiaddr.Multiaddr{mustAddr(t, "/ip4/127.0.0.1/tcp/4001"), keep}, peerstore.PermanentAddrTTL)

	got := ps.Addrs(p)
	if len(got) != 1 || !got[0].Equal(keep) {
		t.Errorf("the relay peerstore holds %v, want [%s]", got, keep)
	}
}

// The runtime half of the Register call site: NewNode put the protocol in the
// table, which a structural test on NewNode's source cannot show.
//
// It drives the call with a DIFFERENT PSK than the one already registered, so
// the refusal it gets back is proof the call happened — and, since the sentinel
// is now gated on the name matching, proof that the differing-PSK case does not
// come back as the benign repeat.
func TestNewNodeRegistersTheRelayProtocol(t *testing.T) {
	registerRly(t, rlyTestPSK)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := rlyCfg(TransportRly)
	cfg.PSK = "a-quite-different-psk"
	n, err := NewNode(ctx, cfg)
	if err == nil {
		_ = n.Host().Close()
		t.Fatal("NewNode accepted a second, different PSK; its Register call is not being made")
	}
	if !strings.Contains(err.Error(), "cannot also be registered as") {
		t.Errorf("err = %v, want Register's differing-name refusal", err)
	}
	// The first registration is undisturbed: a refused second PSK must not
	// have taken the name out from under the running node.
	if got := multiaddr.ProtocolWithName(rlymesh.ProtocolName(rlyTestPSK)).Code; got != rlymesh.ProtocolCode {
		t.Errorf("the registered name now has code 0x%X, want 0x%X", got, rlymesh.ProtocolCode)
	}
}

// THE IDENTITY, WHICH IS THE WHOLE REASON NodeConfig CARRIES A BUILDER.
//
// rlymesh.New puts the key it is handed into the QUIC session certificate, and
// pkg/transport/rly.go:339 verifies a partner's certificate against the key
// derived from its peer.ID. So if the mesh ran as any key other than the
// node's libp2p identity, every dial would be refused by the far side — and
// the symptom would be a handshake failure at a peer, which is about as far
// from the cause as a symptom gets.
//
// NodeConfig has no key field and gains none: the node owns the identity
// (loadOrGenerateIdentity, a fresh keypair per process unless -identity says
// otherwise) and hands it to the caller's builder. This is the assertion that
// it hands over the right one.
func TestTheMeshBuilderRunsAsTheNodesOwnIdentity(t *testing.T) {
	registerRly(t, rlyTestPSK)

	var got ed25519.PrivateKey
	var calls int
	cfg := rlyCfg(TransportRly)
	cfg.RlyMeshFunc = func(_ context.Context, self ed25519.PrivateKey) (*rlymesh.Mesh, error) {
		calls++
		got = self
		return &rlymesh.Mesh{}, nil
	}
	n := rlyNode(t, cfg)

	if calls != 1 {
		t.Fatalf("the mesh builder was called %d times, want exactly 1: a second mesh is a second session identity", calls)
	}
	if len(got) != ed25519.PrivateKeySize {
		t.Fatalf("the builder was handed a %d-byte key, want %d", len(got), ed25519.PrivateKeySize)
	}
	// The property, stated the way a partner would check it: the peer ID this
	// node is known by has to be derivable from the key the mesh runs as.
	pub, err := crypto.UnmarshalEd25519PublicKey(got.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("the key the builder got is not an Ed25519 key: %v", err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatalf("peer.IDFromPublicKey: %v", err)
	}
	if id != n.ID() {
		t.Errorf("the mesh runs as %s and the node is %s: every partner would refuse this node's session certificate", id, n.ID())
	}
}

// A builder that answers neither a mesh nor an error is a wiring that decided
// against building one and did not say so. Refused here, where it reads as a
// configuration problem, rather than at the first dial as a nil dereference
// inside the transport.
func TestAMeshBuilderThatAnswersNothingIsRefused(t *testing.T) {
	registerRly(t, rlyTestPSK)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := rlyCfg(TransportRly)
	cfg.RlyMeshFunc = func(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) { return nil, nil }
	n, err := NewNode(ctx, cfg)
	if err == nil {
		_ = n.Host().Close()
		t.Fatal("NewNode accepted a builder that returned no mesh and no error")
	}
	if !errors.Is(err, errRelayMeshBuilderGaveNothing) {
		t.Errorf("err = %v, want errRelayMeshBuilderGaveNothing", err)
	}

	// And the builder's own error is passed through rather than replaced: it
	// is the only thing that can say which channel or credential failed.
	own := errors.New("the signaling channel is not up")
	cfg.RlyMeshFunc = func(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) { return nil, own }
	if _, err := NewNode(ctx, cfg); !errors.Is(err, own) {
		t.Errorf("err = %v, want the builder's own error", err)
	}
}

// An identity that is not Ed25519 cannot carry this transport's session
// certificate. Unreachable from the rascal — loadOrGenerateIdentity generates
// Ed25519 and nothing else — but an -identity file holds whatever it holds,
// and the failure it would otherwise cause is a certificate every partner
// refuses, three layers away from the file.
func TestARelayNodeRefusesANonEd25519Identity(t *testing.T) {
	registerRly(t, rlyTestPSK)

	priv, _, err := crypto.GenerateKeyPairWithReader(crypto.RSA, 2048, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPairWithReader(RSA): %v", err)
	}
	raw, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := rlyCfg(TransportRly)
	cfg.IdentityPath = path
	cfg.RlyMeshFunc = func(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) {
		t.Error("the mesh builder was called with a non-Ed25519 identity")
		return &rlymesh.Mesh{}, nil
	}
	n, err := NewNode(ctx, cfg)
	if err == nil {
		_ = n.Host().Close()
		t.Fatal("NewNode accepted an RSA identity for a relay mode")
	}
	if !errors.Is(err, errRelayIdentityNotEd25519) {
		t.Errorf("err = %v, want errRelayIdentityNotEd25519", err)
	}
}
