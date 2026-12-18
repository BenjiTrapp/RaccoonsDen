//go:build relayalt

package main

// THE TAGGED HALF OF THE RELAY WIRING'S TESTS: everything that needs a relay
// multiaddr or one of the four signaling backends.
//
// A relay multiaddr needs the flag protocol in go-multiaddr's table, which
// needs rlymesh.Register, which answers ErrNotCompiled without this tag; the
// four backends live in pkg/rlyback, which is not a package without it. So the
// peerstore feeder, the self label and the backend selection are here, and
// rly_wiring_test.go holds what can be asserted either way and says there why
// neither half is the whole assertion.
//
// The live two-node gate is in rly_live_test.go, which talks to Microsoft and
// is skipped unless RD_RLY_LIVE=1.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlyback"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/teamsc2"
)

// rlyWiringTestPSK is the one PSK every relay test in this package uses: the
// multiaddr protocol is registered once per process, under one name.
const rlyWiringTestPSK = "rascal-test-rly-psk"

// registerRlyProtocol puts the flag protocol in go-multiaddr's table.
//
// A repeat under this PSK is benign and anything else is fatal, matched with
// errors.Is and not on a substring: rlymesh.Register's differing-name refusal
// reads "is registered as %q and cannot also be registered as %q" and contains
// no "already registered", and a substring valve written against the other
// wording failed in precisely the case it was meant to tolerate. The same
// reasoning and the same choice as pkg/node/rly_alt_test.go's registerRly.
func registerRlyProtocol(t *testing.T) {
	t.Helper()
	if err := rlymesh.Register(rlyWiringTestPSK); err != nil && !errors.Is(err, rlymesh.ErrAlreadyRegistered) {
		t.Fatalf("rlymesh.Register(%q): %v", rlyWiringTestPSK, err)
	}
	name := rlymesh.ProtocolName(rlyWiringTestPSK)
	if got := multiaddr.ProtocolWithName(name).Code; got != rlymesh.ProtocolCode {
		t.Fatalf("after Register the table gives %q code 0x%X, want 0x%X: nothing here can build a relay address", name, got, rlymesh.ProtocolCode)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// The self label.

// THE PROPERTY THE WHOLE BUILDER-NOT-A-MESH RULING EXISTS FOR, from this side:
// the rendezvous this node publishes at must be the one a partner derives from
// this node's peer id. The node hands the builder a KEY, so the wiring derives
// the peer id itself; if it derived anything else, a partner would await at a
// label nobody publishes to and the symptom would be a pairing that never
// completes, with no error anywhere.
func TestTheSelfLabelIsTheOneAPartnerWouldDerive(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rlySelfLabel(rlyWiringTestPSK, priv)
	if err != nil {
		t.Fatalf("rlySelfLabel: %v", err)
	}

	// What a partner holds is the peer id, and nothing else.
	wrapped, err := crypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	want := rlysig.Label(rlyWiringTestPSK, id.String())
	if got != want {
		t.Errorf("the self label is %q and a partner derives %q", got, want)
	}
	if len(got) != rlysig.LabelLen {
		t.Errorf("the self label is %d characters, want %d", len(got), rlysig.LabelLen)
	}
	// A different PSK is a different rendezvous, which is what keeps one
	// deployment's dead drops unreadable as another's.
	if other, err := rlySelfLabel("a-different-psk", priv); err != nil || other == got {
		t.Errorf("two PSKs derive the same self label %q (err %v)", got, err)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// The peerstore feeder: what rlymesh.Learned is for.

// fakeLearned is the one method of the mesh the feeder reads.
type fakeLearned struct {
	mu   sync.Mutex
	at   map[string]*net.UDPAddr
	asks []string
}

func (f *fakeLearned) Learned(label string) (*net.UDPAddr, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks = append(f.asks, label)
	a, ok := f.at[label]
	return a, ok
}

// recordingPeerstore is the slice of libp2p's peerstore the feeder touches.
type recordingPeerstore struct {
	peers peer.IDSlice
	held  map[peer.ID][]multiaddr.Multiaddr
	adds  int
}

func (p *recordingPeerstore) Peers() peer.IDSlice { return p.peers }

func (p *recordingPeerstore) Addrs(id peer.ID) []multiaddr.Multiaddr { return p.held[id] }

func (p *recordingPeerstore) AddAddrs(id peer.ID, addrs []multiaddr.Multiaddr, _ time.Duration) {
	p.adds++
	p.held[id] = append(p.held[id], addrs...)
}

func mustPeerID(t *testing.T) peer.ID {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := crypto.UnmarshalEd25519PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// THE DECISION ABOUT Learned, ASSERTED. rlymesh.Learned had no consumer in the
// tree and its own doc said it exists "for whatever feeds libp2p's peerstore".
// Either something feeds the peerstore from it or it is dead exported surface;
// this is the something.
//
// The case is the ordinary one and not an edge: a burst releases its
// allocation and the next pairing is a new allocation at a new relayed
// address, and a closing work-hours window or a credential ceiling does the
// same to a persistent mesh. The partner re-signals, so Learned holds the live
// address while the peerstore still holds the dead one — and a dial to a
// deallocated relayed address is a TIMEOUT rather than a refusal, so nothing
// else in the stack would notice.
func TestTheFeederPutsARelearnedAddressIntoThePeerstore(t *testing.T) {
	registerRlyProtocol(t)

	self := mustPeerID(t)
	partner := mustPeerID(t)
	stranger := mustPeerID(t)

	fresh := &net.UDPAddr{IP: net.IPv4(52, 113, 194, 132), Port: 40002}
	freshMA, err := rlymesh.Multiaddr(fresh)
	if err != nil {
		t.Fatalf("rlymesh.Multiaddr: %v", err)
	}
	dead, err := rlymesh.Multiaddr(&net.UDPAddr{IP: net.IPv4(52, 113, 194, 132), Port: 40001})
	if err != nil {
		t.Fatal(err)
	}

	ps := &recordingPeerstore{
		peers: peer.IDSlice{self, partner, stranger},
		held: map[peer.ID][]multiaddr.Multiaddr{
			// The dead address from the previous allocation, which is what
			// makes this a repair rather than a first learn.
			partner: {dead},
		},
	}
	mesh := &fakeLearned{at: map[string]*net.UDPAddr{
		rlysig.Label(rlyWiringTestPSK, partner.String()): fresh,
	}}

	if n := feedLearnedAddrs(ps, mesh, rlyWiringTestPSK, self, peerstore.TempAddrTTL); n != 1 {
		t.Fatalf("the feeder added %d addresses, want 1", n)
	}
	if !containsAddr(ps.held[partner], freshMA) {
		t.Errorf("the peerstore holds %v and not the re-signalled %s: every dial to this partner would go to the dead allocation",
			ps.held[partner], freshMA)
	}
	// The dead one is left in place, deliberately: a peerstore entry expires
	// on its own TTL, and removing addresses is not something this feeder has
	// any business doing — libp2p's own dial ranking tries both.
	if !containsAddr(ps.held[partner], dead) {
		t.Error("the feeder removed an address; it may only add")
	}
	// A peer signaling learned nothing about gets nothing.
	if got := len(ps.held[stranger]); got != 0 {
		t.Errorf("a peer with no learned address got %d addresses", got)
	}
	// OUR OWN rendezvous is never asked about: it is where we PUBLISH, so the
	// mesh records nothing there, and feeding libp2p our own address through
	// the peerstore is not what a peerstore is for.
	for _, asked := range mesh.asks {
		if asked == rlysig.Label(rlyWiringTestPSK, self.String()) {
			t.Error("the feeder asked the mesh about this node's own rendezvous")
		}
	}

	// IDEMPOTENT. A second pass must add nothing, or the count the feeder
	// reports — its only observable — would be meaningless and the peerstore
	// would grow one duplicate entry per tick for the life of the process.
	if n := feedLearnedAddrs(ps, mesh, rlyWiringTestPSK, self, peerstore.TempAddrTTL); n != 0 {
		t.Errorf("a second pass added %d addresses, want 0", n)
	}
	if ps.adds != 1 {
		t.Errorf("AddAddrs was called %d times across two passes, want 1", ps.adds)
	}
}

// A real libp2p peerstore has to satisfy the sink, or the feeder silently does
// nothing on every deployment and the only symptom is dials to dead
// allocations. Asserted against a real node's peerstore — including a
// relay-only node's, which is pkg/node's own FILTERING peerstore and the one
// most likely to be missing a method.
func TestARealPeerstoreTakesLearnedAddresses(t *testing.T) {
	registerRlyProtocol(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	for name, cfg := range map[string]node.NodeConfig{
		"classic": {Transport: node.TransportTCP, PSK: rlyWiringTestPSK},
		"relay-only": {
			Transport: node.TransportRly, PSK: rlyWiringTestPSK,
			RlyMeshFunc: func(context.Context, ed25519.PrivateKey) (*rlymesh.Mesh, error) {
				return &rlymesh.Mesh{}, nil
			},
		},
	} {
		n, err := node.NewNode(ctx, cfg)
		if err != nil {
			t.Fatalf("%s: NewNode: %v", name, err)
		}
		if _, ok := n.Host().Peerstore().(rlyAddrSink); !ok {
			t.Errorf("%s: %T does not satisfy rlyAddrSink, so no re-signalled address would ever reach the swarm",
				name, n.Host().Peerstore())
		}
		_ = n.Host().Close()
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Backend selection.

// The chosen channel is REFUSED when it is not running rather than silently
// replaced. A kit told to signal over the trusted-site channel and quietly
// moved onto the mesh one would be publishing a sealed rendezvous somewhere
// the operator did not choose, which is a decision about a third party's
// storage and not a default worth guessing at.
func TestEachSignalingChannelIsRefusedWhenItIsNotRunning(t *testing.T) {
	for _, token := range []string{rlySignalSite, rlySignalPoll, rlySignalLog} {
		_, err := rlyBackendFor(token, rlyWiringTestPSK, "/x/1.0.0", nil, rlyDeps{})
		if err == nil {
			t.Errorf("-rly-signal %s was accepted with no channel behind it", token)
			continue
		}
		if !strings.Contains(err.Error(), token) {
			t.Errorf("-rly-signal %s: error %q does not name the channel", token, err)
		}
	}
	// The mesh channel needs a node, and nil is not one.
	if _, err := rlyBackendFor(rlySignalMesh, rlyWiringTestPSK, "/x/1.0.0", nil, rlyDeps{}); err == nil {
		t.Error("-rly-signal mesh was accepted with no node")
	}
	// An unknown token cannot reach here through the flags, which refuse it
	// first; it is refused again because this switch is the second half of
	// the same table and a silent default would be a channel nobody chose.
	if _, err := rlyBackendFor("smtp", rlyWiringTestPSK, "/x/1.0.0", nil, rlyDeps{}); err == nil {
		t.Error("an unknown -rly-signal token was accepted")
	}

	// And each one IS built when its channel is there, or every refusal above
	// could be satisfied by a selector that refuses everything.
	tick := make(chan time.Time)
	feed := make(chan string)
	for token, deps := range map[string]rlyDeps{
		rlySignalSite: {lotsBackend: &stubLotsBackend{}, lotsCadence: tick},
		rlySignalPoll: {pollFeed: feed, pollSubmit: func(context.Context, string) error { return nil }},
		rlySignalLog: {
			logPoll:    func(context.Context) ([]teamsc2.Command, error) { return nil, nil },
			logCadence: tick,
		},
	} {
		sig, err := rlyBackendFor(token, rlyWiringTestPSK, "/x/1.0.0", nil, deps)
		if err != nil {
			t.Errorf("-rly-signal %s with its channel running: %v", token, err)
			continue
		}
		if sig == nil {
			t.Errorf("-rly-signal %s returned no signaler and no error", token)
		}
	}
}

type stubLotsBackend struct{}

func (*stubLotsBackend) Name() string                           { return "stub" }
func (*stubLotsBackend) Post(context.Context, string) error     { return nil }
func (*stubLotsBackend) Read(context.Context) ([]string, error) { return nil, nil }

var _ lots.Backend = (*stubLotsBackend)(nil)

// ─────────────────────────────────────────────────────────────────────────────
// The mesh backend.

func rlyRouterNode(t *testing.T) *node.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := node.NewNode(ctx, node.NodeConfig{Transport: node.TransportTCP, PSK: rlyWiringTestPSK})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { _ = n.Host().Close() })
	return n
}

// THE PARTNER IS RESOLVED FROM THE RENDEZVOUS THE PUBLISH IS FOR, and this
// test is driven with the ONE INPUT PRODUCTION PRODUCES.
//
// pkg/rlymesh/mesh.go:971-974 publishes at Config.SelfLabel and awaits at the
// partner's label, so the first argument a Publish ever receives in a
// deployment is THIS NODE'S OWN rendezvous. The round before this one resolved
// the partner from that first argument, which made the mesh channel resolve
// every publish back to the publishing node itself — a dial to self or nothing
// — and the test that covered it constructed the partner's label by hand, an
// input the mesh never produces. So the self label goes in the position the
// mesh puts it in, and what must be dialled is the peer named by the SECOND
// argument.
//
// The seam is the opener, passed in rather than built from the node, because
// the resolution's whole job is to pick a peer and a wrong pick fails at a
// stream dial that looks exactly like the right peer being unreachable.
func TestTheMeshChannelResolvesThePartnerItIsPublishingFor(t *testing.T) {
	registerRlyProtocol(t)
	n := rlyRouterNode(t)

	partner := mustPeerID(t)
	other := mustPeerID(t)
	ma, err := multiaddr.NewMultiaddr("/ip4/127.0.0.1/tcp/4001")
	if err != nil {
		t.Fatal(err)
	}
	n.Host().Peerstore().AddAddrs(partner, []multiaddr.Multiaddr{ma}, time.Hour)
	n.Host().Peerstore().AddAddrs(other, []multiaddr.Multiaddr{ma}, time.Hour)

	protoID := rlySignalProtoID(rlyWiringTestPSK)
	var mu sync.Mutex
	var dialled []string
	sig := rlyMeshSignaler(rlyWiringTestPSK, protoID, n,
		func(_ context.Context, peerID, gotProto string) (rlyback.Stream, error) {
			mu.Lock()
			dialled = append(dialled, peerID)
			mu.Unlock()
			if gotProto != protoID {
				t.Errorf("the opener was asked for protocol %q, want the derived %q", gotProto, protoID)
			}
			return nil, errors.New("no stream in this test")
		})

	// Exactly what exchangeOnce passes: our own label to write at, the
	// partner's label this pairing is for.
	selfLabel := rlysig.Label(rlyWiringTestPSK, n.ID().String())
	partnerLabel := rlysig.Label(rlyWiringTestPSK, partner.String())
	if err := sig.Publish(context.Background(), selfLabel, partnerLabel, "52.113.194.132:40000"); err == nil {
		t.Fatal("Publish succeeded with an opener that refuses")
	}
	mu.Lock()
	got := append([]string(nil), dialled...)
	mu.Unlock()
	if len(got) != 1 || got[0] != partner.String() {
		t.Errorf("the channel dialled %v, want exactly the partner %s whose id derives the rendezvous this publish is for", got, partner)
	}
	// Named separately because it is the defect's own symptom rather than a
	// restatement of the line above: resolving the first argument instead of
	// the second asks libp2p to dial this node itself.
	for _, d := range got {
		if d == n.ID().String() {
			t.Errorf("the channel dialled this node itself (%s); the publish was resolved from the label it writes at, not the one it is for", d)
		}
	}

	// A RENDEZVOUS NO KNOWN PEER DERIVES is refused, and the refusal says why:
	// the derivation is one-way, so a peer this host has never heard of cannot
	// be recovered from its label — and a peer we cannot name is one we have
	// no stream to either, which is this channel's own limit and not the
	// resolution's.
	strangerLabel := rlysig.Label(rlyWiringTestPSK, mustPeerID(t).String())
	err = sig.Publish(context.Background(), selfLabel, strangerLabel, "52.113.194.132:40000")
	if err == nil {
		t.Fatal("Publish for a rendezvous no known peer derives succeeded")
	}
	if !strings.Contains(err.Error(), "peerstore") {
		t.Errorf("err = %v, want a refusal that says the peer is not one this host knows", err)
	}
	mu.Lock()
	n2 := len(dialled)
	mu.Unlock()
	if n2 != 1 {
		t.Errorf("an unresolvable rendezvous opened %d streams, want 0", n2-1)
	}
}

// The handler and the opener are two halves of one protocol: both carry the
// derived protoID, and a registration that drifted from the opener would be a
// backend publishing on a protocol nobody answers. The registration happens
// where the backend is built for that reason, so this is the assertion that it
// happened at all.
func TestTheMeshChannelRegistersItsInboundHandler(t *testing.T) {
	registerRlyProtocol(t)
	n := rlyRouterNode(t)
	protoID := rlySignalProtoID(rlyWiringTestPSK)

	for _, p := range n.Host().Mux().Protocols() {
		if p == protocol.ID(protoID) {
			t.Fatalf("%q is already registered before the backend was built", protoID)
		}
	}
	_ = rlyMeshSignaler(rlyWiringTestPSK, protoID, n, rlyStreamOpener(n))

	var found bool
	for _, p := range n.Host().Mux().Protocols() {
		if p == protocol.ID(protoID) {
			found = true
		}
	}
	if !found {
		t.Errorf("the backend did not register %q, so a partner's push would be refused as an unsupported protocol", protoID)
	}
}
