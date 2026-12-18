//go:build relayalt

package main

// TWO NODES, ONE PROCESS, THE REAL WIRING, NO THIRD PARTY.
//
// WHAT THIS EXISTS FOR. Every other test in this package drives one piece of
// the relay wiring on its own: the flags, the late-binding window, the backend
// selection, the peerstore feeder, the self label. The assembly was read and
// not measured, and the first round shipped a signaling channel that could
// never deliver a rendezvous — rlymesh publishes at its OWN label and the
// wiring resolved the partner from that label, so every publish on the default
// channel resolved back to the publishing node. Nothing failed, because the
// one test that covered the resolution constructed the partner's label by hand
// and the live test installs an in-process map instead of the real backend. A
// two-node pairing over newRlyWiring → install → rlyBackendFor is what fails
// when that happens, and it is the test this file is.
//
// WHAT IT DRIVES, in the order main drives it:
//
//	newRlyWiring(psk, mode, opts, window)   — the wiring, as main builds it
//	rlyWire.install(ctx, n, deps)           — which calls rlyBackendFor and
//	                                          installs the real backend into
//	                                          the late-binding window
//	the two Signaler calls rlymesh makes    — exchangeLikeTheMeshDoes below
//
// WHAT IT DOES NOT DRIVE, and why that is not a hole. The nodes are TCP, not
// relay, and no TURN allocation is taken. The mesh cannot be the real
// *rlymesh.Mesh here: rlymesh.New reaches public relay infrastructure for a
// credential and an allocation, which is the live gate's business
// (rly_live_test.go, RD_RLY_LIVE=1) and must not be CI's. What this measures
// is the SIGNALING CHANNEL — whether a rendezvous published by one node's
// wiring is the one the other node's wiring hands back — and that channel is
// the same object either way: rlymesh.Config.Signaler is exactly the
// lateSignaler this test publishes through, and exchangeLikeTheMeshDoes passes
// the two labels in the two positions pkg/rlymesh/mesh.go:971-977 passes them
// in. A relay allocation would add an address to seal and change nothing about
// who receives it.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
)

// rlyPairingNode is one TCP node with its own relay wiring, installed.
type rlyPairingNode struct {
	name  string
	n     *node.Node
	wire  *rlyWiring
	label string // this node's own rendezvous, as the wiring derives it
}

// newRlyPairingNode builds one half of the pairing THROUGH THE WIRING: the
// same newRlyWiring main calls, with the same rlyOptions the flag parser
// produces for `-rly-signal mesh`, and the same self label the mesh builder
// would derive from the identity node.NewNode hands it.
//
// The label is derived from the node's peer id here rather than from the key,
// because this test has no builder to be handed a key by. rlySelfLabel's own
// test (TestTheSelfLabelIsTheOneAPartnerWouldDerive) is what pins that the two
// derivations agree, so taking the short road here asserts nothing twice.
func newRlyPairingNode(t *testing.T, name, psk string) *rlyPairingNode {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	n, err := node.NewNode(ctx, node.NodeConfig{Transport: node.TransportTCP, PSK: psk})
	if err != nil {
		t.Fatalf("%s: NewNode: %v", name, err)
	}
	t.Cleanup(func() { _ = n.Host().Close() })

	// node.TransportRly, not TCP: the mode only decides how install reports a
	// backend it cannot build, and the exclusive mode is the one that must not
	// silently continue. The node underneath is TCP for the reason in the
	// header.
	wire := newRlyWiring(psk, node.TransportRly, rlyOptions{
		lifetime: rlymesh.Burst,
		idle:     rlyIdleDefaultWindow,
		signal:   rlySignalMesh,
	}, nil)

	// The window is loud before install, which is the property
	// TestTheSignalingWindowSaysWhatIsNotInstalledYet owns; asserted here only
	// so that a pairing that succeeded against a no-op signaler could not pass
	// this test.
	if err := wire.signaler().Publish(ctx, "0123456789ab", "0123456789cd", "x"); err == nil {
		t.Fatalf("%s: a publish before install succeeded", name)
	}

	wire.install(ctx, n, rlyDeps{})

	return &rlyPairingNode{
		name:  name,
		n:     n,
		wire:  wire,
		label: rlysig.Label(psk, n.ID().String()),
	}
}

// exchangeLikeTheMeshDoes makes the two Signaler calls one signaling exchange
// is, with the arguments in the positions pkg/rlymesh puts them in:
//
//	Publish(ctx, m.cfg.SelfLabel, label, sealed)   mesh.go:971
//	Await(ctx, label, signalWait)                  mesh.go:974
//
// where SelfLabel is this node's own rendezvous and label is the partner's. It
// is spelled out here rather than reached through Mesh.Open because Open
// allocates, and because THESE TWO LINES ARE THE CONTRACT under test: a wiring
// that read the partner from the first argument passes nothing else in this
// package and fails here.
func exchangeLikeTheMeshDoes(t *testing.T, ctx context.Context, from, to *rlyPairingNode, addr string) string {
	t.Helper()
	nonce, err := rlysig.NewNonce()
	if err != nil {
		t.Fatalf("%s: NewNonce: %v", from.name, err)
	}
	sealed, err := rlysig.SealFrame(rlysig.Frame{
		Label:  from.label,
		Addr:   addr,
		Issued: time.Now(),
		Nonce:  nonce,
	}, rlyPairingPSK)
	if err != nil {
		t.Fatalf("%s: SealFrame: %v", from.name, err)
	}
	if err := from.wire.signaler().Publish(ctx, from.label, to.label, sealed); err != nil {
		t.Fatalf("%s publishing its rendezvous for %s: %v", from.name, to.name, err)
	}
	got, err := to.wire.signaler().Await(ctx, from.label, 10*time.Second)
	if err != nil {
		t.Fatalf("%s awaiting %s's rendezvous at %s: %v", to.name, from.name, from.label, err)
	}
	return got
}

const rlyPairingPSK = "rascal-test-rly-pairing-psk"

// TestTwoNodesPairThroughTheInstalledSignalingChannel is the assembly test:
// two nodes, each with its own wiring, exchanging a rendezvous over the
// channel `-rly-signal mesh` selects, in both directions.
//
// Both directions, because they are not the same path. The first proves a
// publish reaches the partner's inbox and is judged there; the second proves
// the partner can answer, which needs this node to be resolvable from ITS
// rendezvous on the far side — and a pairing where only one side can publish
// is one where no address is ever permitted (pkg/rlymesh's Open says why the
// permission is mutual).
func TestTwoNodesPairThroughTheInstalledSignalingChannel(t *testing.T) {
	registerRlyProtocol(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	a := newRlyPairingNode(t, "a", rlyPairingPSK)
	b := newRlyPairingNode(t, "b", rlyPairingPSK)

	// The mesh channel pushes over a stream, so the two have to be on one
	// mesh already — which is this channel's stated limit and the reason the
	// other three exist. The connection is also what puts each in the other's
	// peerstore, which is what the rendezvous resolution searches.
	if err := a.n.Host().Connect(ctx, peer.AddrInfo{ID: b.n.ID(), Addrs: b.n.Host().Addrs()}); err != nil {
		t.Fatalf("connecting a to b: %v", err)
	}

	// A → B. The address is the shape a relay allocates: the relay's own
	// public address and the port it allocated, never the host's.
	const addrA = "52.113.194.132:40001"
	sealed := exchangeLikeTheMeshDoes(t, ctx, a, b, addrA)

	// What came back must be A's frame, opened and label-checked the way
	// exchangeOnce opens it (mesh.go:978-990): the backend hands back a sealed
	// string and the mesh is what reads the address out of it.
	f, err := rlysig.OpenFrame(sealed, rlyPairingPSK, rlysig.DefaultMaxAge)
	if err != nil {
		t.Fatalf("b could not open what the channel handed it: %v", err)
	}
	if f.Label != a.label {
		t.Errorf("b was handed a frame sealed for %s, want a's own rendezvous %s", f.Label, a.label)
	}
	if f.Addr != addrA {
		t.Errorf("b was handed the address %q, want %q", f.Addr, addrA)
	}

	// B → A, the answering half.
	const addrB = "52.113.194.132:40002"
	back := exchangeLikeTheMeshDoes(t, ctx, b, a, addrB)
	g, err := rlysig.OpenFrame(back, rlyPairingPSK, rlysig.DefaultMaxAge)
	if err != nil {
		t.Fatalf("a could not open what the channel handed it: %v", err)
	}
	if g.Label != b.label {
		t.Errorf("a was handed a frame sealed for %s, want b's own rendezvous %s", g.Label, b.label)
	}
	if g.Addr != addrB {
		t.Errorf("a was handed the address %q, want %q", g.Addr, addrB)
	}

	// THE CHANNEL IS THE ONE THE OPERATOR ASKED FOR, read off the installed
	// backend rather than off the token: install reports success either way,
	// and a window that never received its backend would still answer with
	// the token it was built with.
	if got := a.wire.signaler().Name(); got != "mesh" {
		t.Errorf("a signals over %q, want the mesh backend's own name", got)
	}
}

// A rendezvous for a peer this node has no path to is refused by the mesh
// channel, and the refusal is the one an operator can act on: this is the
// documented limit of `-rly-signal mesh` (it pushes over a stream, so a
// partner with no stream is unreachable), and the configuration that hits it —
// a cold relay-only kit on the default channel — is accepted by the flags.
// Asserted through the installed wiring so that the limit is the channel's
// answer and not a stand-in's.
func TestAPairingWithAnUnknownPartnerIsRefusedByTheMeshChannel(t *testing.T) {
	registerRlyProtocol(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	a := newRlyPairingNode(t, "a", rlyPairingPSK)
	stranger := rlysig.Label(rlyPairingPSK, mustPeerID(t).String())

	nonce, err := rlysig.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := rlysig.SealFrame(rlysig.Frame{
		Label: a.label, Addr: "52.113.194.132:40003", Issued: time.Now(), Nonce: nonce,
	}, rlyPairingPSK)
	if err != nil {
		t.Fatal(err)
	}
	err = a.wire.signaler().Publish(ctx, a.label, stranger, sealed)
	if err == nil {
		t.Fatal("a published a rendezvous for a peer it has never heard of")
	}
	if !strings.Contains(err.Error(), "peerstore") {
		t.Errorf("err = %v, want a refusal that names what cannot be resolved", err)
	}
}
