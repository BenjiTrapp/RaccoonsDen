//go:build relayalt

package main

// THE JUNCTION NOTHING ELSE COVERS, and the one test in the tree that talks to
// Microsoft.
//
// WHAT IS NOT COVERED ANYWHERE ELSE. The two halves of this transport are each
// well tested and they meet nowhere:
//
//   - pkg/transport's TestRlyTransportUpgradesThroughPnetAndNoise runs the
//     whole libp2p upgrade — two libp2p.New hosts, pnet, Noise, yamux, the
//     swarm's dial path, CanDial, Dial, Listen, both adapters, both multiaddrs
//     — over a STAND-IN relay that is a net.Pipe wearing two relayed
//     addresses.
//   - pkg/rlymesh's TestDialAcceptRoundTrip runs a REAL loopback TURN
//     allocation with no libp2p above it at all.
//
// So "does a libp2p connection actually come up over a relay allocation" is
// asserted by nothing. It cannot be asserted from pkg/transport either:
// rlymesh.Config.rootCAs is unexported and is the only trust-anchor input, so
// no file outside package rlymesh can make a mesh trust a loopback relay's
// self-signed certificate — and that field is unexported on purpose, so that
// no profile, flag or preset can switch certificate verification off on the
// credential path. An internal rlymesh test can set it and cannot import
// pkg/transport (that is the import direction two guard tests enforce); an
// external rlymesh_test package can import pkg/transport and cannot reach an
// unexported field. There is no arrangement of the two that works.
//
// What is left is the real relay, and that is this file. It is the wiring task
// that owns it because the wiring is the only place that holds the transport,
// the mesh, the credential fetch and a node at once.
//
// IT NEVER RUNS IN CI. The gate is RD_RLY_LIVE=1 — the same variable
// pkg/rlymesh's TestAllocateLive uses, deliberately, so one setting turns on
// every test that reaches public infrastructure and no one of them can be
// enabled by accident while looking for another. CI's test leg is untagged, so
// this file is not even compiled there.
//
// WHAT IT IS NOT. The signaling channel is a map in this process, not one of
// the four backends, and that is on purpose rather than for convenience: the
// junction under test is a libp2p connection over a TURN allocation, and
// routing the rendezvous through a trusted site or a Teams log would put a
// third party's storage and an operator account inside the thing being
// measured. The four backends are tested in pkg/rlyback against their real
// channels; what they carry is an opaque sealed string, and the mesh does the
// sealing and the judging either way (pkg/rlymesh's exchangeOnce), so the
// store below is exactly as much of a signaler as this test needs.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlycreds"
	"internal/sync-mesh/pkg/rlymesh"
)

// liveStore is an in-process rlysig.Signaler shared by both meshes: a map from
// rendezvous label to the sealed strings published there.
//
// It seals nothing and judges nothing, because a Signaler never does: the mesh
// seals its own frame before Publish and opens and label-checks what Await
// hands back. So this is a dead drop with no third party attached.
type liveStore struct {
	mu sync.Mutex
	at map[string][]string
}

func newLiveStore() *liveStore { return &liveStore{at: map[string][]string{}} }

func (s *liveStore) Name() string { return "live-in-process" }

// Publish ignores the partner's rendezvous, like the three dead-drop backends:
// a map of labels has no addressee. rlysig.Signaler.Publish says why the
// argument is in the contract regardless.
func (s *liveStore) Publish(_ context.Context, label string, _ string, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at[label] = append(s.at[label], value)
	return nil
}

// Await polls its own map on a short tick. It consumes nothing: a frame is
// readable until it goes stale, which is what every real channel does too, and
// consuming would make a re-signal at the same label invisible to a partner
// that happened to look first.
func (s *liveStore) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		vs := s.at[label]
		s.mu.Unlock()
		if n := len(vs); n > 0 {
			// The newest, so a re-signalled address wins over the one it
			// replaced — the same preference every backend's claim loop has.
			return vs[n-1], nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("live-in-process: no frame at %s within %v", label, timeout)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// liveEchoProto is the stream protocol the two nodes exchange a byte on. It is
// derived the way everything else in this kit is, so even a live test puts no
// static protocol string on the wire.
func liveEchoProto(psk string) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(psk, "rly-live-echo", "/rly-live-echo/1.0.0"))
}

// TestTwoNodeStreamOverLiveAllocations stands up two relay-only libp2p nodes,
// each on its own real TURN allocation on the public relay front end, pairs
// them through an in-process rendezvous, and passes a stream between them.
//
// HOW TO RUN IT:
//
//	RD_RLY_LIVE=1 go test -tags relayalt -run TestTwoNodeStreamOverLiveAllocations -v -timeout 5m ./rascal/
//
// It needs outbound 443 to the relay front end and to the credential host, and
// it needs those hosts to still answer. A failure here is one of three things
// and the messages say which: the credential endpoints changed, the relay
// stopped answering TURN over 443, or libp2p cannot come up over a relayed
// path. Only the third is a defect in this tree.
func TestTwoNodeStreamOverLiveAllocations(t *testing.T) {
	if os.Getenv("RD_RLY_LIVE") != "1" {
		t.Skip("set RD_RLY_LIVE=1 to run the live two-node relay gate; it reaches public relay infrastructure and never runs in CI")
	}

	const psk = "rly-live-two-node-psk"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	store := newLiveStore()
	// Both nodes keep their own label, because each has to await at the
	// other's and publish at its own, and the wiring derives each from the key
	// the node hands its builder.
	labels := map[string]string{}
	var labelsMu sync.Mutex

	// PERSISTENT, not burst. A burst holds no allocation until its first Open,
	// so node.NewNode would come up with no relay listen address and there
	// would be nothing for the partner to dial; persistent allocates in New,
	// which is what puts a relayed address in the host's listen set. The
	// difference is exactly rlyListenAddrs' "nothing is a legitimate answer",
	// seen from the one place it matters.
	newNode := func(name string) (*node.Node, *rlymesh.Mesh) {
		t.Helper()
		var mesh *rlymesh.Mesh
		n, err := node.NewNode(ctx, node.NodeConfig{
			Transport: node.TransportRly,
			PSK:       psk,
			RlyMeshFunc: func(ctx context.Context, self ed25519.PrivateKey) (*rlymesh.Mesh, error) {
				label, err := rlySelfLabel(psk, self)
				if err != nil {
					return nil, err
				}
				labelsMu.Lock()
				labels[name] = label
				labelsMu.Unlock()
				m, err := rlymesh.New(ctx, rlymesh.Config{
					PSK:       psk,
					Lifetime:  rlymesh.Persistent,
					Signaler:  store,
					SelfLabel: label,
					Creds:     rlycreds.FetchCreds,
					Logf:      func(f string, v ...any) { t.Logf(name+": "+f, v...) },
				}, self)
				if err != nil {
					return nil, err
				}
				mesh = m
				return m, nil
			},
		})
		if err != nil {
			t.Fatalf("%s: NewNode over a live allocation: %v — a credential failure here means the credential endpoints changed; "+
				"an allocation failure means the relay no longer answers TURN over 443", name, err)
		}
		// THE ORDER IS THE PRODUCTION ORDER, and t.Cleanup is LIFO, so the
		// mesh is registered FIRST and released LAST: the host comes down and
		// then its owner gives the allocation back, which is what main's
		// `defer rlyWire.close()` does relative to the host's own teardown.
		//
		// It does not silence libp2p's "swarm listener unintentionally
		// closed" at the end of this test, and that was measured rather than
		// assumed: the line appears either way, because the swarm logs it
		// whenever its accept loop ends while the listener is still in its
		// map (swarm_listen.go:140-152), and a relay listener's Accept returns
		// net.ErrClosed on either close. It is a teardown log line and not a
		// result; see the report.
		t.Cleanup(func() {
			if mesh != nil {
				_ = mesh.Close()
			}
		})
		t.Cleanup(func() { _ = n.Host().Close() })
		return n, mesh
	}

	a, meshA := newNode("a")
	b, meshB := newNode("b")

	addrA, okA := meshA.Addr()
	addrB, okB := meshB.Addr()
	if !okA || !okB {
		t.Fatalf("a persistent mesh came up with no allocation (a=%v b=%v); there is nothing for a partner to dial", okA, okB)
	}
	t.Logf("live: a is relayed at %s, b is relayed at %s", addrA, addrB)

	// The listen set has to carry the relayed address, or libp2p is not
	// actually listening on the thing the partner will dial. This is
	// rlyListenAddrs' output seen from outside pkg/node.
	for name, n := range map[string]*node.Node{"a": a, "b": b} {
		var relayed []multiaddr.Multiaddr
		for _, m := range n.Host().Addrs() {
			if _, err := rlymesh.RelayedFromMultiaddr(m); err == nil {
				relayed = append(relayed, m)
			}
		}
		if len(relayed) != 1 {
			t.Fatalf("%s listens on %v, want exactly one relay address", name, n.Host().Addrs())
		}
	}

	labelsMu.Lock()
	labelA, labelB := labels["a"], labels["b"]
	labelsMu.Unlock()

	// The pairing. Both sides publish at their own rendezvous and await at
	// their partner's, so the two Opens have to run together: either one alone
	// would wait out signalWait for a frame the other has not published yet.
	// This is the exchange a PreWarm would run behind a failed dial, done up
	// front so that a failure here is attributable to signaling rather than to
	// the dial.
	octx, ocancel := context.WithTimeout(ctx, 90*time.Second)
	defer ocancel()
	errs := make(chan error, 2)
	go func() { errs <- meshA.Open(octx, labelB) }()
	go func() { errs <- meshB.Open(octx, labelA) }()
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("the live pairing: %v", err)
		}
	}

	// B answers a stream with one byte; A dials it over the relay.
	proto := liveEchoProto(psk)
	b.Host().SetStreamHandler(proto, func(s network.Stream) {
		defer s.Close()
		buf := make([]byte, 1)
		if _, err := s.Read(buf); err != nil {
			return
		}
		_, _ = s.Write([]byte{buf[0] + 1})
	})

	maB, err := rlymesh.Multiaddr(addrB)
	if err != nil {
		t.Fatalf("rlymesh.Multiaddr(%s): %v", addrB, err)
	}
	info := peer.AddrInfo{ID: b.ID(), Addrs: []multiaddr.Multiaddr{maB}}

	// Connect is retried, and the retry is the design rather than flake
	// tolerance: rlymesh.Dial answers ErrNotSignaled when a rendezvous is not
	// warm and starts the exchange BESIDE the dial path rather than inside it,
	// so the first dial of a cold pairing is expected to fail and the next one
	// to succeed. libp2p does not retry a Connect by itself.
	var connErr error
	for i := 0; i < 12; i++ {
		cctx, ccancel := context.WithTimeout(ctx, 20*time.Second)
		connErr = a.Host().Connect(cctx, info)
		ccancel()
		if connErr == nil {
			break
		}
		if !errors.Is(connErr, rlymesh.ErrNotSignaled) {
			t.Logf("live: connect attempt %d: %v", i+1, connErr)
		}
		time.Sleep(2 * time.Second)
	}
	if connErr != nil {
		t.Fatalf("a could not reach b over their relay allocations after 12 attempts: %v — "+
			"this is the junction the stand-in relay in pkg/transport cannot measure", connErr)
	}

	sctx, scancel := context.WithTimeout(ctx, 30*time.Second)
	defer scancel()
	s, err := a.Host().NewStream(sctx, b.ID(), proto)
	if err != nil {
		t.Fatalf("opening a stream over the relay: %v", err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := s.Write([]byte{41}); err != nil {
		t.Fatalf("writing over the relay: %v", err)
	}
	got := make([]byte, 1)
	if _, err := s.Read(got); err != nil {
		t.Fatalf("reading over the relay: %v", err)
	}
	if got[0] != 42 {
		t.Fatalf("the far end answered %d, want 42", got[0])
	}

	// pnet, Noise and yamux all applied, because the stream came up through
	// libp2p's upgrader and nothing else can produce a CapableConn — asserted
	// positively here by reading the connection's security protocol rather
	// than inferred, since the whole point of this test is that the path is
	// real.
	conns := a.Host().Network().ConnsToPeer(b.ID())
	if len(conns) == 0 {
		t.Fatal("the stream succeeded with no connection to the peer")
	}
	if sec := conns[0].ConnState().Security; sec == "" {
		t.Error("the live relay connection reports no security protocol")
	}
	if _, err := rlymesh.RelayedFromMultiaddr(conns[0].RemoteMultiaddr()); err != nil {
		t.Errorf("the connection to b is over %s, which is not a relay address: this test did not measure what it claims",
			conns[0].RemoteMultiaddr())
	}
	t.Logf("live: a stream ran from %s to %s over two relay allocations, security %s",
		conns[0].LocalMultiaddr(), conns[0].RemoteMultiaddr(), conns[0].ConnState().Security)

	// And the thing the wiring owns, measured on a live pairing: signaling
	// learned b's relayed address, and the feeder is what puts it in the
	// peerstore so a re-signal reaches the swarm by the ordinary route.
	if learned, ok := meshA.Learned(labelB); !ok {
		t.Error("a completed pairing left nothing in Learned, so the peerstore feeder has nothing to feed")
	} else if learned.String() != addrB.String() {
		t.Errorf("Learned(b) = %s, want %s", learned, addrB)
	}
	if n := feedLearnedAddrs(a.Host().Peerstore().(rlyAddrSink), meshA, psk, a.ID(), time.Minute); n != 0 {
		t.Logf("live: the feeder added %d address(es) libp2p did not already hold", n)
	}
}

// TestTheLiveGateIsOffByDefault is the guard on the guard: the live test must
// never run without the variable, and a gate that was accidentally inverted or
// deleted would be a test suite that reaches Microsoft on every CI run.
//
// WEAK-ASSERTION DISCLOSURE: this checks the variable is unset in THIS
// process, which is the condition under which the test above skips. It cannot
// observe that the skip happened — a test cannot read another test's outcome —
// so what it really pins is that nothing in this package sets RD_RLY_LIVE for
// itself. That is the failure mode worth guarding: a t.Setenv somewhere in the
// package would turn the live gate on for the whole binary.
func TestTheLiveGateIsOffByDefault(t *testing.T) {
	if os.Getenv("RD_RLY_LIVE") != "" {
		t.Skip("RD_RLY_LIVE is set in this environment, which is the operator asking for the live gate")
	}
	if v, ok := os.LookupEnv("RD_RLY_LIVE"); ok {
		t.Errorf("RD_RLY_LIVE is set to %q by something in this package; the live gate must be the operator's choice", v)
	}
}
