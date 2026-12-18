package main

// THE RELAY TRANSPORT'S WIRING, AND WHY MOST OF IT IS UNTAGGED.
//
// This file assembles four things that exist in four different places and meet
// nowhere else: the five -rly-* flags (transport_flags.go), the mesh
// (pkg/rlymesh), one of four signaling backends (pkg/rlyback) and the node
// (pkg/node). It is the first and only place they are assembled, which is why
// several loose ends land here rather than in the layers that named them.
//
// Only the parts that NAME a tagged package are behind the tag, and they are
// in rly_backends.go: the four backend constructors and the credential fetch,
// which live in pkg/rlyback and pkg/rlycreds and have no untagged half at all.
// Everything here names rlymesh.Config, rlysig.Signaler, node.RlyMeshFunc and
// go-libp2p, all of which an untagged build has — pkg/rlymesh and pkg/rlysig
// each keep an untagged half for exactly this reason. Keeping the assembly
// untagged means the flag table, the work-hours gate, the late-binding window
// and the peerstore feeder are compiled and tested in both builds, and only
// the four constructors are invisible to the untagged test run.
//
// Nothing untagged ever reaches a relay allocation regardless: pkg/node
// refuses a relay mode at rlymesh.Register, which answers ErrNotCompiled
// before any of this is called. One consequence is worth naming so nobody
// relies on it the other way round: rlysig.Label returns the empty string in
// an untagged build (signal_off.go says why), so the self label derived below
// is empty there. It cannot matter — rlymesh.New refuses first — but a future
// untagged caller of rlySelfLabel would get a label that names nobody.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/polling"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
	"internal/sync-mesh/pkg/safego"
	"internal/sync-mesh/pkg/teamsc2"
)

// defaultRlySigProtoID is the protocol identifier the mesh signaling backend
// falls back to when there is no PSK to derive one from. It is unreachable in
// practice — a relay mode without a PSK is refused in pkg/node, which needs
// the PSK for three separate things — and it exists because
// node.DeriveProtocolID takes a fallback and a bare "/1.0.0" would be a
// fleet-wide static string if it ever were reached.
const defaultRlySigProtoID = "/rly-sig/1.0.0"

// rlySignalProtoID is the stream protocol the mesh signaling backend pushes
// records on. It is DERIVED HERE and passed to pkg/rlyback as a string,
// because that package may not import pkg/node: pkg/node imports the transport
// that imports pkg/rlyback, so the arrow back would close a cycle. This is the
// only place in the tree that holds both sides, which is why the derivation is
// here and not there.
//
// node.DeriveProtocolID is the project's one derivation for this — the same
// function the command, resilience and engagement planes use — so a relay
// signaling stream carries no framework-identifying protocol string, only
// another PSK-derived hex id among the kit's others.
func rlySignalProtoID(psk string) string {
	return node.DeriveProtocolID(psk, "rly-sig", defaultRlySigProtoID)
}

// rlySelfLabel is the rendezvous this node publishes its own relayed address
// at: rlysig.Label(psk, ownPeerID), derived from the identity the node handed
// the mesh builder.
//
// It is derived from the KEY and not from a peer ID read off the host, because
// the builder runs inside node.NewNode before there is a host to ask. The two
// cannot disagree: libp2p derives an Ed25519 peer ID from the public key
// inline, and this does the same derivation on the same key.
func rlySelfLabel(psk string, self ed25519.PrivateKey) (string, error) {
	// The length check is FIRST and it is not redundant: ed25519's own
	// Public() slices the key and PANICS on a short one, so a key that is not
	// an identity has to be refused before it is asked for its public half.
	// pkg/node checks the same thing before it calls the builder at all;
	// this one is here because a panic inside node.NewNode would be reported
	// as a node failure with no mention of the key.
	if len(self) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("rly: the node's identity is %d bytes, want an %d-byte Ed25519 private key", len(self), ed25519.PrivateKeySize)
	}
	pub, ok := self.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("rly: the node's identity is not an Ed25519 key")
	}
	wrapped, err := crypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("rly: this node's own public key: %w", err)
	}
	id, err := peer.IDFromPublicKey(wrapped)
	if err != nil {
		return "", fmt.Errorf("rly: this node's own peer id: %w", err)
	}
	return rlysig.Label(psk, id.String()), nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Whose rendezvous is this?
//
// A point-to-point signaling channel has to know which peer a record is for,
// and rlysig.Signaler.Publish now carries the partner's rendezvous for exactly
// that. Turning that label back into a peer is THE WIRING'S JOB and not the
// backend's, for two reasons that both point here: the search runs over
// libp2p's peerstore, which pkg/rlyback may not import, and the mapping is a
// fact about this process rather than about the channel.
//
// IT CAN ONLY RUN FORWARD. rlysig.Label is a keyed hash of the peer id, so the
// peer cannot be recovered from the label; what can be done is derive the label
// of each peer this host already knows and compare. The cost is one keyed hash
// per known peer, once per rendezvous because the answer is cached — cheaper
// than the stream it is about to open, and bounded by the connection manager's
// high-water mark plus whatever peer exchange has offered.

// rlyPeerSource is the slice of libp2p's peerstore the resolution reads: the
// peers this host knows of, and nothing else. An interface so the search can
// be driven without a host.
type rlyPeerSource interface {
	Peers() peer.IDSlice
}

// rlyRdvPeers answers "which peer does this rendezvous belong to" for the
// mesh signaling backend.
type rlyRdvPeers struct {
	psk   string
	peers rlyPeerSource

	mu    sync.Mutex
	known map[string]peer.ID // rendezvous → peer, cached across publishes
}

func newRlyRdvPeers(psk string, peers rlyPeerSource) *rlyRdvPeers {
	return &rlyRdvPeers{psk: psk, peers: peers, known: map[string]peer.ID{}}
}

// peerFor is the rlyback.PeerForRendezvous this wiring supplies. It returns
// the peer id as a string because pkg/rlyback may not name libp2p's type.
//
// The refusal NAMES THE PEERSTORE, because that is what an operator can act
// on: the channel is reporting its own documented limit (it pushes over a
// stream, so a partner with no stream is unreachable) and not a relay failure.
func (r *rlyRdvPeers) peerFor(rdv string) (string, error) {
	if r == nil || r.peers == nil {
		return "", errors.New("rly: no peerstore to resolve a rendezvous against")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if id, ok := r.known[rdv]; ok {
		return id.String(), nil
	}
	for _, p := range r.peers.Peers() {
		if rlysig.Label(r.psk, p.String()) == rdv {
			r.known[rdv] = p
			return p.String(), nil
		}
	}
	return "", errors.New("no peer in this host's peerstore derives the rendezvous this publish is for, " +
		"so there is no stream to push it on; this channel can only reach a peer already in the peerstore")
}

// rlyDeps are the channels and clients a signaling backend rides, as they
// exist in this process. EVERY ONE OF THEM IS CREATED AFTER node.NewNode —
// the polling client needs the node's peer id, the LoTS beacon and the Teams
// reader are started further down main — and the mesh has to exist BEFORE
// NewNode, because a relay node's listen address is its allocation's relayed
// address. That ordering is what lateSignaler exists for.
//
// Each field is nil unless the kit actually has that channel, and
// rlyBackendFor refuses the one the operator chose if its field is nil rather
// than quietly selecting another: a kit signaling over a channel nobody asked
// for is worse than one that says it cannot signal.
type rlyDeps struct {
	// lotsBackend is the trusted-site backend the beacon posts to. Sharing
	// the BACKEND is intended; sharing the beacon's lots.Channel is what must
	// not happen, and pkg/rlyback builds its own Channel on a separately
	// derived PSK for that reason.
	lotsBackend lots.Backend
	// lotsCadence is the tick the signaling read happens on. See
	// rly_backends.go for why the wiring owns this ticker and the backend
	// does not.
	lotsCadence <-chan time.Time

	// pollFeed carries the task payloads main's poll loop has already
	// recognised as signaling records, and pollSubmit puts one up as a
	// result. Both are the polling client's own cadence and queue; neither
	// opens anything.
	pollFeed   <-chan string
	pollSubmit func(ctx context.Context, payload string) error

	// logPoll is the SHIM over the Teams reader's Run loop, which is the
	// required wiring rather than one of two options: passing the reader's
	// own Poll straight in would have this backend eat one real operator
	// command per Await window, because that reader de-duplicates on
	// correlation id and the backend has nowhere to hand a non-record back.
	logPoll    func(ctx context.Context) ([]teamsc2.Command, error)
	logCadence <-chan time.Time
}

// lateSignaler is an rlysig.Signaler that has not been given its backend yet.
//
// It exists because of an ordering that cannot be rearranged. The mesh must
// exist before node.NewNode, since a relay-only node's only listen address is
// the relayed address of its allocation; rlymesh.Config.Signaler is required
// at that moment; and three of the four backends ride objects main creates
// after NewNode (the polling client needs the node's peer id, the LoTS beacon
// and the Teams reader come later still), while the fourth — the mesh backend
// — needs the host itself. So nothing that could be the real signaler exists
// when the mesh is built.
//
// The alternative was reordering main so that every channel is up before the
// node, which moves the beacon, the trusted-site loop and the Teams reader
// above the thing they all report through and would be a far larger change to
// a file this task only had to extend.
//
// THE WINDOW IS LOUD. Until install runs, every Publish and every Await
// returns an error that names the channel that is not up yet, so a pairing
// attempted in the window reports a wiring state and not a timeout. It is not
// a queue and it does not wait: a signaling exchange parked in here would be
// indistinguishable, from the mesh's side, from a partner that never
// published — which is the diagnosis pkg/rlysig's LastErr exists to prevent.
type lateSignaler struct {
	// token is the -rly-signal value, so the error and Name both say which
	// channel is being waited on rather than "the backend".
	token string

	mu    sync.RWMutex
	inner rlysig.Signaler
}

func newLateSignaler(token string) *lateSignaler { return &lateSignaler{token: token} }

// install hands over the real backend. It is called once, from the wiring,
// after the channel the backend rides is up.
func (l *lateSignaler) install(s rlysig.Signaler) {
	l.mu.Lock()
	l.inner = s
	l.mu.Unlock()
}

func (l *lateSignaler) get() rlysig.Signaler {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.inner
}

// Name is the token the operator chose, whether or not the backend is in yet,
// so the mesh's own log lines name the channel from the first one.
func (l *lateSignaler) Name() string {
	if s := l.get(); s != nil {
		return s.Name()
	}
	return l.token
}

// notYet is the error the window produces. It names the channel, says that the
// channel and not the relay is what is missing, and says that the condition
// clears by itself — three things an operator needs in order not to go looking
// at the relay.
func (l *lateSignaler) notYet(verb string) error {
	return fmt.Errorf("rly: cannot %s a rendezvous yet: the %q signaling channel this transport was told to use "+
		"is not up in this process yet, so there is nothing to carry the address; it is wired once that channel starts, "+
		"and a pairing attempted before then fails here rather than waiting", verb, l.token)
}

func (l *lateSignaler) Publish(ctx context.Context, label string, rdv string, addr string) error {
	s := l.get()
	if s == nil {
		return l.notYet("publish")
	}
	return s.Publish(ctx, label, rdv, addr)
}

func (l *lateSignaler) Await(ctx context.Context, label string, timeout time.Duration) (string, error) {
	s := l.get()
	if s == nil {
		return "", l.notYet("await")
	}
	return s.Await(ctx, label, timeout)
}

// rlyWiring is the relay transport's half of startup, held across the gap
// between building the mesh (before node.NewNode) and installing the signaling
// backend (after it).
type rlyWiring struct {
	psk     string
	mode    node.TransportMode
	opts    rlyOptions
	window  *rlymesh.WorkWindow
	protoID string
	late    *lateSignaler

	// mesh is what the builder produced, kept so that install can start the
	// peerstore feeder on it. It is BORROWED by the node: closing it is this
	// struct's job and not the host's, which is why close exists here.
	mesh *rlymesh.Mesh

	// release is how the allocation is given back — mesh.Close, set when the
	// builder runs. It is a FIELD rather than a call on mesh because the
	// ordering it is part of is the thing that has to be assertable: a fatal
	// after the mesh exists must release before it exits, and os.Exit cannot
	// be survived by a test. It is also the honest shape of what close owns:
	// one release, whether or not a mesh is still reachable from here.
	release func() error
	// released is how one release stays one. Every fatal path releases, and
	// `defer rlyWire.close()` may also run; rlymesh.Close is itself
	// idempotent, so this is the wiring not asking twice rather than a
	// correctness guard.
	released bool
}

// newRlyWiring prepares the wiring. It opens nothing and fetches nothing: the
// mesh is built later, by node.NewNode, through meshFunc.
func newRlyWiring(psk string, mode node.TransportMode, opts rlyOptions, window *rlymesh.WorkWindow) *rlyWiring {
	return &rlyWiring{
		psk:     psk,
		mode:    mode,
		opts:    opts,
		window:  window,
		protoID: rlySignalProtoID(psk),
		late:    newLateSignaler(opts.signal),
	}
}

// signaler is what goes in rlymesh.Config.Signaler: the late-binding window
// before install and the real backend after it. Nothing else in this process
// signals, so this is the one object a test needs in order to drive a pairing
// the way the mesh drives one.
func (w *rlyWiring) signaler() rlysig.Signaler { return w.late }

// meshFunc is what goes in node.NodeConfig.RlyMeshFunc. node.NewNode calls it
// once, with this node's own identity key, after it has that key and before it
// needs a listen address — see pkg/node/rly.go for why the key travels this
// way round rather than the mesh arriving built.
func (w *rlyWiring) meshFunc() node.RlyMeshFunc {
	return func(ctx context.Context, self ed25519.PrivateKey) (*rlymesh.Mesh, error) {
		label, err := rlySelfLabel(w.psk, self)
		if err != nil {
			return nil, err
		}
		mesh, err := rlymesh.New(ctx, rlymesh.Config{
			PSK:      w.psk,
			Host:     w.opts.host,
			Lifetime: w.opts.lifetime,
			Idle:     w.opts.idle,
			Signaler: w.late,
			// NIL UNLESS THE OPERATOR SET -work-hours. rlyWorkWindow is the
			// only thing that knows the difference between the flag's 8-20
			// default and an 8-20 the operator asked for, and passing the
			// value unconditionally would leave a persistent kit deployed at
			// 03:00 dead on arrival with no reason given.
			WorkWindow: w.window,
			Anytime:    w.opts.anytime,
			SelfLabel:  label,
			Creds:      rlyCredsFunc(),
			// The mesh says three things nothing else can: that it is waiting
			// for a work-hours window and for how long, that an -rly-anytime
			// bypass happened, and that it is between allocations at a
			// credential ceiling. Logger, not stdout, so -stealth-logging
			// still silences it; Info rather than Debug because all three are
			// operator-facing and none is frequent.
			Logf: func(format string, v ...any) { logger.Info(format, v...) },
		}, self)
		if err != nil {
			return nil, err
		}
		w.mesh = mesh
		w.release = mesh.Close
		return mesh, nil
	}
}

// meshFuncOrNil is meshFunc on a live wiring and nil on a nil one, so main
// can name it unconditionally in the NodeConfig literal.
//
// Nil is the right answer and not a convenience: pkg/node refuses a relay mode
// with no builder (errRelayNoMesh), and every other mode must not be handed
// one, because a builder present under -transport tcp would be a relay
// allocation nobody asked for sitting one if-statement away.
func (w *rlyWiring) meshFuncOrNil() node.RlyMeshFunc {
	if w == nil {
		return nil
	}
	return w.meshFunc()
}

// install gives the mesh its real signaling backend and starts the peerstore
// feeder. It runs after the channel the backend rides is up.
//
// A backend that cannot be built is reported differently for the two modes,
// and the difference is the TCP leg. Under -transport rly there is no other
// transport: a kit that cannot signal cannot pair with anybody, so it is dead
// either way and dying loudly is better than appearing to run. Under
// -transport rly+tcp the TCP leg still works, so the kit keeps running and
// every signaling attempt gets lateSignaler's error, which names the channel
// that is missing — which is exactly what that window is for.
func (w *rlyWiring) install(ctx context.Context, n *node.Node, deps rlyDeps) {
	sig, err := rlyBackendFor(w.token(), w.psk, w.protoID, n, deps)
	if err != nil {
		if w.mode == node.TransportRly {
			// w.fatal and not logger.Fatal: by this point the mesh exists and
			// holds an allocation, and logger.Fatal's os.Exit runs no
			// deferred function — so main's `defer rlyWire.close()` would
			// never run and the kit would abandon a live allocation on public
			// infrastructure.
			w.fatal("%v", err)
		}
		logger.Warn("%v — the bridge keeps its TCP leg, and the relay transport refuses every rendezvous until it has a channel", err)
		return
	}
	w.late.install(sig)
	logger.Info("relay transport: signaling over the %q channel", w.token())
	w.startLearnedFeeder(ctx, n)
}

func (w *rlyWiring) token() string { return w.opts.signal }

// rlyDie is logger.Fatal, as a package variable, so that the ORDER of the two
// things a fatal relay path must do can be asserted. logger.Fatal calls
// os.Exit (pkg/logger/logger.go:96-99), which no test can survive and no
// deferred function runs after; a release that happened after it would not be
// a release at all.
var rlyDie = logger.Fatal

// fatal releases the allocation and then stops the kit. It is what every fatal
// path reachable AFTER the mesh exists must call instead of logger.Fatal.
//
// WHY IT HAS TO EXIST. logger.Fatal is os.Exit, and os.Exit runs no deferred
// function, so main's `defer rlyWire.close()` — the comment above which claims
// this wiring owns the allocation — does not run on any of them. Every such
// path (install's own refusal, the trust-anchor refusal, the node-creation
// failure, the three discovery failures) would leave a TURN allocation live on
// public infrastructure until its lifetime lapses, which is both the one
// resource this wiring owns and the one observable this transport spends
// deliberately.
//
// It is nil-safe because the fatal paths in main are shared with every kit
// that has no relay wiring at all.
func (w *rlyWiring) fatal(format string, v ...any) {
	w.close()
	rlyDie(format, v...)
}

// close releases the allocation. The mesh is BORROWED by the host, which is
// why the host's own teardown does not touch it (pkg/node/rly.go says so), and
// this is the owner.
func (w *rlyWiring) close() {
	if w == nil || w.release == nil || w.released {
		return
	}
	w.released = true
	if err := w.release(); err != nil {
		logger.Debug("relay transport: releasing the allocation: %v", err)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// The peerstore feeder: what rlymesh.Learned is for.
//
// Learned(label) is the partner's relayed address as SIGNALING reported it,
// and its own doc says in capitals that it is NOT A DIAL TARGET. The reason it
// exists at all is this feeder: a relayed address that signaling learned has
// to get into libp2p's peerstore by the ordinary route, so that the swarm
// dials it the way it dials anything else, rather than the transport quietly
// substituting an address libp2p never handed it. pkg/transport's relayMesh
// interface deliberately omits both Signaled and Learned so that it CANNOT do
// the latter; this is the other half of that decision.
//
// WITHOUT THIS, Learned is dead exported surface. The case it repairs is the
// ordinary one rather than an edge: a burst releases its allocation and the
// next pairing is a new allocation at a new relayed address, and a work-hours
// window closing or a credential ceiling does the same for a persistent mesh.
// The partner re-signals (pkg/rlymesh's resignal), so Learned holds the live
// address while the peerstore still holds the dead one — and a dial to a
// deallocated relayed address is a timeout, not a refusal, so nothing else
// would notice.
//
// It is a POLL and not a hook, for the same reason pkg/rlymesh's work-hours
// gate is: there is no callback out of the mesh, and adding one would be a new
// seam in a merged package for something a thirty-second look answers.

// rlyLearnedInterval is how often the feeder looks. Half of
// rlysig.DefaultMaxAge's two minutes, so an address learned just after one
// pass is in the peerstore well before the frame that carried it would be
// judged stale.
const rlyLearnedInterval = 30 * time.Second

// rlyAddrSink is the slice of libp2p's peerstore the feeder touches. An
// interface so the feeder can be tested without a host; a real peerstore
// satisfies it, and on a relay-only node that peerstore is pkg/node's
// filtering one, which drops anything the relay transport could not dial.
type rlyAddrSink interface {
	Peers() peer.IDSlice
	Addrs(peer.ID) []multiaddr.Multiaddr
	AddAddrs(peer.ID, []multiaddr.Multiaddr, time.Duration)
}

// rlyLearnedSource is the slice of the mesh the feeder reads: one method, and
// not the one that dials.
type rlyLearnedSource interface {
	Learned(label string) (*net.UDPAddr, bool)
}

// feedLearnedAddrs is one pass. For every peer the host knows, it asks the
// mesh whether signaling learned a relayed address at that peer's rendezvous
// and, if the peerstore does not already hold that exact address, adds it.
//
// It returns how many it added, which is what the test asserts and what the
// debug line reports. Adding an address the peerstore already has would be
// harmless but would make the count meaningless, and the count is the only
// observable this has.
//
// `self` is skipped: our own rendezvous is where we PUBLISH, so the mesh never
// records a learned address there, and feeding libp2p our own address through
// the peerstore is not something a peerstore is for.
func feedLearnedAddrs(ps rlyAddrSink, m rlyLearnedSource, psk string, self peer.ID, ttl time.Duration) int {
	if ps == nil || m == nil {
		return 0
	}
	var added int
	for _, p := range ps.Peers() {
		if p == self {
			continue
		}
		learned, ok := m.Learned(rlysig.Label(psk, p.String()))
		if !ok || learned == nil {
			continue
		}
		ma, err := rlymesh.Multiaddr(learned)
		if err != nil {
			// Untagged this is ErrNotCompiled, and with no Register it is the
			// unknown-protocol error. Never the address: go-multiaddr quotes
			// its input.
			logger.Debug("relay transport: a learned address is not writable as a multiaddr: %v", err)
			continue
		}
		if held := ps.Addrs(p); containsAddr(held, ma) {
			continue
		}
		ps.AddAddrs(p, []multiaddr.Multiaddr{ma}, ttl)
		added++
	}
	return added
}

func containsAddr(have []multiaddr.Multiaddr, want multiaddr.Multiaddr) bool {
	for _, a := range have {
		if a.Equal(want) {
			return true
		}
	}
	return false
}

// startLearnedFeeder runs feedLearnedAddrs on rlyLearnedInterval for the life
// of ctx.
func (w *rlyWiring) startLearnedFeeder(ctx context.Context, n *node.Node) {
	if w.mesh == nil || n == nil {
		return
	}
	ps, ok := n.Host().Peerstore().(rlyAddrSink)
	if !ok {
		// Unreachable with libp2p's own peerstore, which has all three
		// methods; said rather than ignored, because the consequence is that
		// a re-signalled address never reaches the swarm and every dial to
		// that partner times out against a dead allocation.
		logger.Debug("relay transport: this peerstore cannot take learned addresses, so a re-signalled address will not reach the swarm")
		return
	}
	mesh, self := w.mesh, n.ID()
	psk := w.psk
	safego.GoOnce("rly-learned-feeder", func() {
		t := time.NewTicker(rlyLearnedInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if added := feedLearnedAddrs(ps, mesh, psk, self, peerstore.TempAddrTTL); added > 0 {
					logger.Debug("relay transport: %d re-signalled relay address(es) into the peerstore", added)
				}
			}
		}
	})
}

// rlyPollSubmit wraps the polling client's own result queue as the polling
// backend's publish half.
//
// The correlation id is fresh per publish, because a signaling record is not
// the answer to any task: nothing sent it down. It is drawn rather than fixed
// so that two publishes are not the same result frame twice, which is what a
// controller's queue would de-duplicate.
func rlyPollSubmit(c *polling.Client, newID func() string) func(context.Context, string) error {
	return func(_ context.Context, payload string) error {
		if c == nil {
			return errors.New("rly: the polling channel is not running, so a rendezvous cannot be published on it")
		}
		c.SendResult(newID(), payload)
		return nil
	}
}

// rlyCorrelationID draws the id a published rendezvous rides as on the polling
// channel. Six bytes of CSPRNG hex: a signaling record is not the answer to
// any task, so there is no id to echo, and a fixed one would be a static
// marker in a controller's queue.
func rlyCorrelationID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Unreachable on every platform this runs on; a time-derived id would
		// be worse than a short one, so this keeps the shape and loses the
		// unpredictability rather than returning an empty id the queue would
		// collapse.
		return "000000000000"
	}
	return hex.EncodeToString(b[:])
}

// ─────────────────────────────────────────────────────────────────────────────
// Routing a shared channel.
//
// Two of the four channels — the HTTPS polling one and the local message-log
// one — are shared with the command path: a signaling record and an operator
// command arrive on the same read, as one opaque string. rlysig.IsRecord is
// the discriminator, and the ROUTING IS THE REQUIRED WIRING rather than one of
// two options: the two consumers both de-duplicate, so whichever of them reads
// a payload first consumes it, and a signaling backend polling a shared log
// directly eats one real operator command per Await window.
//
// So main reads once and offers the payload here; anything that is not a
// record goes on to the executor unchanged. Untagged, rlysig.IsRecord answers
// false for everything (signal_off.go says why that is the only safe stub),
// so in a build with no relay transport the executor gets every payload.

// rlyRecordBuffer is how many records may wait for an Await. Small on purpose:
// a rendezvous frame is only dialable for rlysig.DefaultMaxAge, so a deep
// queue would hold frames past the point a partner would accept them, and the
// honest answer to a full buffer is to drop the oldest news rather than to
// stall the channel everything else rides.
const rlyRecordBuffer = 8

// rlyOfferPayload hands a signaling record to the backend's feed without ever
// blocking the loop that read it. A full buffer drops the record and says so:
// the pairing retries, and the alternative — blocking — would stall the
// polling client's own command path behind a signaling exchange.
func rlyOfferPayload(ch chan string, payload string) {
	select {
	case ch <- payload:
	default:
		logger.Debug("relay transport: the signaling feed is full; one rendezvous record dropped")
	}
}

// rlyOfferCommand is the same for the local message-log channel, whose unit is
// a command envelope rather than a bare payload.
func rlyOfferCommand(ch chan teamsc2.Command, c teamsc2.Command) {
	select {
	case ch <- c:
	default:
		logger.Debug("relay transport: the signaling feed is full; one rendezvous record dropped")
	}
}

// rlyDrainCommands is the CommandPoll shim rlyback.CommandPoll's doc calls the
// required wiring. It takes what the reader's own Run loop has already routed
// here and nothing else, so the backend never touches the log and never
// consumes a command the executor was meant to run.
//
// It returns immediately with whatever is waiting, including nothing. The
// backend reads it on the cadence it was given, which is the reader's own
// interval, so an empty answer is the ordinary case and not a failure.
func rlyDrainCommands(ch <-chan teamsc2.Command) func(context.Context) ([]teamsc2.Command, error) {
	return func(ctx context.Context) ([]teamsc2.Command, error) {
		var out []teamsc2.Command
		for {
			select {
			case c := <-ch:
				out = append(out, c)
			case <-ctx.Done():
				return out, ctx.Err()
			default:
				return out, nil
			}
		}
	}
}
