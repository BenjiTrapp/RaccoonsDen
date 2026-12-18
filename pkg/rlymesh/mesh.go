//go:build relayalt

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"internal/sync-mesh/pkg/rlysig"
)

// Lifetime is how long a relay allocation is held, and it is a posture
// decision rather than a tuning one: the two values differ in what they leave
// behind on Microsoft's infrastructure and in what a defender can correlate.
type Lifetime int

const (
	// Burst holds an allocation for one pairing and releases it after
	// Config.Idle of no traffic. A burst never publishes its own address
	// anywhere libp2p would re-advertise it and is never dialable from the
	// peerstore: when one closes nothing is re-advertised, and the next burst
	// is a NEW pairing at a new relayed address, signalled again.
	//
	// That is deliberate and it is what keeps an address-churn layer out of
	// this transport. The alternative — an AddrsFactory, identify push and
	// signed peer records that chase a relayed address as it changes — is a
	// large amount of machinery whose whole purpose would be to keep a stale
	// address alive for a few more seconds. Do not add one.
	Burst Lifetime = iota

	// Persistent holds one allocation for as long as the credential allows and
	// re-allocates at the ceiling. See Mesh for what that ceiling is. An
	// explicitly set Config.WorkWindow bounds it further: the allocation is
	// released when the window closes and taken again when it reopens.
	Persistent
)

func (l Lifetime) String() string {
	switch l {
	case Burst:
		return "burst"
	case Persistent:
		return "persistent"
	default:
		return "Lifetime(" + strconv.Itoa(int(l)) + ")"
	}
}

// WorkWindow is a local hour-of-day window [Start,End) the transport is
// allowed to run in. It may wrap midnight, so a night shift is 22-6.
//
// A window is a window of PERMISSION, not of cadence. The sibling knob in
// pkg/polling scales a beacon's interval by the hour; this one decides whether
// a relay allocation exists at all, which is why it is a separate type here
// rather than a reuse of polling.HumanSchedule — and why that package, which
// imports pkg/transport, could not be reached from here anyway.
//
// "At all" is CONTINUOUS and not an entry test. The allocation is released
// when the window closes and opened again when it reopens; see
// Config.WorkWindow for what that costs and why it is the right cost.
type WorkWindow struct {
	Start, End int
}

func (w WorkWindow) String() string {
	return strconv.Itoa(w.Start) + "-" + strconv.Itoa(w.End)
}

// Contains reports whether t's local hour falls in the window. The end is
// exclusive, matching -work-hours, and the wrap is handled: an hour-of-day
// comparison without it would read 22-6 as no hour at all.
func (w WorkWindow) Contains(t time.Time) bool {
	h := t.Hour()
	if w.Start <= w.End {
		return h >= w.Start && h < w.End
	}

	return h >= w.Start || h < w.End
}

// Until is how long from t until the window next opens, and 0 when t is
// already inside it. It exists for the log line: an operator reading that the
// transport is waiting wants to know for how long, and a bare "waiting" is
// what makes a gated kit look like a broken one.
func (w WorkWindow) Until(t time.Time) time.Duration {
	if w.Contains(t) {
		return 0
	}
	open := time.Date(t.Year(), t.Month(), t.Day(), w.Start, 0, 0, 0, t.Location())
	if !open.After(t) {
		open = open.AddDate(0, 0, 1)
	}

	return open.Sub(t)
}

// check refuses a window that cannot mean what it says. A zero-width window is
// how -work-hours spells "unset", and unset here is a nil *WorkWindow; one
// that arrived zero-width is a caller that lost the distinction, so it is an
// error rather than a window that excludes every hour.
func (w WorkWindow) check() error {
	if w.Start < 0 || w.Start > 23 || w.End < 0 || w.End > 23 {
		return fmt.Errorf("hours out of range in %s (want 0..23)", w)
	}
	if w.Start == w.End {
		return fmt.Errorf("zero-width window %s; a window nobody set is a nil *WorkWindow, not a window of no hours", w)
	}

	return nil
}

// CredsFunc fetches one anonymous TURN credential.
//
// It is injected rather than called directly, and the reason is the import
// cycle this package exists on the safe side of: the fetch lives in
// pkg/rlycreds, which reaches pkg/lots for its uTLS round-tripper, and
// pkg/lots reaches pkg/transport, which has to import this package. So the
// wiring — which imports both sides — passes rlycreds.FetchCreds in, and this
// package stays a leaf. See the package doc and deps_test.go.
type CredsFunc func(ctx context.Context) (*Creds, error)

// Config configures a Mesh.
type Config struct {
	// PSK is the deployment secret. It is never logged, never written down and
	// never leaves this process; see Mesh for the three things it locks.
	PSK string

	// Host is the relay. Empty means DefaultRelayHost.
	Host string

	// Lifetime is Burst or Persistent; see those.
	Lifetime Lifetime

	// Idle closes a burst that has carried no datagrams for this long. It is
	// required for Burst and refused for Persistent — refused rather than
	// ignored, because a persistent mesh that silently dropped its allocation
	// after an idle window would look like a relay that stopped answering.
	Idle time.Duration

	// Signaler is how two peers exchange relayed addresses. It is the
	// INTERFACE and not one of the four backends, because the backends are in
	// pkg/rlyback with the channel packages they ride and this package may not
	// reach those; pkg/rlysig, where the interface lives, is a leaf. The
	// wiring constructs the backend and passes it here.
	Signaler rlysig.Signaler

	// WorkWindow gates the transport to a local hour window. NIL MEANS NO
	// GATE, and that is the whole of this field rather than a convenience.
	//
	// rascal's -work-hours DEFAULTS to 8-20 (rascal/main.go:318), so a gate
	// driven by the flag's VALUE would gate every kit, and a persistent kit
	// deployed at 03:00 would come up with no transport and no reason given.
	// The gate must fire only when the operator actually set a window, which
	// the caller knows from its own flag-set map (rascal/main.go:744's
	// set["work-hours"]) and this package cannot know at all. So: pass nil
	// unless the operator set one.
	//
	// WHEN ONE IS SET, IT IS ENFORCED THE WHOLE TIME. The allocation is
	// released when the window closes and taken again when it reopens — the
	// gate is not a check made on the way in. The price is plain and it is the
	// intended trade, not a defect: a persistent relay node IS UNREACHABLE
	// over this transport outside its window, and a peer dialling it gets an
	// ErrNoAllocation that names the window and when it reopens.
	//
	// The reason that price is worth paying is the thing the window is for. A
	// host holding a TURN allocation to a Teams relay around the clock while
	// sitting in no meeting is the anomaly: traffic of this kind is bursty and
	// correlated with a calendar, and a flat always-on flow is not shaped like
	// it. A kit that came up at 19:00 inside an 8-20 window and then held its
	// allocation all night would produce exactly that flow, which is to say it
	// would spend the operator's instruction and get nothing for it.
	WorkWindow *WorkWindow

	// Anytime bypasses the window the operator did set. The bypass is
	// announced through Logf: overriding an explicit instruction without
	// leaving a trace would be the worst of both.
	Anytime bool

	// SelfLabel is the rendezvous this node publishes its OWN address at,
	// derived by the caller as rlysig.Label(PSK, ownPeerID). The label passed
	// to Open and Dial is the partner's, derived the same way from theirs.
	//
	// Both come from the caller, and symmetrically, because rlysig.Label is
	// the single place a label is derived and the caller is the only place
	// that holds a peer ID. Each peer publishes at its own label and awaits at
	// its partner's — the convention pkg/rlysig's own replant test records
	// ("Published by peer A at its own label", signal_test.go:261).
	SelfLabel string

	// Creds fetches the TURN credential, and is called again at the ceiling.
	Creds CredsFunc

	// Logf, when set, receives operator-facing lines. It is injected rather
	// than taken from pkg/logger for two reasons: this package is a dependency
	// leaf and gains nothing by growing an import, and the two properties that
	// are ONLY observable because the mesh says so — the Anytime bypass and
	// the unreachability window at the ceiling — can then be asserted without
	// a test racing another test's logger.SetOutput.
	//
	// Nothing passed to it is a secret. No PSK, no credential and no label
	// derivation input ever reaches a line here.
	Logf func(format string, v ...any)

	// rootCAs replaces the system trust store for the relay's certificate, and
	// now and tick replace the wall clock and the gate's poll interval. All
	// three exist so a test can point this at the loopback TURN server and at
	// an hour of its choosing, in the same shape allocator already uses. They
	// are unexported so no deployment can reach them.
	rootCAs *x509.CertPool
	now     func() time.Time
	tick    time.Duration
}

var (
	// ErrNoPSK: the PSK seals every signaling frame, so without one no pairing
	// can exchange an address.
	ErrNoPSK = errors.New("rlymesh: a PSK is required")

	// ErrNoAllocation: there is no relay allocation, so there is nothing to
	// dial from and nothing to listen on. A burst reports this before its
	// first Open and after an idle close; a mesh whose work-hours window is
	// shut reports it, wrapped in an error that names the window and when it
	// reopens, until the window opens again.
	ErrNoAllocation = errors.New("rlymesh: no relay allocation is open")

	// ErrNotSignaled: signaling has not completed for this rendezvous. A Dial
	// that gets this has had a pre-warm started behind it and should be
	// retried, not waited on — see Dial.
	ErrNotSignaled = errors.New("rlymesh: signaling has not completed for this rendezvous")
)

const (
	// allocFlight and rdvFlight prefix the deduplication keys: one allocation
	// at a time, and one exchange per label at a time.
	allocFlight = "allocation"
	rdvFlight   = "rendezvous:"

	// defaultGateTick is how often a waiting gate looks at the clock.
	//
	// It is a POLL rather than a computed sleep until the window opens, and
	// that is the point: a kit lives on a laptop that is suspended and
	// resumed, and a timer armed for six hours across a suspend fires at the
	// wrong wall-clock time on more than one platform. A minute of latency on
	// a window boundary costs nothing; waking at 05:00 believing it is 08:00
	// costs the gate.
	defaultGateTick = time.Minute

	// minIdleTick and maxIdleTick bound how often a burst's idleness is
	// checked, at a quarter of the idle window.
	minIdleTick = 10 * time.Millisecond
	maxIdleTick = 5 * time.Second

	// signalWait bounds one exchange, and rlysig.DefaultMaxAge is the right
	// bound for a reason that is not timeout-tuning: our own published frame
	// carries the moment it was issued, and a partner refuses one older than
	// that window. An exchange still running after it has therefore already
	// published an address the partner will refuse, so the thing to do is
	// publish again rather than keep waiting.
	signalWait = rlysig.DefaultMaxAge

	// exchangeAttempts bounds how many times one exchange is re-run because
	// the allocation it was published from went away under it; see exchange.
	//
	// It is bounded rather than "until it works" because every attempt is
	// another sealed frame in a third party's storage, which is the one
	// observable this transport spends deliberately. Three allocation changes
	// inside a single signalWait is not a race any more, it is a mesh that
	// cannot hold an allocation, and the right answer to that is an error an
	// operator reads rather than a loop nobody sees.
	exchangeAttempts = 3
)

// errGenerationMoved says the allocation an exchange was working against was
// replaced while it ran. It is not meant to reach a caller — exchange either
// re-runs against the new allocation or gives up with an error that explains
// itself — and it carries the package prefix anyway, so that a future path
// which did let it out would not be the one error here without one.
var errGenerationMoved = errors.New("rlymesh: the allocation was replaced while the exchange ran")

// Mesh is one relay allocation, the QUIC session layer over it, and the
// signaling that tells one partner where to find the other. It writes nothing
// to disk and holds no credential past the allocation it opened.
//
// THREE THINGS THE PSK LOCKS, in the shape pkg/yggmesh's Mesh documents its
// own locks:
//  1. the seal on every signaling frame (rlysig's "rly-signal" key), which is
//     what makes a dead drop readable only inside this deployment;
//  2. every rendezvous label, derived by the caller with rlysig.Label, so a
//     third party holding the storage learns neither who the peers are nor
//     where they are;
//  3. the multiaddr protocol name, derived in ProtocolName and installed by
//     Register, so one agent's addresses are not a fleet-wide marker.
//
// This type performs the first; the second is the caller's derivation and the
// third is Register's. All three are listed because a reader checking what the
// secret protects should find the whole set in one place. None of them is ever
// logged: see Config.Logf.
//
// THE CREDENTIAL CEILING is seven days. That figure is the relay's own stated
// expires of 604800 s on the credential it issues, NOT a lifetime anybody has
// observed: the longest allocation this transport has been measured holding is
// 90 seconds, so seven days is the server's claim and is treated as one. It is
// also not the visitor token's 86399 s, which is spent once to fetch the
// credential and never used again. At the ceiling this re-fetches,
// re-allocates and re-signals rather than sitting on a credential the relay
// has stopped honouring.
//
// A Mesh is borrowed by whatever runs above it and outlives it: closing a
// Listener does not close the Mesh, because libp2p closes its listeners when
// its host closes and the host is not the owner here.
type Mesh struct {
	cfg  Config
	self ed25519.PrivateKey
	al   *allocator

	// ctx is the mesh's own lifetime, cancelled by Close. Every background
	// goroutine — the gate's wait, a burst's idle watch, the ceiling timer —
	// hangs off it.
	ctx    context.Context
	cancel context.CancelFunc

	flights   flights
	bypassed  sync.Once
	closeOnce sync.Once
	closeErr  error

	mu      sync.Mutex
	closed  bool
	stopCtx func() bool
	// gen counts allocations. A background goroutine started for one
	// allocation carries its generation and does nothing once a newer one has
	// replaced it, which is what stops a burst's idle timer from releasing the
	// allocation that took over at the credential ceiling.
	gen     uint64
	a       *Alloc
	sess    *Session
	traffic *trafficWatch
	// fresh is closed and replaced whenever the allocation changes, so a
	// Listener blocked on a session that went away can follow its replacement
	// instead of reporting itself closed.
	fresh chan struct{}
	// learned is the signaling cache: ONE MAP, whose key answers "has
	// signaling run for this label" and whose value is where the partner said
	// it was. Which of those two questions each answers is the whole of the
	// raddr-versus-cache ruling; see Dial, Signaled and Learned.
	learned map[string]*net.UDPAddr
	// warming is the set of labels a pre-warm goroutine is already running
	// for, so a dial loop retrying against a cold label does not accumulate a
	// goroutine per attempt.
	warming map[string]bool
}

// New builds the mesh. A persistent lifetime allocates here, so Addr answers
// straight away and the transport is registered with an address rather than
// with a promise of one. A burst allocates nothing until Open.
//
// Outside an explicitly set work-hours window a persistent mesh does NOT fail
// and does not block: it returns, says it is waiting, and allocates when the
// window opens. Both of the alternatives are worse — a New that blocked would
// stall libp2p's host construction for hours, and one that failed would take
// the agent's whole transport down because of the hour it happened to start.
//
// The mesh lives until Close or until ctx is done, whichever comes first,
// which is pkg/yggmesh's New's contract and for the same reason.
func New(ctx context.Context, cfg Config, self ed25519.PrivateKey) (*Mesh, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if len(self) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("rlymesh: private key is %d bytes, want %d", len(self), ed25519.PrivateKeySize)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.tick <= 0 {
		cfg.tick = defaultGateTick
	}
	m := &Mesh{
		cfg:     cfg,
		self:    self,
		al:      &allocator{host: cfg.Host, rootCAs: cfg.rootCAs},
		fresh:   make(chan struct{}),
		learned: map[string]*net.UDPAddr{},
		warming: map[string]bool{},
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())

	if cfg.Lifetime == Persistent {
		if m.gateIsOpen() {
			if err := m.gate(ctx, false); err != nil {
				_ = m.Close()

				return nil, err
			}
			if err := m.ensure(ctx); err != nil {
				_ = m.Close()

				return nil, err
			}
		} else {
			m.announceWait()
			go m.waitForTheWindow("the work-hours window that was shut at startup", true, nil)
		}
	}
	// Assigned under the lock because context.AfterFunc runs f in a new
	// goroutine immediately when ctx is already done, so the Close it calls
	// can read this field while this statement is still writing it.
	m.mu.Lock()
	m.stopCtx = context.AfterFunc(ctx, func() { _ = m.Close() })
	m.mu.Unlock()

	return m, nil
}

// check refuses a Config that could not be honoured. Every one of these would
// otherwise fail somewhere the caller cannot see it: a malformed label one
// Publish away from a third party's storage, a burst that never closes, a
// window that excludes every hour.
func (cfg *Config) check() error {
	if cfg.PSK == "" {
		return ErrNoPSK
	}
	switch cfg.Lifetime {
	case Burst, Persistent:
	default:
		return fmt.Errorf("rlymesh: Config.Lifetime %d is not one this build knows", int(cfg.Lifetime))
	}
	if cfg.Signaler == nil {
		return errors.New("rlymesh: Config.Signaler is nil, so no pairing could ever exchange an address")
	}
	if cfg.Creds == nil {
		return errors.New("rlymesh: Config.Creds is nil, so no allocation could ever be opened")
	}
	if err := checkLabel("Config.SelfLabel", cfg.SelfLabel); err != nil {
		return err
	}
	switch cfg.Lifetime {
	case Burst:
		if cfg.Idle <= 0 {
			return errors.New("rlymesh: Config.Idle must be positive for a burst, which is one pairing and then gone")
		}
	case Persistent:
		if cfg.Idle != 0 {
			return fmt.Errorf("rlymesh: Config.Idle (%v) closes a burst and means nothing for a persistent lifetime; it is refused rather than ignored", cfg.Idle)
		}
	}
	if cfg.WorkWindow != nil {
		if err := cfg.WorkWindow.check(); err != nil {
			return fmt.Errorf("rlymesh: Config.WorkWindow: %w", err)
		}
	}

	return nil
}

// checkLabel refuses a label rlysig could not carry.
//
// It is a shape check here rather than a call into rlysig because rlysig
// validates a label only inside SealFrame, by which point a malformed one is
// one Publish away from sitting in somebody else's storage for a whole
// freshness window. The shape is rlysig.LabelLen lowercase hex characters,
// which is what rlysig.Label produces and what its own decodeLabel insists on.
func checkLabel(what, label string) error {
	if len(label) != rlysig.LabelLen {
		return fmt.Errorf("rlymesh: %s %q is %d characters, want the %d of a rlysig.Label", what, label, len(label), rlysig.LabelLen)
	}
	for i := 0; i < len(label); i++ {
		if c := label[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("rlymesh: %s %q is not lowercase hex", what, label)
		}
	}

	return nil
}

func (m *Mesh) logf(format string, v ...any) {
	if m.cfg.Logf == nil {
		return
	}
	m.cfg.Logf(format, v...)
}

// gateIsOpen reports whether the transport may run right now, without waiting
// and without logging. New uses it to decide whether its allocation can happen
// inline or has to wait in the background, the window watch uses it to decide
// when to release one, and Dial uses it to refuse with a reason.
func (m *Mesh) gateIsOpen() bool {
	return m.cfg.WorkWindow == nil || m.cfg.Anytime || m.cfg.WorkWindow.Contains(m.cfg.now())
}

// noAllocation is "there is no allocation", and it NAMES THE WINDOW when the
// window is the reason.
//
// Outside its work-hours window a persistent node is genuinely unreachable
// over this transport — the allocation is released, not merely unused; see
// Config.WorkWindow for why that is the intended trade. An operator meeting
// that as the bare ErrNoAllocation would read it as a relay that stopped
// answering and go looking for a fault, so the error says which window is shut
// and when it reopens. It still wraps ErrNoAllocation, so the transport above
// keeps matching on one sentinel.
func (m *Mesh) noAllocation() error {
	if m.gateIsOpen() {
		return ErrNoAllocation
	}
	w := m.cfg.WorkWindow

	return fmt.Errorf("%w: the %s work-hours window is shut, so the allocation was released; it reopens in %v",
		ErrNoAllocation, w, w.Until(m.cfg.now()).Round(time.Minute))
}

// gate blocks until the work-hours window is open, and returns immediately
// when there is no window — which is the common case and the important one;
// see Config.WorkWindow.
//
// Outside the window it WAITS rather than failing. A rascal that exited here
// would be lost to the hour it was deployed in, and a transport that returned
// an error would leave the node up with no path to the mesh and no plan to get
// one. Waiting is the only behaviour that leaves the kit able to come back.
//
// announced says the caller has already emitted the waiting notice. New needs
// that: the notice has to be out BEFORE New returns, since a node that came up
// transport-less in silence is the failure this is here to avoid, and a notice
// emitted by a goroutine that has not been scheduled yet is one the operator
// can miss. The wait itself still happens in the background.
func (m *Mesh) gate(ctx context.Context, announced bool) error {
	w := m.cfg.WorkWindow
	if w == nil {
		return nil
	}
	if m.cfg.Anytime {
		// Once per mesh: the bypass is a fact about this configuration, not an
		// event, and logging it per Open would bury it.
		m.bypassed.Do(func() {
			m.logf("rlymesh: anytime is set, so the %s work-hours window the operator asked for is bypassed", w)
		})

		return nil
	}
	if w.Contains(m.cfg.now()) {
		return nil
	}
	if !announced {
		m.announceWait()
	}

	t := time.NewTicker(m.cfg.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.ctx.Done():
			return net.ErrClosed
		case <-t.C:
			if w.Contains(m.cfg.now()) {
				m.logf("rlymesh: the %s work-hours window opened", w)

				return nil
			}
		}
	}
}

// announceWait says that the transport is gated and for how long. The duration
// is part of it: a bare "waiting" is what makes a gated kit look like a broken
// one to whoever is reading the log.
func (m *Mesh) announceWait() {
	w := m.cfg.WorkWindow
	m.logf("rlymesh: outside the %s work-hours window; waiting %v for it to open rather than giving up on the transport",
		w, w.Until(m.cfg.now()).Round(time.Minute))
}

// waitForTheWindow is the ONE PATH BACK from "there is no allocation and a
// work-hours window may be in the way": wait out the gate, allocate, and
// re-signal every rendezvous the allocation that went away had.
//
// Three callers reach it and they differ only in their arguments, which is
// deliberate — a second path back would be a second place for the gate to leak
// through:
//
//   - New's background half, for a persistent mesh that started outside its
//     window. announced is true, because New has already emitted the notice
//     synchronously, and labels is empty because nothing has been signalled
//     yet.
//   - the window watch, when the window closes under a live allocation.
//   - the credential ceiling.
//
// It is a goroutine for the first caller and not an error, because the node
// has to come up either way; the failure it can still report is the
// allocation's.
func (m *Mesh) waitForTheWindow(after string, announced bool, labels []string) {
	if err := m.gate(m.ctx, announced); err != nil {
		return
	}
	if err := m.ensure(m.ctx); err != nil {
		m.logf("rlymesh: re-allocating after %s failed, so this node has no relay path: %v", after, err)

		return
	}
	m.resignal(after, labels)
}

// resignal re-runs the exchange for every rendezvous a released allocation
// had. The new allocation is on a different relayed address with no relay
// permissions on it, so a partner that is not told again is a partner holding
// an address the relay has forgotten — and it has no way to discover that
// except by failing a dial of its own.
func (m *Mesh) resignal(after string, labels []string) {
	for _, label := range labels {
		if err := m.openWithin(label); err != nil {
			m.logf("rlymesh: re-signalling a rendezvous after %s failed: %v", after, err)
		}
	}
}

// closeWhenTheWindowCloses RELEASES the allocation the moment the work-hours
// window shuts, and then goes back through waitForTheWindow.
//
// The gate is a continuous condition, not an entry test, and this is where
// that is enforced. A gate checked only on the way in would let a kit that
// came up at 19:00 under 8-20 hold its TURN allocation and carry traffic all
// night, which is precisely the flow the window exists to prevent: a host
// holding a 24/7 allocation to a Teams relay while sitting in no meeting is
// the anomaly, because real traffic of this kind is bursty and correlated with
// a calendar and a flat always-on flow is not shaped like it.
//
// The release goes through drop, the same teardown everything else uses, so
// the cache-clearing and the fresh-pairing property hold here too.
//
// Only a persistent mesh comes back by itself. A burst allocates on Open and
// nothing else, so a burst caught by a closing window stays down until its
// next Open — which gate will hold at the door until the window reopens.
func (m *Mesh) closeWhenTheWindowCloses(gen uint64) {
	w := m.cfg.WorkWindow
	t := time.NewTicker(m.cfg.tick)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		if m.gateIsOpen() {
			continue
		}
		m.logf("rlymesh: the %s work-hours window closed, so the relay allocation is being released; this node is unreachable over this transport until the window reopens in %v",
			w, w.Until(m.cfg.now()).Round(time.Minute))
		labels, dropped := m.drop(gen, "the "+w.String()+" work-hours window closed")
		if !dropped {
			return
		}
		if m.cfg.Lifetime == Persistent {
			m.waitForTheWindow("the work-hours window closed", false, labels)
		}

		return
	}
}

// ensure opens an allocation if there is none, sharing one across every
// concurrent caller.
func (m *Mesh) ensure(ctx context.Context) error {
	return m.flights.do(ctx, allocFlight, func() error { return m.allocate(ctx) })
}

// allocate fetches a credential, opens the allocation and starts the session
// on it. Callers reach it through ensure, which is what makes it single.
func (m *Mesh) allocate(ctx context.Context) error {
	m.mu.Lock()
	switch {
	case m.closed:
		m.mu.Unlock()

		return net.ErrClosed
	case m.a != nil:
		m.mu.Unlock()

		return nil
	}
	m.mu.Unlock()

	c, err := m.cfg.Creds(ctx)
	if err != nil {
		return fmt.Errorf("rlymesh: fetch a relay credential: %w", err)
	}
	if c == nil {
		return errors.New("rlymesh: the credential source returned nothing and no error")
	}
	a, err := m.al.open(ctx, c)
	if err != nil {
		return err
	}
	// The traffic watch goes on before the Session does, so every datagram the
	// session layer sends or receives passes through it. That ordering is the
	// whole of it: a watch installed afterwards would see nothing, because
	// quic.Transport has already taken the conn it was handed.
	watch := watchTraffic(a)
	// Idle 0 keeps quic-go's own idle timeout. It is not configurable here on
	// purpose: how long a QUIC session survives silence is a different
	// question from how long a relay allocation is held, and conflating them
	// is how a persistent allocation ends up holding sessions the relay has
	// already stopped pairing.
	s, err := NewSession(a, m.self, 0)
	if err != nil {
		_ = a.Close()

		return err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = s.Close()
		_ = a.Close()

		return net.ErrClosed
	}
	m.gen++
	gen := m.gen
	m.a, m.sess, m.traffic = a, s, watch
	// Every cached exchange belonged to the allocation being replaced: it
	// recorded that a partner had been told an address that no longer exists,
	// and a relay permission that went away with it. So the cache starts empty
	// and every label is signalled again.
	m.learned = map[string]*net.UDPAddr{}
	close(m.fresh)
	m.fresh = make(chan struct{})
	m.mu.Unlock()

	m.logf("rlymesh: %s relay allocation open on %s", m.cfg.Lifetime, a.Relayed())

	switch m.cfg.Lifetime {
	case Burst:
		go m.closeWhenIdle(gen, watch)
	case Persistent:
		// A burst gets no ceiling timer: its idle window is seconds or minutes
		// and the ceiling is the relay's stated seven days, so a burst closes
		// long before a credential could expire under it.
		if c.Expires > 0 {
			go m.renewAtTheCeiling(gen, c.Expires)
		}
	}
	// Both lifetimes get the window watch, and a burst needs it as much as a
	// persistent mesh: a burst opened at 19:55 with a ten-minute idle window
	// would otherwise carry traffic past 20:00. It is started only when there
	// is a window to watch — a nil one is the common case, and Anytime has
	// already overridden the one that was set.
	if m.cfg.WorkWindow != nil && !m.cfg.Anytime {
		go m.closeWhenTheWindowCloses(gen)
	}

	return nil
}

// drop releases the allocation and the session over it, if gen is still the
// current generation, and returns the labels whose exchanges died with it.
//
// The generation check is what makes every background goroutine safe to leave
// running: a burst's idle watch or a ceiling timer started for allocation N
// finds gen != N once allocation N+1 has replaced it, and does nothing.
func (m *Mesh) drop(gen uint64, why string) (labels []string, dropped bool) {
	m.mu.Lock()
	if m.closed || m.gen != gen || m.a == nil {
		m.mu.Unlock()

		return nil, false
	}
	a, s := m.a, m.sess
	labels = make([]string, 0, len(m.learned))
	for l := range m.learned {
		labels = append(labels, l)
	}
	m.a, m.sess, m.traffic = nil, nil, nil
	m.learned = map[string]*net.UDPAddr{}
	close(m.fresh)
	m.fresh = make(chan struct{})
	m.mu.Unlock()

	// The session first: it tells its peers with a CONNECTION_CLOSE while the
	// allocation can still carry one, which is the difference between a peer
	// that stops and a peer that waits out an idle timeout against an address
	// the relay has forgotten.
	_ = s.Close()
	_ = a.Close()
	m.logf("rlymesh: released the relay allocation %s: %s", a.Relayed(), why)

	return labels, true
}

// closeWhenIdle releases a burst that has carried no datagrams for cfg.Idle.
func (m *Mesh) closeWhenIdle(gen uint64, w *trafficWatch) {
	tick := m.cfg.Idle / 4
	if tick < minIdleTick {
		tick = minIdleTick
	}
	if tick > maxIdleTick {
		tick = maxIdleTick
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		// Elapsed time, from the monotonic clock, not from Config.now: an idle
		// window is a duration and not a judgement about the hour of the day,
		// and the injected clock exists only for the second of those.
		if time.Since(w.last()) < m.cfg.Idle {
			continue
		}
		m.drop(gen, "the burst carried no traffic for "+m.cfg.Idle.String())

		return
	}
}

// renewAtTheCeiling replaces the allocation when the credential's stated
// lifetime runs out: re-fetch, re-allocate, re-signal.
//
// It closes the old allocation before opening the new one, so there IS an
// unreachability window and it is declared rather than hidden. Holding both at
// once would be two allocations on the relay and two QUIC listeners accepting
// on two addresses, with nothing able to say which of them a peer meant — and
// the new relayed address is a different port anyway, so every partner has to
// be signalled again either way. The honest cost is the gap; the dishonest
// alternative is a gap nobody was told about.
func (m *Mesh) renewAtTheCeiling(gen uint64, in time.Duration) {
	t := time.NewTimer(in)
	defer t.Stop()
	select {
	case <-m.ctx.Done():
		return
	case <-t.C:
	}

	m.logf("rlymesh: the relay credential reached its stated %v ceiling; re-allocating, and this node is unreachable until the new address has been signalled", in)
	labels, dropped := m.drop(gen, "the credential reached its stated ceiling")
	if !dropped {
		return
	}
	// Back through the one path: the work-hours window may have closed while
	// the allocation was up, and re-allocating outside it would be the gate
	// leaking through a timer.
	m.waitForTheWindow("the credential ceiling", false, labels)
}

// openWithin is Open under the mesh's own lifetime, bounded by signalWait.
// Every background exchange goes through it rather than through m.ctx
// directly, because m.ctx has no deadline and a backend awaiting a dead drop
// would otherwise hold the goroutine for the life of the process.
func (m *Mesh) openWithin(label string) error {
	ctx, cancel := context.WithTimeout(m.ctx, signalWait)
	defer cancel()

	return m.Open(ctx, label)
}

// Open pre-warms a rendezvous: it waits for the work-hours window, makes sure
// there is an allocation, and runs the signaling exchange for label — publish
// our own relayed address at Config.SelfLabel, await the partner's at label,
// and install the relay permission for what comes back.
//
// THE PERMISSION IS NOT OPTIONAL AND NOT A LATER STEP. The relay discards
// everything it has no permission for (RFC 8656 §9), and both sides have to
// have permitted each other before EITHER can receive: a pairing where only
// one side permitted is one where no packet arrives in either direction. So
// learning the partner's address and permitting it are the same operation
// here. The cost, which the session layer already tolerates, is that the
// partner sees one zero-length datagram — that write IS how pion installs a
// permission its refresh timer will keep renewing; see Alloc.Permit.
//
// It is idempotent and deduplicated: concurrent Opens share one allocation and
// one exchange per label, so a hot start cannot put two frames for the same
// pairing into a dead drop for the partner to choose between.
//
// The exchange lives here rather than in the transport above, and that is
// decision D3: one exchange per label, cached, re-run only on failure, so a
// LoTS dead drop never has to complete inside a libp2p dial timeout.
func (m *Mesh) Open(ctx context.Context, label string) error {
	if err := checkLabel("label", label); err != nil {
		return err
	}
	if err := m.gate(ctx, false); err != nil {
		return err
	}
	if err := m.ensure(ctx); err != nil {
		return err
	}

	return m.flights.do(ctx, rdvFlight+label, func() error { return m.exchange(ctx, label) })
}

// exchange runs one signaling exchange. Callers reach it through Open.
//
// IT IS GENERATION-GUARDED FROM END TO END, and that is not defensive
// bookkeeping. An exchange reads our relayed address, publishes it, and only
// then permits and records the answer, and the allocation can go away in
// between: a burst's idle close or the credential ceiling drops it, a
// concurrent Open brings a new one up, and the exchange would finish by
// permitting and recording against an allocation whose address it never
// published. The partner would hold a dead address with nothing to re-publish
// it, because this side re-signals only when its OWN Dial fails — so the
// receiving half of that pairing would be dead for the whole life of the
// allocation. Worse, the recorded label makes Signaled true, and the ceiling's
// re-signal loop early-returns on Signaled, so the one thing that would have
// repaired it skips the label in silence.
//
// So each attempt pins the generation its address came from, and permit and
// remember refuse a generation that is no longer current. A refused attempt is
// RE-RUN against the allocation that actually exists rather than reported as a
// failure: the pairing is still wanted, only the address changed.
func (m *Mesh) exchange(ctx context.Context, label string) error {
	for attempt := 0; attempt < exchangeAttempts; attempt++ {
		err := m.exchangeOnce(ctx, label)
		if !errors.Is(err, errGenerationMoved) {
			return err
		}
		// The context first: a mesh on its way down replaces nothing, and
		// retrying into one would publish a frame nobody will ever read.
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	return fmt.Errorf("rlymesh: the exchange for %s kept publishing addresses that went away under it, %d times running; this node is not holding an allocation long enough to signal one", label, exchangeAttempts)
}

// exchangeOnce is one attempt, against one allocation generation.
func (m *Mesh) exchangeOnce(ctx context.Context, label string) error {
	// Inside the flight, so a caller that arrived just after a successful
	// exchange finished does not run a second one.
	if m.Signaled(label) {
		return nil
	}
	// The address and the generation it belongs to are read together, under
	// one lock. A caller that read them separately could pair an address with
	// the generation that replaced it, which is the whole of what this guard
	// is for.
	mine, gen, ok := m.addrGen()
	if !ok {
		return m.noAllocation()
	}
	nonce, err := rlysig.NewNonce()
	if err != nil {
		return err
	}
	sealed, err := rlysig.SealFrame(rlysig.Frame{
		Label: m.cfg.SelfLabel,
		Addr:  mine.String(),
		// The real clock, deliberately, and not Config.now: a partner judges
		// this frame's freshness with rlysig's own time.Since, so an issue time
		// from an injected clock would be a frame nobody could accept.
		Issued: time.Now(),
		Nonce:  nonce,
	}, m.cfg.PSK)
	if err != nil {
		return fmt.Errorf("rlymesh: seal our relayed address for %s: %w", m.cfg.SelfLabel, err)
	}
	// OUR LABEL AND THE PARTNER'S, in that order: the frame is written at our
	// own rendezvous and it is published FOR this pairing. A dead drop uses
	// only the first; a point-to-point channel needs the second, because it
	// hands the record to one peer and nothing else in the call names which
	// (rlysig.Signaler.Publish says it in full). The partner's label is in
	// hand here and nowhere above, which is why the contract carries it rather
	// than something downstream trying to recover it.
	if err := m.cfg.Signaler.Publish(ctx, m.cfg.SelfLabel, label, sealed); err != nil {
		return fmt.Errorf("rlymesh: publish our address at %s over %s: %w", m.cfg.SelfLabel, m.cfg.Signaler.Name(), err)
	}
	v, err := m.cfg.Signaler.Await(ctx, label, signalWait)
	if err != nil {
		return fmt.Errorf("rlymesh: await the partner's address at %s over %s: %w", label, m.cfg.Signaler.Name(), err)
	}
	f, err := rlysig.OpenFrame(v, m.cfg.PSK, rlysig.DefaultMaxAge)
	if err != nil {
		return fmt.Errorf("rlymesh: open the frame found at %s: %w", label, err)
	}
	// Checked again here even though every backend in pkg/rlyback already
	// checks it, because Config.Signaler is an interface and a fifth
	// implementation is one import away. A frame sealed for another pairing
	// and replanted at this label passes every check OpenFrame makes
	// (rlysig/signal.go:321-329), and accepting it means permitting and
	// recording some other peer's allocation as this partner's.
	if f.Label != label {
		return fmt.Errorf("rlymesh: the frame read at %s is sealed for %s, so it is another pairing's address", label, f.Label)
	}
	addr, err := relayedAddr(f.Addr)
	if err != nil {
		return err
	}
	if err := m.permit(gen, addr); err != nil {
		return err
	}

	return m.remember(gen, label, addr)
}

// addrGen is the relayed address together with the generation it belongs to;
// see exchangeOnce for why the two are read under one lock.
func (m *Mesh) addrGen() (*net.UDPAddr, uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.a == nil {
		return nil, 0, false
	}

	return m.a.Relayed(), m.gen, true
}

// permit installs the relay permission for addr on the allocation of
// generation gen, and REFUSES once a newer one has replaced it: a permission
// installed on the new allocation for a peer the new allocation never told
// anybody about pairs this node with a peer that cannot reach it, and the
// pairing then looks complete on this side.
func (m *Mesh) permit(gen uint64, addr *net.UDPAddr) error {
	m.mu.Lock()
	a, cur := m.a, m.gen
	m.mu.Unlock()
	if cur != gen {
		return errGenerationMoved
	}
	if a == nil {
		return m.noAllocation()
	}

	return a.Permit(addr)
}

// remember records a completed exchange: the key says signaling has run, the
// value says where the partner put itself.
//
// It refuses a stale generation for the reason exchange gives in full: an
// entry recorded against a replaced allocation makes Signaled true for a
// partner that is holding a dead address, and Signaled true is exactly what
// stops the ceiling's re-signal loop from fixing it.
func (m *Mesh) remember(gen uint64, label string, addr *net.UDPAddr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return net.ErrClosed
	}
	if m.gen != gen {
		return errGenerationMoved
	}
	if m.a == nil {
		return ErrNoAllocation
	}
	m.learned[label] = addr

	return nil
}

// relayedAddr parses a frame's address into the form the session layer dials.
//
// The IP is normalised with To4 where it can be. A v4 address parsed from text
// comes back in the 16-byte v4-in-v6 form, so anything keying on raw IP bytes
// would see two spellings of one address; pion's permission map happens to key
// on IP.String() and so does not today (vendor/.../pion/turn/v4/internal/ipnet/util.go:47-50),
// and normalising at the one boundary where this package builds an address
// means an upstream change cannot make that matter. A duplicated TURN
// permission presents as a silent inbound discard, which Alloc.Permit records
// as having cost a day of diagnosis.
func relayedAddr(s string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: the signalled address %q is not host:port", s)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("rlymesh: the signalled address %q has an unparseable host", s)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("rlymesh: the signalled address %q has no usable port", s)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}

	return &net.UDPAddr{IP: ip, Port: p}, nil
}

// Addr is this node's relayed address — where peers send, and what the
// transport above advertises — and whether there is one at all.
//
// IT NEVER BLOCKS, and the bool is why. A Mesh is built before libp2p's host,
// and a burst or a gated mesh legitimately has no allocation; an Addr that
// waited for one would make libp2p.New wait with it, for as long as a
// work-hours window is shut. The caller turns the false into
// ErrNoAllocation at whatever point it needs an address.
func (m *Mesh) Addr() (*net.UDPAddr, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.a == nil {
		return nil, false
	}

	return m.a.Relayed(), true
}

// Signaled reports whether the exchange for label has already run.
//
// IT RETURNS NO ADDRESS, and that is the ruling made structural rather than
// written in a comment: the cache is authoritative for WHETHER signaling has
// run and for nothing else, so the question that actually gets asked on the
// dial path is answered by a bool. There is no shape in which the answer to
// this could be mistaken for somewhere to dial.
func (m *Mesh) Signaled(label string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.learned[label]

	return ok
}

// Learned is the address the partner published at label.
//
// IT IS NOT A DIAL TARGET. libp2p's raddr is authoritative for where to dial —
// see Dial — and this is a record of what signaling said, kept for whatever
// feeds libp2p's peerstore so that a fresh relayed address can get into it by
// the ordinary route. A caller that dialled this instead would be sending
// traffic somewhere libp2p never asked it to.
func (m *Mesh) Learned(label string) (*net.UDPAddr, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.learned[label]
	if !ok {
		return nil, false
	}

	return &net.UDPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}, true
}

// Invalidate forgets the exchange for label, so the next Dial pre-warms it
// again. This is the "re-signalled only on failure" half of D3.
func (m *Mesh) Invalidate(label string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.learned, label)
}

// PreWarm starts the exchange for label beside the dial path and returns at
// once. It returns nothing because there is nobody waiting: the dial that
// triggered it has already failed with ErrNotSignaled, and the next one reads
// the result through Signaled. A failure is logged, not returned.
//
// One goroutine per label at a time, so a swarm retrying a cold label does not
// accumulate one per attempt.
func (m *Mesh) PreWarm(label string) {
	if err := checkLabel("label", label); err != nil {
		m.logf("rlymesh: pre-warm: %v", err)

		return
	}
	m.mu.Lock()
	if m.closed || m.warming[label] {
		m.mu.Unlock()

		return
	}
	m.warming[label] = true
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.warming, label)
			m.mu.Unlock()
		}()
		if err := m.openWithin(label); err != nil {
			m.logf("rlymesh: pre-warming the rendezvous %s failed: %v", label, err)
		}
	}()
}

// Dial opens a stream to the peer holding key, at raddr.
//
// THE TWO ARGUMENTS ANSWER TWO DIFFERENT QUESTIONS, and keeping them apart is
// the point of this signature:
//
//   - raddr is authoritative for WHERE. It is the address libp2p obtained from
//     its own peerstore, and this dials exactly that. It is a parameter rather
//     than something looked up here precisely so that nothing in this package
//     can substitute an address libp2p did not ask for.
//   - label is authoritative for WHETHER signaling has run, and for nothing
//     else. The cache it selects answers that with a bool (Signaled); the
//     address it also holds (Learned) is a record, not a target.
//
// When the two disagree, raddr wins and the cache is refreshed to it — a
// successful dial is better evidence of where a partner is than what it said
// about itself some time ago, and leaving the older value in place would hand
// the peerstore-feeder the worse of the two.
//
// A label that has never been signalled fails IMMEDIATELY with ErrNotSignaled
// and starts a pre-warm behind itself. That is D3: an exchange may be a dead
// drop that takes a minute, and running it inside the dial would blow the dial
// timeout and fail anyway, having also held a swarm worker for the duration.
//
// A dead allocation surfaces here as an error and is not repaired behind the
// caller's back. The relayed address and every relay permission went with it,
// so every partner has to be signalled again; a transport that quietly
// re-allocated would hide exactly the event an operator has to know about. A
// shut work-hours window is reported the same way, as an ErrNoAllocation that
// names the window rather than as a bare absence.
//
// A CANCELLED DIAL IS NOT A FAILED ONE. Only a failure invalidates the
// exchange; see the comment at the invalidation itself for what a cancellation
// would cost.
func (m *Mesh) Dial(ctx context.Context, label string, raddr *net.UDPAddr, key ed25519.PublicKey) (net.Conn, error) {
	if err := checkLabel("label", label); err != nil {
		return nil, err
	}
	if raddr == nil {
		return nil, errors.New("rlymesh: dial: no remote address; libp2p's raddr is what says where to dial")
	}
	// The gate before the cache, so a dial into a shut work-hours window is
	// refused with the window named rather than reported as "warming". The
	// pre-warm below would otherwise be a goroutine parked in gate until the
	// window opened or signalWait ran out, and the operator would read a
	// deadline where the answer is a schedule.
	if !m.gateIsOpen() {
		return nil, m.noAllocation()
	}
	if !m.Signaled(label) {
		m.PreWarm(label)

		return nil, fmt.Errorf("%w: %s is warming beside this dial, so retry rather than wait", ErrNotSignaled, label)
	}
	m.mu.Lock()
	s := m.sess
	m.mu.Unlock()
	if s == nil {
		return nil, m.noAllocation()
	}
	c, err := s.Dial(ctx, raddr, key)
	if err != nil {
		// ONLY A FAILURE INVALIDATES. A dial cancelled by its caller — libp2p
		// races transports and cancels the losers — says nothing about whether
		// the exchange is still good, and throwing it away costs a dead-drop
		// write on the next pre-warm. Those writes are the scarce observable
		// resource this design spends carefully: the signaling frame was made
		// small and infrequent precisely so there is little of it to see, and
		// spending an extra one every time a parallel transport wins is an
		// OpSec cost rather than a tidiness one. D3 says re-signalled on
		// failure, and a cancellation is not a failure.
		if ctx.Err() == nil {
			m.Invalidate(label)
		}

		return nil, err
	}
	m.refresh(label, raddr)

	return c, nil
}

// refresh records raddr as where this partner actually is, once a dial to it
// has worked. It only ever runs for a label the cache already holds, so it
// cannot create an entry and so cannot make Signaled true for a rendezvous
// that was never signalled.
func (m *Mesh) refresh(label string, raddr *net.UDPAddr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.learned[label]; !ok {
		return
	}
	m.learned[label] = &net.UDPAddr{IP: append(net.IP(nil), raddr.IP...), Port: raddr.Port, Zone: raddr.Zone}
}

// Listener returns a listener for inbound streams, from any peer. Each call
// returns a fresh one.
//
// CLOSING IT DOES NOT CLOSE THE MESH. libp2p closes its listeners when its
// host closes, and the mesh is borrowed rather than owned — it outlives the
// host and may be handed to another. pkg/yggmesh's Listener has the same
// contract and its tests assert the same property.
//
// A listener also follows the allocation. When the credential ceiling swaps
// one allocation for another, a listener that ended there would leave libp2p
// with no inbound path and nothing to tell it to ask for a new one, so this
// waits for the replacement instead of reporting itself closed.
func (m *Mesh) Listener() net.Listener {
	ctx, cancel := context.WithCancel(m.ctx)

	return &listener{m: m, ctx: ctx, cancel: cancel}
}

type listener struct {
	m      *Mesh
	ctx    context.Context
	cancel context.CancelFunc
}

// Accept returns the next inbound stream. Its RemoteAddr is the peer's relayed
// address, which is what the transport above turns into a RemoteMultiaddr.
func (l *listener) Accept() (net.Conn, error) {
	for {
		// Checked first, so a closed listener on a closed mesh returns instead
		// of racing the two ready channels below.
		if l.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		s, changed := l.m.current()
		if s == nil {
			select {
			case <-changed:
			case <-l.ctx.Done():
				return nil, net.ErrClosed
			}

			continue
		}
		c, err := s.Accept(l.ctx)
		if err == nil {
			return c, nil
		}
		if l.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		// changed was read before the Accept, so a swap that happened during
		// it has already closed that channel and this does not block.
		select {
		case <-changed:
		case <-l.ctx.Done():
			return nil, net.ErrClosed
		}
	}
}

// Close ends this listener's Accept and nothing else. Closing twice is not an
// error: libp2p has more than one path to it.
func (l *listener) Close() error {
	l.cancel()

	return nil
}

// Addr is the relayed address inbound streams arrive on. A burst before its
// first Open and a gated mesh have none; an empty *net.UDPAddr is returned
// rather than nil, because a nil net.Addr from a listener is a panic waiting
// in whatever formats it.
func (l *listener) Addr() net.Addr {
	if a, ok := l.m.Addr(); ok {
		return a
	}

	return &net.UDPAddr{}
}

// current returns the live session and the channel that closes when the
// allocation changes.
func (m *Mesh) current() (*Session, <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.sess, m.fresh
}

// Close takes down the session, releases the allocation and stops every
// background goroutine. It is safe to call more than once, and the transport
// above has more than one path to it.
func (m *Mesh) Close() error {
	m.closeOnce.Do(func() {
		m.cancel()
		m.mu.Lock()
		m.closed = true
		stop := m.stopCtx
		a, s := m.a, m.sess
		m.a, m.sess, m.traffic = nil, nil, nil
		m.learned = map[string]*net.UDPAddr{}
		// Closed and not replaced: nothing bumps it again, because everything
		// that would checks m.closed under this same lock first.
		close(m.fresh)
		m.mu.Unlock()
		if stop != nil {
			stop()
		}

		if s != nil {
			if err := s.Close(); err != nil {
				m.closeErr = err
			}
		}
		if a != nil {
			if err := a.Close(); err != nil && m.closeErr == nil {
				m.closeErr = err
			}
		}
	})

	return m.closeErr
}

// trafficWatch records when the relayed conn last carried a datagram, which is
// how a burst's idleness is measured.
//
// It has to sit on the conn because that is the only place a datagram is
// visible. Counting dials or streams instead would call a session with an open
// but silent stream "busy" for as long as the stream stayed open, and would
// call a session carrying bytes between two accepts "idle"; and a QUIC session
// nobody is using genuinely sends nothing, since quic-go emits no keepalives
// unless asked for them. So "no traffic" is exactly "nothing through here".
type trafficWatch struct {
	net.PacketConn

	mu   sync.Mutex
	seen time.Time
}

// watchTraffic swaps the watch in under a's relayed conn, before anything else
// has taken that conn. Alloc.conn is the single point every datagram passes —
// Permit writes through it, the QUIC transport reads and writes through it —
// so wrapping it once covers both directions. session_test.go's loggedConn
// makes the same swap for the same reason.
func watchTraffic(a *Alloc) *trafficWatch {
	w := &trafficWatch{PacketConn: a.conn, seen: time.Now()}
	a.conn = w

	return w
}

func (w *trafficWatch) mark() {
	w.mu.Lock()
	w.seen = time.Now()
	w.mu.Unlock()
}

func (w *trafficWatch) last() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.seen
}

// ReadFrom and WriteTo mark only on success. A failed read is what a closed or
// deadlined conn produces, and counting those as traffic would keep a burst
// alive on its own teardown.
func (w *trafficWatch) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := w.PacketConn.ReadFrom(p)
	if err == nil {
		w.mark()
	}

	return n, addr, err
}

func (w *trafficWatch) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := w.PacketConn.WriteTo(p, addr)
	if err == nil {
		w.mark()
	}

	return n, err
}

// flights deduplicates concurrent work by key: the first caller runs it and
// the rest wait for that run and take its result.
//
// Sharing the result is the point rather than a compromise. The work IS shared
// — one allocation, one exchange per label — so there is one outcome, and a
// waiter that re-ran the work on the first caller's failure would be the
// second frame in a dead drop this exists to prevent. A waiter whose own
// context ends first still leaves with its own ctx.Err().
type flights struct {
	mu sync.Mutex
	in map[string]*flight
}

type flight struct {
	done chan struct{}
	err  error
}

func (f *flights) do(ctx context.Context, key string, fn func() error) error {
	f.mu.Lock()
	if f.in == nil {
		f.in = map[string]*flight{}
	}
	if fl := f.in[key]; fl != nil {
		f.mu.Unlock()
		select {
		case <-fl.done:
			return fl.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	fl := &flight{done: make(chan struct{})}
	f.in[key] = fl
	f.mu.Unlock()

	// DEFERRED, so a panic out of fn unwinds through the cleanup instead of
	// leaving the key in f.in with a done channel nobody will ever close.
	// Below fn are pion's TURN client and quic-go, and ensure's key is the
	// CONSTANT allocFlight, so one panic from either would otherwise wedge
	// every future allocation for the life of the mesh — and it would present
	// as every caller blocking until its own context expired, which is a
	// worse symptom than the crash it came from.
	//
	// The panic is re-raised rather than swallowed: a wedge is the failure
	// being fixed here, not the crash. fl.err is set first so a waiter that
	// is already parked on done does not read nil and conclude the shared
	// work succeeded.
	defer func() {
		r := recover()
		if r != nil {
			fl.err = fmt.Errorf("rlymesh: the shared %q attempt panicked: %v", key, r)
		}
		f.mu.Lock()
		delete(f.in, key)
		f.mu.Unlock()
		close(fl.done)
		if r != nil {
			panic(r)
		}
	}()

	fl.err = fn()

	return fl.err
}
