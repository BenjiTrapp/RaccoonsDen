//go:build relayalt

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/rlysig"
)

// The three rendezvous labels these tests use. They are derived exactly as the
// wiring derives them, so a label that reached rlysig.SealFrame malformed would
// fail here the way it would in a deployment.
var (
	labelSelf  = rlysig.Label(testPSK, "self-peer")
	labelPeer  = rlysig.Label(testPSK, "other-peer")
	labelThird = rlysig.Label(testPSK, "third-peer")
)

// gateHour is the hour every clock in these tests starts at, and it is 03:00
// on purpose: it is the hour the -work-hours default of 8-20 excludes, so a
// kit deployed overnight is exactly the kit D4 exists to keep alive.
var gateHour = time.Date(2026, time.January, 1, 3, 0, 0, 0, time.UTC)

// defaultWindow is the -work-hours DEFAULT (rascal/main.go:318). Every gate
// test uses this value rather than an invented one, because the trap is that
// this window is present on a kit whose operator never asked for a window.
var defaultWindow = WorkWindow{Start: 8, End: 20}

// testClock is the wall clock the work-hours gate judges. Only the gate reads
// it: a signaling frame's own freshness is judged by rlysig against the real
// clock, so nothing here can make a frame look fresh that is not.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// logSink collects what the mesh announced. Several of these properties — the
// Anytime bypass, the unreachability window at the credential ceiling — are
// only observable because the mesh says so, and this is where that is read.
type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, v...))
}

func (l *logSink) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return strings.Join(l.lines, "\n")
}

func (l *logSink) says(sub string) bool {
	return strings.Contains(l.all(), sub)
}

// publication is one Publish the mesh made: the label it wrote at, the
// rendezvous the publish was FOR, and the sealed value it wrote.
//
// partner is recorded because it is the only thing in a Publish that says whom
// the exchange is with, and a point-to-point signaling backend has nothing
// else to address a record by: label is this node's own rendezvous and the
// derivation behind it is one-way. See rlysig.Signaler.Publish.
type publication struct {
	label   string
	partner string
	value   string
}

// fakeSignaler is a Signaler that records what was published and answers
// Await from a table. It is not a backend: the four real ones are tested in
// pkg/rlyback, and what matters here is which exchanges the lifecycle runs.
type fakeSignaler struct {
	mu      sync.Mutex
	pubs    []publication
	replies map[string]string
	fails   map[string]error
	awaits  map[string]int
	hook    func(label string)
}

func newFakeSignaler() *fakeSignaler {
	return &fakeSignaler{
		replies: map[string]string{},
		fails:   map[string]error{},
		awaits:  map[string]int{},
	}
}

func (f *fakeSignaler) Name() string { return "fake" }

func (f *fakeSignaler) Publish(_ context.Context, label string, partner string, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pubs = append(f.pubs, publication{label: label, partner: partner, value: addr})

	return nil
}

func (f *fakeSignaler) Await(_ context.Context, label string, _ time.Duration) (string, error) {
	// The hook runs HERE, and that position is the whole of its usefulness:
	// Await is the one point an exchange is suspended at after it has read and
	// published our relayed address and before it permits and records the
	// answer. It is what lets a test put an allocation teardown exactly where
	// a burst's idle close or the credential ceiling would have landed it,
	// without racing anything. It fires once; it is read and cleared under the
	// lock, and called outside it so a hook may call back into the mesh.
	f.mu.Lock()
	hook := f.hook
	f.hook = nil
	f.mu.Unlock()
	if hook != nil {
		hook(label)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.awaits[label]++
	if err := f.fails[label]; err != nil {
		return "", err
	}
	v, ok := f.replies[label]
	if !ok {
		// A Signaler must never return an empty string with a nil error, so
		// the absence of an answer is an error here too.
		return "", fmt.Errorf("fake: nothing has been published at %s", label)
	}

	return v, nil
}

// onceInsideAwait registers fn to run inside the next Await, between the
// exchange's publish and its permit; see Await.
func (f *fakeSignaler) onceInsideAwait(fn func(label string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = fn
}

// answer registers the sealed frame Await returns at label.
func (f *fakeSignaler) answer(label, sealed string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies[label] = sealed
}

func (f *fakeSignaler) published() []publication {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]publication(nil), f.pubs...)
}

// addrsPublishedAt returns the relayed address inside every frame published at
// label, opened with the PSK the way a partner opens it.
func (f *fakeSignaler) addrsPublishedAt(t *testing.T, label string) []string {
	t.Helper()
	var out []string
	for _, p := range f.published() {
		if p.label != label {
			continue
		}
		fr, err := rlysig.OpenFrame(p.value, testPSK, rlysig.DefaultMaxAge)
		if err != nil {
			t.Fatalf("a frame published at %s does not open under the PSK: %v", label, err)
		}
		if fr.Label != label {
			t.Errorf("a frame published at %s is sealed for %s", label, fr.Label)
		}
		out = append(out, fr.Addr)
	}

	return out
}

// credsSource is the injected credential fetch, counted. The count is the only
// way to tell a re-fetch at the credential ceiling from a silent reuse.
type credsSource struct {
	mu  sync.Mutex
	n   int
	c   Creds
	err error
}

func (s *credsSource) fetch(_ context.Context) (*Creds, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if s.err != nil {
		return nil, s.err
	}
	c := s.c

	return &c, nil
}

func (s *credsSource) fetches() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.n
}

// kit is a Mesh with everything injected into it, so a test can read what the
// lifecycle asked of each part.
type kit struct {
	m    *Mesh
	sig  *fakeSignaler
	crd  *credsSource
	log  *logSink
	clk  *testClock
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// newKit builds a Mesh on the loopback relay. The defaults are a persistent
// lifetime with no work-hours window, which is the configuration a kit that
// never asked for a gate carries; tune changes one thing at a time.
func newKit(t *testing.T, rly *relay, tune func(*Config)) *kit {
	t.Helper()
	k := &kit{
		sig:  newFakeSignaler(),
		crd:  &credsSource{c: *rly.creds()},
		log:  &logSink{},
		clk:  &testClock{t: gateHour},
		priv: newKey(t),
	}
	k.pub = k.priv.Public().(ed25519.PublicKey)

	cfg := Config{
		PSK:       testPSK,
		Host:      rly.host,
		Lifetime:  Persistent,
		Signaler:  k.sig,
		SelfLabel: labelSelf,
		Creds:     k.crd.fetch,
		Logf:      k.log.logf,

		rootCAs: rly.pool,
		now:     k.clk.now,
		tick:    5 * time.Millisecond,
	}
	if tune != nil {
		tune(&cfg)
	}
	m, err := New(context.Background(), cfg, k.priv)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	k.m = m

	return k
}

// allocNow is the allocation the mesh currently holds, read the way the
// package itself reads it. Test-only, and in the test file for that reason.
func (m *Mesh) allocNow() *Alloc {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.a
}

// genNow is the generation of the allocation the mesh currently holds, which
// is what a test needs to hand drop so the drop is the one the lifecycle would
// have made.
func (m *Mesh) genNow() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.gen
}

// sealedFor builds the sealed frame a partner would have published at label.
func sealedFor(t *testing.T, label, addr string) string {
	t.Helper()
	nonce, err := rlysig.NewNonce()
	if err != nil {
		t.Fatalf("draw a nonce: %v", err)
	}
	s, err := rlysig.SealFrame(rlysig.Frame{
		Label:  label,
		Addr:   addr,
		Issued: time.Now(),
		Nonce:  nonce,
	}, testPSK)
	if err != nil {
		t.Fatalf("seal a frame for %s: %v", label, err)
	}

	return s
}

// waitFor polls cond until it holds or within elapses. Everything it is used
// for is produced by a background goroutine, so there is nothing to block on.
func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited %v for %s and it did not happen", within, what)
		}
		time.Sleep(time.Millisecond)
	}
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	t.Cleanup(cancel)

	return ctx
}

// TestBurstDoesNotListen: a burst is registered and does nothing. No
// allocation is open, no credential has been fetched, nothing has been
// published anywhere a partner could read it, and Addr reports the absence
// rather than blocking for one — a Mesh is built before libp2p's host, so an
// Addr that waited for an allocation would make libp2p.New wait with it.
func TestBurstDoesNotListen(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		c.Lifetime = Burst
		c.Idle = 5 * time.Second
	})

	if a, ok := k.m.Addr(); ok {
		t.Errorf("Addr() = %s, true straight after New on a burst; a burst must not listen until Open", a)
	}
	if n := k.crd.fetches(); n != 0 {
		t.Errorf("a burst fetched %d credentials before Open, want 0", n)
	}
	if p := k.sig.published(); len(p) != 0 {
		t.Errorf("a burst published %d addresses before Open: %v — nothing is dialable until Open", len(p), p)
	}

	// And Open is what brings it up, so the assertions above are about a
	// burst that does nothing yet rather than a mesh that never works.
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, ok := k.m.Addr(); !ok {
		t.Error("Addr() = false after Open; the pre-warm did not allocate")
	}
}

// THE EXCHANGE PUBLISHES AT OUR OWN RENDEZVOUS AND SAYS WHICH ONE IT IS FOR.
//
// Both labels are in the Publish because the two kinds of signaling channel
// need different halves of the pairing, and only this call has both. A dead
// drop writes at our own slot and reads the partner's, so it needs the first;
// a point-to-point channel hands the record to one peer, so it needs the
// second, and nothing else in the call names the partner — a label is derived
// one-way from a peer id, and the first label names US.
//
// Asserted here rather than in the wiring that needs it because this is the
// only place in the tree that decides what goes in those two positions, and
// the round that shipped the mesh signaling channel got a wiring that could
// never deliver a rendezvous out of having only the first.
func TestAnExchangePublishesForThePartnersRendezvous(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		c.Lifetime = Burst
		c.Idle = 5 * time.Second
	})
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}

	pubs := k.sig.published()
	if len(pubs) != 1 {
		t.Fatalf("one Open made %d publications, want 1: %v", len(pubs), pubs)
	}
	if pubs[0].label != labelSelf {
		t.Errorf("the exchange published at %s, want this node's own rendezvous %s", pubs[0].label, labelSelf)
	}
	if pubs[0].partner != labelPeer {
		t.Errorf("the exchange published for %q, want the partner's rendezvous %s — a point-to-point channel has nothing else to address the record by",
			pubs[0].partner, labelPeer)
	}
	// And the two are not the same thing, so a backend reading either one
	// cannot be mistaken for a backend reading the right one.
	if labelSelf == labelPeer {
		t.Fatal("this test's two labels are equal, so it cannot tell the two positions apart")
	}
}

// TestBurstClosesAfterIdle: cfg.Idle of no datagrams releases the allocation.
//
// WEAK-ASSERTION DISCLOSURE. "A peer write no longer arrives" is asserted as
// "there is no longer anything it can arrive on": the relay deallocates
// silently and drops what it cannot deliver (RFC 8656 §9), so a peer that
// writes to a released relayed address gets no error and there is no third
// place to observe the drop from. What this discriminates is that the
// allocation was released, not that the relay stopped forwarding.
func TestBurstClosesAfterIdle(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		c.Lifetime = Burst
		c.Idle = 300 * time.Millisecond
	})
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}
	opened := k.m.allocNow()
	if opened == nil {
		t.Fatal("Open returned with no allocation")
	}
	was, _ := k.m.Addr()

	waitFor(t, arrival, "the idle burst to release its allocation", func() bool {
		_, ok := k.m.Addr()

		return !ok
	})

	// The peer still has an allocation and still writes to where this one was.
	peer := rly.open(t, rly.creds())
	if _, err := peer.PacketConn().WriteTo([]byte("after the burst"), was); err != nil {
		// A write to a released address is not required to fail, and on this
		// relay it does not; recording it rather than failing keeps the
		// assertion below the one that matters.
		t.Logf("the peer's write to the released %s failed outright: %v", was, err)
	}
	if err := opened.PacketConn().SetReadDeadline(time.Now().Add(silence)); err == nil {
		if n, from, err := opened.PacketConn().ReadFrom(make([]byte, 1500)); err == nil {
			t.Errorf("the released allocation still received %d bytes from %s", n, from)
		}
	}
	if _, ok := k.m.Addr(); ok {
		t.Error("Addr() = true after the idle window; the burst did not close")
	}
}

// TestEveryBurstIsAFreshPairing [D2]: a second burst is a new allocation at a
// new address, signalled again. Nothing republishes the address the first
// burst had, because there is no address-churn layer here and deliberately so.
//
// The inequality of the two relayed addresses is the one thin edge in this
// test: pion asks the OS for an ephemeral port per allocation, and an
// immediate reuse of the just-released port would be a false failure. It is
// improbable rather than impossible, and it is named here so a single odd
// failure is not read as a regression.
func TestEveryBurstIsAFreshPairing(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		c.Lifetime = Burst
		c.Idle = 300 * time.Millisecond
	})
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))

	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("first Open: %v", err)
	}
	first, _ := k.m.Addr()
	if got := k.sig.addrsPublishedAt(t, labelSelf); len(got) != 1 || got[0] != first.String() {
		t.Fatalf("the first burst published %v at its own label, want exactly [%s]", got, first)
	}

	waitFor(t, arrival, "the first burst to close", func() bool {
		_, ok := k.m.Addr()

		return !ok
	})
	// A closed burst is not re-advertised: nothing publishes while it is down.
	if got := len(k.sig.published()); got != 1 {
		t.Errorf("after the burst closed there were %d publications, want the 1 the burst itself made — a closed burst must not be re-advertised", got)
	}
	if k.m.Signaled(labelPeer) {
		t.Error("Signaled(labelPeer) = true after the burst closed; the next burst is a new pairing and must signal again")
	}

	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	second, _ := k.m.Addr()
	if second.String() == first.String() {
		t.Errorf("the second burst came up on %s, the same address as the first; see this test's doc for the one benign way that happens", second)
	}

	got := k.sig.addrsPublishedAt(t, labelSelf)
	if len(got) != 2 || got[1] != second.String() {
		t.Fatalf("addresses published at %s = %v, want [%s %s]", labelSelf, got, first, second)
	}
	for i, a := range got[1:] {
		if a == first.String() {
			t.Errorf("publication %d republished the first burst's address %s", i+1, first)
		}
	}
}

// TestPersistentListens: a persistent mesh allocates in New, so the address is
// there before anything asks — the transport is registered with an address
// rather than with a promise of one.
func TestPersistentListens(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)

	a, ok := k.m.Addr()
	if !ok {
		t.Fatalf("Addr() = false straight after New on a persistent mesh; log:\n%s", k.log.all())
	}
	if a.IP.To4() == nil || a.Port == 0 {
		t.Errorf("Addr() = %s, want an ipv4 address with a port", a)
	}
	if n := k.crd.fetches(); n != 1 {
		t.Errorf("New fetched %d credentials, want 1", n)
	}
	// Nothing is signalled yet: an allocation is not a pairing.
	if p := k.sig.published(); len(p) != 0 {
		t.Errorf("New published %d addresses, want 0 — New allocates, Open signals", len(p))
	}
	if ln := k.m.Listener(); ln.Addr().String() != a.String() {
		t.Errorf("Listener().Addr() = %s, want the relayed address %s", ln.Addr(), a)
	}
}

// TestWorkWindowGateOnlyWhenExplicit [D4, the trap]: a nil WorkWindow never
// gates. -work-hours DEFAULTS to 8-20 (rascal/main.go:318), so a gate driven
// by the flag's value rather than by whether the operator set it would leave
// every persistent kit deployed at 03:00 dead on arrival. The pointer is the
// whole of D4: nil means nobody asked for a window.
//
// The second half is the falsification. With the very same clock and the very
// same window VALUE, but the window actually set, the allocation must not
// happen — otherwise the first half would pass against a mesh with no gate at
// all and would be testing nothing.
func TestWorkWindowGateOnlyWhenExplicit(t *testing.T) {
	rly := newRelay(t)

	ungated := newKit(t, rly, func(c *Config) { c.WorkWindow = nil })
	if _, ok := ungated.m.Addr(); !ok {
		t.Errorf("a kit with no work-hours window has no allocation at 03:00; it is dead on arrival. log:\n%s", ungated.log.all())
	}

	gated := newKit(t, rly, func(c *Config) {
		w := defaultWindow
		c.WorkWindow = &w
	})
	if a, ok := gated.m.Addr(); ok {
		t.Errorf("a kit whose operator SET %s allocated %s at 03:00; the gate did not fire", defaultWindow, a)
	}
}

// TestOutsideTheWindowTheTransportWaits: outside the window New still returns
// a usable Mesh and the agent keeps running. It does not exit, it does not
// fail, and it does not come up silently transport-less — it says it is
// waiting, and when the window opens it allocates.
func TestOutsideTheWindowTheTransportWaits(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		w := defaultWindow
		c.WorkWindow = &w
	})

	// Not an error, and not silent.
	if _, ok := k.m.Addr(); ok {
		t.Fatal("the gate did not fire, so this test is not testing a wait")
	}
	if !k.log.says("waiting") {
		t.Errorf("the mesh is gated and said nothing about waiting, so the node came up transport-less in silence. log:\n%s", k.log.all())
	}
	// It keeps waiting rather than giving up.
	time.Sleep(silence)
	if _, ok := k.m.Addr(); ok {
		t.Fatal("an allocation appeared while the window was still shut")
	}
	if n := k.crd.fetches(); n != 0 {
		t.Errorf("a gated mesh fetched %d credentials; nothing may reach the network before the window opens", n)
	}

	// The window opens.
	k.clk.set(gateHour.Add(6 * time.Hour)) // 09:00, inside 8-20
	waitFor(t, arrival, "the allocation to arrive once the window opened", func() bool {
		_, ok := k.m.Addr()

		return ok
	})
}

// TestAnytimeSkipsTheGateAndSaysSo: -anytime overrides a window the operator
// did set, and announces that it did. A bypass of an explicit operator
// instruction that left no trace would be the worst of both.
func TestAnytimeSkipsTheGateAndSaysSo(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		w := defaultWindow
		c.WorkWindow = &w
		c.Anytime = true
	})

	if _, ok := k.m.Addr(); !ok {
		t.Fatalf("Anytime did not bypass the gate at 03:00. log:\n%s", k.log.all())
	}
	if !k.log.says("anytime") {
		t.Errorf("the gate was bypassed and nothing said so. log:\n%s", k.log.all())
	}
	if !k.log.says(defaultWindow.String()) {
		t.Errorf("the bypass notice does not name the window %s it bypassed. log:\n%s", defaultWindow, k.log.all())
	}
}

// TestMidSessionAllocationDeathIsTerminal [Review Focus 1]: an allocation that
// dies under a live mesh surfaces as an error from Dial. It does not
// re-allocate behind the caller's back, it does not fetch a second credential,
// and it does not fall through to anything else — a transport that quietly
// repaired itself here would hide the one failure an operator has to know
// about, because the peer's permissions and the relayed address are gone with
// the allocation and every peer has to be signalled again.
func TestMidSessionAllocationDeathIsTerminal(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}
	fetches := k.crd.fetches()

	if err := k.m.allocNow().Close(); err != nil {
		t.Fatalf("kill the allocation: %v", err)
	}

	peer := newKey(t)
	conn, err := k.m.Dial(testCtx(t), labelPeer, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}, peer.Public().(ed25519.PublicKey))
	if err == nil {
		_ = conn.Close()
		t.Fatal("Dial succeeded over a dead allocation")
	}
	if errors.Is(err, ErrNotSignaled) {
		t.Errorf("Dial failed with %v, which is the pre-warm's error; the dial never reached the dead allocation and this test proves nothing", err)
	}
	if n := k.crd.fetches(); n != fetches {
		t.Errorf("Dial over a dead allocation fetched %d credentials, was %d — it repaired itself silently", n, fetches)
	}
}

// TestCeilingReSignalsRatherThanDying [D6]: at the credential's stated
// expiry the mesh re-fetches, re-allocates and re-signals every label it had
// an exchange with, instead of sitting on a dead credential.
//
// WEAK-ASSERTION DISCLOSURE. The unreachability window is observed through
// what the mesh announces, not by catching Addr() false between the two
// allocations. Catching that directly would be a race against the swap, and a
// test that polled for it would be flaky in the direction of passing. What is
// asserted is that the window is declared before it is entered and the new
// address after it is left; what is NOT asserted is its duration.
func TestCeilingReSignalsRatherThanDying(t *testing.T) {
	rly := newRelay(t)
	// A credential whose stated expiry is 400ms. The live one says 604800s;
	// this is the same mechanism at a length a test can wait for.
	src := &credsSource{c: Creds{
		Username: testRelayUser,
		Password: testRelayPass,
		Realm:    testRealm,
		Expires:  400 * time.Millisecond,
	}}
	k := newKit(t, rly, func(c *Config) { c.Creds = src.fetch })

	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}
	first, _ := k.m.Addr()

	waitFor(t, arrival, "the ceiling to produce a new allocation", func() bool {
		a, ok := k.m.Addr()

		return ok && a.String() != first.String()
	})
	if n := src.fetches(); n < 2 {
		t.Errorf("the ceiling re-allocated after %d credential fetches, want at least 2; it reused an expired one", n)
	}
	waitFor(t, arrival, "the ceiling to re-signal the label", func() bool {
		return len(k.sig.addrsPublishedAt(t, labelSelf)) >= 2
	})
	got := k.sig.addrsPublishedAt(t, labelSelf)
	if got[0] != first.String() {
		t.Errorf("the first publication carried %s, want %s", got[0], first)
	}
	if got[1] == first.String() {
		t.Errorf("the re-signal carried the dead address %s again", first)
	}
	if !k.log.says("unreachable") {
		t.Errorf("the mesh crossed its credential ceiling without declaring the unreachability window. log:\n%s", k.log.all())
	}
}

// TestOpenIsIdempotentUnderConcurrency: concurrent Opens share one allocation
// and one exchange per label. Both halves matter: a second allocation would be
// a second relayed address nobody has been told about, and a second exchange
// per label would put a second frame into a third party's storage for the
// partner to choose between.
func TestOpenIsIdempotentUnderConcurrency(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, func(c *Config) {
		c.Lifetime = Burst
		c.Idle = 30 * time.Second
	})
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9998"))
	k.sig.answer(labelThird, sealedFor(t, labelThird, "127.0.0.1:9997"))

	ctx := testCtx(t)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		for _, label := range []string{labelPeer, labelThird} {
			wg.Add(1)
			go func(label string) {
				defer wg.Done()
				if err := k.m.Open(ctx, label); err != nil {
					errs <- err
				}
			}(label)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("a concurrent Open failed: %v", err)
	}

	if n := k.crd.fetches(); n != 1 {
		t.Errorf("16 concurrent Opens fetched %d credentials, want 1 — they did not share one allocation", n)
	}
	if got := len(k.sig.published()); got != 2 {
		t.Errorf("16 concurrent Opens over 2 labels published %d frames, want 2 — one exchange per label", got)
	}
	if _, ok := k.m.Addr(); !ok {
		t.Error("Addr() = false after 16 successful Opens")
	}
}

// TestDialPrefersRaddrOverTheSignalingCache is the ruling, asserted: libp2p's
// raddr is authoritative for WHERE to dial, and the cache only answers WHETHER
// signaling has run for a label. Here the two disagree as hard as they can —
// the cache holds an address nothing listens on — and the dial still reaches
// the peer at the address the caller passed, after which the cache is
// refreshed to the address that worked.
//
// Falsification: were the cached address authoritative, the dial would go to
// 127.0.0.1:1, no relay permission would exist for it, and the handshake would
// time out rather than complete.
//
// It also pins two things the transport above depends on: the stream's
// RemoteAddr is the peer's relayed address on both sides, and a listener
// closed before the dial does not take the mesh with it.
func TestDialPrefersRaddrOverTheSignalingCache(t *testing.T) {
	rly := newRelay(t)
	a := newKit(t, rly, nil)
	b := newKit(t, rly, func(c *Config) { c.SelfLabel = labelPeer })

	aAddr, _ := a.m.Addr()
	bAddr, _ := b.m.Addr()

	// A is told something useless about B; B is told the truth about A.
	a.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:1"))
	b.sig.answer(labelSelf, sealedFor(t, labelSelf, aAddr.String()))

	ctx := testCtx(t)
	if err := a.m.Open(ctx, labelPeer); err != nil {
		t.Fatalf("A Open: %v", err)
	}
	if err := b.m.Open(ctx, labelSelf); err != nil {
		t.Fatalf("B Open: %v", err)
	}
	if got, ok := a.m.Learned(labelPeer); !ok || got.String() != "127.0.0.1:1" {
		t.Fatalf("A learned %v, %v from signaling; this test needs the cache and raddr to disagree", got, ok)
	}

	// A listener closed before any of this must not have taken the mesh down.
	stale := b.m.Listener()
	if err := stale.Close(); err != nil {
		t.Fatalf("close a listener: %v", err)
	}

	ln := b.m.Listener()
	t.Cleanup(func() { _ = ln.Close() })
	type accepted struct {
		c   net.Conn
		err error
	}
	inbound := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		inbound <- accepted{c: c, err: err}
	}()

	conn, err := a.m.Dial(ctx, labelPeer, bAddr, b.pub)
	if err != nil {
		t.Fatalf("Dial to the raddr %s: %v — if this is a handshake timeout, the dial went to the cached address instead", bAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if got := conn.RemoteAddr().String(); got != bAddr.String() {
		t.Errorf("the dialled stream's RemoteAddr = %s, want the peer's relayed address %s", got, bAddr)
	}
	writeAll(t, conn, "through the relay")

	select {
	case r := <-inbound:
		if r.err != nil {
			t.Fatalf("Accept: %v", r.err)
		}
		t.Cleanup(func() { _ = r.c.Close() })
		if got := r.c.RemoteAddr().String(); got != aAddr.String() {
			t.Errorf("the accepted stream's RemoteAddr = %s, want the dialler's relayed address %s", got, aAddr)
		}
		readExactly(t, r.c, "through the relay")
	case <-time.After(handshakeWait):
		t.Fatal("nothing was accepted within " + handshakeWait.String())
	}

	// The cache is refreshed to the address that worked, so whatever feeds the
	// peerstore is not handed the worse of the two.
	if got, ok := a.m.Learned(labelPeer); !ok || got.String() != bAddr.String() {
		t.Errorf("Learned(labelPeer) = %v, %v after a successful dial to %s, want the address that worked", got, ok, bAddr)
	}
}

// TestDialBeforeSignalingWarmsBesideTheDialPath [D3]: a dial for a label that
// has never been signalled fails at once with ErrNotSignaled and starts the
// exchange behind itself. The exchange may be a dead drop that takes a minute;
// running it inside a libp2p dial would blow the dial timeout and the dial
// would fail anyway, having also blocked a swarm worker for the duration.
func TestDialBeforeSignalingWarmsBesideTheDialPath(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))

	peer := newKey(t)
	_, err := k.m.Dial(testCtx(t), labelPeer, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}, peer.Public().(ed25519.PublicKey))
	if !errors.Is(err, ErrNotSignaled) {
		t.Fatalf("Dial before signaling: err = %v, want ErrNotSignaled", err)
	}
	waitFor(t, arrival, "the pre-warm to complete beside the failed dial", func() bool {
		return k.m.Signaled(labelPeer)
	})
}

// TestClosingAListenerLeavesTheMeshRunning: libp2p closes its listeners when
// the host closes, and the mesh outlives the host — it is borrowed, not owned.
// This mirrors pkg/yggmesh's own "closing the hosts leaves the meshes running".
func TestClosingAListenerLeavesTheMeshRunning(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)

	ln := k.m.Listener()
	if err := ln.Close(); err != nil {
		t.Fatalf("Close a listener: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Errorf("closing a listener twice: %v, want nil", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Error("Accept on a closed listener returned a conn")
	}
	if _, ok := k.m.Addr(); !ok {
		t.Fatal("closing a listener took the allocation down with it")
	}

	// A fresh listener still works, which is what proves the session survived.
	live := k.m.Listener()
	t.Cleanup(func() { _ = live.Close() })
	done := make(chan error, 1)
	go func() {
		_, err := live.Accept()
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a fresh listener on a live mesh returned at once: %v", err)
	case <-time.After(silence):
	}

	// And the mesh's own Close is what ends it.
	if err := k.m.Close(); err != nil {
		t.Fatalf("Mesh.Close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("Accept returned a conn after the mesh closed")
		}
	case <-time.After(arrival):
		t.Error("Accept did not return after the mesh closed")
	}
}

// TestNewRefusesAConfigItCannotHonour: every one of these would otherwise
// become a failure somewhere else — a publish into a third party's storage
// under a malformed label, a burst that never closes, a window that excludes
// every hour — so New refuses at the one point the caller can still fix it.
func TestNewRefusesAConfigItCannotHonour(t *testing.T) {
	rly := newRelay(t)
	base := func() Config {
		return Config{
			PSK:       testPSK,
			Host:      rly.host,
			Lifetime:  Burst,
			Idle:      time.Second,
			Signaler:  newFakeSignaler(),
			SelfLabel: labelSelf,
			Creds:     (&credsSource{c: *rly.creds()}).fetch,
			rootCAs:   rly.pool,
		}
	}
	for _, c := range []struct {
		what  string
		tune  func(*Config)
		names string
	}{
		{"no PSK", func(c *Config) { c.PSK = "" }, "PSK"},
		{"no signaler", func(c *Config) { c.Signaler = nil }, "Signaler"},
		{"no credential source", func(c *Config) { c.Creds = nil }, "Creds"},
		{"a malformed self label", func(c *Config) { c.SelfLabel = "NOTHEX" }, "SelfLabel"},
		{"an empty self label", func(c *Config) { c.SelfLabel = "" }, "SelfLabel"},
		{"a burst with no idle window", func(c *Config) { c.Idle = 0 }, "Idle"},
		{"an idle window on a persistent mesh", func(c *Config) { c.Lifetime = Persistent }, "Idle"},
		{"an unknown lifetime", func(c *Config) { c.Lifetime = Lifetime(7) }, "Lifetime"},
		{"a zero-width window", func(c *Config) { c.WorkWindow = &WorkWindow{Start: 9, End: 9} }, "WorkWindow"},
		{"an out-of-range window", func(c *Config) { c.WorkWindow = &WorkWindow{Start: 9, End: 24} }, "WorkWindow"},
	} {
		t.Run(c.what, func(t *testing.T) {
			cfg := base()
			c.tune(&cfg)
			m, err := New(context.Background(), cfg, newKey(t))
			if err == nil {
				_ = m.Close()
				t.Fatalf("New accepted %s", c.what)
			}
			if !strings.Contains(err.Error(), c.names) {
				t.Errorf("New with %s: %v, which does not name %s", c.what, err, c.names)
			}
			if !strings.HasPrefix(err.Error(), "rlymesh: ") {
				t.Errorf("New with %s: %v, which is not prefixed rlymesh:", c.what, err)
			}
		})
	}

	t.Run("a short private key", func(t *testing.T) {
		if _, err := New(context.Background(), base(), ed25519.PrivateKey("short")); err == nil {
			t.Fatal("New accepted a 5-byte private key")
		}
	})
}

// TestWorkWindowContainsAndUntil pins the window arithmetic, wrap included: a
// night shift is 22-6 and an hour-of-day comparison that did not wrap would
// read it as every hour from 22 to 6, which is none.
func TestWorkWindowContainsAndUntil(t *testing.T) {
	day := func(h int) time.Time {
		return time.Date(2026, time.January, 1, h, 30, 0, 0, time.UTC)
	}
	for _, c := range []struct {
		w    WorkWindow
		hour int
		in   bool
	}{
		{WorkWindow{8, 20}, 3, false},
		{WorkWindow{8, 20}, 8, true},
		{WorkWindow{8, 20}, 19, true},
		{WorkWindow{8, 20}, 20, false}, // [start,end)
		{WorkWindow{22, 6}, 23, true},  // wraps midnight
		{WorkWindow{22, 6}, 2, true},
		{WorkWindow{22, 6}, 6, false},
		{WorkWindow{22, 6}, 12, false},
	} {
		if got := c.w.Contains(day(c.hour)); got != c.in {
			t.Errorf("%s.Contains(%02d:30) = %v, want %v", c.w, c.hour, got, c.in)
		}
	}

	if got := (WorkWindow{8, 20}).Until(day(3)); got != 4*time.Hour+30*time.Minute {
		t.Errorf("Until from 03:30 to an 8-20 window = %v, want 4h30m", got)
	}
	if got := (WorkWindow{8, 20}).Until(day(12)); got != 0 {
		t.Errorf("Until inside the window = %v, want 0", got)
	}
	// Past the window's start for today, so the next opening is tomorrow's.
	if got := (WorkWindow{8, 20}).Until(day(21)); got != 10*time.Hour+30*time.Minute {
		t.Errorf("Until from 21:30 to an 8-20 window = %v, want 10h30m", got)
	}
}

// TestExchangeFollowsTheAllocationItPublishes: one exchange runs against ONE
// allocation from end to end, and when the allocation it published is replaced
// under it, it publishes the replacement rather than finishing against it.
//
// The interleaving is real and it is in burst lifetime. The exchange reads
// allocation 1's address and publishes it; closeWhenIdle drops allocation 1,
// which clears the signaling cache; a concurrent Open runs ensure and brings
// allocation 2 up; and an ungenerationed exchange then permits against
// allocation 2 and records the label in its fresh map. The partner is left
// holding allocation 1's DEAD address with nothing to re-publish it — this
// side re-signals only when its own Dial fails, so the receiving half of the
// pairing is dead for the whole life of the allocation — and Signaled(label)
// is true, which is exactly what makes renewAtTheCeiling's re-signal loop
// early-return and skip the label in silence.
//
// The race is pinned rather than provoked: the fake signaler's Await hook is
// the one point between the publish and the permit, so the teardown lands
// where the lifecycle would have put it and the test cannot be flaky in either
// direction. See fakeSignaler.Await.
func TestExchangeFollowsTheAllocationItPublishes(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))

	first, ok := k.m.Addr()
	if !ok {
		t.Fatalf("no allocation after New. log:\n%s", k.log.all())
	}

	k.sig.onceInsideAwait(func(string) {
		// drop then ensure, in that order and with the generation the
		// lifecycle itself would have passed: this is closeWhenIdle's
		// teardown followed by a concurrent Open's allocation.
		if _, dropped := k.m.drop(k.m.genNow(), "the teardown this test exists to interleave"); !dropped {
			t.Error("the drop did nothing, so the interleaving this test needs did not happen")
		}
		if err := k.m.ensure(context.Background()); err != nil {
			t.Errorf("the replacement allocation: %v", err)
		}
	})

	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open across an allocation swap: %v\nlog:\n%s", err, k.log.all())
	}

	second, ok := k.m.Addr()
	if !ok {
		t.Fatalf("no allocation after the swap. log:\n%s", k.log.all())
	}
	if second.String() == first.String() {
		t.Fatalf("the replacement came up on %s, the same address as the first; see TestEveryBurstIsAFreshPairing's doc for the one benign way that happens", second)
	}

	// THE ASSERTION. The last thing the partner was told has to be the
	// address that exists, because nothing on this side will tell it again.
	got := k.sig.addrsPublishedAt(t, labelSelf)
	if len(got) != 2 {
		t.Fatalf("the exchange published %v at %s, want two frames: the first allocation's %s and then the replacement's %s — the partner is holding a dead address and nothing on this side will tell it again",
			got, labelSelf, first, second)
	}
	if got[1] != second.String() {
		t.Errorf("the last address published at %s is %s, want the live %s", labelSelf, got[1], second)
	}
	if got[0] != first.String() {
		t.Errorf("the first address published at %s is %s, want the first allocation's %s", labelSelf, got[0], first)
	}
	// And the exchange is recorded, against the allocation that is up.
	if !k.m.Signaled(labelPeer) {
		t.Error("Signaled(labelPeer) = false after a successful Open")
	}
	if a, ok := k.m.Learned(labelPeer); !ok || a.String() != "127.0.0.1:9999" {
		t.Errorf("Learned(labelPeer) = %v, %v, want the partner's signalled address", a, ok)
	}
}

// TestTheWindowClosingReleasesTheAllocation: the work-hours gate is a
// CONTINUOUS condition, not a test made on the way in. A kit that came up at
// 09:00 inside an 8-20 window releases its allocation when the window closes
// and takes a new one when it reopens.
//
// A gate checked only at entry would let a kit that came up at 19:00 hold its
// TURN allocation and carry traffic all night, which is the flow the window
// exists to prevent: a host holding an allocation to a Teams relay around the
// clock while sitting in no meeting is the anomaly, because traffic of this
// kind is bursty and correlated with a calendar.
//
// The cost is asserted too, because it is the intended trade and not a defect:
// between the two windows the node is unreachable over this transport, and a
// dial says so by naming the window rather than reporting a bare absence.
func TestTheWindowClosingReleasesTheAllocation(t *testing.T) {
	rly := newRelay(t)
	// 09:00, inside the -work-hours default of 8-20, so the gate lets New
	// through and what this test measures is the window closing under a live
	// allocation.
	clk := &testClock{t: gateHour.Add(6 * time.Hour)}
	k := newKit(t, rly, func(c *Config) {
		w := defaultWindow
		c.WorkWindow = &w
		c.now = clk.now
	})
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))

	first, ok := k.m.Addr()
	if !ok {
		t.Fatalf("a kit that came up inside its window has no allocation. log:\n%s", k.log.all())
	}
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open inside the window: %v", err)
	}

	// 21:00. The window is shut and the allocation has to go.
	clk.set(gateHour.Add(18 * time.Hour))
	waitFor(t, arrival, "the closing window to release the allocation", func() bool {
		_, ok := k.m.Addr()

		return !ok
	})
	if !k.log.says("work-hours window closed") {
		t.Errorf("the allocation was released and nothing said the window was why. log:\n%s", k.log.all())
	}
	if !k.log.says("unreachable") {
		t.Errorf("the release did not declare the unreachability it causes. log:\n%s", k.log.all())
	}
	// The teardown went through drop, so the cache went with it and the next
	// pairing is a fresh one.
	if k.m.Signaled(labelPeer) {
		t.Error("Signaled(labelPeer) = true after the window closed; the release must clear the cache like every other teardown")
	}

	// The refusal names the window rather than looking like a generic fault.
	_, err := k.m.Dial(testCtx(t), labelPeer, first, k.pub)
	if !errors.Is(err, ErrNoAllocation) {
		t.Errorf("a dial into a shut window: %v, want ErrNoAllocation", err)
	}
	if err == nil || !strings.Contains(err.Error(), defaultWindow.String()) {
		t.Errorf("a dial into a shut window: %v, which does not name the %s window that is the reason", err, defaultWindow)
	}

	// 09:00 the next day. The reopening half is waitForTheWindow, the same
	// path New and the credential ceiling use.
	clk.set(gateHour.Add(30 * time.Hour))
	waitFor(t, arrival, "the reopening window to take a new allocation", func() bool {
		a, ok := k.m.Addr()

		return ok && a.String() != first.String()
	})
	// And the partner is told, because the new allocation is a new address
	// with no permission on it for anybody.
	waitFor(t, arrival, "the reopened window to re-signal the rendezvous it had", func() bool {
		return len(k.sig.addrsPublishedAt(t, labelSelf)) >= 2
	})
	second, _ := k.m.Addr()
	got := k.sig.addrsPublishedAt(t, labelSelf)
	if got[0] != first.String() {
		t.Errorf("the first publication carried %s, want %s", got[0], first)
	}
	if last := got[len(got)-1]; last != second.String() {
		t.Errorf("the re-signal carried %s, want the new allocation's %s", last, second)
	}
}

// TestACancelledDialDoesNotSpendTheExchange: only a FAILED dial invalidates
// the signaling exchange. libp2p races transports and cancels the losers, and
// a dial cancelled because a parallel transport won says nothing about whether
// the exchange is still good.
//
// What throwing it away costs is not tidiness. The next PreWarm writes another
// sealed frame into a third party's storage, and those writes are the scarce
// observable this whole design spends carefully — the frame was made small and
// infrequent precisely so there is little of it to see. The design decision
// says re-signalled on failure, and a cancellation is not a failure.
//
// Both directions are asserted, because a guard that invalidated nothing would
// pass the first half on its own.
func TestACancelledDialDoesNotSpendTheExchange(t *testing.T) {
	rly := newRelay(t)
	k := newKit(t, rly, nil)
	k.sig.answer(labelPeer, sealedFor(t, labelPeer, "127.0.0.1:9999"))
	if err := k.m.Open(testCtx(t), labelPeer); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !k.m.Signaled(labelPeer) {
		t.Fatal("Open returned without recording the exchange")
	}
	peer := newKey(t).Public().(ed25519.PublicKey)
	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}

	// A cancelled dial: the parallel transport won.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, err := k.m.Dial(cancelled, labelPeer, raddr, peer); err == nil {
		_ = conn.Close()
		t.Fatal("a dial on an already-cancelled context returned a conn")
	}
	if !k.m.Signaled(labelPeer) {
		t.Error("a cancelled dial discarded the exchange, so the next pre-warm spends another dead-drop write on a frame nothing asked for")
	}

	// A real failure still does invalidate: the allocation under the dial
	// dies, which takes the relayed address and every relay permission with
	// it, so the pairing genuinely has to run again.
	if err := k.m.allocNow().Close(); err != nil {
		t.Fatalf("kill the allocation: %v", err)
	}
	if conn, err := k.m.Dial(testCtx(t), labelPeer, raddr, peer); err == nil {
		_ = conn.Close()
		t.Fatal("a dial over a dead allocation returned a conn")
	}
	if k.m.Signaled(labelPeer) {
		t.Error("a failed dial left the exchange in place; the dead allocation took the relay permission with it, so nothing would ever re-signal the pairing")
	}
}

// TestAPanickingFlightDoesNotWedgeItsKey: a panic out of the shared work
// leaves the key usable.
//
// Below flights.do are pion's TURN client and quic-go, and ensure's key is the
// CONSTANT allocFlight, so one panic from either would leave the key in f.in
// with a done channel nobody ever closes and wedge every future allocation for
// the life of the mesh. It would present as each caller blocking until its own
// context expired, which is a worse symptom than the crash it came from.
//
// The panic is still raised, because a wedge is the fault being fixed here and
// a swallowed crash would be a second one.
//
// WEAK-ASSERTION DISCLOSURE. do also sets flight.err before it closes done, so
// a waiter already parked on the panicking flight leaves with an error rather
// than with the nil that would have it believe the shared work succeeded. That
// half is NOT asserted: parking a waiter before the panic and after the owner
// entered needs the two goroutines ordered against each other, and every way
// of doing that either sleeps or lets the waiter become the owner instead — at
// which point it runs its own work and the assertion stops discriminating.
func TestAPanickingFlightDoesNotWedgeItsKey(t *testing.T) {
	var f flights

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Error("the panic was swallowed; the fault being fixed is the wedge, not the crash")
			}
		}()
		_ = f.do(context.Background(), allocFlight, func() error { panic("pion fell over") })
	}()

	f.mu.Lock()
	left := len(f.in)
	f.mu.Unlock()
	if left != 0 {
		t.Errorf("%d flights are still registered after a panic, want 0", left)
	}

	// The next caller for the same key is, for ensure, every future allocation
	// the mesh will ever make. The context is bounded so a wedge fails here
	// rather than hanging the package's whole test binary.
	ctx, cancel := context.WithTimeout(context.Background(), silence)
	defer cancel()
	ran := false
	if err := f.do(ctx, allocFlight, func() error { ran = true; return nil }); err != nil {
		t.Fatalf("the flight after a panic: %v — the key was left in flight with a done nobody closes, so every later caller waits out its own context", err)
	}
	if !ran {
		t.Error("the flight after a panic returned without running its work, so it took a result from the panicking one")
	}
}
