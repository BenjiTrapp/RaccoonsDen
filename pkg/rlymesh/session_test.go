//go:build relayalt

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// testIdle is the QUIC idle timeout every session here runs with: long enough
// that no test loses a session to its own quiet, short enough that one leaked
// by a failing test does not outlive the binary.
const testIdle = 30 * time.Second

// handshakeWait bounds every dial and every accept. A relay on loopback
// answers in milliseconds; this is slack for a loaded race-detector build, not
// an expectation.
const handshakeWait = 15 * time.Second

// node is a Session with the allocation under it. The allocation stays
// reachable on purpose: installing the relay permission for a peer whose
// address you have just learned is the job of the transport above a Session,
// and these tests have to play that part. See link.
type node struct {
	alloc *Alloc
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	sess  *Session
	wire  *wireLog // non-nil only for newWatchedNode
}

// newKey returns a fresh node identity.
func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate an identity: %v", err)
	}

	return priv
}

// newNode opens an allocation on rly and a Session on it under a fresh key.
func newNode(t *testing.T, rly *relay) *node {
	t.Helper()

	return openNode(t, rly, newKey(t), nil)
}

// newNodeAs opens one under a given identity, so two allocations can hold the
// same key.
func newNodeAs(t *testing.T, rly *relay, priv ed25519.PrivateKey) *node {
	t.Helper()

	return openNode(t, rly, priv, nil)
}

// newWatchedNode opens one whose relayed conn records every datagram it sends.
// That is how the order of the relay permission and the first QUIC packet is
// read: both leave through the same WriteTo.
func newWatchedNode(t *testing.T, rly *relay) *node {
	t.Helper()

	return openNode(t, rly, newKey(t), &wireLog{})
}

func openNode(t *testing.T, rly *relay, priv ed25519.PrivateKey, log *wireLog) *node {
	t.Helper()
	a := rly.open(t, rly.creds())
	if log != nil {
		// Swapped in before the Session is built, so Permit's zero-length
		// probe and quic-go's packets both go through it. Nothing in the
		// production path is wrapped, injected or substituted for this: the
		// Session is built by the exported NewSession on a real *Alloc.
		a.conn = &loggedConn{PacketConn: a.conn, log: log}
	}
	s, err := NewSession(a, priv, testIdle)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	return &node{alloc: a, priv: priv, pub: priv.Public().(ed25519.PublicKey), sess: s, wire: log}
}

// cachedSession is the session a node's Session holds for key, read the way
// the package itself reads it.
func (p *node) cachedSession(key ed25519.PublicKey) *quic.Conn {
	p.sess.mu.Lock()
	defer p.sess.mu.Unlock()

	return p.sess.conns[string(key)]
}

// datagram is one write an allocation made: how big, and to where.
type datagram struct {
	size int
	to   string
}

// wireLog records every datagram an allocation sent, in order.
type wireLog struct {
	mu    sync.Mutex
	sends []datagram
}

func (l *wireLog) add(d datagram) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sends = append(l.sends, d)
}

// toward returns, in order, the datagrams sent to addr. Writes to anywhere
// else — the relay's own refreshes go out on the stream, not here, but a
// second peer's would — are left out.
func (l *wireLog) toward(addr net.Addr) []datagram {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []datagram
	for _, d := range l.sends {
		if d.to == addr.String() {
			out = append(out, d)
		}
	}

	return out
}

// sizes is the shape of a send sequence, for a failure message.
func sizes(ds []datagram) []int {
	out := make([]int, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.size)
	}

	return out
}

// loggedConn is a relayed conn that records what it is asked to send.
type loggedConn struct {
	net.PacketConn
	log *wireLog
}

func (c *loggedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.log.add(datagram{size: len(b), to: addr.String()})

	return c.PacketConn.WriteTo(b, addr)
}

// permit installs the permission for src on dst's allocation.
func permit(t *testing.T, dst, src *node) {
	t.Helper()
	if err := dst.alloc.Permit(src.alloc.Relayed()); err != nil {
		t.Fatalf("permit %s on %s: %v", src.alloc.Relayed(), dst.alloc.Relayed(), err)
	}
}

// link permits each peer on the other's allocation. The relay carries nothing
// between two allocations until both have (RFC 8656 §9; see Alloc.Permit), and
// in the mesh each side installs its own when it learns the other's relayed
// address from its multiaddr. A test has to stand in for that.
func link(t *testing.T, x, y *node) {
	t.Helper()
	permit(t, x, y)
	permit(t, y, x)
}

// acceptResult is what one Accept produced.
type acceptResult struct {
	conn net.Conn
	err  error
}

// accepting starts Accept in the background, so the test's own goroutine keeps
// every t.Fatal.
func accepting(ctx context.Context, p *node) <-chan acceptResult {
	ch := make(chan acceptResult, 1)
	go func() {
		c, err := p.sess.Accept(ctx)
		ch <- acceptResult{conn: c, err: err}
	}()

	return ch
}

func awaitAccept(t *testing.T, ch <-chan acceptResult) net.Conn {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("Accept: %v", r.err)
		}
		t.Cleanup(func() { _ = r.conn.Close() })

		return r.conn
	case <-time.After(handshakeWait):
		t.Fatal("Accept returned no stream within " + handshakeWait.String())

		return nil
	}
}

// dial opens a stream to p's relayed address under p's key.
func dial(t *testing.T, ctx context.Context, from *node, to *node) net.Conn {
	t.Helper()
	c, err := from.sess.Dial(ctx, to.alloc.Relayed(), to.pub)
	if err != nil {
		t.Fatalf("dial %s: %v", to.alloc.Relayed(), err)
	}
	t.Cleanup(func() { _ = c.Close() })

	return c
}

// writeAll writes payload with a deadline, so a stalled stream fails the test
// instead of hanging it.
func writeAll(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	if err := c.SetWriteDeadline(time.Now().Add(arrival)); err != nil {
		t.Fatalf("set write deadline: %v", err)
	}
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatalf("write %q: %v", payload, err)
	}
}

// readExactly reads len(want) bytes off c and compares them.
func readExactly(t *testing.T, c net.Conn, want string) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(arrival)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %d bytes: %v", len(want), err)
	}
	if got := string(buf); got != want {
		t.Errorf("read %q, want %q", got, want)
	}
}

// openStream dials and gets the stream through to the other side. A stream
// nobody has written on does not reach the peer — QUIC announces a stream with
// its first frame, not with its creation — so the payload is part of opening.
func openStream(t *testing.T, ctx context.Context, from, to *node, payload string) (dialled, accepted net.Conn) {
	t.Helper()
	inbound := accepting(ctx, to)
	dialled = dial(t, ctx, from, to)
	writeAll(t, dialled, payload)
	accepted = awaitAccept(t, inbound)
	readExactly(t, accepted, payload)

	return dialled, accepted
}

// exchange sends payload one way and its echo back: a stream that carries one
// direction only is not a net.Conn.
func exchange(t *testing.T, dialled, accepted net.Conn, payload string) {
	t.Helper()
	writeAll(t, dialled, payload)
	readExactly(t, accepted, payload)
	writeAll(t, accepted, payload+"-back")
	readExactly(t, dialled, payload+"-back")
}

// TestDialAcceptRoundTrip is the point of the file: two Sessions on two
// allocations of one relay turn a relayed datagram path into a stream that
// carries bytes both ways. Everything libp2p's upgrader does above this needs
// a net.Conn, and a TURN allocation moves datagrams.
func TestDialAcceptRoundTrip(t *testing.T) {
	rly := newRelay(t)
	a, b := newNode(t, rly), newNode(t, rly)
	link(t, a, b)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()

	dialled, accepted := openStream(t, ctx, a, b, "ping")
	writeAll(t, accepted, "pong")
	readExactly(t, dialled, "pong")

	if got, want := accepted.RemoteAddr().String(), a.alloc.Relayed().String(); got != want {
		t.Errorf("the accepted stream's RemoteAddr = %s, want the dialler's relayed address %s", got, want)
	}
}

// TestDialPermitsBeforeHandshake: Dial installs the relay permission for the
// remote before it sends a QUIC packet.
//
// It is read off the wire rather than at the call. The allocation's conn is
// wrapped, so the test sees the size and destination of every datagram the
// dialler sent, in order. The permission is a zero-length write (Alloc.Permit)
// and the handshake's first packet is a full-size Initial, so "the permission
// came first" is "the first datagram toward the peer was empty". Only B
// permits A here: A's own permission for B is what is under test.
//
// An end-to-end version of this would not discriminate. pion installs a
// permission as a side effect of any WriteTo, quic-go's first packet included
// (internal/client/udp_conn.go:152-180), so a dial with the Permit call
// removed still connects. What the explicit call buys is attribution — a relay
// that refuses the permission fails the dial, naming the peer, instead of
// failing inside quic-go's send path — and that is not observable from outside
// either.
func TestDialPermitsBeforeHandshake(t *testing.T) {
	rly := newRelay(t)
	a, b := newWatchedNode(t, rly), newNode(t, rly)
	permit(t, b, a)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()
	openStream(t, ctx, a, b, "ping")

	sent := a.wire.toward(b.alloc.Relayed())
	if len(sent) == 0 {
		t.Fatalf("the dialler sent nothing to %s", b.alloc.Relayed())
	}
	if sent[0].size != 0 {
		t.Errorf("the first datagram to %s was %d bytes, want the zero-length permission probe; the sequence was %v",
			b.alloc.Relayed(), sent[0].size, sizes(sent))
	}
	// And a QUIC packet did follow it, so the assertion above is an ordering
	// and not an allocation that never spoke.
	var packets int
	for _, d := range sent[1:] {
		if d.size > 0 {
			packets++
		}
	}
	if packets == 0 {
		t.Errorf("no QUIC packet followed the permission to %s; the sequence was %v",
			b.alloc.Relayed(), sizes(sent))
	}
}

// TestConcurrentDialsShareOneHandshake: eight goroutines dialling one remote
// get eight streams on one QUIC session. A relayed handshake costs a round
// trip through Microsoft's infrastructure, and libp2p opens several streams to
// a peer at once.
func TestConcurrentDialsShareOneHandshake(t *testing.T) {
	const dials = 8

	rly := newRelay(t)
	a, b := newNode(t, rly), newNode(t, rly)
	link(t, a, b)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()

	var (
		wg   sync.WaitGroup
		got  = make([]net.Conn, dials)
		errs = make([]error, dials)
	)
	for i := range dials {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = a.sess.Dial(ctx, b.alloc.Relayed(), b.pub)
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		t.Cleanup(func() { _ = got[i].Close() })
	}
	shared := got[0].(*stream).conn
	for i, c := range got {
		if qc := c.(*stream).conn; qc != shared {
			t.Errorf("dial %d landed on QUIC session %p, want the %p the others share", i, qc, shared)
		}
	}

	// And from the other side, which is where a second handshake would show:
	// eight inbound streams, one session carrying them.
	inbound := make([]net.Conn, 0, dials)
	for i, c := range got {
		in := accepting(ctx, b)
		writeAll(t, c, fmt.Sprintf("stream-%d", i))
		inbound = append(inbound, awaitAccept(t, in))
	}
	peerSide := inbound[0].(*stream).conn
	for i, in := range inbound {
		if qc := in.(*stream).conn; qc != peerSide {
			t.Errorf("inbound stream %d arrived on QUIC session %p, want the %p the others share — "+
				"the dials did not share a handshake", i, qc, peerSide)
		}
	}
}

// TestSecondSessionToSameKeyDoesNotTearDownOpenStreams mirrors
// pkg/yggmesh/session.go's documented behaviour: a second session to a key
// displaces the first from the cache and does not close it, because the first
// may still be carrying streams somebody is using.
//
// Upstream reaches this when both sides dial at once, which is a race. Here a
// third allocation holding B's key produces it deterministically — and in
// doing so pins that the cache is keyed on the key bytes rather than on the
// relayed address, since the twin's address is its own.
func TestSecondSessionToSameKeyDoesNotTearDownOpenStreams(t *testing.T) {
	rly := newRelay(t)
	a, b := newNode(t, rly), newNode(t, rly)
	twin := newNodeAs(t, rly, b.priv) // B's key, on another allocation
	link(t, a, b)
	link(t, a, twin)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()

	dialled, accepted := openStream(t, ctx, a, b, "first")
	first := dialled.(*stream).conn
	if cached := a.cachedSession(b.pub); cached != first {
		t.Fatalf("A caches %p for the key it dialled, want the session it dialled, %p", cached, first)
	}

	// The twin dials A. A accepts it, reads B's key off the certificate, and
	// caches it under that key — displacing the session above.
	openStream(t, ctx, twin, a, "twin")

	if cached := a.cachedSession(b.pub); cached == first {
		t.Fatal("the second session to the same key did not displace the first in A's cache")
	}
	if err := first.Context().Err(); err != nil {
		t.Fatalf("the displaced session was torn down: %v", err)
	}
	exchange(t, dialled, accepted, "still-here")
}

// TestPeerKeyMismatchIsRefused: the peer is checked against the Ed25519 key it
// was dialled under. There is no certificate authority anywhere in this and
// there cannot be — a relayed address is handed out by Microsoft and says
// nothing about who is listening behind it, so the key in the certificate is
// the only identity there is.
func TestPeerKeyMismatchIsRefused(t *testing.T) {
	rly := newRelay(t)
	a, b := newNode(t, rly), newNode(t, rly)
	link(t, a, b)
	other := newKey(t).Public().(ed25519.PublicKey)

	ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
	defer cancel()

	t.Run("a key the peer does not hold", func(t *testing.T) {
		c, err := a.sess.Dial(ctx, b.alloc.Relayed(), other)
		if err == nil {
			_ = c.Close()
			t.Fatal("the dial succeeded against a peer holding a different key")
		}
		if c != nil {
			t.Errorf("Dial returned a stream alongside its error: %v", c)
		}
		if !strings.Contains(err.Error(), "different key") {
			t.Errorf("error = %v, want it to report a key mismatch", err)
		}
		if cached := a.cachedSession(other); cached != nil {
			t.Error("a session to a peer that failed the key check was cached")
		}
	})

	t.Run("a key of the wrong length", func(t *testing.T) {
		c, err := a.sess.Dial(ctx, b.alloc.Relayed(), ed25519.PublicKey("not-32-bytes"))
		if err == nil {
			_ = c.Close()
			t.Fatal("the dial succeeded with a key that is not an ed25519 public key")
		}
		if !strings.Contains(err.Error(), "want 32") {
			t.Errorf("error = %v, want it to say how long a key has to be", err)
		}
	})

	t.Run("this node's own key", func(t *testing.T) {
		// A relayed address is not recognisably one's own, so nothing below
		// this would catch it: the dial would complete against our own
		// listener and the key check would pass.
		c, err := a.sess.Dial(ctx, b.alloc.Relayed(), a.pub)
		if err == nil {
			_ = c.Close()
			t.Fatal("the dial succeeded against this node's own key")
		}
		if !strings.Contains(err.Error(), "own key") {
			t.Errorf("error = %v, want it to say the key is this node's own", err)
		}
	})
}

// TestTheSessionDoesNotNarrateItselfToTheConsole: quic-go probes the
// PacketConn it is given for SetReadBuffer and SetWriteBuffer and, finding
// neither, writes "connection doesn't allow setting of receive buffer size"
// and a link to its own wiki to the standard logger (sys_conn.go:55-75). On an
// agent that is a line on the operator's console naming the library underneath
// it, for a condition that is not a fault — there is no socket here to size.
//
// The probes are asserted rather than the log line, because quic-go guards the
// warning with a package-level sync.Once: whichever session in the binary
// initialised first would consume it, so a log-capturing test would pass
// vacuously depending on test order. These are the exact two probes, made
// against the conn the Session actually handed over.
func TestTheSessionDoesNotNarrateItselfToTheConsole(t *testing.T) {
	rly := newRelay(t)
	p := newNode(t, rly)
	given := p.sess.tr.Conn

	if c, ok := given.(interface{ SetReadBuffer(int) error }); !ok {
		t.Errorf("the conn handed to quic-go is a %T, which has no SetReadBuffer", given)
	} else if err := c.SetReadBuffer(1 << 20); err != nil {
		t.Errorf("SetReadBuffer on the conn handed to quic-go: %v, want it accepted and ignored", err)
	}
	if c, ok := given.(interface{ SetWriteBuffer(int) error }); !ok {
		t.Errorf("the conn handed to quic-go is a %T, which has no SetWriteBuffer", given)
	} else if err := c.SetWriteBuffer(1 << 20); err != nil {
		t.Errorf("SetWriteBuffer on the conn handed to quic-go: %v, want it accepted and ignored", err)
	}
}

// TestDeadSessionIsRetriedOnce covers the retry in two halves, because only
// one of them is reachable from outside the package.
//
// The policy is a pure decision and is asserted as one. The window it exists
// for — a cached session that is still reported live when it is looked up and
// refuses a stream a moment later — is a race inside quic-go's close
// notification, and nothing from outside can hold a session in it: once the
// peer's CONNECTION_CLOSE lands, the session reports itself dead and conn()
// never hands it out, and until it lands OpenStreamSync succeeds locally. So
// the end-to-end half asserts the user-visible consequence instead: a session
// the peer has closed does not poison the cache.
func TestDeadSessionIsRetriedOnce(t *testing.T) {
	t.Run("the policy", func(t *testing.T) {
		cases := []struct {
			name    string
			cached  bool
			attempt int
			ctxErr  error
			want    bool
		}{
			{"a cached session's first failure", true, 0, nil, true},
			{"a cached session's second failure", true, 1, nil, false},
			{"a session that was just dialled", false, 0, nil, false},
			{"a cached session, context already done", true, 0, context.Canceled, false},
		}
		for _, c := range cases {
			if got := retryOnce(c.cached, c.attempt, c.ctxErr); got != c.want {
				t.Errorf("%s: retryOnce(%t, %d, %v) = %t, want %t",
					c.name, c.cached, c.attempt, c.ctxErr, got, c.want)
			}
		}
	})

	t.Run("a session the peer closed does not poison the cache", func(t *testing.T) {
		rly := newRelay(t)
		a, b := newNode(t, rly), newNode(t, rly)
		link(t, a, b)

		ctx, cancel := context.WithTimeout(context.Background(), handshakeWait)
		defer cancel()

		dialled, accepted := openStream(t, ctx, a, b, "first")
		dead := dialled.(*stream).conn

		// The peer drops the session, the way a restarted agent would.
		if err := accepted.(*stream).conn.CloseWithError(0, "gone"); err != nil {
			t.Fatalf("close the session from the peer's side: %v", err)
		}
		deadline := time.Now().Add(arrival)
		for dead.Context().Err() == nil && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if dead.Context().Err() == nil {
			t.Fatal("the dialler never noticed the peer had closed the session")
		}

		again, _ := openStream(t, ctx, a, b, "second")
		if qc := again.(*stream).conn; qc == dead {
			t.Error("the second dial returned a stream on the session the peer had closed")
		}
	})
}

// TestInitialPacketSizeIs1200 pins the measurement. 1200 is not a guess and
// not QUIC's own minimum repeated: 2000 datagrams of 1200 bytes went through
// the live relay with 0.0 % loss, which is the largest size this path is known
// to carry.
func TestInitialPacketSizeIs1200(t *testing.T) {
	rly := newRelay(t)
	p := newNode(t, rly)

	if got := p.sess.qConf.InitialPacketSize; got != 1200 {
		t.Errorf("InitialPacketSize = %d, want 1200 — the measured loss-free datagram size through the relay", got)
	}
	if !p.sess.qConf.DisablePathMTUDiscovery {
		t.Error("DisablePathMTUDiscovery is off; a probe past a TURN relay measures a path we do not send on")
	}
	if got := p.sess.qConf.MaxIdleTimeout; got != testIdle {
		t.Errorf("MaxIdleTimeout = %v, want the %v the session was constructed with", got, testIdle)
	}
}

// TestSessionIdentityIsAKeyNotACA: the TLS configuration both sides run is the
// one that makes the Ed25519 key the identity — TLS 1.3, no chain
// verification, a client certificate required so the dialled side has a key to
// read too, and no certificate pool anywhere.
func TestSessionIdentityIsAKeyNotACA(t *testing.T) {
	rly := newRelay(t)
	p := newNode(t, rly)
	cfg := p.sess.tlsConf

	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %#04x, want TLS 1.3 (%#04x)", cfg.MinVersion, tls.VersionTLS13)
	}
	if !cfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify is off, so a self-signed peer certificate would be rejected before its key is read")
	}
	if cfg.ClientAuth != tls.RequireAnyClientCert {
		t.Errorf("ClientAuth = %v, want RequireAnyClientCert — the accepting side needs the dialler's key", cfg.ClientAuth)
	}
	if cfg.RootCAs != nil || cfg.ClientCAs != nil {
		t.Error("a certificate pool is configured; the peer is identified by its key, not by an issuer")
	}
	if cfg.ServerName != "" {
		t.Errorf("ServerName = %q, want it unset: it is not verified, and a key in the ClientHello "+
			"is a marker in the one payload the relay itself forwards", cfg.ServerName)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("the session presents %d certificates, want 1", len(cfg.Certificates))
	}
	leaf := cfg.Certificates[0].Leaf
	if leaf == nil {
		t.Fatal("the certificate has no parsed leaf, so nothing can read its key")
	}
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !key.Equal(p.pub) {
		t.Errorf("the certificate carries %T, want this node's own ed25519 key", leaf.PublicKey)
	}
}

// TestNewSessionRefusesWhatItCannotRun: the three inputs that would otherwise
// panic or produce a session that dies of its own configuration.
func TestNewSessionRefusesWhatItCannotRun(t *testing.T) {
	rly := newRelay(t)
	good := newKey(t)

	cases := []struct {
		name  string
		alloc func(t *testing.T) *Alloc
		priv  ed25519.PrivateKey
		idle  time.Duration
		want  string
	}{
		{"no allocation", func(*testing.T) *Alloc { return nil }, good, testIdle, "no allocation"},
		{"a key of the wrong length", func(t *testing.T) *Alloc { return rly.open(t, rly.creds()) },
			ed25519.PrivateKey("short"), testIdle, "want 64"},
		{"a negative idle timeout", func(t *testing.T) *Alloc { return rly.open(t, rly.creds()) },
			good, -time.Second, "must not be negative"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := NewSession(c.alloc(t), c.priv, c.idle)
			if err == nil {
				_ = s.Close()
				t.Fatal("NewSession succeeded")
			}
			if s != nil {
				t.Errorf("NewSession returned %+v alongside its error", s)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
}
