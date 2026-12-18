//go:build relayalt

package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2ptransport "github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
)

const rlyTestPSK = "relay-transport-test-psk"

// The registration runs in init rather than in a TestMain, for two reasons.
// ygg_test.go already owns this package's TestMain under its own build tag, so
// a second one would stop a build carrying both tags from compiling at all;
// and init is the earliest point in the binary, which is a closer reading of
// Register's contract ("exactly once, at startup, before any multiaddr is
// parsed") than a TestMain is. A failure here is a startup failure of the test
// binary, so it panics rather than being reported per test.
func init() {
	if err := rlymesh.Register(rlyTestPSK); err != nil {
		panic(err)
	}
}

// rlyFlag is the registered protocol name, which is PSK-derived and so is not
// a constant anyone can write down.
func rlyFlag(t *testing.T) string {
	t.Helper()
	p := ma.ProtocolWithCode(rlymesh.ProtocolCode)
	if p.Code == 0 {
		t.Fatal("the relay flag protocol is not registered; init did not run")
	}

	return p.Name
}

func rlyKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return priv
}

// rlyPeerID is the libp2p identity of an Ed25519 key, which embeds the key
// inline — the property Dial's key extraction rests on.
func rlyPeerID(t *testing.T, priv ed25519.PrivateKey) peer.ID {
	t.Helper()
	id, err := crypto.UnmarshalEd25519PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p, err := peer.IDFromPrivateKey(id)
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func rlyUDP(ip string, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
}

func rlyMA(t *testing.T, a *net.UDPAddr) ma.Multiaddr {
	t.Helper()
	m, err := rlymesh.Multiaddr(a)
	if err != nil {
		t.Fatal(err)
	}

	return m
}

func rlyParse(t *testing.T, s string) ma.Multiaddr {
	t.Helper()
	m, err := ma.NewMultiaddr(s)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}

	return m
}

// rlyUpgrader is an upgrader with no security and no muxers. It is enough for
// Listen and for the listener adapter, which only gate and wrap; the
// end-to-end upgrade is exercised through libp2p.New instead.
func rlyUpgrader(t *testing.T) (libp2ptransport.Upgrader, network.ResourceManager) {
	t.Helper()
	rcmgr := &network.NullResourceManager{}
	u, err := upgrader.New(nil, nil, nil, rcmgr, nil)
	if err != nil {
		t.Fatal(err)
	}

	return u, rcmgr
}

// ---------------------------------------------------------------------------
// A stand-in for the Mesh.
//
// The transport holds the three Mesh methods it uses behind an unexported
// interface, and this is what that buys the tests: a real allocation needs a
// relay, and the only relay a test can have is pkg/rlymesh's loopback TURN
// server, reachable solely through Config.rootCAs — which is unexported THERE
// and so cannot be set from here. Without a stand-in, every property that
// needs an allocation (Listen's comparison, an accepted conn's multiaddrs, the
// whole libp2p upgrade) would be untestable in this package.
// ---------------------------------------------------------------------------

type recordedDial struct {
	label string
	raddr *net.UDPAddr
	key   ed25519.PublicKey
}

type stubMesh struct {
	mu    sync.Mutex
	addr  *net.UDPAddr // nil is "no allocation"
	conn  net.Conn
	err   error
	ln    net.Listener
	dials []recordedDial
}

func (s *stubMesh) Addr() (*net.UDPAddr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr == nil {
		return nil, false
	}

	return s.addr, true
}

func (s *stubMesh) Dial(_ context.Context, label string, raddr *net.UDPAddr, key ed25519.PublicKey) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dials = append(s.dials, recordedDial{label: label, raddr: raddr, key: key})
	if s.err != nil {
		return nil, s.err
	}

	return s.conn, nil
}

func (s *stubMesh) Listener() net.Listener {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return &chanListener{in: make(chan net.Conn), done: make(chan struct{})}
	}

	return s.ln
}

func (s *stubMesh) dialed() []recordedDial {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]recordedDial(nil), s.dials...)
}

// chanListener hands out conns from a channel, the way the mesh's own listener
// hands out QUIC streams. A closed one is deregistered from its board, so it
// cannot take a conn meant for the listener that replaced it.
type chanListener struct {
	in    chan net.Conn
	done  chan struct{}
	once  sync.Once
	addr  net.Addr
	board *relayBoard
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.in:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		if l.board != nil {
			l.board.drop(l)
		}
		close(l.done)
	})

	return nil
}

func (l *chanListener) Addr() net.Addr {
	if l.addr == nil {
		return &net.UDPAddr{}
	}

	return l.addr
}

// udpConn gives a net.Pipe end the relayed addresses a QUIC stream over an
// allocation would have.
type udpConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *udpConn) LocalAddr() net.Addr  { return c.local }
func (c *udpConn) RemoteAddr() net.Addr { return c.remote }

// ---------------------------------------------------------------------------
// Protocols, Proxy, CanDial
// ---------------------------------------------------------------------------

func TestRlyProtocolsReturnsTheCode(t *testing.T) {
	protos := (&RlyTransport{}).Protocols()
	if len(protos) != 1 || protos[0] != rlymesh.ProtocolCode {
		t.Errorf("Protocols() = %v, want [%d]", protos, rlymesh.ProtocolCode)
	}
}

func TestRlyProxyIsFalse(t *testing.T) {
	if (&RlyTransport{}).Proxy() {
		t.Error("Proxy() should return false")
	}
}

// rlyAddrCases is the CanDial table, and the `looser` column is the point of
// it: for four of these rlymesh.IsRelayAddr says yes and CanDial says no, so
// the predicate is measurably tighter than "the components are present"
// rather than a restatement of it.
//
// There is no /ovl case, which the sibling transport's table has: the overlay
// protocol is registered only in a meshalt build, so an ovl address cannot be
// constructed here at all. The tcp and quic-v1 rows are the two that carry
// over.
func rlyAddrCases(t *testing.T) []struct {
	addr   string
	want   bool
	looser bool
	why    string
} {
	t.Helper()
	flag := rlyFlag(t)
	id := rlyPeerID(t, rlyKey(t)).String()

	return []struct {
		addr   string
		want   bool
		looser bool
		why    string
	}{
		{"/ip4/52.114.237.110/udp/53916/" + flag, true, true,
			"the shape a relay allocation actually produces"},
		{"/ip4/52.114.237.110/udp/53916/" + flag + "/p2p/" + id, true, true,
			"a FullMultiaddr, which is how an address is handed over by hand"},
		{"/ip4/127.0.0.1/tcp/4001", false, false, "TCP is the uTLS transport's"},
		{"/ip4/127.0.0.1/udp/4001", false, false, "UDP with no flag is nobody's"},
		{"/ip4/127.0.0.1/udp/4001/quic-v1", false, false, "QUIC is libp2p's own"},
		{"/ip4/52.114.237.110/udp/0/" + flag, false, true,
			"port 0: D1 — no relay allocates it and no dialer can reach it"},
		{"/ip4/52.114.237.110/udp/53916/quic-v1/" + flag, false, true,
			"D3: layered, and the ip4/udp pair belongs to QUIC's inner layer"},
		{"/ip4/52.114.237.110/" + flag + "/udp/53916", false, true,
			"D3: the right components in the wrong order"},
		{"/ip6/::1/udp/53916/" + flag, false, false,
			"the relay allocates IPv4; an address shape nothing produces is one nothing has tested"},
		{"/ip4/52.114.237.110/udp/53916/" + flag + "/p2p/" + id + "/p2p-circuit", false, true,
			"one trailing component is tolerated, two are not"},
	}
}

func TestRlyCanDialOnlyRelayAddrs(t *testing.T) {
	tr := &RlyTransport{}
	for _, c := range rlyAddrCases(t) {
		addr := rlyParse(t, c.addr)
		if got := tr.CanDial(addr); got != c.want {
			t.Errorf("CanDial(%s) = %v, want %v — %s", c.addr, got, c.want, c.why)
		}
		if c.looser && !rlymesh.IsRelayAddr(addr) {
			t.Errorf("%s: IsRelayAddr is false, so this row no longer shows CanDial to be the tighter of the two", c.addr)
		}
	}
}

// The structural half of D1 and D3: Dial refuses every address CanDial
// refuses, because both go through one predicate.
//
// The transport here is the zero value, so its mesh and its resource manager
// are nil: a Dial that got past the predicate on any of these would panic
// rather than return, which is what makes this discriminate a shared predicate
// from two checks that happen to agree today.
func TestRlyDialRefusesEveryAddressCanDialRefuses(t *testing.T) {
	tr := &RlyTransport{}
	p := rlyPeerID(t, rlyKey(t))
	for _, c := range rlyAddrCases(t) {
		if c.want {
			continue
		}
		conn, err := tr.Dial(context.Background(), rlyParse(t, c.addr), p)
		if err == nil {
			t.Errorf("Dial(%s) returned no error, though CanDial refuses it", c.addr)
		}
		if conn != nil {
			t.Errorf("Dial(%s) returned a connection alongside its error", c.addr)
		}
	}
}

// D2, and this assertion is thinner than it looks, so here is what it does and
// does not cover. It discriminates To4() at the boundary from no normalisation
// at all, and nothing else. The failure anyone actually cares about — two
// permission entries for one peer in the relay's permission map — lives in
// pion and needs a relay to observe; pion keys that map on IP.String(), which
// renders both forms identically, so the class is latent today. The reason to
// normalise anyway is that it is latent for a dependency's reason rather than
// ours.
func TestRlyCanCarryNormalisesTheIPToFourBytes(t *testing.T) {
	addr := rlyParse(t, "/ip4/52.114.237.110/udp/53916/"+rlyFlag(t))
	// The v4-in-v6 form is what go-multiaddr's own parse hands back.
	if raw, err := rlymesh.RelayedFromMultiaddr(addr); err != nil {
		t.Fatal(err)
	} else if len(raw.IP) != net.IPv6len {
		t.Skipf("go-multiaddr no longer returns a %d-byte IP, so there is nothing here to normalise", len(raw.IP))
	}

	got, err := canCarry(addr)
	if err != nil {
		t.Fatalf("canCarry: %v", err)
	}
	if len(got.IP) != net.IPv4len {
		t.Errorf("canCarry gave a %d-byte IP %#v, want the 4-byte form: two representations of one address must not reach the relay's permission map", len(got.IP), got.IP)
	}
	if !got.IP.Equal(net.ParseIP("52.114.237.110")) {
		t.Errorf("canCarry gave %s, want 52.114.237.110", got.IP)
	}
}

// ---------------------------------------------------------------------------
// Listen
// ---------------------------------------------------------------------------

func rlyTransportOver(t *testing.T, m relayMesh) *RlyTransport {
	t.Helper()
	u, rcmgr := rlyUpgrader(t)

	return &RlyTransport{upgrader: u, rcmgr: rcmgr, mesh: m, psk: rlyTestPSK}
}

// Only this node's own relayed address, as ygg.go does for its own key. The
// accepting half is the discriminator: without it, a Listen that refused
// everything would pass the refusal.
func TestRlyListenRefusesAForeignAddress(t *testing.T) {
	mine := rlyUDP("127.0.0.1", 40001)
	tr := rlyTransportOver(t, &stubMesh{addr: mine})

	ln, err := tr.Listen(rlyMA(t, mine))
	if err != nil {
		t.Fatalf("Listen on this node's own relayed address: %v", err)
	}
	defer ln.Close()
	if !ln.Multiaddr().Equal(rlyMA(t, mine)) {
		t.Errorf("Multiaddr() = %s, want %s", ln.Multiaddr(), rlyMA(t, mine))
	}
	if ln.Addr().String() != mine.String() {
		t.Errorf("Addr() = %s, want %s", ln.Addr(), mine)
	}

	foreign := rlyUDP("127.0.0.1", 40002)
	if other, err := tr.Listen(rlyMA(t, foreign)); err == nil {
		other.Close()
		t.Error("Listen accepted an address that is not this node's relayed address")
	} else if !strings.Contains(err.Error(), mine.String()) {
		t.Errorf("the refusal does not name the address this node actually has: %v", err)
	}

	if other, err := tr.Listen(rlyParse(t, "/ip4/127.0.0.1/tcp/4001")); err == nil {
		other.Close()
		t.Error("Listen accepted a TCP address")
	}
}

// A mesh with no allocation — a burst before its first Open, or a gated mesh
// whose window is shut — has nothing to bind, and the refusal names it rather
// than being a bare failure.
func TestRlyListenNeedsAnAllocation(t *testing.T) {
	tr := rlyTransportOver(t, &stubMesh{})
	ln, err := tr.Listen(rlyMA(t, rlyUDP("127.0.0.1", 40001)))
	if err == nil {
		ln.Close()
		t.Fatal("Listen succeeded with no allocation under it")
	}
	if !errors.Is(err, rlymesh.ErrNoAllocation) {
		t.Errorf("Listen with no allocation: %v, want an ErrNoAllocation", err)
	}
}

// The listener adapter turns a relayed *net.UDPAddr into the RemoteMultiaddr
// the upgrader needs, and drops a stream that has no relayed address at all
// instead of upgrading it.
func TestRlyAcceptBuildsTheMultiaddrsAndDropsAStreamWithoutARelayedAddress(t *testing.T) {
	mine, theirs := rlyUDP("127.0.0.1", 40001), rlyUDP("127.0.0.1", 40002)
	in := make(chan net.Conn, 2)
	inner := &chanListener{in: in, done: make(chan struct{}), addr: mine}
	m := &stubMesh{addr: mine, ln: inner}
	tr := rlyTransportOver(t, m)

	ln, err := newRlyMaListener(tr, mine)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// A pipe end with no relayed address: dropped, and closed on the way out.
	bad, badPeer := net.Pipe()
	good, _ := net.Pipe()
	in <- bad
	in <- &udpConn{Conn: good, local: mine, remote: theirs}

	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if want := rlyMA(t, theirs); !c.RemoteMultiaddr().Equal(want) {
		t.Errorf("RemoteMultiaddr() = %s, want %s", c.RemoteMultiaddr(), want)
	}
	if want := rlyMA(t, mine); !c.LocalMultiaddr().Equal(want) {
		t.Errorf("LocalMultiaddr() = %s, want %s", c.LocalMultiaddr(), want)
	}
	if c.RemoteAddr().String() != theirs.String() {
		t.Errorf("RemoteAddr() = %s, want %s", c.RemoteAddr(), theirs)
	}
	if c.LocalAddr().String() != mine.String() {
		t.Errorf("LocalAddr() = %s, want %s", c.LocalAddr(), mine)
	}

	// io.EOF specifically, and not merely a non-nil error. A net.Pipe end that
	// is never closed and never written to also fails this Read — with
	// os.ErrDeadlineExceeded once the deadline passes — so "err != nil" would
	// pass identically whether Accept closed the dropped conn or walked away
	// from it. Only the far end's Close makes this Read return io.EOF, and it
	// makes it return immediately: the deadline is here to bound a failure, not
	// to wait for the pass.
	_ = badPeer.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := badPeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("read on the dropped stream's far end = %v, want io.EOF: the stream with no relayed address was dropped but not closed", err)
	}
}

// ---------------------------------------------------------------------------
// Dial
// ---------------------------------------------------------------------------

// The controller's ruling, at the transport boundary: what reaches the mesh is
// the address libp2p handed Dial and a label derived from the peer ID, and the
// transport consults no cache of its own — it cannot, since the two cache
// readings are not on the interface it holds.
func TestRlyDialPassesLibp2psAddressAndTheDerivedLabel(t *testing.T) {
	mine, theirs := rlyUDP("127.0.0.1", 40001), rlyUDP("52.114.237.110", 53916)
	priv := rlyKey(t)
	p := rlyPeerID(t, priv)

	ours, peerEnd := net.Pipe()
	defer peerEnd.Close()
	m := &stubMesh{addr: mine, conn: &udpConn{Conn: ours, local: mine, remote: theirs}}
	tr := rlyTransportOver(t, m)

	// The upgrade itself cannot run here (this upgrader has no security
	// transport), so the error is expected; what is asserted is what the mesh
	// was asked for before it.
	_, _ = tr.Dial(context.Background(), rlyMA(t, theirs), p)

	dials := m.dialed()
	if len(dials) != 1 {
		t.Fatalf("the mesh saw %d dials, want 1", len(dials))
	}
	d := dials[0]
	if want := rlysig.Label(rlyTestPSK, p.String()); d.label != want {
		t.Errorf("label = %q, want rlysig.Label(psk, %s) = %q", d.label, p, want)
	}
	if d.raddr.String() != theirs.String() {
		t.Errorf("raddr = %s, want the %s libp2p gave Dial", d.raddr, theirs)
	}
	if len(d.raddr.IP) != net.IPv4len {
		t.Errorf("raddr IP is %d bytes, want the normalised 4-byte form", len(d.raddr.IP))
	}
	if !d.key.Equal(priv.Public().(ed25519.PublicKey)) {
		t.Errorf("key = %x, want the peer ID's own inline key", d.key)
	}
}

// A peer ID that does not carry its key inline cannot be dialled, and that is
// refused before the resource manager or the mesh is touched — this transport
// has neither, so reaching either would panic.
func TestRlyDialRefusesAPeerIDWithNoInlineKey(t *testing.T) {
	// A sha2-256 peer ID: the hashed form, which no key can be read back from.
	hashed, err := peer.Decode("QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC")
	if err != nil {
		t.Fatal(err)
	}
	addr := rlyMA(t, rlyUDP("52.114.237.110", 53916))
	c, err := (&RlyTransport{}).Dial(context.Background(), addr, hashed)
	if err == nil {
		t.Fatal("Dial accepted a peer ID with no key in it")
	}
	if c != nil {
		t.Error("Dial returned a connection alongside its error")
	}
}

// ---------------------------------------------------------------------------
// Dial against a real Mesh: the pre-warm
// ---------------------------------------------------------------------------

// rlySignaler is a Signaler that never answers. The pre-warm below never
// reaches it — a cold burst has to open an allocation first — and it exists
// because Config.Signaler may not be nil.
type rlySignaler struct{}

func (rlySignaler) Name() string { return "test" }

func (rlySignaler) Publish(context.Context, string, string, string) error { return nil }

func (rlySignaler) Await(ctx context.Context, _ string, _ time.Duration) (string, error) {
	<-ctx.Done()

	return "", ctx.Err()
}

// The brief's Review Focus 1, against the real *rlymesh.Mesh rather than a
// stand-in: a dial for a rendezvous that has never been signalled fails at
// once with ErrNotSignaled and leaves the exchange running beside it, instead
// of reading a dead drop inline.
//
// The credential fetch is what makes the pre-warm observable, and it is also
// what makes "at once" measurable: it blocks for the whole test, so a dial
// that waited on the exchange could not return before it.
func TestRlyDialPreWarmsSignalingBeforeTheHandshake(t *testing.T) {
	fetching := make(chan struct{}, 8)
	release := make(chan struct{})
	defer close(release)

	priv := rlyKey(t)
	m, err := rlymesh.New(context.Background(), rlymesh.Config{
		PSK:       rlyTestPSK,
		Lifetime:  rlymesh.Burst,
		Idle:      time.Minute,
		Signaler:  rlySignaler{},
		SelfLabel: rlysig.Label(rlyTestPSK, "this-node"),
		Creds: func(ctx context.Context) (*rlymesh.Creds, error) {
			select {
			case fetching <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-ctx.Done():
			}

			return nil, errors.New("no relay in this test")
		},
		Logf: func(string, ...any) {},
	}, priv)
	if err != nil {
		t.Fatalf("rlymesh.New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	u, rcmgr := rlyUpgrader(t)
	tr, err := NewRlyTransportConstructor(m, rlyTestPSK)(u, rcmgr)
	if err != nil {
		t.Fatalf("NewRlyTransportConstructor: %v", err)
	}

	peerPriv := rlyKey(t)
	theirs := rlyUDP("52.114.237.110", 53916)

	start := time.Now()
	c, err := tr.Dial(context.Background(), rlyMA(t, theirs), rlyPeerID(t, peerPriv))
	took := time.Since(start)
	if c != nil {
		t.Error("Dial returned a connection alongside its error")
	}
	if !errors.Is(err, rlymesh.ErrNotSignaled) {
		t.Fatalf("Dial before signaling: %v, want ErrNotSignaled", err)
	}
	if took > 2*time.Second {
		t.Errorf("Dial took %v: the exchange ran inside the dial rather than beside it", took)
	}

	select {
	case <-fetching:
	case <-time.After(5 * time.Second):
		t.Fatal("no pre-warm ran beside the dial: nothing fetched a credential, so the rendezvous will be cold on the next dial too")
	}
}

// ---------------------------------------------------------------------------
// The constructor
// ---------------------------------------------------------------------------

func TestNewRlyTransportConstructorRefusesANilMesh(t *testing.T) {
	tr, err := NewRlyTransportConstructor(nil, rlyTestPSK)(nil, nil)
	if err == nil || tr != nil {
		t.Fatalf("got (%v, %v), want (nil, error)", tr, err)
	}
}

// Without the PSK there is no rendezvous label, so every dial would publish
// and await at a label derived from the empty string — one every deployment
// shares. Refused at construction rather than discovered at the first dial.
func TestNewRlyTransportConstructorRefusesAnEmptyPSK(t *testing.T) {
	m := &stubMesh{addr: rlyUDP("127.0.0.1", 40001)}
	u, rcmgr := rlyUpgrader(t)
	tr, err := newRlyTransport(m, "", u, rcmgr)
	if err == nil || tr != nil {
		t.Fatalf("got (%v, %v), want (nil, error)", tr, err)
	}
}

// The transport never registers the multiaddr protocol: a late Register racing
// a multiaddr parse is a data race in go-multiaddr's unsynchronised tables, so
// the caller does it once at startup.
//
// This is a SOURCE guard, and that is a real limitation: it catches the direct
// call, which is the regression the contract is about, and would not catch one
// made through a helper in another file. No behavioural test can discriminate
// here, because Register is idempotent per process — a second call with the
// same PSK changes nothing observable. It matches the CALL form, so the file's
// prose may name Register and does.
func TestRlyTransportNeverCallsRegister(t *testing.T) {
	src, err := os.ReadFile("rly.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "rlymesh.Register(") {
		t.Error("rly.go calls rlymesh.Register: a registration from inside the transport races every multiaddr parse in the process")
	}
}

// ---------------------------------------------------------------------------
// The whole point: two libp2p hosts, over the transport
// ---------------------------------------------------------------------------

// relayBoard is a stand-in for the relay: the live listeners for each relayed
// address, and a dial that puts one end of a pipe into one of them. It stands
// where the TURN allocation would, for the reason given at stubMesh.
//
// A listener deregisters itself when it closes, which is not harness
// decoration: the upgrade test below closes three pairs of hosts over the same
// two addresses, and a closed listener still reading from a shared inbox would
// take a conn meant for its replacement and stall the dial that sent it.
type relayBoard struct {
	mu  sync.Mutex
	lns map[string][]*chanListener
}

func newRelayBoard() *relayBoard {
	return &relayBoard{lns: map[string][]*chanListener{}}
}

func (b *relayBoard) listen(a *net.UDPAddr) *chanListener {
	l := &chanListener{in: make(chan net.Conn), done: make(chan struct{}), addr: a, board: b}
	b.mu.Lock()
	defer b.mu.Unlock()
	k := a.String()
	b.lns[k] = append(b.lns[k], l)

	return l
}

func (b *relayBoard) drop(l *chanListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := l.addr.String()
	live := b.lns[k][:0]
	for _, other := range b.lns[k] {
		if other != l {
			live = append(live, other)
		}
	}
	b.lns[k] = live
}

// deliver hands conn to a live listener for a, newest first. The snapshot is
// taken under the lock and the send made outside it, so a slow acceptor does
// not hold up every other dial.
func (b *relayBoard) deliver(ctx context.Context, a *net.UDPAddr, conn net.Conn) error {
	b.mu.Lock()
	live := append([]*chanListener(nil), b.lns[a.String()]...)
	b.mu.Unlock()
	for i := len(live) - 1; i >= 0; i-- {
		select {
		case live[i].in <- conn:
			return nil
		case <-live[i].done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	return fmt.Errorf("nothing is listening on %s", a)
}

type boardMesh struct {
	board *relayBoard
	addr  *net.UDPAddr
}

func (m *boardMesh) Addr() (*net.UDPAddr, bool) { return m.addr, true }

func (m *boardMesh) Dial(ctx context.Context, _ string, raddr *net.UDPAddr, _ ed25519.PublicKey) (net.Conn, error) {
	ours, theirs := net.Pipe()
	if err := m.board.deliver(ctx, raddr, &udpConn{Conn: theirs, local: raddr, remote: m.addr}); err != nil {
		_ = ours.Close()
		_ = theirs.Close()

		return nil, err
	}

	return &udpConn{Conn: ours, local: m.addr, remote: raddr}, nil
}

func (m *boardMesh) Listener() net.Listener {
	return m.board.listen(m.addr)
}

// rlyConstructorOver is NewRlyTransportConstructor over a stand-in mesh. It
// duplicates two lines of the real constructor and skips its two refusals,
// which are tested directly above; everything libp2p then drives — CanDial,
// Dial, Listen, the listener adapter and the conn adapter — is the real code.
func rlyConstructorOver(m relayMesh) func(libp2ptransport.Upgrader, network.ResourceManager) (*RlyTransport, error) {
	return func(u libp2ptransport.Upgrader, rcmgr network.ResourceManager) (*RlyTransport, error) {
		return newRlyTransport(m, rlyTestPSK, u, rcmgr)
	}
}

// rlyHost is a libp2p host whose only transport is the relay one, with pnet
// under psk — the shape pkg/node wires.
func rlyHost(t *testing.T, m relayMesh, priv ed25519.PrivateKey, psk string) host.Host {
	t.Helper()
	id, err := crypto.UnmarshalEd25519PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := m.Addr()
	if !ok {
		t.Fatal("the stand-in mesh has no address")
	}
	pnetKey := sha256.Sum256([]byte(psk))
	h, err := libp2p.New(
		libp2p.Identity(id),
		libp2p.NoTransports,
		libp2p.Transport(rlyConstructorOver(m)),
		libp2p.ListenAddrs(rlyMA(t, addr)),
		libp2p.Security(noise.ID, noise.New),
		libp2p.PrivateNetwork(pnetKey[:]),
		libp2p.DisableRelay(),
	)
	if err != nil {
		t.Fatalf("libp2p.New: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })

	return h
}

func rlyConnect(ctx context.Context, from, to host.Host, addr ma.Multiaddr) error {
	return from.Connect(ctx, peer.AddrInfo{ID: to.ID(), Addrs: []ma.Multiaddr{addr}})
}

// The whole point of the transport: a libp2p connection over a relayed address
// is upgraded the way one over TCP is, pnet and Noise and yamux included.
// Matching PSKs connect; a mismatched pnet PSK over the same working path does
// not; and fresh hosts on the same meshes connect again afterwards, so it was
// the upgrade that refused and not the path.
//
// Closing the hosts leaves the meshes alone by construction rather than by
// test: relayMesh has no Close method, so this transport cannot close what it
// borrowed even by mistake.
//
// The mismatched half takes either milliseconds or five seconds, and both are
// the same correct outcome. The two sides XOR the stream with different pnet
// keystreams, so either Noise reads garbage and errors at once, or it parks
// waiting for a handshake message that will never parse and the swarm's own
// defaultDialTimeoutLocal (5s, swarm.go:35) ends the dial. Over a synchronous
// net.Pipe which of the two happens is a race, so the duration of this test
// varies by that much.
func TestRlyTransportUpgradesThroughPnetAndNoise(t *testing.T) {
	board := newRelayBoard()
	mA := &boardMesh{board: board, addr: rlyUDP("127.0.0.1", 40001)}
	mB := &boardMesh{board: board, addr: rlyUDP("127.0.0.1", 40002)}
	aPriv, bPriv := rlyKey(t), rlyKey(t)
	bAddr := rlyMA(t, mB.addr)

	hA, hB := rlyHost(t, mA, aPriv, "same"), rlyHost(t, mB, bPriv, "same")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := rlyConnect(ctx, hA, hB, bAddr); err != nil {
		t.Fatalf("matching PSKs did not connect: %v", err)
	}
	conns := hA.Network().ConnsToPeer(hB.ID())
	if len(conns) == 0 {
		t.Fatal("no connection to B after Connect")
	}
	c := conns[0]
	if _, err := c.RemoteMultiaddr().ValueForProtocol(rlymesh.ProtocolCode); err != nil {
		t.Errorf("the connection did not use the relay transport: remote %s", c.RemoteMultiaddr())
	}
	if got := c.ConnState().Security; got != noise.ID {
		t.Errorf("security = %q, want %q", got, noise.ID)
	}
	if c.ConnState().StreamMultiplexer == "" {
		t.Error("no stream multiplexer negotiated")
	}

	_ = hA.Close()
	_ = hB.Close()

	hA2, hB2 := rlyHost(t, mA, aPriv, "one"), rlyHost(t, mB, bPriv, "another")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	if err := rlyConnect(ctx2, hA2, hB2, bAddr); err == nil {
		t.Fatal("a mismatched pnet PSK connected: the upgrader's pnet is not in the path")
	}
	_ = hA2.Close()
	_ = hB2.Close()

	hA3, hB3 := rlyHost(t, mA, aPriv, "same"), rlyHost(t, mB, bPriv, "same")
	ctx3, cancel3 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel3()
	if err := rlyConnect(ctx3, hA3, hB3, bAddr); err != nil {
		t.Fatalf("matching PSKs did not reconnect over the same meshes: %v", err)
	}
}

// A two-node stream over two real local TURN allocations is NOT here, and the
// reason is a seam rather than a shortcut. A real allocation needs a relay; the
// only relay available without network access is pkg/rlymesh's loopback pion
// TURN server, whose self-signed certificate can only be trusted through
// rlymesh.Config's unexported rootCAs field. No file outside package rlymesh
// can set it, and the mesh verifies the relay's certificate on purpose
// (alloc.go's relayTLSConfig). So the end-to-end path is covered in two
// halves: pkg/rlymesh's TestDialAcceptRoundTrip and
// TestDialPrefersRaddrOverTheSignalingCache carry real allocations under the
// mesh, and TestRlyTransportUpgradesThroughPnetAndNoise above carries real
// libp2p over this transport. Nothing exercises both at once in CI.
