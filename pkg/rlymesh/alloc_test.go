//go:build relayalt

package rlymesh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/turn/v4"
)

const (
	testRelayUser = "relay-user"
	testRelayPass = "relay-pass"

	// testRealm is the realm the token endpoint actually issues, quote
	// characters included: they are INSIDE the value, not JSON quoting around
	// it. pkg/rlycreds' TestRealmQuotesAreNotStripped is what pins that against
	// the fetch; here it only has to be the shape Creds carries, since pion
	// takes the realm it uses from the relay's own 401 instead.
	testRealm = `"rtcmedia"`

	// arrival is what a datagram that is supposed to arrive gets; silence is
	// how long one that must not arrive is waited for before the test believes
	// it. Both are generous for a relay on loopback, where the real figure is
	// well under a millisecond.
	arrival = 5 * time.Second
	silence = 500 * time.Millisecond
)

// relay is a TURN server on loopback, reached the way the Teams relay is: TURN
// over TLS, every message framed on one TCP stream. pion ships the server, so
// no test here touches the network.
type relay struct {
	host   string         // the address Allocate dials
	pool   *x509.CertPool // the relay's own certificate, as the only trust anchor
	server *turn.Server

	mu     sync.Mutex
	hellos [][]uint16 // TLS versions offered by every ClientHello the relay saw
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	cert, pool := loopbackCert(t)
	rly := &relay{pool: pool}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			rly.mu.Lock()
			defer rly.mu.Unlock()
			rly.hellos = append(rly.hellos, chi.SupportedVersions)

			return nil, nil // keep the listener's own config, just observe
		},
	})

	srv, err := turn.NewServer(turn.ServerConfig{
		// The realm the live token endpoint issues, quote characters included.
		// The realm pion authenticates with is the one the server puts in its
		// 401, so this pins that the quoted value does not break the handshake.
		Realm: testRealm,
		AuthHandler: func(username, realm string, _ net.Addr) ([]byte, bool) {
			if username != testRelayUser {
				return nil, false
			}

			return turn.GenerateAuthKey(username, realm, testRelayPass), true
		},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: tlsLn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.IPv4(127, 0, 0, 1),
				Address:      "127.0.0.1",
			},
		}},
		LoggerFactory: quietLogs,
	})
	if err != nil {
		t.Fatalf("start the loopback TURN server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	rly.server = srv
	rly.host = ln.Addr().String()

	return rly
}

// creds is the credential the relay accepts, in the shape pkg/rlycreds'
// FetchCreds returns.
func (r *relay) creds() *Creds {
	return &Creds{Username: testRelayUser, Password: testRelayPass, Realm: testRealm, Expires: time.Hour}
}

// open allocates on the relay. The trust anchor is the only thing that differs
// from the live path: everything else, the TLS configuration included, is what
// Allocate itself uses.
func (r *relay) open(t *testing.T, c *Creds) *Alloc {
	t.Helper()
	a, err := (&allocator{host: r.host, rootCAs: r.pool}).open(context.Background(), c)
	if err != nil {
		t.Fatalf("open an allocation on the relay: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })

	return a
}

func (r *relay) clientHellos() [][]uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([][]uint16(nil), r.hellos...)
}

// loopbackCert returns a certificate for 127.0.0.1 and a pool that trusts it.
// The certificate is its own root, so Allocate's verification has exactly one
// anchor to find and the test never has to weaken it.
func loopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rlymesh loopback relay"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// send writes payload from one allocation to another's relayed address.
func send(t *testing.T, from, to *Alloc, payload string) {
	t.Helper()
	if _, err := from.PacketConn().WriteTo([]byte(payload), to.Relayed()); err != nil {
		t.Fatalf("write %q to %s: %v", payload, to.Relayed(), err)
	}
}

// recv waits up to within for one non-empty datagram. Empty ones are skipped:
// Permit's zero-length probe arrives as a zero-length read on the peer, and
// that is not the payload any test is waiting for.
func recv(a *Alloc, within time.Duration) (string, error) {
	if err := a.PacketConn().SetReadDeadline(time.Now().Add(within)); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	for {
		n, _, err := a.PacketConn().ReadFrom(buf)
		if err != nil {
			return "", err
		}
		if n > 0 {
			return string(buf[:n]), nil
		}
	}
}

// mustBeSilent fails unless nothing at all reaches a within the silence
// window — not even the zero-length probe a peer's Permit sends, which is
// itself a datagram the relay has to be willing to deliver.
func mustBeSilent(t *testing.T, a *Alloc, who string) {
	t.Helper()
	if err := a.PacketConn().SetReadDeadline(time.Now().Add(silence)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, from, err := a.PacketConn().ReadFrom(make([]byte, 1500))
	if err == nil {
		t.Fatalf("%s received %d bytes from %s, want nothing at all", who, n, from)
	}
	if !isTimeout(err) {
		t.Fatalf("%s read: %v, want a timeout — nothing should have arrived", who, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error

	return errors.As(err, &ne) && ne.Timeout()
}

// TestAllocateWiresTLSAndSTUNConn: an allocation over a TLS stream yields a
// relayed IPv4 address, and the relay saw nothing but TLS 1.2 or better.
//
// That the TURN exchange completed at all is the STUNConn half of the wiring:
// TURN is a datagram protocol and this carried it over a byte stream, so
// without the framing the server would never have found a whole STUN message
// in what arrived.
func TestAllocateWiresTLSAndSTUNConn(t *testing.T) {
	rly := newRelay(t)
	a := rly.open(t, rly.creds())

	relayed := a.Relayed()
	if relayed == nil {
		t.Fatal("Relayed() = nil after a successful allocation")
	}
	if relayed.IP.To4() == nil {
		t.Errorf("relayed address %s is not ipv4", relayed)
	}
	if relayed.Port == 0 {
		t.Errorf("relayed address %s has no port", relayed)
	}

	hellos := rly.clientHellos()
	if len(hellos) == 0 {
		t.Fatal("the relay recorded no TLS handshake — the allocation did not go over TLS")
	}
	for i, versions := range hellos {
		for _, v := range versions {
			if v < tls.VersionTLS12 {
				t.Errorf("ClientHello %d offered TLS version %#04x, below the 1.2 minimum", i, v)
			}
		}
	}
}

// TestAllocateVerifiesTheRelayCertificate goes through the public entry point
// on purpose, and asserts two things about it at once: with the relay's
// certificate untrusted the allocation must fail on the certificate, and the
// error must name the address the caller asked for. The relay is a real
// Microsoft host with a real certificate; skipping verification would hand the
// mesh to any middlebox on the path. And Allocate is what task 4 calls, so the
// host it was handed has to be the host it dials — asserting failure needs no
// trust anchor, which is what lets this test reach the public signature at all.
func TestAllocateVerifiesTheRelayCertificate(t *testing.T) {
	rly := newRelay(t)

	a, err := Allocate(context.Background(), rly.host, rly.creds())
	if err == nil {
		_ = a.Close()
		t.Fatal("the allocation succeeded against an untrusted certificate")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate verification failure", err)
	}
	if !strings.Contains(err.Error(), rly.host) {
		t.Errorf("error = %v, want it to name the host it was asked to dial, %s", err, rly.host)
	}
}

// TestRelayedAddressIsStable: two calls describe the same address, and what a
// caller does to the value it was handed cannot move the allocation.
func TestRelayedAddressIsStable(t *testing.T) {
	rly := newRelay(t)
	a := rly.open(t, rly.creds())

	first, second := a.Relayed(), a.Relayed()
	if first.String() != second.String() {
		t.Fatalf("Relayed() = %s then %s, want the same address twice", first, second)
	}
	was := second.String()

	first.Port++
	first.IP = net.IPv4(203, 0, 113, 1)
	if third := a.Relayed(); third.String() != was {
		t.Errorf("Relayed() = %s after a caller edited an earlier return value, want %s", third, was)
	}
}

// TestPermitBeforeReceiveIsRequired is the measurement the spike got wrong.
// Its first probe had one side writing, reported A→B broken while B→A worked,
// and nearly concluded Microsoft had patched the technique. The asymmetry was
// permission ordering, not a patch: the relay discards everything a peer sends
// to an allocation until that allocation has permitted the peer (RFC 8656 §9),
// so with one side having written, traffic flows one way only. Both sides must
// write once before either can receive, and Permit is that write with nothing
// in it.
func TestPermitBeforeReceiveIsRequired(t *testing.T) {
	t.Run("until the receiver permits, nothing arrives", func(t *testing.T) {
		rly := newRelay(t)
		a, b := rly.open(t, rly.creds()), rly.open(t, rly.creds())

		// A permits B. B has permitted nobody, so the relay has nothing to
		// deliver A's traffic under — not the payload, and not A's own
		// zero-length permit probe either.
		if err := a.Permit(b.Relayed()); err != nil {
			t.Fatalf("A.Permit(B): %v", err)
		}
		send(t, a, b, "before-permit")
		mustBeSilent(t, b, "B, before permitting A,")

		// Nothing else changes: same relay, same allocations, same write. The
		// permission is the whole difference between the two halves.
		if err := b.Permit(a.Relayed()); err != nil {
			t.Fatalf("B.Permit(A): %v", err)
		}
		send(t, a, b, "after-permit")
		got, err := recv(b, arrival)
		if err != nil {
			t.Fatalf("B read after permitting A: %v", err)
		}
		if got != "after-permit" {
			t.Errorf("B received %q, want %q", got, "after-permit")
		}
	})

	t.Run("one-sided permission relays in one direction only", func(t *testing.T) {
		// The false negative itself, written down. C permits D and sends
		// nothing else; D permits nobody. The pair then behaves exactly as the
		// spike's probe reported: D→C arrives, C→D does not. The relay is
		// pairing the two allocations the whole time — the silence in one
		// direction is one missing permission, not a relay that refuses to
		// pair them.
		rly := newRelay(t)
		c, d := rly.open(t, rly.creds()), rly.open(t, rly.creds())

		if err := c.Permit(d.Relayed()); err != nil {
			t.Fatalf("C.Permit(D): %v", err)
		}
		mustBeSilent(t, d, "D, which permitted nobody,")

		send(t, d, c, "d-to-c")
		got, err := recv(c, arrival)
		if err != nil {
			t.Fatalf("C read from the peer it permitted: %v", err)
		}
		if got != "d-to-c" {
			t.Errorf("C received %q, want %q", got, "d-to-c")
		}
	})
}

// TestPermitRefusesANilPeer: pion dereferences the peer address while building
// the request, so a nil one panics three frames down. It is an error here
// instead.
func TestPermitRefusesANilPeer(t *testing.T) {
	rly := newRelay(t)
	a := rly.open(t, rly.creds())

	if err := a.Permit(nil); err == nil {
		t.Error("Permit(nil) = nil, want an error")
	}
}

// TestCloseReleasesTheAllocation: Close gives the allocation back to the relay,
// rather than only dropping the local socket. A peer that keeps writing to the
// address it used to answer on reaches nobody.
func TestCloseReleasesTheAllocation(t *testing.T) {
	rly := newRelay(t)
	a, b := rly.open(t, rly.creds()), rly.open(t, rly.creds())

	if err := a.Permit(b.Relayed()); err != nil {
		t.Fatalf("A.Permit(B): %v", err)
	}
	if err := b.Permit(a.Relayed()); err != nil {
		t.Fatalf("B.Permit(A): %v", err)
	}
	send(t, b, a, "before-close")
	if got, err := recv(a, arrival); err != nil || got != "before-close" {
		t.Fatalf("A received %q, %v before Close, want %q and no error", got, err, "before-close")
	}
	if n := rly.server.AllocationCount(); n != 2 {
		t.Fatalf("relay holds %d allocations, want the 2 that were opened", n)
	}

	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(arrival)
	for rly.server.AllocationCount() > 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := rly.server.AllocationCount(); n != 1 {
		t.Errorf("relay holds %d allocations after Close, want only B's", n)
	}

	send(t, b, a, "after-close")
	if _, err := recv(a, silence); err == nil {
		t.Error("a closed allocation still delivered a datagram")
	} else if isTimeout(err) {
		// A read that waits out its deadline means the relayed conn is still
		// open and merely quiet; Close has to take it down with the allocation,
		// or the transport above keeps reading from something the relay has
		// already forgotten.
		t.Errorf("read after Close timed out (%v), want it to fail as closed", err)
	}

	// Task 4 will close this from more than one place; the second one is not
	// an error.
	if err := a.Close(); err != nil {
		t.Errorf("second Close: %v, want it to be a no-op", err)
	}
}

// TestAllocateRefusesBadCreds: a credential the relay will not take surfaces as
// an error and never as a usable Alloc, and the error quotes no credential.
func TestAllocateRefusesBadCreds(t *testing.T) {
	rly := newRelay(t)
	good := rly.creds()

	cases := []struct {
		name  string
		creds *Creds
	}{
		{"wrong password", &Creds{Username: good.Username, Password: "not-the-password", Realm: good.Realm}},
		{"unknown username", &Creds{Username: "nobody", Password: good.Password, Realm: good.Realm}},
		{"no credential at all", nil},
		{"empty password", &Creds{Username: good.Username, Realm: good.Realm}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := (&allocator{host: rly.host, rootCAs: rly.pool}).open(context.Background(), c.creds)
			if err == nil {
				_ = a.Close()
				t.Fatal("the allocation succeeded with a credential the relay does not accept")
			}
			if a != nil {
				t.Errorf("Alloc = %+v alongside an error, want nil", a)
			}
			if c.creds != nil && c.creds.Password != "" && strings.Contains(err.Error(), c.creds.Password) {
				t.Errorf("error %q quotes the password", err)
			}
		})
	}
}

// TestAllocateStopsWhenTheContextIsCancelled: pion's Allocate takes no context
// and sits out its whole retransmission schedule — a measured 7.8s per
// transaction — against a relay that completes the TLS handshake and then says
// nothing, which is what a TLS-intercepting proxy that does not speak TURN
// looks like. Cancelling ctx has to end it well inside that, and name itself
// when it does.
func TestAllocateStopsWhenTheContextIsCancelled(t *testing.T) {
	cert, pool := loopbackCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, conn) // read everything, answer nothing
				_ = conn.Close()
			}()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	defer cancel()

	start := time.Now()
	a, err := (&allocator{host: tlsLn.Addr().String(), rootCAs: pool}).open(ctx,
		&Creds{Username: testRelayUser, Password: testRelayPass, Realm: testRealm})
	if err == nil {
		_ = a.Close()
		t.Fatal("the allocation succeeded against a relay that never answered")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want it to name the cancelled context", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("open returned after %s, want it to end with the context rather than sit out pion's retransmissions", took)
	}
}

// heldStream is a relay stream that stops handing the client the relay's
// answers at a chosen point. hold is called with each message the client is
// about to receive, and whatever it does happens before the client sees those
// bytes.
type heldStream struct {
	net.Conn
	hold func(msg []byte)

	closedOnce sync.Once
	closed     chan struct{}
}

func (h *heldStream) Read(p []byte) (int, error) {
	n, err := h.Conn.Read(p)
	if n > 0 && h.hold != nil {
		h.hold(p[:n])
	}

	return n, err
}

func (h *heldStream) Close() error {
	h.closedOnce.Do(func() { close(h.closed) })

	return h.Conn.Close()
}

// allocateSuccess reports whether msg starts with a TURN Allocate success
// response — method 0x003, class success — which is the message that makes
// pion's Allocate return.
func allocateSuccess(msg []byte) bool {
	return len(msg) >= 2 && binary.BigEndian.Uint16(msg[:2]) == 0x0103
}

// TestAllocateFailsWhenTheContextEndsAsTheAllocationIsGranted pins the window
// between the relay granting an allocation and open calling off the teardown
// it registered against ctx. A cancellation landing in there closes the stream
// under an allocation that pion then reports as successful, and a handle whose
// stream is gone must not be handed to a caller: it would fail every later
// Permit and read with "use of closed network connection" and never name the
// cancellation.
//
// The window is microseconds wide in real time, so it is not reachable by
// timing a cancel from outside. It is made deterministic here by holding the
// relay's Allocate success response in the stream until the cancellation has
// closed it, and only then letting the client have the bytes.
func TestAllocateFailsWhenTheContextEndsAsTheAllocationIsGranted(t *testing.T) {
	rly := newRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var held *heldStream
	al := &allocator{
		host:    rly.host,
		rootCAs: rly.pool,
		dial: func(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, error) {
			conn, err := dialRelay(ctx, addr, cfg)
			if err != nil {
				return nil, err
			}
			held = &heldStream{Conn: conn, closed: make(chan struct{})}
			held.hold = func(msg []byte) {
				if !allocateSuccess(msg) {
					return
				}
				// The allocation is granted and the client is one Read away
				// from being told so. Cancel, and do not let it have the bytes
				// until the stream really is closed.
				cancel()
				select {
				case <-held.closed:
				case <-time.After(arrival):
					t.Error("the cancelled context did not close the relay stream")
				}
			}

			return held, nil
		},
	}

	a, err := al.open(ctx, rly.creds())
	if err == nil {
		permitErr := a.Permit(a.Relayed())
		_ = a.Close()
		t.Fatalf("open returned an allocation whose stream the cancelled context had already closed; "+
			"Permit on it says: %v", permitErr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want it to name the cancelled context", err)
	}
	if !strings.Contains(err.Error(), rly.host) {
		t.Errorf("error = %v, want it to name the relay address %s", err, rly.host)
	}
}

// TestRelayTarget: the port is 443 unless the caller named one, which is what
// lets these tests point the same code at a loopback relay, and the name the
// certificate is verified against is the host without it.
func TestRelayTarget(t *testing.T) {
	cases := []struct {
		host, addr, serverName string
	}{
		{DefaultRelayHost, DefaultRelayHost + ":443", DefaultRelayHost},
		{"", DefaultRelayHost + ":443", DefaultRelayHost},
		{"127.0.0.1:51820", "127.0.0.1:51820", "127.0.0.1"},
		{"relay.example:8443", "relay.example:8443", "relay.example"},
	}
	for _, c := range cases {
		addr, serverName := relayTarget(c.host)
		if addr != c.addr || serverName != c.serverName {
			t.Errorf("relayTarget(%q) = %q, %q, want %q, %q", c.host, addr, serverName, c.addr, c.serverName)
		}
	}
}

// TestRelayTLSConfig: the name is verified, the floor is TLS 1.2, and
// verification is on. The integration tests above reach a relay whose
// certificate they had to trust first, which is the same assertion from the
// other side.
func TestRelayTLSConfig(t *testing.T) {
	cfg := relayTLSConfig(DefaultRelayHost)
	if cfg.ServerName != DefaultRelayHost {
		t.Errorf("ServerName = %q, want %q", cfg.ServerName, DefaultRelayHost)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %#04x, want TLS 1.2 (%#04x)", cfg.MinVersion, tls.VersionTLS12)
	}
	if cfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify is set")
	}
	if cfg.RootCAs != nil {
		t.Error("RootCAs is set, want the system trust store on the live path")
	}
}

// The live allocation gate is in live_test.go, in the external test package: it
// needs pkg/rlycreds, which imports this package, so no file in package rlymesh
// can reach it.
