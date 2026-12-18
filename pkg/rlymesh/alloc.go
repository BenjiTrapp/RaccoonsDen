//go:build relayalt

package rlymesh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

// DefaultRelayHost is the Teams relay front end. It answers TURN behind TLS on
// 443, which is the whole point of this transport: the one port every egress
// filter allows, carrying a TLS session to a Microsoft host that a corporate
// network has no reason to find interesting.
const DefaultRelayHost = "worldaz.relay.teams.microsoft.com"

// relayPort is where the relay answers. 443 is not a fallback from TURN's own
// 3478 — it is the port we came for.
const relayPort = "443"

// quietLogs keeps pion silent. Its default factory writes to stderr at error
// level and raises that to trace for anything in PION_LOG_TRACE, so a stray
// environment variable would otherwise have this transport narrate its own
// TURN exchange on the operator's console.
var quietLogs = &logging.DefaultLoggerFactory{
	DefaultLogLevel: logging.LogLevelDisabled,
	Writer:          io.Discard,
}

// Alloc is one TURN allocation on the relay: a relayed address peers send to,
// and the packet conn their traffic arrives on.
type Alloc struct {
	client  *turn.Client
	conn    net.PacketConn // the relayed conn; pion keeps the allocation refreshed under it
	stream  net.Conn       // the TLS stream every TURN message is framed on
	relayed *net.UDPAddr

	closeOnce sync.Once
	closeErr  error
}

// allocator opens one allocation. host and rootCAs exist so a test can point
// it at a local TURN server, in the shape pkg/rlycreds' CredsFetcher already
// uses; rootCAs is the only thing a test changes about the live configuration.
type allocator struct {
	host    string
	rootCAs *x509.CertPool // nil is the system trust store

	// dial opens the stream to the relay. nil is the live dialler; a test
	// replaces it to hold the relay's answers at a chosen moment, which is the
	// only way to pin the window between a granted allocation and the teardown
	// open registers against ctx.
	dial func(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, error)
}

// Allocate opens one UDP allocation on host — DefaultRelayHost unless the
// caller names another — with the credential c.
func Allocate(ctx context.Context, host string, c *Creds) (*Alloc, error) {
	return (&allocator{host: host}).open(ctx, c)
}

// relayTarget returns the address to dial and the name the certificate is
// verified against. A host that already carries a port is dialled as given,
// which is what lets a test aim this at a relay on loopback; anything else
// gets 443.
func relayTarget(host string) (addr, serverName string) {
	if host == "" {
		host = DefaultRelayHost
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return host, h
	}

	return net.JoinHostPort(host, relayPort), host
}

// relayTLSConfig is the configuration for the connection to the relay. The
// certificate is verified: this is a real Microsoft host with a real
// certificate, and skipping that would hand the whole mesh to any middlebox
// that fancied re-signing the session.
func relayTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}
}

// dialRelay opens the TLS stream the TURN messages are framed on.
func dialRelay(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, error) {
	return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", addr)
}

func (al *allocator) open(ctx context.Context, c *Creds) (*Alloc, error) {
	if c == nil || c.Username == "" || c.Password == "" {
		return nil, errors.New("rlymesh: allocate: no credential")
	}
	addr, serverName := relayTarget(al.host)

	cfg := relayTLSConfig(serverName)
	cfg.RootCAs = al.rootCAs

	dial := al.dial
	if dial == nil {
		dial = dialRelay
	}
	stream, err := dial(ctx, addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: dial relay %s: %w", addr, err)
	}
	// pion's Allocate takes no context and gives up only when its own
	// retransmission schedule runs out: seven retransmissions at a doubling
	// interval capped at 1.6s, so 7.8s per transaction and twice that for an
	// allocation that has to authenticate. Closing the stream underneath it is
	// the only way ctx can bound it: the next retransmission then fails to
	// write and the transaction ends within one interval.
	//
	// The stop() this returns is not a symmetric undo. It can only call off a
	// teardown that has not started, so it is checked rather than discarded
	// below: a ctx that finishes while the allocation is being granted closes
	// the stream anyway, and the allocation that comes back on top of it is
	// already dead.
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stop()

	client, err := turn.NewClient(&turn.ClientConfig{
		// The server address is a label, not a route: STUNConn.WriteTo ignores
		// the destination it is handed and writes every byte to the stream we
		// just dialled (stun_conn.go:96). pion still insists on an address it
		// can resolve.
		TURNServerAddr: addr,
		Conn:           turn.NewSTUNConn(stream),
		Username:       c.Username,
		Password:       c.Password,
		// pion replaces this with the realm from the relay's own 401
		// (client.go:274). It is passed because it is the realm we were
		// issued, quote characters and all, not because pion needs it.
		Realm:         c.Realm,
		LoggerFactory: quietLogs,
	})
	if err != nil {
		_ = stream.Close()

		return nil, fmt.Errorf("rlymesh: turn client for %s: %w", addr, err)
	}
	// Listen is what demultiplexes the relay's answers; without it every
	// transaction below would wait out its retransmissions and fail.
	if err := client.Listen(); err != nil {
		client.Close()
		_ = stream.Close()

		return nil, fmt.Errorf("rlymesh: listen on %s: %w", addr, err)
	}

	conn, err := client.Allocate()
	if err != nil {
		client.Close()
		_ = stream.Close()
		// A cancelled ctx surfaces here as whatever pion noticed first when the
		// stream went away, which is not the diagnosis the caller wants.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("rlymesh: allocate on %s: %w", addr, ctxErr)
		}

		return nil, fmt.Errorf("rlymesh: allocate on %s: %w", addr, err)
	}

	// unwind releases everything open at this point, newest first: the
	// allocation's deallocating refresh has to reach the relay before the
	// stream carrying it goes away.
	unwind := func() {
		_ = conn.Close()
		client.Close()
		_ = stream.Close()
	}

	relayed, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		unwind()

		return nil, fmt.Errorf("rlymesh: allocate on %s: relayed address is %T, not a udp address", addr, conn.LocalAddr())
	}

	// stop() reports whether it called off the teardown. False means ctx
	// finished while the relay was granting this allocation and the stream has
	// already been closed under it: the handle would be dead on arrival, and
	// every later Permit and read would fail with "use of closed network
	// connection" instead of naming the cancellation. ctx.Err() is necessarily
	// set here — nothing else calls stop before this point.
	if !stop() {
		unwind()

		return nil, fmt.Errorf("rlymesh: allocate on %s: %w", addr, ctx.Err())
	}

	return &Alloc{client: client, conn: conn, stream: stream, relayed: relayed}, nil
}

// Relayed returns this side's relayed address — the one a peer sends to, and
// the one to hand a peer out of band. The copy is deliberate: pion hands out
// the allocation's own address, and a caller that edited it would rewrite
// where the allocation believes it lives.
func (a *Alloc) Relayed() *net.UDPAddr {
	return &net.UDPAddr{
		IP:   append(net.IP(nil), a.relayed.IP...),
		Port: a.relayed.Port,
		Zone: a.relayed.Zone,
	}
}

// PacketConn returns the relayed connection: reads deliver what permitted
// peers sent, writes go to a peer's relayed address. This is what the QUIC
// transport runs on.
func (a *Alloc) PacketConn() net.PacketConn {
	return a.conn
}

// Permit installs the TURN permission for peer. Until it is in place the relay
// discards everything peer sends to this allocation (RFC 8656 §9) — silently,
// which is what makes a missing permission look like a relay that refuses to
// pair two allocations at all.
//
// The zero-length write IS the mechanism, not a trick to save a packet. pion
// has no call that installs a permission and then keeps it: it creates one
// lazily on the first WriteTo to an address
// (internal/client/udp_conn.go:152-180), and that path is also the only one
// that records the peer in the allocation's permission map, which the client's
// own timer walks every 120 seconds to refresh. turn.Client.CreatePermission
// looks like the direct route, but it sends the request without recording
// anything, so the permission it installs expires after five minutes and is
// never renewed.
//
// The cost is that peer sees a zero-length datagram once it has permitted us
// in turn, so readers have to tolerate an empty read.
func (a *Alloc) Permit(peer *net.UDPAddr) error {
	if peer == nil {
		return errors.New("rlymesh: permit: no peer address")
	}
	if _, err := a.conn.WriteTo(nil, peer); err != nil {
		return fmt.Errorf("rlymesh: permit %s: %w", peer, err)
	}

	return nil
}

// Close releases the allocation and then the stream under it, in that order:
// the refresh that deallocates has to reach the relay before the stream
// carrying it goes away. Closing twice is not an error — the transport above
// this has more than one path to it.
func (a *Alloc) Close() error {
	a.closeOnce.Do(func() {
		if err := a.conn.Close(); err != nil {
			a.closeErr = fmt.Errorf("rlymesh: release allocation %s: %w", a.relayed, err)
		}
		a.client.Close()
		if err := a.stream.Close(); err != nil && a.closeErr == nil {
			a.closeErr = fmt.Errorf("rlymesh: close relay stream: %w", err)
		}
	})

	return a.closeErr
}
