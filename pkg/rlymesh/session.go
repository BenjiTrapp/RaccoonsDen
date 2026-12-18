//go:build relayalt

/*
 *  Copyright (c) 2023 Neil Alexander
 *
 *  This Source Code Form is subject to the terms of the Mozilla Public
 *  License, v. 2.0. If a copy of the MPL was not distributed with this
 *  file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

// Adapted from pkg/yggmesh/session.go, itself adapted from
// github.com/yggdrasil-network/yggquic: QUIC over a packet connection, turning
// it into reliable streams so libp2p's standard upgrader can put the
// private-network key, Noise and yamux on top unchanged. Here the packet
// connection is a TURN allocation on a public relay rather than an overlay
// node.
//
// Kept from pkg/yggmesh/session.go, which is where the reasoning for each of
// these lives: one cached session per remote key, with a second session to the
// same key displacing the first from the cache but not tearing it down under
// its open streams; concurrent dials to one key sharing a single handshake; a
// dead cached session retried exactly once; and the peer's certificate
// compared as key bytes rather than against a certificate authority.
//
// Changes from pkg/yggmesh/session.go:
//   - A dial takes the remote's relayed address and its key separately,
//     because a relayed address is allocated by the relay and says nothing
//     about who answers on it. The overlay's address IS the key, so upstream
//     reads the key off the connection; here the accepting side reads it off
//     the certificate instead.
//   - A dial installs the relay permission for the remote before the first
//     QUIC packet. The overlay has no equivalent step.
//   - The path-discovery wait, the lookup logger and the caller lookups are
//     gone: a relayed address needs no routing, so there is no path to wait
//     for and no handshake retry built on one.
//   - Accept hands out streams directly instead of building independent
//     net.Listeners. There is one allocation and one datagram path, so there
//     is nothing per-peer to listen on.
//   - The allocation under the session belongs to the caller: Close takes down
//     the QUIC layer and leaves the allocation open, because how long a relay
//     allocation is held is a posture decision made above this.
//   - The retry-once decision is a named function, so the policy can be
//     asserted without reaching the race it exists for.

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// keySize is the length of an ed25519 public key.
const keySize = ed25519.PublicKeySize

// errVerify is the QUIC application error code a failed peer check closes
// with.
const errVerify quic.ApplicationErrorCode = 1

// initialPacketSize is the datagram size QUIC starts at. It is a measurement,
// not QUIC's own 1200-byte minimum repeated by coincidence: 2000 datagrams of
// 1200 bytes through the live relay arrived with 0.0 % loss
// (docs/superpowers/specs/2026-11-05-gjallarhorn-teams-relay-transport-design.md,
// §Measurements), which makes it the largest size this path is known to carry.
const initialPacketSize = 1200

// Session runs QUIC over one relayed datagram path, so a TURN allocation
// yields the reliable streams everything above it expects.
type Session struct {
	ctx    context.Context
	cancel context.CancelFunc

	alloc *Alloc
	self  ed25519.PublicKey

	tr      *quic.Transport
	ln      *quic.Listener
	tlsConf *tls.Config
	qConf   *quic.Config

	incoming chan net.Conn

	mu     sync.Mutex
	closed bool
	conns  map[string]*quic.Conn   // the cached session per remote key
	live   map[*quic.Conn]struct{} // every open session, cached or displaced
	dials  map[string]chan struct{}
}

// NewSession starts QUIC on the allocation a. self is this node's identity:
// each side presents a certificate carrying its Ed25519 key and is identified
// by that key alone, because a relayed address is a rendezvous point on
// Microsoft's infrastructure and there is no authority that could vouch for
// who is behind one.
//
// idle is QUIC's idle timeout. The allocation stays the caller's — Close takes
// down the QUIC layer and leaves a open.
func NewSession(a *Alloc, self ed25519.PrivateKey, idle time.Duration) (*Session, error) {
	if a == nil {
		return nil, errors.New("rlymesh: session: no allocation")
	}
	if len(self) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("rlymesh: session: private key is %d bytes, want %d", len(self), ed25519.PrivateKeySize)
	}
	if idle < 0 {
		return nil, fmt.Errorf("rlymesh: session: idle timeout must not be negative, got %v", idle)
	}
	cert, err := sessionCert(self)
	if err != nil {
		return nil, err
	}
	s := &Session{
		alloc: a,
		self:  self.Public().(ed25519.PublicKey),
		tr:    &quic.Transport{Conn: quietConn{a.PacketConn()}},
		tlsConf: &tls.Config{
			Certificates: []tls.Certificate{cert},
			// The dialled side needs the dialler's key too, and nothing but a
			// client certificate carries it: the relayed address it sees from
			// is the relay's, not the peer's.
			ClientAuth: tls.RequireAnyClientCert,
			// Neither side has a chain to verify or a name to match. verifyPeer
			// and peerKey do the checking instead.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			// ServerName is deliberately left empty, which is where this
			// departs from pkg/yggmesh/session.go: that sets it to the peer's
			// key in hex. Nothing verifies it here, and a QUIC ClientHello
			// travels in an Initial packet whose protection is derived from
			// the connection ID — readable by anything on the path, the relay
			// included. A 64-character key in it would be a distinctive mark
			// in the one payload this transport asks Microsoft to forward.
			// quic-go fills it with the relayed IP instead, which is the
			// address being dialled and is shared by every allocation on that
			// relay; nothing here keeps per-host TLS state, so sharing it
			// costs nothing.
		},
		qConf: &quic.Config{
			MaxIdleTimeout:    idle,
			InitialPacketSize: initialPacketSize,
			// Probing for a larger packet measures the leg to the relay, which
			// is not the leg that drops: past the relay is another network
			// entirely. A successful probe would raise the size on evidence
			// that does not apply, and a failed one costs a stall.
			DisablePathMTUDiscovery: true,
		},
		incoming: make(chan net.Conn),
		conns:    map[string]*quic.Conn{},
		live:     map[*quic.Conn]struct{}{},
		dials:    map[string]chan struct{}{},
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if s.ln, err = s.tr.Listen(s.tlsConf, s.qConf); err != nil {
		s.cancel()
		_ = s.tr.Close()

		return nil, fmt.Errorf("rlymesh: session listen: %w", err)
	}
	go s.acceptConns()

	return s, nil
}

// quietConn is the relayed conn as quic-go wants to find it. quic-go probes a
// PacketConn for SetReadBuffer and SetWriteBuffer and, not finding them,
// writes "connection doesn't allow setting of receive buffer size. Not a
// *net.UDPConn?" and a link to its own wiki to the standard logger
// (sys_conn.go:55-75) — on the agent's console, naming the library it is built
// on, for a condition that is not a fault. There is no socket to size here:
// the datagrams are framed on the TLS stream under the TURN client, whose
// buffers belong to that stream. So the size is accepted and discarded.
type quietConn struct {
	net.PacketConn
}

func (quietConn) SetReadBuffer(int) error  { return nil }
func (quietConn) SetWriteBuffer(int) error { return nil }

// sessionCert is the certificate a session presents: self-signed, carrying
// nothing but the node's own Ed25519 key, because the key is the whole
// identity. Nothing verifies the subject, the validity window or the issuer,
// so the template says as little as it can get away with.
func sessionCert(priv ed25519.PrivateKey) (tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("rlymesh: session certificate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hex.EncodeToString(pub)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(100 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("rlymesh: create session certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("rlymesh: parse session certificate: %w", err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// peerKey returns the Ed25519 key the peer of qc proved it holds. There is no
// address to cross-check it against, which is the difference from the overlay
// transport: a relayed address was handed out by the relay and names nobody.
// TLS's CertificateVerify is what makes the key a proof rather than a claim.
func peerKey(qc *quic.Conn) (ed25519.PublicKey, error) {
	certs := qc.ConnectionState().TLS.PeerCertificates
	if len(certs) != 1 {
		return nil, fmt.Errorf("rlymesh: peer presented %d certificates, want 1", len(certs))
	}
	key, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("rlymesh: peer certificate carries a %T, want an ed25519 key", certs[0].PublicKey)
	}

	return key, nil
}

// verifyPeer checks that the peer of qc proved it holds want. Neither key goes
// into the error: a public key is not a secret, but an error that quotes one
// puts a mesh identity in whatever collects logs on the host.
func verifyPeer(qc *quic.Conn, want ed25519.PublicKey) error {
	got, err := peerKey(qc)
	if err != nil {
		return err
	}
	if !got.Equal(want) {
		return errors.New("rlymesh: the peer presented a different key from the one dialled")
	}

	return nil
}

// acceptConns takes inbound sessions for the life of the Session. Every peer
// arrives on the one allocation, so this is the only place an inbound session
// is recognised, and the key on the certificate is what it is filed under.
func (s *Session) acceptConns() {
	for {
		qc, err := s.ln.Accept(s.ctx)
		if err != nil {
			return
		}
		key, err := peerKey(qc)
		if err != nil {
			_ = qc.CloseWithError(errVerify, "")

			continue
		}
		if s.store(key, qc) {
			go s.acceptStreams(key, qc)
		}
	}
}

// store caches qc as the session to key, replacing (not closing) an older one:
// the older one may still carry open streams. Both stay in live, so Close
// reaches a displaced session too. It reports false, having closed qc, once
// the session layer is closed.
func (s *Session) store(key ed25519.PublicKey, qc *quic.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = qc.CloseWithError(0, "")

		return false
	}
	s.conns[string(key)] = qc
	s.live[qc] = struct{}{}

	return true
}

// forget drops qc from the cache if it is still the session to key.
func (s *Session) forget(key ed25519.PublicKey, qc *quic.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[string(key)] == qc {
		delete(s.conns, string(key))
	}
}

// drop removes a session that has ended from the cache and from live.
func (s *Session) drop(key ed25519.PublicKey, qc *quic.Conn) {
	s.forget(key, qc)
	s.mu.Lock()
	delete(s.live, qc)
	s.mu.Unlock()
}

// acceptStreams runs for the whole life of every stored session.
func (s *Session) acceptStreams(key ed25519.PublicKey, qc *quic.Conn) {
	defer s.drop(key, qc)
	for {
		st, err := qc.AcceptStream(s.ctx)
		if err != nil {
			return
		}
		select {
		case s.incoming <- &stream{Stream: st, conn: qc}:
		case <-qc.Context().Done():
			st.CancelRead(0)
			st.CancelWrite(0)

			return
		case <-s.ctx.Done():
			return
		}
	}
}

// conn returns the session to key, dialling one to remote if there is none.
// cached reports whether it was already open.
func (s *Session) conn(ctx context.Context, remote *net.UDPAddr, key ed25519.PublicKey) (qc *quic.Conn, cached bool, err error) {
	k := string(key)
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()

			return nil, false, net.ErrClosed
		}
		if qc := s.conns[k]; qc != nil && qc.Context().Err() == nil {
			s.mu.Unlock()

			return qc, true, nil
		}
		wait, dialling := s.dials[k]
		if !dialling {
			done := make(chan struct{})
			s.dials[k] = done
			s.mu.Unlock()
			qc, err := s.handshake(ctx, remote, key)
			s.mu.Lock()
			delete(s.dials, k)
			s.mu.Unlock()
			close(done)

			return qc, false, err
		}
		s.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// handshake opens a session to the peer holding key at remote.
func (s *Session) handshake(ctx context.Context, remote *net.UDPAddr, key ed25519.PublicKey) (*quic.Conn, error) {
	// The permission comes before the first QUIC packet. The relay discards
	// everything it has no permission for (RFC 8656 §9), so a handshake
	// started without one has nothing to carry it.
	//
	// pion would install the permission as a side effect of quic-go's own
	// first WriteTo, so this is not what makes the dial work. What it buys is
	// attribution: a relay that refuses to pair us with this peer fails the
	// dial and names the peer, instead of surfacing as a write error inside
	// quic-go's send path and then as a handshake that timed out for no stated
	// reason. Getting that diagnosis wrong is what cost the spike a day — see
	// Alloc.Permit.
	if err := s.alloc.Permit(remote); err != nil {
		return nil, err
	}
	qc, err := s.tr.Dial(ctx, remote, s.tlsConf, s.qConf)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: session handshake with %s: %w", remote, err)
	}
	if err := verifyPeer(qc, key); err != nil {
		_ = qc.CloseWithError(errVerify, "")

		return nil, err
	}
	if !s.store(key, qc) {
		return nil, net.ErrClosed
	}
	go s.acceptStreams(key, qc)

	return qc, nil
}

// retryOnce reports whether a failed stream open earns another attempt. Only a
// cached session does: one that was just dialled and still cannot carry a
// stream is broken, not stale. Only the first failure does, so a peer that
// accepts sessions and refuses every stream cannot keep a dial spinning. And a
// dial whose context is done is over whatever the session did.
func retryOnce(cached bool, attempt int, ctxErr error) bool {
	return cached && attempt == 0 && ctxErr == nil
}

// Dial opens a stream to the peer holding key at remote, which is that peer's
// relayed address: where the relay will accept traffic for it, not where it
// is.
//
// The returned net.Conn is one QUIC stream. Opening it does not reach the peer
// by itself — QUIC announces a stream with its first frame — so a caller that
// writes nothing is never accepted on the other side.
func (s *Session) Dial(ctx context.Context, remote *net.UDPAddr, key ed25519.PublicKey) (net.Conn, error) {
	if remote == nil {
		return nil, errors.New("rlymesh: dial: no remote address")
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("rlymesh: dial: peer key is %d bytes, want %d", len(key), keySize)
	}
	if key.Equal(s.self) {
		return nil, errors.New("rlymesh: dial: cannot dial this node's own key")
	}
	// A cached session may have died since it was cached, so a failure on a
	// cached one earns exactly one more attempt. A failure on a freshly
	// dialled session, or on the second attempt, is final.
	for attempt := 0; ; attempt++ {
		qc, cached, err := s.conn(ctx, remote, key)
		if err != nil {
			return nil, err
		}
		st, err := qc.OpenStreamSync(ctx)
		if err == nil {
			return &stream{Stream: st, conn: qc}, nil
		}
		s.forget(key, qc)
		if !retryOnce(cached, attempt, ctx.Err()) {
			return nil, fmt.Errorf("rlymesh: open stream to %s: %w", remote, err)
		}
	}
}

// Accept returns the next inbound stream, from any peer. There is one
// allocation and one datagram path, so there is nothing per-peer to listen on
// and no per-peer listener to hand out; the stream's RemoteAddr is the peer's
// relayed address, and its identity was checked when its session was accepted.
func (s *Session) Accept(ctx context.Context) (net.Conn, error) {
	select {
	case c := <-s.incoming:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Close takes down every session — displaced ones included — then the listener
// and the QUIC transport. The allocation under it is left open: it belongs to
// the caller, which decides how long a relay allocation is held.
//
// The peers are told. The allocation is still up at this point, so a
// CONNECTION_CLOSE can still reach them, and a peer that is told stops holding
// its side open instead of waiting out an idle timeout against an address the
// relay has already forgotten.
//
// Closing twice is not an error: the transport above this has more than one
// path to it.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()

		return nil
	}
	s.closed = true
	live := s.live
	s.conns = map[string]*quic.Conn{}
	s.live = map[*quic.Conn]struct{}{}
	s.mu.Unlock()

	s.cancel()
	for qc := range live {
		_ = qc.CloseWithError(0, "")
	}
	// Both go down even if the first complains. They are separate things —
	// the listener's accept loop and the transport's read loop — and a
	// transport left up would leave the read deadline quic.Transport.Close
	// sets on the allocation in place, on an allocation the caller still owns.
	err := s.ln.Close()
	// quic.Transport.Close only breaks its own read loop here, with a read
	// deadline it then clears again, because the conn is not one it created.
	// The allocation comes out of this usable.
	if trErr := s.tr.Close(); err == nil {
		err = trErr
	}
	if err != nil {
		return fmt.Errorf("rlymesh: close session: %w", err)
	}

	return nil
}

// stream is one QUIC stream as a net.Conn.
type stream struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Close closes both directions; quic.Stream.Close alone only ends the write
// side.
func (s *stream) Close() error {
	err := s.Stream.Close()
	s.Stream.CancelRead(0)

	return err
}
