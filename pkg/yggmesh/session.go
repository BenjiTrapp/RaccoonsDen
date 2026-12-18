//go:build meshalt

/*
 *  Copyright (c) 2023 Neil Alexander
 *
 *  This Source Code Form is subject to the terms of the Mozilla Public
 *  License, v. 2.0. If a copy of the MPL was not distributed with this
 *  file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

// Adapted from github.com/yggdrasil-network/yggquic: QUIC over the overlay's
// packet connection, turning it into reliable streams. Not taken as a
// dependency so that this package controls which quic-go API it calls.
//
// Changes from upstream: one cached session per remote key, with a second
// session to the same key (both sides dialling at once) displacing the first
// from the cache but not tearing it down under its open streams (it ends when
// it idles out, or at Close); concurrent dials to one key share a single
// handshake; a dead cached session is retried exactly once; a dial waits,
// within its context, for the overlay to know a path to the key before the
// handshake starts, and a handshake that times out is retried exactly once;
// a node that looked this one up is looked up in turn until there is a path
// back to it, so its session init can be answered;
// the remote certificate is compared as key bytes; and Listener hands out
// independent listeners.

package yggmesh

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Arceliar/ironwood/network"
	iwt "github.com/Arceliar/ironwood/types"
	"github.com/quic-go/quic-go"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// errVerify is the QUIC application error code for a failed peer check.
const errVerify quic.ApplicationErrorCode = 1

type session struct {
	ctx    context.Context
	cancel context.CancelFunc
	self   ed25519.PublicKey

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

	core     *core.Core
	pathMu   sync.Mutex
	pathWait map[string]map[chan struct{}]struct{} // closed when a path to the key is found
	callers  map[string]time.Time                  // nodes that looked this one up, and when
	// recorded, when set, is called with each caller lookupCalled records.
	// Tests use it to see the real lookup hook fire.
	recorded atomic.Pointer[func(from ed25519.PublicKey)]
}

func newSession(c *core.Core, cert tls.Certificate, idle time.Duration) (*session, error) {
	s := &session{
		self: c.PublicKey(),
		tr:   &quic.Transport{Conn: c},
		tlsConf: &tls.Config{
			Certificates:       []tls.Certificate{cert},
			ClientAuth:         tls.RequireAnyClientCert,
			InsecureSkipVerify: true, // the peer is checked against its overlay address instead
			MinVersion:         tls.VersionTLS13,
		},
		qConf: &quic.Config{
			MaxIdleTimeout:          idle,
			InitialPacketSize:       uint16(c.MTU()),
			DisablePathMTUDiscovery: true,
		},
		incoming: make(chan net.Conn),
		conns:    map[string]*quic.Conn{},
		live:     map[*quic.Conn]struct{}{},
		dials:    map[string]chan struct{}{},
		core:     c,
		pathWait: map[string]map[chan struct{}]struct{}{},
		callers:  map[string]time.Time{},
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	var err error
	if s.ln, err = s.tr.Listen(s.tlsConf, s.qConf); err != nil {
		s.cancel()
		_ = s.tr.Close()
		return nil, fmt.Errorf("ovl: session listen: %w", err)
	}
	c.SetPathNotify(s.pathFound)
	// The lookup logger is a debug API. Upstream deliberately keeps it
	// unstable and owes it no compatibility. It is used anyway because this is
	// how the responder of a new session learns who is about to open one (see
	// lookupForCallers), and nothing supported tells it:
	//   - Inbound packets do not. ironwood's encrypted layer holds the
	//     dialler's QUIC packets at the dialler until this side's session ack
	//     reaches it. That ack waits behind this side's lookup for a path back,
	//     and that lookup is the step that fails. The init packet that does
	//     arrive carries no data and never surfaces through ReadFrom. Measured:
	//     in every failing run, ReadFrom here returned 0 packets from the
	//     dialler.
	//   - The session list (GetSessions) data-races inside ironwood.
	//   - The configured peerings do not include a node two hops away.
	// TestDial_TwoHopsFromTheRoot guards this, in two parts:
	//   - It asserts outright that B's hook recorded a lookup for B with A as
	//     the sender (session.recorded). That check fails on every run if the
	//     hook stops firing or changes what it reports. It does not depend on
	//     routing luck.
	//   - Its dial measures the hook's effect: 0/40 failures with the hook,
	//     about 25/40 (62%) without it. Alone that would miss a dead hook in
	//     about 4 runs of 10, which is why the first check exists.
	// The way off this API is the upstream fix: a lost lookup that is resent,
	// or an ack that is not stranded by one.
	c.PacketConn.PacketConn.Debug.SetDebugLookupLogger(func(l network.DebugLookupInfo) {
		s.lookupCalled(l.Key, l.Target)
	})
	go s.acceptConns()
	go s.lookupForCallers()
	return s, nil
}

// verifyPeer checks that the certificate qc's peer presented is for want.
func verifyPeer(qc *quic.Conn, want ed25519.PublicKey) error {
	certs := qc.ConnectionState().TLS.PeerCertificates
	if len(certs) != 1 {
		return fmt.Errorf("ovl: peer presented %d certificates, want 1", len(certs))
	}
	got, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok || !got.Equal(want) {
		return errors.New("ovl: peer certificate does not match its address")
	}
	return nil
}

func (s *session) acceptConns() {
	for {
		qc, err := s.ln.Accept(s.ctx)
		if err != nil {
			return
		}
		remote, ok := qc.RemoteAddr().(iwt.Addr)
		if !ok {
			_ = qc.CloseWithError(errVerify, "")
			continue
		}
		key := ed25519.PublicKey(remote)
		if verifyPeer(qc, key) != nil {
			_ = qc.CloseWithError(errVerify, "")
			continue
		}
		if s.store(key, qc) {
			go s.acceptStreams(key, qc)
		}
	}
}

// store caches qc as the session to key, replacing (not closing) an older
// one: the older one may still carry open streams. Both stay in live, so
// closeSessions reaches a displaced session too. It reports false, having
// closed qc, once the session layer is closed.
func (s *session) store(key ed25519.PublicKey, qc *quic.Conn) bool {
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
func (s *session) forget(key ed25519.PublicKey, qc *quic.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[string(key)] == qc {
		delete(s.conns, string(key))
	}
}

// drop removes a session that has ended from the cache and from live.
func (s *session) drop(key ed25519.PublicKey, qc *quic.Conn) {
	s.forget(key, qc)
	s.mu.Lock()
	delete(s.live, qc)
	s.mu.Unlock()
}

// acceptStreams runs for the whole life of every stored session.
func (s *session) acceptStreams(key ed25519.PublicKey, qc *quic.Conn) {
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

// conn returns the session to key, dialling one if there is none. cached
// reports whether it was already open.
func (s *session) conn(ctx context.Context, key ed25519.PublicKey) (qc *quic.Conn, cached bool, err error) {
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
			qc, err := s.handshake(ctx, key)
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

// pathFound runs on the overlay node's actor whenever it learns a path to key,
// so it only wakes the waiters.
func (s *session) pathFound(key ed25519.PublicKey) {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()
	for ch := range s.pathWait[string(key)] {
		close(ch)
	}
	delete(s.pathWait, string(key))
}

func (s *session) pathKnown(key ed25519.PublicKey) bool {
	for _, p := range s.core.GetPaths() {
		if key.Equal(p.Key) {
			return true
		}
	}
	return false
}

// pathLookupInterval is how often a lookup is resent while waiting: the
// overlay throttles lookups to a key to one a second and does not resend a
// lost one by itself.
const pathLookupInterval = time.Second

// awaitPath waits, as long as ctx allows, for the overlay to know a path to
// key. Until then a packet is held behind a path lookup, and a QUIC handshake
// started now spends its timeout on path discovery rather than on the peer.
func (s *session) awaitPath(ctx context.Context, key ed25519.PublicKey) error {
	ch := make(chan struct{})
	k := string(key)
	s.pathMu.Lock()
	if s.pathWait[k] == nil {
		s.pathWait[k] = map[chan struct{}]struct{}{}
	}
	s.pathWait[k][ch] = struct{}{}
	s.pathMu.Unlock()
	defer func() {
		s.pathMu.Lock()
		delete(s.pathWait[k], ch)
		if len(s.pathWait[k]) == 0 {
			delete(s.pathWait, k)
		}
		s.pathMu.Unlock()
	}()

	// Registered before checking, so a path found in between is not missed.
	if s.pathKnown(key) {
		return nil
	}
	t := time.NewTicker(pathLookupInterval)
	defer t.Stop()
	for {
		s.core.SendLookup(key)
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("ovl: no path to the peer: %w", ctx.Err())
		case <-s.ctx.Done():
			return net.ErrClosed
		case <-t.C:
		}
	}
}

// callerWindow is how long a node that looked this one up is looked up in
// turn. It matches the overlay's path timeout, which is also how long it holds
// a reply queued for a node it has no path to; after that a lookup delivers
// nothing.
const callerWindow = time.Minute

// maxCallers caps how many callers are looked up at once. A lookup's source
// is not signed, so a member of the group could name any number of keys.
// Callers beyond the cap are ignored until entries expire or find a path.
const maxCallers = 64

// lookupCalled records a node that looked this one up: it is about to open a
// session here, and this side will need a path back to answer it. It runs on
// the overlay router's actor for every lookup the router handles, so it only
// records.
func (s *session) lookupCalled(from, target ed25519.PublicKey) {
	if !target.Equal(s.self) || from.Equal(s.self) {
		return
	}
	s.pathMu.Lock()
	_, known := s.callers[string(from)]
	if !known && len(s.callers) >= maxCallers {
		s.pathMu.Unlock()
		return
	}
	s.callers[string(from)] = time.Now()
	s.pathMu.Unlock()
	if f := s.recorded.Load(); f != nil {
		(*f)(from)
	}
}

// lookupForCallers looks up, once a second, a path back to every node that
// looked this one up in the last callerWindow and that it has no path to yet.
// It covers the responder of a session, where waiting in awaitPath cannot
// help: the overlay answers a peer's first session init with an ack queued
// behind a single path lookup. If that lookup goes unanswered, as it did on
// most dials from the tree root to a node two hops away, the ack is never
// sent. The peer's retries repeat the same init, which the overlay drops as
// not newer, so nothing on this side triggers another lookup, and the peer
// stays shut out. Looking up again lets the queued ack go.
//
// Callers are learned from the lookup logger, not from the session list: the
// overlay's session list reads per-session counters without synchronisation.
func (s *session) lookupForCallers() {
	t := time.NewTicker(pathLookupInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		var keys []ed25519.PublicKey
		s.pathMu.Lock()
		for k, at := range s.callers {
			if time.Since(at) > callerWindow {
				delete(s.callers, k)
				continue
			}
			keys = append(keys, ed25519.PublicKey(k))
		}
		s.pathMu.Unlock()
		if len(keys) == 0 {
			continue
		}
		known := map[string]bool{}
		for _, p := range s.core.GetPaths() {
			known[string(p.Key)] = true
		}
		for _, k := range keys {
			if known[string(k)] {
				s.pathMu.Lock()
				delete(s.callers, string(k))
				s.pathMu.Unlock()
				continue
			}
			s.core.SendLookup(k)
		}
	}
}

// handshake opens a session to key once the overlay has a path to it. A
// handshake that still times out gets exactly one more attempt, again once a
// path is known. It does not wait for a new notify first: the overlay sends
// none for a path that has not changed, so that wait would only run out ctx.
func (s *session) handshake(ctx context.Context, key ed25519.PublicKey) (*quic.Conn, error) {
	if err := s.awaitPath(ctx, key); err != nil {
		return nil, err
	}
	qc, err := s.handshakeOnce(ctx, key)
	var ne net.Error
	if err == nil || ctx.Err() != nil || !errors.As(err, &ne) || !ne.Timeout() {
		return qc, err
	}
	if err := s.awaitPath(ctx, key); err != nil {
		return nil, err
	}
	return s.handshakeOnce(ctx, key)
}

func (s *session) handshakeOnce(ctx context.Context, key ed25519.PublicKey) (*quic.Conn, error) {
	tc := s.tlsConf.Clone()
	tc.ServerName = hex.EncodeToString(key)
	qc, err := s.tr.Dial(ctx, iwt.Addr(key), tc, s.qConf)
	if err != nil {
		return nil, fmt.Errorf("ovl: session handshake: %w", err)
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

func (s *session) dial(ctx context.Context, key ed25519.PublicKey) (net.Conn, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("ovl: key is %d bytes, want %d", len(key), keySize)
	}
	if key.Equal(s.self) {
		return nil, errors.New("ovl: cannot dial self")
	}
	// A cached session may have died since it was cached, so a failure on a
	// cached one earns exactly one more attempt. A failure on a freshly dialled
	// session, or on the second attempt, is final.
	for attempt := 0; ; attempt++ {
		qc, cached, err := s.conn(ctx, key)
		if err != nil {
			return nil, err
		}
		st, err := qc.OpenStreamSync(ctx)
		if err == nil {
			return &stream{Stream: st, conn: qc}, nil
		}
		s.forget(key, qc)
		if !cached || attempt > 0 || ctx.Err() != nil {
			return nil, fmt.Errorf("ovl: open stream: %w", err)
		}
	}
}

// closeSessions closes every session, displaced ones included, and the
// listener, and returns the remote key of each session it closed. The overlay
// node must still be up, so the peers are told.
func (s *session) closeSessions() (remotes []ed25519.PublicKey) {
	s.mu.Lock()
	s.closed = true
	live := s.live
	s.conns = map[string]*quic.Conn{}
	s.live = map[*quic.Conn]struct{}{}
	s.mu.Unlock()

	s.cancel()
	for qc := range live {
		_ = qc.CloseWithError(0, "")
		if k, ok := qc.RemoteAddr().(iwt.Addr); ok {
			remotes = append(remotes, ed25519.PublicKey(k))
		}
	}
	_ = s.ln.Close()
	return remotes
}

// closeTransport releases the QUIC transport. Call it after the overlay node
// is stopped, so its read loop has already returned.
func (s *session) closeTransport() { _ = s.tr.Close() }

func (s *session) listener() net.Listener {
	return &streamListener{s: s, done: make(chan struct{})}
}

type streamListener struct {
	s    *session
	once sync.Once
	done chan struct{}
}

func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.s.incoming:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.s.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *streamListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *streamListener) Addr() net.Addr { return l.s.ln.Addr() }

// stream is one QUIC stream as a net.Conn.
type stream struct {
	*quic.Stream
	conn *quic.Conn
}

func (s *stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Close closes both directions; quic.Stream.Close alone only ends the write side.
func (s *stream) Close() error {
	err := s.Stream.Close()
	s.Stream.CancelRead(0)
	return err
}
