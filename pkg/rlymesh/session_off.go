//go:build !relayalt

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"net"
	"time"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is session.go's off half: the QUIC layer that would run over one relayed
// datagram path.
//
// Every entry point refuses. A Session is the only thing in this package that
// hands out a net.Conn, so it is the one place where returning a usable zero
// value would be worst: a conn with a nil error gets written to, and the
// failure surfaces later, somewhere else, as a dead peer rather than as a kit
// built without the capability it was asked for.

// Session has no members here; the tagged one holds a quic.Transport, a
// listener and the per-peer session cache.
type Session struct{}

// NewSession refuses. The allocation it would start QUIC on cannot exist in
// this build — Allocate refuses too — so the nil *Alloc a caller would have to
// pass is already the answer.
func NewSession(*Alloc, ed25519.PrivateKey, time.Duration) (*Session, error) {
	return nil, ErrNotCompiled
}

// Dial refuses rather than returning a conn. Its tagged counterpart
// authenticates the peer by its Ed25519 key alone, because a relayed address is
// a rendezvous point on someone else's infrastructure and no authority can
// vouch for who is behind one; a stub that returned a conn would be a conn with
// nobody authenticated at the other end.
func (*Session) Dial(context.Context, *net.UDPAddr, ed25519.PublicKey) (net.Conn, error) {
	return nil, ErrNotCompiled
}

// Accept refuses immediately rather than blocking on the context. A caller's
// accept loop gets an error it can report at once; a stub that blocked until
// the context ended would make a build with no transport look like a build
// waiting for a peer.
func (*Session) Accept(context.Context) (net.Conn, error) { return nil, ErrNotCompiled }

// Close succeeds: there is no QUIC layer to take down, and shutdown paths
// should not report a problem on a kit that simply has no relay.
func (*Session) Close() error { return nil }
