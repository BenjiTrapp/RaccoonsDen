//go:build !relayalt

package rlymesh

import (
	"context"
	"net"
	"time"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is alloc.go's off half: the TURN allocation, and the one declaration in
// this package whose VALUE deliberately differs between the halves.

// DefaultRelayHost IS EMPTY HERE, AND THAT IS THE POINT OF THE BUILD TAG.
//
// The tagged half's value is the relay hostname the allocation is opened on.
// That string is the single strongest detection signal this technique produces
// — it is the thing a YARA rule would key on — and withholding it from a build
// that cannot use it is the entire justification for the relayalt tag. The
// justification is the string table and NOT the binary size: the pion stack is
// linked into every build either way, so the tag buys nothing except the
// absence of these strings.
//
// Parity therefore asks for the NAME, never the value: pair_test.go compares
// the exported declaration SET, and for a constant it compares the name and
// the token, so the two halves are free to differ here and nowhere else.
// TestDefaultRelayHostIsEmptyHere and TestTheUntaggedHalfCarriesNoRelayAPIString
// are what keep someone from "fixing" this by copying the tagged declaration
// whole. Neither is the artefact gate — that reads a built binary's strings and
// belongs to another task — they are the cheap checks at the place the hazard
// was introduced.
//
// A caller reading this gets "", which Allocate would refuse anyway.
const DefaultRelayHost = ""

// Alloc has no members here; the tagged one holds a pion TURN client and the
// relayed packet conn under it.
type Alloc struct{}

// Allocate refuses. It is the call that would open a UDP allocation on a third
// party's relay with a credential fetched from that third party's front end,
// and this build has neither the TURN client nor the hostname to do it with.
func Allocate(context.Context, string, *Creds) (*Alloc, error) { return nil, ErrNotCompiled }

// Relayed reports no relayed address: there is no allocation, so there is no
// address a peer could be told to send to.
func (*Alloc) Relayed() *net.UDPAddr { return nil }

// PacketConn returns a conn rather than nil, for the reason Mesh.Listener
// returns a listener: a caller that ignored Allocate's error would otherwise
// dereference nil, and ErrNotCompiled on the first read or write is the answer
// it was owed.
func (*Alloc) PacketConn() net.PacketConn { return deadPacketConn{} }

// Permit refuses. On the tagged side this installs a TURN permission for a
// peer's address, without which the relay drops that peer's datagrams; there
// is no allocation here to install one on.
func (*Alloc) Permit(*net.UDPAddr) error { return ErrNotCompiled }

// Close succeeds: releasing an allocation that was never taken is not a
// failure. Mesh.Close answers the same way for the same reason.
func (*Alloc) Close() error { return nil }

// deadPacketConn refuses every read and write and accepts every deadline. The
// deadline setters succeed rather than refuse because a caller sets them before
// it reads — quic-go does — and a refusal there would surface as a deadline
// problem instead of as the missing capability.
type deadPacketConn struct{}

func (deadPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, ErrNotCompiled }
func (deadPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, ErrNotCompiled }
func (deadPacketConn) Close() error                           { return nil }
func (deadPacketConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (deadPacketConn) SetDeadline(time.Time) error            { return nil }
func (deadPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (deadPacketConn) SetWriteDeadline(time.Time) error       { return nil }
