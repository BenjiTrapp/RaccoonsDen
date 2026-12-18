//go:build !relayalt

package rlymesh

import (
	"net"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is addr.go's off half: every addressing entry point it exports, with
// the signature of its counterpart there.
//
// IT IS THE WHOLE SURFACE AND NOT ONLY WHAT A CALLER NAMES TODAY, which is a
// correction to what this file said when it was created. pkg/node is the only
// untagged caller at present and it names just Register and Multiaddr; the
// other five were left out on the grounds that a stub nothing checks is dead
// weight. The grounds were wrong. The tag is a seam cut through one package,
// and a surface only as wide as today's callers moves every time a caller
// changes: the next untagged line that reaches for ProtocolName or
// IsRelayAddr does not fail here, it fails in that caller's package, on
// whatever day someone edits it, with nothing to say why. pair_test.go now
// pins the two halves equal, so the untagged build compiles for every caller
// the tagged build admits and a tagged addition fails HERE instead.
//
// ErrNotCompiled, which every stub that has an error to return returns, is
// declared in errors.go so that both builds have the symbol.

// ProtocolCode is the same code the tagged half reserves, and mirroring it is
// deliberate: the code this transport owns in go-multiaddr's private range
// does not stop being that code because this build cannot speak it. A
// different value here would make a caller comparing codes get a different
// answer per build, which is the class of bug this file exists to remove.
//
// NOTHING REGISTERS IT HERE. Register refuses, so go-multiaddr's table has no
// entry under this code and an address carrying it does not parse — which is
// the correct behaviour for a build that could not dial it anyway.
const ProtocolCode = 0x37A1C1

// ProtocolName returns the empty string, because in this build there is no
// protocol in go-multiaddr's table for a name to refer to. The tagged half
// derives the name from the PSK so that one agent's addresses are not a
// fleet-wide marker; deriving it here would produce a name for a protocol that
// does not exist, and a caller building "/" + ProtocolName(psk) + "/…" from it
// would get a multiaddr string that no parser in this build accepts. An
// unparseable address is the outcome either way, and the empty name is the one
// that does not also spend a PSK derivation to get there.
func ProtocolName(string) string { return "" }

// Register answers ErrNotCompiled rather than registering a protocol nothing in
// this build can parse or build an address under. pkg/node calls this before
// anything else in a relay mode, so this is where `-transport rly` on an
// untagged kit says what is wrong — at startup, with the
// capability-unavailable prefix, instead of as an unparseable multiaddr at the
// first dial.
//
// THE POSITION IS LOAD-BEARING. fx wraps an error returned from a libp2p
// constructor and puts its own text in front of it, so a refusal that waited
// for the transport constructor would reach the operator with the
// capability-unavailable prefix buried mid-string. Register runs before
// libp2p.New. See pkg/node/rly_off_test.go, which asserts the prefix, and
// pkg/transport/rly_off_test.go, which records the wrapping.
func Register(string) error { return ErrNotCompiled }

// Multiaddr returns no address: there is no flag protocol in the table to build
// one under, and an address nothing can parse back is worse than an error.
func Multiaddr(*net.UDPAddr) (ma.Multiaddr, error) { return nil, ErrNotCompiled }

// FullMultiaddr returns no address, for Multiaddr's reason. The peer ID it
// would have appended is not the problem — the relayed component it would have
// appended it to cannot be built.
func FullMultiaddr(*net.UDPAddr, peer.ID) (ma.Multiaddr, error) { return nil, ErrNotCompiled }

// RelayedFromMultiaddr refuses rather than returning a zero address. Its
// tagged counterpart is the inverse of Multiaddr, and since nothing in this
// build can produce the input, anything handed to it came from a peer or a
// config file and is not a relayed address at all.
func RelayedFromMultiaddr(ma.Multiaddr) (*net.UDPAddr, error) { return nil, ErrNotCompiled }

// IsRelayAddr SAYS NO TO EVERY ADDRESS here, and that is the only safe answer
// rather than an arbitrary one. There is no address this node could reach over
// a relay it does not have, so no address is a relay address.
//
// It matters because of what consumes it. pkg/node's exclusivity logic — the
// gater, the peerstore filter, FilterRlyPeerAddrs — uses the same predicate in
// pkg/transport (IsRlyAddr, which answers false here for the same reason) to
// decide which addresses a relay-only node may keep. A stub answering true
// would hand such a node a peerstore full of addresses nothing can dial. In
// practice the refusal lands earlier, at Register, so nothing in this build is
// ever relay-only; this is what the answer would be if something were.
func IsRelayAddr(ma.Multiaddr) bool { return false }
