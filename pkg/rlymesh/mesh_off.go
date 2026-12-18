//go:build !relayalt

package rlymesh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"strconv"
	"time"

	"internal/sync-mesh/pkg/rlysig"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is mesh.go's off half: the mesh, its configuration, the two value types
// a caller configures it with, and the three sentinels it reports.
//
// WHY THE WHOLE SURFACE IS HERE and not only what a caller names. When this
// file was created it held Mesh and Addr alone, because that is what pkg/node
// names, and it said so. pair_test.go now pins the halves equal instead, for
// the reason addr_off.go's header gives: a seam only as wide as today's
// callers moves every time a caller changes, and the breakage surfaces in the
// caller rather than here.
//
// WHAT A STUB HERE MAY AND MAY NOT DO. It never pretends the relay did its
// work, and it never becomes a second copy of logic the tagged half owns — a
// copy no test compares is a worse answer than an obviously empty one. So:
// anything that would reach for an allocation, a session or the signaling
// returns ErrNotCompiled; anything that reports state reports the state of a
// build that has none; and the two pure value types below echo the caller's own
// settings back, which is not doing the relay's work.
//
// ErrNotCompiled is declared in errors.go, with no tag, so both builds have it.

// Lifetime mirrors the tagged type because the tagged half exports it and
// parity compares the two exported sets — not because an untagged caller sets
// one. None does: outside this package the only mention of rlymesh.Lifetime in
// the tree is pkg/transport's TAGGED test. Neither value can be honoured here:
// there is no allocation to hold for one pairing and none to hold persistently.
type Lifetime int

const (
	Burst Lifetime = iota
	Persistent
)

// String renders the numeric form for every value, which is what the tagged
// String gives a Lifetime it does not recognise. That is the accurate answer
// here: this build has no burst and no persistent allocation, so naming one
// would be the stub asserting a posture it cannot take.
func (l Lifetime) String() string { return "Lifetime(" + strconv.Itoa(int(l)) + ")" }

// WorkWindow mirrors the tagged type, FIELDS INCLUDED, because the tagged half
// exports both the type and the two fields and parity compares exported struct
// fields as well as names.
//
// THERE IS NOW AN UNTAGGED CALLER AND IT NAMES THE FIELDS. rascal's
// rlyWorkWindow (rascal/transport_flags.go) builds a &WorkWindow{Start, End}
// from -work-hours in untagged code, because the flag table may not carry a
// build tag — an unknown -transport has to be fatal in every build. So the
// earlier note here, that nothing today would notice if the fields went and
// that the narrower cut was to move this type into an untagged file, is
// superseded: the fields are load-bearing, and moving the type to an untagged
// file would now be a change with a caller to check rather than a tidy-up.
type WorkWindow struct {
	Start, End int
}

// String echoes the window the caller set. It is pure formatting of the
// caller's own two integers with nothing of the relay in it, so echoing is
// right where inventing an answer would not be: an operator printing a
// configuration gets its configuration back in both builds.
func (w WorkWindow) String() string { return strconv.Itoa(w.Start) + "-" + strconv.Itoa(w.End) }

// Contains answers false for every hour. A window is a window of PERMISSION
// for the relay transport to run, and in this build it may run in no hour at
// all, so there is no hour the window contains. Deliberately not a copy of the
// tagged wrap arithmetic: a second copy that nothing compares would be free to
// drift into a different answer, and the point of this half is that its answers
// cannot surprise anyone.
func (WorkWindow) Contains(time.Time) bool { return false }

// Until answers 0, which is the tagged half's "already inside the window". It
// is the right answer for the opposite reason: nothing here is waiting for a
// window to open, because the refusal has already happened at Register. A
// non-zero duration would send a caller to sleep until an hour at which it
// would still have no transport.
func (WorkWindow) Until(time.Time) time.Duration { return 0 }

// CredsFunc mirrors the tagged type. The wiring that would supply one lives
// behind the tag — the fetch is pkg/rlycreds', which is wholly tagged — so
// nothing untagged has a function to put here; the type exists so Config
// below compiles.
type CredsFunc func(ctx context.Context) (*Creds, error)

// Config mirrors the tagged Config field for field, and the fields are the
// reason this file reaches pkg/rlysig at all. Signaler's type is declared
// there, and pkg/rlysig is behind the same tag, so THIS FIELD is what forces
// that package to have an untagged half of its own —
// pkg/rlysig/pair_test.go's header carries the rule and explains why
// pkg/rlycreds and pkg/rlyback need none.
//
// The unexported test seams the tagged Config carries (its clock, its poll
// interval, its root CAs) are absent: they are unexported, so no caller can
// see them and parity does not ask for them.
type Config struct {
	PSK        string
	Host       string
	Lifetime   Lifetime
	Idle       time.Duration
	Signaler   rlysig.Signaler
	WorkWindow *WorkWindow
	Anytime    bool
	SelfLabel  string
	Creds      CredsFunc
	Logf       func(format string, v ...any)
}

// The three sentinels the tagged mesh reports, with the same text, so a caller
// matching on either the value or the message reads the same thing in both
// builds. Nothing here ever returns them — every path that could reach one
// returns ErrNotCompiled first, which says something an operator can act on —
// but a caller's errors.Is against them has to compile either way.
var (
	ErrNoPSK        = errors.New("rlymesh: a PSK is required")
	ErrNoAllocation = errors.New("rlymesh: no relay allocation is open")
	ErrNotSignaled  = errors.New("rlymesh: signaling has not completed for this rendezvous")
)

// Mesh has no members here. It must exist for a reason that is not symmetry:
// pkg/transport names *Mesh in the signature of NewRlyTransportConstructor,
// and pkg/node — which is untagged — names it in the result of
// NodeConfig.RlyMeshFunc. Both have to compile in a build that has no mesh.
// pkg/yggmesh/mesh_off.go's Mesh exists for the first half of that sentence
// and says so.
type Mesh struct{}

// New refuses. Nothing untagged constructs a Mesh today — the wiring that does
// needs a rlysig.Signaler and a CredsFunc from packages that are themselves
// wholly behind the tag — but the signature is here so that a caller which
// tried would be told, rather than failing to compile and leaving someone to
// work out which of two build configurations it was meant for.
func New(context.Context, Config, ed25519.PrivateKey) (*Mesh, error) {
	return nil, ErrNotCompiled
}

// Open refuses. It is the call that would publish this node's own address at
// its rendezvous and wait for its partner's, and there is neither a signaling
// backend to publish through nor an allocation whose address could be
// published.
func (*Mesh) Open(context.Context, string) error { return ErrNotCompiled }

// Addr reports no relayed address, which is the same answer the tagged Mesh
// gives before its first allocation. pkg/node turns the false into "no relay
// listen address", so an untagged kit in a relay mode fails on the transport
// rather than on a listen address it could not have had either way.
func (*Mesh) Addr() (*net.UDPAddr, bool) { return nil, false }

// Signaled and Learned report the state of a mesh that has exchanged nothing,
// which is this build's permanent state. They have no error to return, and
// false is not a stand-in for one: it is accurate.
func (*Mesh) Signaled(string) bool { return false }

func (*Mesh) Learned(string) (*net.UDPAddr, bool) { return nil, false }

// Invalidate and PreWarm do nothing, and silence is correct for both rather
// than convenient. Invalidate drops a learned address: there is none to drop.
// PreWarm starts an exchange behind a failed Dial so the retry succeeds: there
// is no exchange to start, and a Dial here never succeeds on any attempt.
func (*Mesh) Invalidate(string) {}

func (*Mesh) PreWarm(string) {}

// Dial refuses. This is the one a peer's traffic would arrive at, through
// pkg/transport, so it is the one that must not return a usable net.Conn: a
// nil-error conn here would be dialled, written to and found dead later,
// instead of at the moment the build was asked for something it does not have.
func (*Mesh) Dial(context.Context, string, *net.UDPAddr, ed25519.PublicKey) (net.Conn, error) {
	return nil, ErrNotCompiled
}

// Listener returns a listener rather than nil, so a caller that ignored the
// error from New meets ErrNotCompiled in Accept instead of a nil dereference.
// pkg/yggmesh/mesh_off.go's deadListener is the precedent and the reasoning is
// the same.
func (*Mesh) Listener() net.Listener { return deadListener{} }

// Close succeeds. Closing a mesh that was never opened is not a failure, and
// an error here would make every shutdown path in a relay-capable caller
// report a problem on a kit that simply has no relay.
func (*Mesh) Close() error { return nil }

type deadListener struct{}

func (deadListener) Accept() (net.Conn, error) { return nil, ErrNotCompiled }
func (deadListener) Close() error              { return nil }
func (deadListener) Addr() net.Addr            { return &net.UDPAddr{} }
