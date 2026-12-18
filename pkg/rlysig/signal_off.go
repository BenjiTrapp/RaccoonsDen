//go:build !relayalt

package rlysig

import (
	"context"
	"errors"
	"time"
)

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is the off half of BOTH tagged files in this package — signal.go's
// frame and rendezvous, and backends.go's record, inbox and Await — in one
// file, because there is one reason for all of it and no behaviour to spread
// out: nothing untagged signals.
//
// WHY THIS PACKAGE HAS AN UNTAGGED HALF AT ALL. It is not symmetry and it is
// not that something calls these. pkg/rlycreds and pkg/rlyback sit behind the
// same tag with NO untagged files, and that is correct for them: untagged they
// are not packages, nothing can import them, and there is no surface for
// anything to be out of parity with. This package would be in that same
// position but for one field. pkg/rlymesh's untagged half has to declare
// Config — its own parity requires it — and Config.Signaler has the type
// Signaler, declared below. So an untagged build must be able to import this
// package and NAME that interface, which is what makes this half necessary and
// then makes the whole exported surface necessary with it.
//
// The rule in a form that can be checked rather than felt: a package behind
// this tag needs an untagged half exactly when an untagged-reachable exported
// surface NAMES A TYPE FROM IT. pair_test.go's header records it and
// TestSignalHalvesArePaired enforces the consequence.
//
// WHAT THE STUBS DO. Everything with an error channel answers ErrNotCompiled.
// The four pure functions have none, and each answers the thing that cannot be
// mistaken for a working one — see each. No stub is a second implementation of
// anything the tagged half owns; a copy that nothing compares would be free to
// drift into a different answer, which is worse than an obviously empty one.
//
// ErrNotCompiled is declared in errors.go, with no tag, so both builds have it.

// Signaler is a VERBATIM copy of the tagged declaration, parameter names
// included, and that is deliberate on two counts. The parity test renders an
// interface whole, so a drifted method signature fails there rather than
// somewhere subtler; and this is the one exported name in this package that an
// untagged build genuinely uses, as the type of rlymesh.Config.Signaler. A
// stub interface that no real backend satisfied would compile here and fail at
// the tagged wiring, which is the worst place for it to be found.
//
// The documentation of what an implementation must do lives on the tagged
// declaration, which is the one a backend author reads. It is not repeated:
// two copies of an obligation is how one of them becomes wrong.
type Signaler interface {
	Name() string
	Publish(ctx context.Context, label string, rdv string, addr string) error
	Await(ctx context.Context, label string, timeout time.Duration) (string, error)
}

// Label returns the empty string. The tagged Label derives a rendezvous key
// from the PSK and a peer ID so that what lands in a third party's storage
// names nobody; here there is no backend to publish at a rendezvous and none
// to await at one, so a derived key would be a name for a meeting that cannot
// happen. Every stub below that takes a label refuses regardless of what it is
// given, so the empty string costs nothing and spends no derivation.
func Label(string, string) string { return "" }

// The field caps and the record length, mirrored. They are arithmetic about
// the design's single-piece property — a sealed frame has to fit one message
// on the narrowest channel — and that arithmetic does not change with the
// build. Mirroring them means a caller comparing a length against one gets the
// same answer in both builds.
//
// MaxRecordLen IS SPELLED AS ITS VALUE, and it is the one constant here that
// is not the tagged expression: the tagged half computes it from an unexported
// record tag this half has no reason to carry. 178 is the figure every
// backend's capacity test is measured against. pair_test.go's
// TestTheSharedConstantValuesAgree lists it as a deliberate deviation, with
// that reason, so the deviation is recorded rather than assumed.
const (
	LabelLen     = 12
	MaxAddrLen   = 56
	MaxSealedLen = 160

	MaxRecordLen = 178
)

// DefaultMaxAge is mirrored: it is a bound on how long a relayed address stays
// dialable, which is a property of relay allocations rather than of this build.
const DefaultMaxAge = 2 * time.Minute

// Frame is mirrored field for field. It is plain data with no behaviour, and a
// caller that builds one gets it back from SealFrame as ErrNotCompiled rather
// than as a sealed string.
type Frame struct {
	Label  string
	Addr   string
	Issued time.Time
	Nonce  uint64
}

// The three outcomes a consumer tells apart, with the same text, so a caller
// matching on either the value or the message reads the same thing in both
// builds. Nothing here returns them: OpenFrame refuses before it can judge a
// candidate, and ErrNotCompiled is what an operator can act on where
// "malformed frame" is not.
var (
	ErrNotOurs   = errors.New("rlysig: not ours")
	ErrMalformed = errors.New("rlysig: malformed frame")
	ErrStale     = errors.New("rlysig: stale frame")
)

// NewNonce refuses rather than drawing one. It reads the system CSPRNG on the
// tagged side; here there is no frame for a nonce to distinguish, and a zero
// nonce handed back with a nil error is precisely the hand-picked value the
// field exists to prevent.
func NewNonce() (uint64, error) { return 0, ErrNotCompiled }

// SealFrame refuses. A sealed frame is the one thing from this package that
// would be written into a third party's storage, so a stub producing one —
// under any key, valid or not — would put a deployment's traffic on a channel
// in a build that cannot complete the pairing it implies.
func SealFrame(Frame, string) (string, error) { return "", ErrNotCompiled }

// OpenFrame refuses, and returns the zero Frame alongside, so a caller that
// ignored the error reads an empty address rather than a plausible one. Its
// tagged counterpart's three failure modes are each a judgement about a
// candidate; there are no candidates here, which is a different thing and gets
// a different error.
func OpenFrame(string, string, time.Duration) (Frame, error) { return Frame{}, ErrNotCompiled }

// Record has no members here; the tagged one holds the label and the value a
// channel carried.
type Record struct{}

// EncodeRecord returns the empty string. The tagged form is the on-channel
// envelope — a tag, a label and a sealed frame — and this build can seal
// nothing to put in one, so what it could return is an envelope with no
// content. Putting that on a shared channel is worse than putting nothing: two
// of the four channels are shared with the command path, and an empty record
// is a payload the executor and the signaler would each have to decide about.
func EncodeRecord(string, string) string { return "" }

// DecodeRecord and IsRecord say NO TO EVERYTHING, and on a shared channel that
// is the answer that matters most in this file.
//
// A polling task and a Teams command reach the agent as one opaque string, and
// the wiring uses IsRecord to decide whether a payload is signaling or
// something the executor should run. In a build that publishes no records,
// nothing arriving on those channels is one of ours — so the executor must get
// every payload unchanged. A stub answering true, for anything, would swallow
// an operator's command as signaling and silently drop it.
func DecodeRecord(string) (Record, bool) { return Record{}, false }

func IsRecord(string) bool { return false }

// CheckRecord and CheckPSK refuse. On the tagged side they are a backend's
// own validation of what it is about to publish and of how it was built; here
// there is no backend to validate, and answering nil would tell a caller its
// record and its PSK were fit for a channel it has no way to reach.
func CheckRecord(string, string, string) error { return ErrNotCompiled }

func CheckPSK(string, string) error { return ErrNotCompiled }

// Inbox has no members here; the tagged one holds the candidates a backend
// collected and the broadcast channel waiters take before they look.
type Inbox struct{}

// NewInbox returns nil, which is the honest answer rather than a careless one:
// an inbox exists to hold what a channel handed back, and there is no channel.
// The nil is safe to hold — Put below is a no-op on it, and Await refuses
// whatever it is given — so a caller that keeps one as a field does not
// dereference anything.
func NewInbox() *Inbox { return nil }

// Put drops what it is given, and dropping is correct rather than lazy. A
// value can only have come from a channel this build does not read; keeping it
// would be an inbox that accumulates for the life of the process and is never
// claimed, since Await refuses before it looks.
func (*Inbox) Put(...Record) {}

// LastErr has no members here; the tagged one remembers the most recent read
// failure so a timeout can say why.
type LastErr struct{}

// Set drops the error. Its tagged purpose is to tell a later timeout apart
// from a partner that never published, and no timeout happens here: Await
// refuses at once, with an error that already says why.
func (*LastErr) Set(error) {}

// Pump is mirrored. Its tagged doc says no implementation may start a timer,
// because a backend that invented a cadence would add a beacon the deployment
// did not ask for; there is no implementation here to hold to that, and the
// type exists so Await's signature matches.
type Pump func(ctx context.Context, arrived <-chan struct{}) error

// Await refuses IMMEDIATELY, and the immediacy is the assertion rather than an
// optimisation. The tagged Await blocks until a partner's value is readable or
// the timeout elapses, and both outcomes are ordinary. A stub that waited out
// the timeout and then returned a timeout error would tell a caller "your
// partner never published" about a build that never listened — the same wrong
// diagnosis, for a different cause, that LastErr exists to prevent on the
// tagged side.
func Await(context.Context, string, string, string, time.Duration, *Inbox, *LastErr, Pump) (string, error) {
	return "", ErrNotCompiled
}
