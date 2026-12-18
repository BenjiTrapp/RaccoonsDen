// This file carries NO BUILD TAG, and that is its whole reason for existing as
// a file of its own rather than as four lines in signal_off.go.
//
// A sentinel that only the untagged half declared would be a name the tagged
// build does not have, which is exactly the asymmetry pair_test.go exists to
// refuse: TestSignalHalvesArePaired would report it as exported by the off
// half and not by the on half, and it would be right to. Declaring it twice,
// once per build, would be two different error values that drift apart.
// Untagged, here, it is one value both builds can name — and the build with
// the tag simply never returns it.
//
// The precedent is pkg/rlymesh/errors.go, which keeps the mesh's own
// ErrNotCompiled untagged for the same reason, and pkg/yggmesh/errors.go
// before it for the sibling overlay transport.
package rlysig

import "errors"

// ErrNotCompiled is what the build without the relayalt tag answers to every
// attempt to derive a rendezvous, seal a frame or wait at a dead drop
// (signal_off.go). It is a sentinel of this package rather than a reuse of
// pkg/rlymesh's: pkg/rlymesh imports this package — Config.Signaler has the
// interface type declared here — so naming rlymesh.ErrNotCompiled from here
// would be an import cycle.
//
// IT IS A DIFFERENT VALUE FROM rlymesh.ErrNotCompiled WITH THE SAME TEXT, and
// that is worth knowing before writing a match against either.
// errors.Is(err, rlymesh.ErrNotCompiled) is FALSE for an error from this
// package, even though an operator reading the two cannot tell them apart.
// Nothing untagged calls into this package today — the only untagged use of it
// is naming the Signaler type — so no caller can currently meet this value at
// all; the first one that can has to match it by name. Wrapping one in the
// other would remove the trap and is not available: either direction is the
// cycle above or its mirror.
//
// The prefix is pkg/command's CapUnavailablePrefix, repeated rather than
// imported because pkg/command reaches this package through pkg/rlyback,
// pkg/transport and pkg/node, so an import of it from here would close a
// cycle. The repetition is the same one, for the same reason, as
// pkg/rlymesh/errors.go's and pkg/yggmesh/errors.go's;
// TestErrNotCompiledMatchesTheHouseStubPrefix keeps the two equal.
//
// It names the transport and not this package, deliberately. An operator who
// meets it has asked for `-transport rly` on a kit built without it; "relay
// signaling" would be an internal distinction they have no way to act on, and
// the thing they can act on is the transport.
var ErrNotCompiled = errors.New("capability-unavailable: transport rly not compiled into this build")
