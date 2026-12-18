// This file carries NO BUILD TAG, and that is its whole reason for existing as
// a file of its own rather than as six lines in addr.go.
//
// Both symbols below are asked about by callers in BOTH builds. pkg/node is
// untagged and must compile either way: it calls Register at startup and
// tolerates a benign repeat with errors.Is(err, ErrAlreadyRegistered), and it
// reports a relay transport that is not in this build by matching
// ErrNotCompiled. A sentinel declared only behind the tag could not be named
// there at all, and one declared twice — once per build — would be two
// different values that drift apart.
//
// The precedent is pkg/yggmesh/errors.go, which keeps the sibling overlay's
// ErrNotCompiled untagged for the same reason and says so in the same place.
package rlymesh

import "errors"

// ErrAlreadyRegistered is what a Register call after the first returns WHEN THE
// NAME IT DERIVED IS THE ONE ALREADY IN THE TABLE. It is a sentinel because
// that refusal is not a failure: the protocol the caller wanted registered is
// registered. A caller that may legitimately run twice — a second libp2p host
// in one process, a test binary under -count — treats it as success with one
// errors.Is, instead of swallowing the error and probing go-multiaddr's
// globals to work out whether it was benign.
//
// IT IS PSK-SENSITIVE, and that is load-bearing rather than tidy. A repeat
// whose derived name DIFFERS from the registered one does NOT match this: the
// table cannot be unregistered from, so the second caller's name can never
// take effect, and a caller reading that case as success would believe it had
// configured a transport it had not — leaving the two sides of a dial spelling
// the flag component differently. See Register, and
// TestRegisterUnderADifferentPSKIsNotTheSentinel, which asserts the identity of
// that error rather than merely that there is one.
//
// A registration that genuinely failed — a name or a code go-multiaddr already
// owns — does not match it either.
var ErrAlreadyRegistered = errors.New("rlymesh: multiaddr protocol is already registered")

// ErrNotCompiled is what the build without the relayalt tag answers to every
// attempt to start or use the relay transport (the _off halves in this package
// and pkg/transport's counterpart). It is declared here, with no tag, so that
// callers such as pkg/node can ask errors.Is(err, ErrNotCompiled) in either
// build; the build with the tag simply never returns it.
//
// The prefix is pkg/command's CapUnavailablePrefix, repeated because
// pkg/command reaches this package through pkg/transport and pkg/node — the
// same repetition, for the same reason, as pkg/yggmesh/errors.go's.
var ErrNotCompiled = errors.New("capability-unavailable: transport rly not compiled into this build")
