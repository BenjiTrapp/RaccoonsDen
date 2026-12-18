//go:build !relayalt

package main

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is rly_backends.go's off half, and it is as small as that file is thin:
// the two functions here are the only ones in the relay wiring that name a
// package with no untagged half — pkg/rlyback for the four signaling backends
// and pkg/rlycreds for the credential fetch — so they are the only ones that
// need a stub. The whole of rly_wiring.go, including the flag-to-Config
// translation, the late-binding window and the peerstore feeder, is untagged
// and compiles and tests here unchanged.
//
// NOTHING HERE IS EVER REACHED IN A WORKING BUILD, and that is worth saying
// because it is what makes the stubs honest rather than lax. pkg/node refuses
// a relay mode at rlymesh.Register, before loadOrGenerateIdentity and so
// before NodeConfig.RlyMeshFunc is called, and the refusal carries
// pkg/command's capability-unavailable prefix that the controller and the
// operator console key on. So these two exist to compile, and each answers the
// thing that cannot be mistaken for working.

import (
	"context"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
)

// relayAltBuild is whether this binary carries the relay transport; see the
// tagged half for why it exists.
const relayAltBuild = false

// rlyCredsFunc returns a fetch that refuses.
//
// It is a function rather than nil, because nil is what rlymesh.Config.check
// reports as a missing field, and the thing an operator can act on here is not
// "the wiring forgot the credential fetch" but "this build has no relay
// transport". The untagged rlymesh.New refuses before it would ever be called;
// the refusal is here so that a caller which somehow got past that reads the
// same sentence.
func rlyCredsFunc() rlymesh.CredsFunc {
	return func(context.Context) (*rlymesh.Creds, error) { return nil, rlymesh.ErrNotCompiled }
}

// rlyBackendFor refuses, with the sentinel of the package that owns the
// signaling interface.
//
// rlysig.ErrNotCompiled and rlymesh.ErrNotCompiled are DIFFERENT VALUES WITH
// THE SAME TEXT — pkg/rlysig/errors.go says why neither can wrap the other —
// so which one is returned here matters to an errors.Is at the call site and
// to nobody else. This returns pkg/rlysig's, because what is missing is a
// signaler and that is the package the interface comes from.
func rlyBackendFor(_, _, _ string, _ *node.Node, _ rlyDeps) (rlysig.Signaler, error) {
	return nil, rlysig.ErrNotCompiled
}
