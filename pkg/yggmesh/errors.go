package yggmesh

import "errors"

// ErrNotCompiled is what the build without the meshalt tag answers to every
// attempt to start or use the overlay (mesh_off.go, and pkg/transport's
// counterpart). It is declared here, with no tag, so that callers such as
// pkg/node can ask errors.Is(err, ErrNotCompiled) in either build; the build
// with the tag simply never returns it.
//
// The prefix is pkg/command's CapUnavailablePrefix, repeated because
// pkg/command reaches this package through pkg/transport and pkg/node.
// TestErrNotCompiled_MatchesTheHouseStubPrefix keeps the two equal.
var ErrNotCompiled = errors.New("capability-unavailable: transport ovl not compiled into this build")
