//go:build relayalt

package main

// THE FOUR SIGNALING BACKENDS AND THE CREDENTIAL FETCH, which are the only
// part of the relay wiring that has to be behind the tag.
//
// pkg/rlyback and pkg/rlycreds have NO untagged half, deliberately: untagged
// they are not packages at all, nothing can import them, and there is no
// surface for anything to be out of parity with (pkg/rlysig/pair_test.go's
// header records the rule). So the four constructors and FetchCreds can only
// be named here, and rly_wiring_off.go carries the refusal an untagged build
// gets instead.
//
// Everything else about the wiring is untagged and lives in rly_wiring.go;
// this file is deliberately as thin as the tag allows.

import (
	"context"
	"fmt"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/rlyback"
	"internal/sync-mesh/pkg/rlycreds"
	"internal/sync-mesh/pkg/rlymesh"
	"internal/sync-mesh/pkg/rlysig"
)

// relayAltBuild is whether this binary carries the relay transport. It exists
// so one test can say which half of the pair it is asserting rather than being
// split across two files for one if-statement; nothing in production reads it,
// because every production path that cares already gets ErrNotCompiled from
// the layer that owns the answer.
const relayAltBuild = true

// rlyCredsFunc is the anonymous credential fetch the mesh re-runs at every
// allocation and at the credential ceiling.
//
// It is pkg/rlycreds' live fetch with nothing wrapped around it. The mesh
// takes a function rather than calling the fetch itself because pkg/rlycreds
// reaches pkg/lots for its Chrome-mimicking uTLS round-tripper and pkg/lots
// reaches pkg/transport, which has to import pkg/rlymesh — so the injection is
// what keeps that arrow pointing one way. This file is on the side of the wall
// that may name both.
func rlyCredsFunc() rlymesh.CredsFunc { return rlycreds.FetchCreds }

// rlyBackendFor builds the signaling backend the operator chose, or says why
// the channel it rides is not here.
//
// It REFUSES rather than falling back. A kit told to signal over the
// trusted-site channel and silently moved onto the mesh one would be
// publishing a sealed rendezvous somewhere the operator did not choose, which
// is a decision about a third party's storage and not a default worth
// guessing at.
func rlyBackendFor(token, psk, protoID string, n *node.Node, deps rlyDeps) (rlysig.Signaler, error) {
	switch token {
	case rlySignalMesh:
		if n == nil {
			return nil, fmt.Errorf("rly: -rly-signal %s needs a running node to open a stream on", token)
		}
		return rlyMeshSignaler(psk, protoID, n, rlyStreamOpener(n)), nil

	case rlySignalSite:
		if deps.lotsBackend == nil {
			return nil, fmt.Errorf("rly: -rly-signal %s needs the trusted-site channel, and this kit has none configured "+
				"(the backend is chosen by one of the -lots-* flags, and its token comes from the environment)", token)
		}
		if deps.lotsCadence == nil {
			return nil, fmt.Errorf("rly: -rly-signal %s has no cadence to read on", token)
		}
		return rlyback.NewLotsSignaler(psk, deps.lotsBackend, deps.lotsCadence), nil

	case rlySignalPoll:
		if deps.pollFeed == nil || deps.pollSubmit == nil {
			return nil, fmt.Errorf("rly: -rly-signal %s needs the HTTPS polling channel, and this kit has none running "+
				"(it is enabled by -poll-url)", token)
		}
		return rlyback.NewPollingSignaler(psk, deps.pollFeed, rlyback.ResultSubmit(deps.pollSubmit)), nil

	case rlySignalLog:
		if deps.logPoll == nil || deps.logCadence == nil {
			return nil, fmt.Errorf("rly: -rly-signal %s needs the local message-log channel, and this kit has none running "+
				"(it is enabled by -teams-poll, and self-disables where that log is absent)", token)
		}
		// INBOUND ONLY, and the backend says so with a sentinel rather than
		// by appearing to work: there is no way to write into a log the
		// operator's client owns. A kit on this channel can learn a
		// partner's address and cannot publish its own, so it is the
		// receiving half of a pairing whose other half publishes elsewhere.
		return rlyback.NewTeamsLogSignaler(psk, rlyback.CommandPoll(deps.logPoll), deps.logCadence), nil
	}
	return nil, fmt.Errorf("rly: unknown -rly-signal %q (valid: %s)", token, validRlySignalNames)
}

// ─────────────────────────────────────────────────────────────────────────────
// The mesh backend's two injections.
//
// rlyback.MeshSignaler is one signaler for every pairing — the partner arrives
// with each Publish, as the partner's rendezvous — so nothing sits between it
// and rlymesh.Config.Signaler. What it needs from here is the two things it
// cannot reach: a dialler, because pkg/rlyback may not import pkg/node (that
// arrow closes a cycle), and the rendezvous-to-peer resolution, because the
// peers this host knows are libp2p's peerstore and the mapping is this
// process's state rather than the channel's. rly_wiring.go holds the
// resolution itself, untagged, and says why it can only run forward.
//
// An earlier revision had a router here instead, because the backend fixed its
// partner at construction and the mesh has one signaler for every rendezvous.
// The router could only recover the partner from the label it was handed —
// which is the publisher's own, always (pkg/rlymesh/mesh.go:971) — so the
// default signaling channel could never deliver a rendezvous. The partner now
// travels with the publish and the router is gone.

// rlyMeshSignaler builds the mesh backend and registers its inbound handler.
//
// The registration is here rather than in main because it and the opener are
// two halves of one protocol: both carry protoID, and a registration that
// drifted from the opener would be a backend publishing on a protocol nobody
// answers. host.SetStreamHandler takes network.Stream, which satisfies
// rlyback.Stream with no adapter — that is what rlyback's own Stream interface
// exists for, and the alternative (net.Conn) did not compile.
//
// The opener is a PARAMETER rather than built from n, so that a test can
// observe which peer a rendezvous resolved to. That is the one thing about
// this assembly worth asserting and is otherwise invisible: the resolution's
// whole job is to pick a peer, and a wiring that picked the wrong one fails at
// a stream dial that looks identical to the right peer being unreachable.
func rlyMeshSignaler(psk, protoID string, n *node.Node, open rlyback.StreamOpener) *rlyback.MeshSignaler {
	rdv := newRlyRdvPeers(psk, n.Host().Peerstore())
	sig := rlyback.NewMeshSignaler(psk, protoID, open, rdv.peerFor)
	n.Host().SetStreamHandler(protocol.ID(protoID), func(s network.Stream) { sig.Handle(s) })
	return sig
}

// rlyStreamOpener dials one signaling stream. It is injected into pkg/rlyback
// because that package may not import pkg/node — pkg/node imports the
// transport that imports pkg/rlyback, so the arrow back is a cycle — and this
// file is the one place in the tree that holds both sides.
func rlyStreamOpener(n *node.Node) rlyback.StreamOpener {
	return func(ctx context.Context, peerID, protoID string) (rlyback.Stream, error) {
		id, err := peer.Decode(peerID)
		if err != nil {
			return nil, fmt.Errorf("rly: signaling peer id: %w", err)
		}
		s, err := n.Host().NewStream(ctx, id, protocol.ID(protoID))
		if err != nil {
			return nil, err
		}
		return s, nil
	}
}
