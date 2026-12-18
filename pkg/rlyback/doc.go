//go:build relayalt

// Package rlyback is the four signaling backends for the relay transport: the
// mesh the two peers are already on, the LoTS trusted-site channel, the HTTPS
// polling channel's task and result frames, and Teams' own local message log.
// Each implements rlysig.Signaler over a channel the deployment already runs,
// so signaling adds no destination, no request and no cadence that was not
// already there.
//
// It is separate from pkg/rlysig, which holds the frame these backends carry,
// because of a layering rule rather than size. THE RELAY TRANSPORT'S
// DEPENDENCY CONE MAY CONTAIN ONLY stdlib, go-libp2p, pion, quic-go and leaf
// packages of this transport — never a SaaS channel package. pkg/lots and
// pkg/polling both import pkg/transport for its uTLS round-tripper, and
// pkg/transport is where the transport itself has to live, beside its sibling
// overlay transport; so a channel package anywhere in pkg/rlysig's cone closes
// transport → rlysig → lots → transport. These three imports are the whole
// reason this package exists, and they are why pkg/rlysig may not import it:
// the arrow runs rlyback → rlysig and never back. pkg/rlysig/deps_test.go
// asserts that rather than leaving it in a comment.
//
// Nothing here constructs a mesh, a host, a polling client, a Teams reader or a
// cadence. Every one of those arrives through a constructor argument, which is
// what lets this package sit above pkg/rlysig and below the wiring without
// reaching sideways.
//
// The whole package is behind the relayalt build tag, with the rest of the
// relay transport.
package rlyback
