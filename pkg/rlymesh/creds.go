//go:build relayalt

// Package rlymesh relays mesh traffic through Microsoft Teams' public TURN
// infrastructure (RFC 8656) — a documented, supported use of that
// infrastructure for NAT traversal, reached with the anonymous credentials the
// Teams web client itself takes. Fetching those credentials is pkg/rlycreds'
// job, not this package's: see Creds below, and that package's doc for the
// layering rule that put the fetch there.
//
// THIS PACKAGE IS A LEAF, and must stay one. Of ours it may import pkg/keyderiv
// and nothing else, because pkg/transport is where the transport over this mesh
// lives and pkg/lots, pkg/polling and pkg/teamsc2 all import pkg/transport for
// its uTLS round-tripper. One import of a channel package from here closes
// transport → rlymesh → lots → transport and the transport stops compiling.
// deps_test.go asserts the cone rather than leaving the rule in this comment.
//
// The whole package is behind the relayalt build tag. The reason is the string
// table, not the binary size: an untagged build has no reason to carry
// worldaz.relay.teams.microsoft.com or a TURN client, which together with
// pkg/rlycreds' credential paths are the strongest YARA material this transport
// produces.
package rlymesh

import "time"

// Creds is one anonymous TURN credential set, as the Teams token endpoint
// issues it. Nothing here may be logged, printed or written to disk.
//
// It is declared here, where it is consumed by Allocate, rather than in
// pkg/rlycreds, where it is produced. The direction is forced: pkg/rlycreds
// reaches pkg/lots for the uTLS round-tripper, so an import of it from here
// would drag a channel package into this package's cone and close the import
// cycle the split exists to break. Plain data with no dependency beyond time is
// what makes declaring it on this side cost nothing.
type Creds struct {
	Username string
	Password string

	// Realm arrives as the literal `"rtcmedia"` — the quote characters are
	// INSIDE the value, not JSON quoting around it. They are kept verbatim: we
	// do not know that the server is quoting rather than naming a realm that
	// happens to contain quotes, so unquoting or trimming would be a guess at
	// the server's intent. Nothing in this package parses the field; pion takes
	// the realm it uses from the server's own 401 instead, so this is carried
	// for diagnosis and for whoever next has to compare it against a capture.
	Realm string

	// Expires is the credential lifetime the token endpoint reported, converted
	// from its seconds. Measured at 604800s (7 days) on 2026-11-05 — far longer
	// than an allocation's own lifetime, which is the one that matters.
	Expires time.Duration
}
