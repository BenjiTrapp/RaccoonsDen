//go:build !relayalt

package rlymesh

import "time"

// The relay transport is NOT compiled into this build (no -tags relayalt).
// This is creds.go's off half.
//
// Creds is PLAIN DATA and is mirrored in full, fields and types included. It is
// the one type in this half copied whole with no judgement to make about its
// answers — WorkWindow's two fields are mirrored too, but it has three methods
// and mesh_off.go has to argue each one. There is nothing to argue here: the
// type carries no behaviour, no endpoint and no literal, and the thing that
// would fill it in — pkg/rlycreds' two unauthenticated calls to the Teams web
// front end — is wholly behind the tag and does not exist in this build at all.
// Nothing untagged can produce a Creds and Allocate refuses one; both names
// that reach for the type today (pkg/rlycreds and pkg/transport's relayalt
// test) are themselves tagged. So what this declaration buys is that a caller
// naming the type compiles, which is what parity asks of it.
//
// The tagged declaration's package doc lives in creds.go. It is not repeated
// here: in an untagged build errors.go carries the package comment, because
// that is the file both builds share.
type Creds struct {
	Username string
	Password string
	Realm    string
	Expires  time.Duration
}
