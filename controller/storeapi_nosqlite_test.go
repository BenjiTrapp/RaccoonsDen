//go:build nosqlite

package main

// withStore for the build that has no SQLite engine.
//
// WHY THIS FILE EXISTS. The real withStore lives in storeapi_test.go, which is
// tagged !nosqlite because it opens an encrypted database. Three untagged test
// files call it. Under -tags nosqlite that is a COMPILE error, and a compile
// error in one test file fails the whole test binary: all 311 controller tests
// disappeared in that configuration, not the 12 that need persistence. The
// build tag exists precisely so the stdlib-only build stays trustworthy, and
// the thing meant to check it was silently not running at all.
//
// A SKIP IS THE HONEST SUBSTITUTE, not a fake store. In this build persistence
// genuinely does not exist — store.Open returns ErrNotAvailable and every
// method is a no-op — so there is no behaviour for a store-backed test to
// assert. Faking one would test the fake. Skipping says so out loud and lets
// the rest of the package run.
//
// It deliberately returns NOTHING, while the !nosqlite version returns a
// *store.Store. That is not an oversight: no untagged caller uses the value,
// and if one ever does, this build stops compiling and says so — which is the
// correct outcome, because a test that needs a store cannot run here. Handing
// back a method-less placeholder would hide that until someone wondered why a
// store test passed in a build with no store.

import "testing"

func withStore(t *testing.T) {
	t.Helper()
	t.Skip("this build has no SQLite engine (-tags nosqlite): pkg/store returns " +
		"ErrNotAvailable for every operation, so there is no store-backed " +
		"behaviour to assert. The store-independent tests in this package do run.")
}
