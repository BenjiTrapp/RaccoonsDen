//go:build relayalt

// This file is package rlymesh_test — the EXTERNAL test package — and that is
// the whole reason it exists as a file of its own.
//
// The gate below needs both halves of the credential-to-allocation path:
// pkg/rlycreds' FetchCreds and this package's Allocate. pkg/rlycreds imports
// pkg/rlymesh, so no file in package rlymesh — test file or not — may import
// it; that is an import cycle. An external test package is a separate package
// that nothing imports, so it can reach both sides without closing anything,
// which is why deps_test.go checks this package's imports and its in-package
// test imports but deliberately leaves XTestImports alone.
package rlymesh_test

import (
	"context"
	"os"
	"testing"
	"time"

	"internal/sync-mesh/pkg/rlycreds"
	"internal/sync-mesh/pkg/rlymesh"
)

// TestAllocateLive is the gate for the technique itself: a real credential and
// a real allocation on the Teams relay. It talks to Microsoft, so it runs only
// with RD_RLY_LIVE=1 and never in CI. It logs the relayed address — ours, on a
// Microsoft relay — and never a credential.
func TestAllocateLive(t *testing.T) {
	if os.Getenv("RD_RLY_LIVE") != "1" {
		t.Skip("set RD_RLY_LIVE=1 to run the live allocation gate against " + rlymesh.DefaultRelayHost)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	creds, err := rlycreds.FetchCreds(ctx)
	if err != nil {
		t.Fatalf("live FetchCreds: %v", err)
	}
	a, err := rlymesh.Allocate(ctx, rlymesh.DefaultRelayHost, creds)
	if err != nil {
		t.Fatalf("live Allocate on %s: %v — if the relay no longer answers TURN over 443, this transport is dead",
			rlymesh.DefaultRelayHost, err)
	}
	defer a.Close()

	relayed := a.Relayed()
	if relayed.IP.To4() == nil || relayed.Port == 0 {
		t.Fatalf("live relayed address = %s, want an ipv4 address with a port", relayed)
	}
	t.Logf("live: %s allocated %s over 443", rlymesh.DefaultRelayHost, relayed)
}
