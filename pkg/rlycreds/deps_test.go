//go:build relayalt

// This file carries the relayalt tag, and that is a correction rather than a
// copy of its two sibling guards. pkg/rlymesh/deps_test.go and
// pkg/rlysig/deps_test.go are untagged on purpose: every other file in those
// packages is behind relayalt, so untagged each package IS its guard and
// nothing else, and the rule gets checked by a plain go test as well as a
// tagged one. That reasoning holds for a test that measures its own package's
// cone. It does not hold for this one, and the difference is the test cache.
//
// This test measures whether pkg/rlycreds still reaches pkg/lots, which is a
// property of creds.go's import block — a relayalt file. Untagged, this
// package has no non-test Go files at all (go list says "build constraints
// exclude all Go files"), so an untagged test binary here does not compile
// creds.go, does not compile pkg/lots, and nothing about either is an input to
// its cache entry. The go list child process's own file reads are not recorded
// in the testlog. That was measured, not assumed: with this test untagged,
// deleting the pkg/lots import from creds.go and re-running without -count=1
// printed "ok internal/sync-mesh/pkg/rlycreds (cached)" and the violation went
// unreported. Tagged, creds.go and the whole of pkg/lots are compiled into
// this test binary, so a change to either — or to anything they reach, which
// covers pkg/transport too — changes the binary's build ID and the cached
// result is discarded. A guard that can be served stale is not a guard, so the
// tag is what makes this copy sound.
//
// THE TAG DOES COST SOMETHING, AND IT IS WHY THERE ARE TWO COPIES. An earlier
// revision of this file claimed nothing was lost — that untagged there is no
// credential fetch here to have lost its channel. That was wrong. This test
// shells out to the toolchain with `-deps -tags relayalt` however it was
// invoked, so an untagged run of it measured the *tagged* cone perfectly well;
// what the tag removes is not its meaning but its reach. It removes it from the
// only automated test run in the repo: .github/workflows/ci.yml's single test
// leg is `go test -json -count=1 -race -short -cover ./pkg/...`, untagged, and
// no workflow runs go test with any build tag. So an untagged copy of this test
// is kept in pkg/rlymesh/deps_test.go, where the credential fetch was written
// before it moved, and that copy is the one the merge gate runs — fresh, under
// -count=1, every time. This copy is the one that cannot be served stale
// locally. Neither is redundant; see that file for both costs of the pair.
//
// A //go:build !relayalt sibling in this directory would not have done instead
// of the pkg/rlymesh copy: untagged this package has no Go files at all, which
// is the same fact that makes the tag necessary above.
//
// The helpers below are duplicated from the two sibling guards rather than
// shared, for the reason those two already give for duplicating them between
// themselves: a shared helper package would be an in-module package that
// pkg/rlymesh/deps_test.go and pkg/rlysig/deps_test.go import, so it would
// enter the test cone those guards measure as an exact set and would have to
// be added to their allowed lists — widening the tripwire in order to tidy the
// thing that arms it. Four copies of twenty lines is the cheaper price.

package rlycreds

import (
	"os/exec"
	"sort"
	"strings"
	"testing"
)

const self = "internal/sync-mesh/pkg/rlycreds"

// goList runs the toolchain and returns its output as fields. It skips rather
// than fails when there is no toolchain, so a test binary run on a host without
// Go does not report a dependency violation it could not measure.
func goList(t *testing.T, args ...string) []string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	cmd := exec.Command(goBin, append([]string{"list"}, args...)...)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.Fields(string(out))
}

// inModule keeps only this module's own packages, which are the only ones the
// rule is about.
func inModule(pkgs []string) []string {
	var out []string
	for _, p := range pkgs {
		if strings.HasPrefix(p, "internal/sync-mesh/") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// cone is the transitive import closure of pkgs under the relayalt tag.
func cone(t *testing.T, pkgs ...string) []string {
	t.Helper()
	if len(pkgs) == 0 {
		return nil
	}
	return inModule(goList(t, append([]string{"-deps", "-tags", "relayalt"}, pkgs...)...))
}

// TestCredentialFetchStillReachesTheChannelStack is the other half of
// pkg/rlymesh/deps_test.go's two assertions, and it is what stops them being
// satisfied by deletion. Those two say pkg/rlymesh's cone must not reach a
// channel package; this one says the credential fetch that was moved out of
// pkg/rlymesh to satisfy them still reaches the channel it was moved out for.
// The fetch did not stop needing pkg/lots' uTLS round-tripper when it left
// that package; it moved. If this package ever stops reaching it, the fetch
// has quietly gone back to net/http's default client and a Go-shaped
// ClientHello is going to teams.microsoft.com.
//
// It lives here as well as in pkg/rlymesh, where it was written, because here
// the package it measures is the package under test — see this file's header
// for what that buys, what the tag costs, and why the untagged copy in
// pkg/rlymesh/deps_test.go is not redundant with this one.
//
// If this fires, expect pkg/rlymesh's copy to fire too under a tagged run.
// That doubled report is a declared cost of the pair, not two defects.
func TestCredentialFetchStillReachesTheChannelStack(t *testing.T) {
	deps := cone(t, self)
	for _, want := range []string{
		"internal/sync-mesh/pkg/lots",
		"internal/sync-mesh/pkg/transport",
		"internal/sync-mesh/pkg/rlymesh",
	} {
		found := false
		for _, p := range deps {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pkg/rlycreds no longer reaches %s", want)
		}
	}
}
