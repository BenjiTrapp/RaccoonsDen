// This file carries no build tag on purpose. The two substantial files in this
// package are behind relayalt and their counterpart is behind !relayalt, so
// untagged this package is this test, errors.go, pair_test.go and
// signal_off.go — which is how the rule below gets checked in the default
// build as well as the tagged one. It shells out to the toolchain with
// -tags relayalt either way, so what it measures is the tagged cone regardless
// of how it was run. The precedent is pkg/yggmesh/deps_test.go, which guards
// its own cone the same way.
//
// The untagged half reaches nothing of ours: signal_off.go imports only
// stdlib, so the lists below are unaffected by it.

package rlysig

import (
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// THE RULE. The relay transport lives in pkg/transport, beside the sibling
// overlay transport it mirrors; pkg/transport/rly.go imports pkg/rlymesh, and
// Task 10's Mesh holds a Signaler from this package. So this package's
// dependency cone may contain only stdlib and leaf packages of this transport —
// never pkg/transport, and never a SaaS channel package.
//
// pkg/lots and pkg/polling are the ones that actually close the cycle: both
// import pkg/transport for its uTLS round-tripper, so either of them here gives
// transport → rlymesh → rlysig → lots → transport. That is why the four
// Signaler implementations are in pkg/rlyback and only the frame, the record
// and the judging are here.
//
// pkg/teamsc2 is on the list for a different reason, and the difference is
// worth knowing. Its own cone is just pkg/keyderiv, so it does NOT close the
// cycle today. It is banned because a channel package in here is how the cycle
// comes back: the next thing that package needs may well be the uTLS client,
// and a data model that had already grown a Teams dependency would acquire the
// cycle by someone else's edit rather than its own.
var (
	forbidden = []string{
		"internal/sync-mesh/pkg/transport",
		"internal/sync-mesh/pkg/lots",
		"internal/sync-mesh/pkg/polling",
		"internal/sync-mesh/pkg/teamsc2",
	}

	// allowed is the whole in-module cone, this package included, for the
	// package and for its in-package tests alike — the tests here need nothing
	// of ours that the package does not. It is an exact set rather than a
	// ceiling, so a new in-module import fails here and has to be added
	// deliberately, and whatever is added has to clear the forbidden list.
	allowed = []string{
		"internal/sync-mesh/pkg/keyderiv",
		"internal/sync-mesh/pkg/rlysig",
	}
)

const self = "internal/sync-mesh/pkg/rlysig"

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

// testImports is what this package's own _test.go files in package rlysig
// import. XTestImports is deliberately not included, for the reason
// pkg/rlymesh/deps_test.go gives: an external test package is a separate
// package that nothing imports, so it cannot close a cycle.
func testImports(t *testing.T, pkg string) []string {
	t.Helper()
	return goList(t, "-tags", "relayalt", "-f", `{{join .TestImports "\n"}}`, pkg)
}

// testCone is everything the tagged test binary of pkg reaches, of ours: the
// package's own cone plus the closure of what its in-package test files
// import. The two are unioned rather than reported separately because the rule
// is about what the build pulls in, and a test file's import pulls it into the
// test build just as surely.
func testCone(t *testing.T, pkg string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, p := range append(cone(t, pkg), cone(t, testImports(t, pkg)...)...) {
		seen[p] = true
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func TestRlysigConeReachesNoChannelPackage(t *testing.T) {
	for _, c := range []struct {
		what string
		deps []string
	}{
		{"the package cone", cone(t, self)},
		{"the test cone", testCone(t, self)},
	} {
		for _, bad := range forbidden {
			for _, p := range c.deps {
				if p == bad {
					t.Errorf("%s reaches %s — see this file's doc for the rule; the transport reaches this package, so a channel package here is an import cycle and not a style problem", c.what, bad)
				}
			}
		}
	}
}

func TestRlysigImportsOnlyLeaves(t *testing.T) {
	for _, c := range []struct {
		what string
		got  []string
	}{
		{"the package cone", cone(t, self)},
		{"the test cone", testCone(t, self)},
	} {
		if strings.Join(c.got, " ") != strings.Join(allowed, " ") {
			t.Errorf("%s is\n\t%s\nwant\n\t%s\nIf the new import is a leaf this is a one-line change to the allowed list in this file. If it is a channel package, the transport will not compile — move the code that needs it into pkg/rlyback, where the four backends went for exactly this reason.",
				c.what, strings.Join(c.got, "\n\t"), strings.Join(allowed, "\n\t"))
		}
	}
}

// TestTheBackendsStillReachTheirChannels is the other half of the two
// assertions above, and it is what stops them being satisfied by deletion. The
// four Signaler implementations did not stop needing their channels when they
// left this package; they moved. If pkg/rlyback ever stops reaching one of
// them, a backend has lost the channel it exists to ride.
//
// THERE ARE TWO COPIES OF THIS TEST AND NEITHER IS REDUNDANT. DO NOT DELETE
// EITHER. The other is pkg/rlyback/deps_test.go's, which is tagged relayalt.
// Each covers a run the other cannot:
//
//   - This copy, untagged, is the one the only automated test run in the repo
//     executes. .github/workflows/ci.yml's single test leg is
//     `go test -json -count=1 -race -short -cover ./pkg/...`, untagged, and no
//     workflow runs go test with any build tag. Its -count=1 makes this copy
//     cache-proof exactly where a merge is gated. The tagged copy does not run
//     there at all.
//   - The pkg/rlyback copy is the one that cannot be served stale by a local
//     run without -count=1. This copy can: it measures another package's
//     imports, and pkg/rlyback is in neither this test binary nor its testlog,
//     so a change there does not discard this copy's cached result. That was
//     measured on the sibling pair; pkg/rlycreds/deps_test.go's header records
//     the experiment.
//
// A //go:build !relayalt sibling inside pkg/rlyback would not substitute for
// this copy: untagged that package has no Go files at all, so there is no
// package there for an untagged test to belong to.
//
// The price is named rather than hidden. It is two things: the ~20 lines of
// body below are duplicated in pkg/rlyback/deps_test.go, and when the property
// actually breaks under a tagged run both copies fire, so the failure is
// reported twice under two package names. Both are cheaper than a gap in the
// merge gate or a guard that can be served stale.
func TestTheBackendsStillReachTheirChannels(t *testing.T) {
	deps := cone(t, "internal/sync-mesh/pkg/rlyback")
	for _, want := range []string{
		"internal/sync-mesh/pkg/lots",
		"internal/sync-mesh/pkg/teamsc2",
		self,
	} {
		found := false
		for _, p := range deps {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pkg/rlyback no longer reaches %s", want)
		}
	}
}
