package rlysibling

// THE GATING IS REAL, NOT COSMETIC — the hazard CLAUDE.md pitfall 12 names in
// its own words: "gating only the registration leaves the import, so the
// package stays linked and the whole exercise is cosmetic." Every other check
// in this repository for that property is a source-level one (the caps_*.go
// pairing tests read file contents), which cannot see an import. This asks the
// toolchain.
//
// IT IS A TWO-SIDED ASSERTION, and the second side is what stops the first
// being satisfied by deletion: with the capability compiled OUT the rascal must
// not reach this package, and with it compiled IN it must. A test with only the
// first half would stay green if `rly` were removed from the tree entirely,
// which is the failure mode worth guarding against here — a delivery command
// that quietly stopped existing is indistinguishable from one that was never
// built, and nobody would notice until an operator needed it.
//
// -count=1 matters for this one when it is run locally: it measures ANOTHER
// package's imports, so a change in pkg/command is in neither this test binary
// nor its testlog and a cached result would be served. The same trap
// pkg/rlymesh/deps_test.go records for its own copy. CI runs with -count=1, so
// the merge gate is cache-proof; a local run without it is not.

import (
	"os/exec"
	"strings"
	"testing"
)

const self = "internal/sync-mesh/pkg/rlysibling"

// rascalCone is the rascal's in-module dependency closure under tags.
func rascalCone(t *testing.T, tags string) map[string]bool {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not available")
	}
	args := []string{"list", "-deps"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "./rascal/")
	cmd := exec.Command(goBin, args...)
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps -tags %q ./rascal/: %v\n%s", tags, err, out)
	}
	deps := map[string]bool{}
	for _, p := range strings.Fields(string(out)) {
		deps[p] = true
	}
	if len(deps) < 50 {
		t.Fatalf("only %d dependencies resolved under tags %q — the query is wrong, not the graph", len(deps), tags)
	}
	return deps
}

func TestGatingTheCapabilityReallyUnlinksThisPackage(t *testing.T) {
	// Compiled in: the rascal reaches this package. Without this half, the
	// assertion below would be satisfied by deleting the feature.
	if !rascalCone(t, "")[self] {
		t.Errorf("the untagged rascal does NOT reach %s — the `rly` command is not wired in at all, "+
			"so the delivery capability does not exist in a full build", self)
	}
	// Compiled out: it leaves the link entirely. `rly` lives in the `lateral`
	// capability group, so nocap_lateral is the tag that must remove it.
	if rascalCone(t, "nocap_lateral")[self] {
		t.Errorf("a -tags nocap_lateral rascal STILL reaches %s: the command was gated but its import "+
			"was left behind, so the package stays linked and the gating is cosmetic (CLAUDE.md "+
			"pitfall 12). The implementation file and its tests must carry the tag, not just the "+
			"registration", self)
	}
}
