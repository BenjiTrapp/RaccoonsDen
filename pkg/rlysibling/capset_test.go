package rlysibling_test

// THE NARROW CAPSET, AS A CHECK RATHER THAN A SENTENCE.
//
// The relay burst preset was meant to carry a "narrow capset" and could not: a
// capset is a set of negative BUILD TAGS chosen by kitgen, not a profile field,
// and pkg/evasion/profiles.go says so where the field would have been. The
// choice therefore belongs to the thing that is built — the sibling — and it
// lives here, next to the launcher, as one short profile name plus the
// assertions that make the name mean something.
//
// WHY AN EXTERNAL TEST PACKAGE. pkg/capset is controller/build-host-only and
// must never reach the rascal (its descriptive strings have no business in an
// implant's .rodata). An external _test package is a separate package that
// nothing imports, so importing capset here cannot put it in the implant's
// dependency graph — the same device pkg/rlymesh/live_test.go uses to reach
// pkg/rlycreds. The non-test side holds only the NAME.

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/capset"
	"internal/sync-mesh/pkg/rlysibling"
)

// siblingDroppedWhy is the DECISION TABLE: one entry per gateable capability
// group, each the reason the sibling does not keep it. It is the thing a
// fourteenth group has to be added to, which is what makes the second loop in
// the test below able to fail.
//
// WHY IT IS A FULL TABLE AND NOT FIVE INTERESTING ENTRIES. The first version of
// this test named five groups and then checked `capset.CapGroupNames()` against
// the GATED set, with a comment claiming that caught a fourteenth group nobody
// had decided about. It could not: capset.tagsForCaps emits `nocap_<g>` for
// every group not in the profile's keep list, and `sleeper` keeps {}, so
// gated[g] is true by construction for every present and future group — the
// loop was green no matter what was added. The question has to be asked of a
// table a human writes, so this is that table, and the assertion is two-sided:
// everything named here must really be gated (that half catches a WIDENED
// Capset), and everything capset has must be named here (that half catches a
// new group arriving with no reason recorded anywhere).
var siblingDroppedWhy = map[string]string{
	"lateral": "rly deliver itself lives in this group, so a sibling built to this recipe cannot " +
		"deliver a sibling. That is build discipline and not a check — the launcher validates " +
		"magic bytes and cannot read the capset of a kit it is handed — and what bounds every " +
		"hop is the mandatory default-deny --scope allowlist (P5)",
	"bof": "the one group whose purpose is to re-widen a narrow build at runtime; keeping it " +
		"would make \"narrow\" a claim about the string table only, and it is what drops " +
		"CreateRemoteThread/VirtualAllocEx from the artefact",
	"tap":      "no capture plane on a node that exists to be a route",
	"media":    "no capture plane on a node that exists to be a route",
	"creds":    "nothing on the sibling should be able to read a credential",
	"recon":    "a bridge does not enumerate",
	"netintel": "a bridge does not enumerate, and passive link-layer intelligence is enumeration",
	"cloud":    "a bridge does not loot",
	"vmloot":   "a bridge does not loot",
	"mail":     "a bridge does not phish",
	"ioring":   "host recon by another data plane is still host recon",
	"privesc":  "a route does not need to become root to be a route",
	"relay": "a bridge does not relay authentication; the name collision with the relay " +
		"TRANSPORT is unfortunate and this group is the NTLM/Kerberos one",
}

// TestSiblingCapsetResolvesAndIsTheNarrowestOne pins the choice itself.
func TestSiblingCapsetResolvesAndIsTheNarrowestOne(t *testing.T) {
	tags, caps, err := capset.ResolveProfile(rlysibling.Capset)
	if err != nil {
		t.Fatalf("the sibling names capset %q, which pkg/capset does not have: %v", rlysibling.Capset, err)
	}
	if caps != "core" {
		t.Errorf("the sibling's capset keeps %q; it must keep nothing gateable but core — "+
			"the sibling exists to carry the relay strings and must carry nothing else, "+
			"because it is its own artefact on disk on two of three target OSes", caps)
	}

	gated := map[string]bool{}
	for _, tag := range tags {
		gated[strings.TrimPrefix(tag, "nocap_")] = true
	}

	// Half one: every decided group is really gated. This is the half that
	// catches a WIDENED Capset — flip rlysibling.Capset to `minimal` and `bof`
	// turns up here.
	for group, why := range siblingDroppedWhy {
		if !gated[group] {
			t.Errorf("the sibling's capset keeps %q; it must not, because: %s", group, why)
		}
	}

	// Half two: every group pkg/capset HAS is decided here. This is the half
	// that catches a fourteenth group added later — it is gated automatically
	// (see siblingDroppedWhy's comment), so the only place its absence can
	// show up is this table.
	for _, g := range capset.CapGroupNames() {
		if _, decided := siblingDroppedWhy[g]; !decided {
			t.Errorf("pkg/capset has a capability group %q that siblingDroppedWhy does not "+
				"decide about. It is ALREADY gated out of the sibling, silently, because "+
				"`sleeper` keeps nothing — so nothing but this table can tell you nobody "+
				"chose that. Add it with a reason, or widen rlysibling.Capset deliberately.", g)
		}
	}
	// And the table must not decide about groups that do not exist, or a
	// renamed group would leave a stale reason standing in for a real one.
	have := map[string]bool{}
	for _, g := range capset.CapGroupNames() {
		have[g] = true
	}
	for g := range siblingDroppedWhy {
		if !have[g] {
			t.Errorf("siblingDroppedWhy decides about %q, which pkg/capset no longer has — a "+
				"renamed or removed group leaves a stale reason that reads as a decision", g)
		}
	}
}

// TestSiblingBuildRecipeIsTheOneKitgenWouldTake. The recipe is what an operator
// pastes, so a drifted flag name is a kit that is not the one described.
func TestSiblingBuildRecipeIsTheOneKitgenWouldTake(t *testing.T) {
	r := rlysibling.BuildRecipe()
	for _, must := range []string{
		"kitgen generate",
		"--transport " + rlysibling.Transport,
		"--capset " + rlysibling.Capset,
	} {
		if !strings.Contains(r, must) {
			t.Errorf("BuildRecipe() is missing %q:\n%s", must, r)
		}
	}
	// kitgen DERIVES the build tag from the transport (meshTags), so the COMMAND
	// must not pass it by hand: a hand-passed tag that disagreed with the
	// transport would be the one kind of relay kit that compiles and cannot run.
	// Only the first line is the command; the lines after it are the note, which
	// names the tag on purpose.
	cmdLine := r
	if i := strings.IndexByte(r, '\n'); i >= 0 {
		cmdLine = r[:i]
	}
	if strings.Contains(cmdLine, "-tags") {
		t.Errorf("BuildRecipe()'s command passes a build tag by hand; kitgen derives %q from --transport:\n%s",
			rlysibling.BuildTag, cmdLine)
	}
	// The recipe must not suggest putting the PSK on a command line that ends up
	// in shell history beside the kit it builds.
	if strings.Contains(cmdLine, "--psk") {
		t.Errorf("BuildRecipe()'s command puts a PSK on the kitgen command line:\n%s", cmdLine)
	}
	if !strings.Contains(r, rlysibling.BuildTag) {
		t.Errorf("BuildRecipe() never mentions %q, so a reader cannot tell this kit from any other:\n%s",
			rlysibling.BuildTag, r)
	}
}
