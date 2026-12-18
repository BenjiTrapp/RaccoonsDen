package capmodplan

import (
	"reflect"
	"sort"
	"testing"

	"internal/sync-mesh/pkg/capmod/modkit"
)

// GroupPlan.BakedOnlySubcommands says what a delivered module must refuse; the
// module enforces it from a copy (modkit's refusedByGroup), because a module
// cannot import this package. Nothing tied the two until this test. Without it,
// adding a subcommand to the manifest changes the documentation and not the
// behaviour: the module keeps running a path the manifest says cannot survive a
// process boundary.
func TestModkitRefuseListsMatchTheManifestInBothDirections(t *testing.T) {
	copies := modkit.RefusedGroups()

	for g, p := range Manifest() {
		want := append([]string(nil), p.BakedOnlySubcommands...)
		got := modkit.RefusedFor(g)
		sort.Strings(want)
		sort.Strings(got)
		if len(want) == 0 && len(got) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("group %q: the manifest says a module must refuse %v, modkit refuses %v — "+
				"a delivered module would run a subcommand that needs an impersonated token", g, want, got)
		}
	}
	for g := range copies {
		if p, ok := Manifest()[g]; !ok {
			t.Errorf("modkit has a refuse list for group %q, which the manifest does not have", g)
		} else if len(p.BakedOnlySubcommands) == 0 {
			t.Errorf("modkit refuses %v for group %q, whose manifest entry has no baked-only subcommands: "+
				"the module would refuse work the manifest says it can do", copies[g], g)
		}
	}
}
