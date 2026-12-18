package bof

import (
	"reflect"
	"testing"
)

// TestEveryBeaconNameHasALoaderSlot is the surviving half of the guard the old
// name-keyed table gave for free: a function REMOVED from the loader fails
// here, because the name list still expects a slot for it.
func TestEveryBeaconNameHasALoaderSlot(t *testing.T) {
	if !LoaderActive {
		t.Skip("no object loader is compiled into this build, so there are no slots to have")
	}
	for _, n := range beaconAPINames() {
		if _, ok := beaconCallbackByHash(beaconSymHash(n)); !ok {
			t.Errorf("Beacon API symbol %q has no loader slot: every object that calls it "+
				"would fail to resolve, and this test is the only thing that notices", n)
		}
	}
}

// TestEveryLoaderSlotIsANameWeKnow walks the other direction, which is what
// bounds the weakness of keeping the names in a copy: a function ADDED to the
// loader without being listed in beaconNames fails here.
func TestEveryLoaderSlotIsANameWeKnow(t *testing.T) {
	if !LoaderActive {
		t.Skip("no object loader is compiled into this build")
	}
	known := map[uint32]string{}
	for _, n := range beaconAPINames() {
		known[beaconSymHash(n)] = n
	}
	for _, h := range beaconCallbackHashes() {
		if _, ok := known[h]; !ok {
			t.Errorf("the loader has a slot for hash %#08x that no name in beaconNames produces: "+
				"a Beacon API function was added without being listed, so the name list is stale "+
				"and TestEveryBeaconNameHasALoaderSlot is no longer a complete guard", h)
		}
	}
}

// TestHashCollisionsAcrossTheWholeAPI is not a formality. Two names colliding
// would bind an object silently to the WRONG function — it would load, run,
// and do something else.
func TestHashCollisionsAcrossTheWholeAPI(t *testing.T) {
	seen := map[uint32]string{}
	for _, n := range beaconNamesForTest {
		h := beaconSymHash(n)
		if prev, dup := seen[h]; dup {
			t.Errorf("%q and %q both hash to %#08x: an object asking for one would silently "+
				"get the other", prev, n, h)
		}
		seen[h] = n
	}
	// The underscore-stripped forms share the table, so they must not collide
	// with a real name either.
	for _, n := range beaconNamesForTest {
		for _, cand := range beaconSymCandidates("_" + n) {
			h := beaconSymHash(cand)
			if other, dup := seen[h]; dup && other != n {
				t.Errorf("the fallback candidate %q of %q collides with %q at %#08x",
					cand, "_"+n, other, h)
			}
		}
	}
}

// TestResolveStillHandlesTheUnderscoreFallback pins pitfall 15. An earlier
// version of the resolver stripped one leading underscore UNCONDITIONALLY — a
// Mach-O convention — so on ELF "__errno_location" became "_errno_location",
// which does not exist, and 60 of 64 tools in one bundle silently did nothing
// while the test listing them stayed green.
//
// The property is an ORDER: the name exactly as the object spells it comes
// first, the stripped form is only a fallback. This asserts the order, which is
// why the candidate list is its own function rather than inline in the resolver.
func TestResolveStillHandlesTheUnderscoreFallback(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		// The regression case itself: exact first, so the ELF name resolves.
		{in: "__errno_location", want: []string{"__errno_location", "_errno_location"}},
		// A Mach-O prefixed symbol still reaches its unprefixed form.
		{in: "_BeaconPrintf", want: []string{"_BeaconPrintf", "BeaconPrintf"}},
		// No prefix: exactly one candidate, no speculative additions.
		{in: "BeaconPrintf", want: []string{"BeaconPrintf"}},
		// Only ONE underscore is stripped, and only once.
		{in: "___x", want: []string{"___x", "__x"}},
		{in: "", want: []string{""}},
	}
	for _, c := range cases {
		got := beaconSymCandidates(c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("beaconSymCandidates(%q) = %v, want %v — the exact name must be tried "+
				"FIRST and the stripped form only as a fallback", c.in, got, c.want)
		}
	}
}
