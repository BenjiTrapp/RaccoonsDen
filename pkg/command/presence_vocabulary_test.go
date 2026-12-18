//go:build !nocap_recon

package command

import (
	"sort"
	"testing"

	"internal/sync-mesh/pkg/dllhunt"
	"internal/sync-mesh/pkg/recon"
)

// TestPresenceVocabulariesAreIdentical guards against pkg/dllhunt (Windows
// search-order positions) and pkg/recon (macOS search-order positions)
// drifting apart on what "present", "absent" and "unknown" mean. The two
// packages describe the same hijack-hunt picture for different platforms,
// and a caller that renders one vocabulary's string against the other's
// mental model would mislabel a position.
//
// A guard that only checks the two sets match is worthless if both sets are
// empty — that passes too — so this also fails loudly if either side has
// not declared its three states.
func TestPresenceVocabulariesAreIdentical(t *testing.T) {
	dllhuntStates := dllhunt.Presences()
	reconStates := recon.Presences()

	if len(dllhuntStates) == 0 {
		t.Fatal("dllhunt.Presences() returned no states — guard is vacuous")
	}
	if len(reconStates) == 0 {
		t.Fatal("recon.Presences() returned no states — guard is vacuous")
	}

	if len(dllhuntStates) != 3 {
		t.Fatalf("dllhunt.Presences() has %d states, want exactly 3: %v", len(dllhuntStates), dllhuntStates)
	}
	if len(reconStates) != 3 {
		t.Fatalf("recon.Presences() has %d states, want exactly 3: %v", len(reconStates), reconStates)
	}

	a := make([]string, len(dllhuntStates))
	for i, p := range dllhuntStates {
		a[i] = string(p)
	}
	b := make([]string, len(reconStates))
	for i, p := range reconStates {
		b[i] = string(p)
	}
	sort.Strings(a)
	sort.Strings(b)

	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("presence vocabularies diverge: dllhunt=%v recon=%v", a, b)
		}
	}
}

// TestVerdictVocabulariesAreIdentical mirrors the Presence guard above for
// the writability/hijackability axis: pkg/dllhunt.Writability (the Windows
// search trail) and pkg/recon.Verdict (the macOS writable/hijackable axis)
// are a deliberately-mirrored duplicate, not a shared type, and a drift
// between them would mean the ladder's "yes"/"no"/"unknown" means something
// different depending which platform produced it.
//
// Same non-vacuous shape as the Presence guard: fails loudly on an empty
// slice, asserts the exact count, then compares the sorted string sets.
func TestVerdictVocabulariesAreIdentical(t *testing.T) {
	dllhuntStates := dllhunt.Writabilities()
	reconStates := recon.Verdicts()

	if len(dllhuntStates) == 0 {
		t.Fatal("dllhunt.Writabilities() returned no states — guard is vacuous")
	}
	if len(reconStates) == 0 {
		t.Fatal("recon.Verdicts() returned no states — guard is vacuous")
	}

	if len(dllhuntStates) != 3 {
		t.Fatalf("dllhunt.Writabilities() has %d states, want exactly 3: %v", len(dllhuntStates), dllhuntStates)
	}
	if len(reconStates) != 3 {
		t.Fatalf("recon.Verdicts() has %d states, want exactly 3: %v", len(reconStates), reconStates)
	}

	a := make([]string, len(dllhuntStates))
	for i, w := range dllhuntStates {
		a[i] = string(w)
	}
	b := make([]string, len(reconStates))
	for i, v := range reconStates {
		b[i] = string(v)
	}
	sort.Strings(a)
	sort.Strings(b)

	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("writability/verdict vocabularies diverge: dllhunt=%v recon=%v", a, b)
		}
	}
}
