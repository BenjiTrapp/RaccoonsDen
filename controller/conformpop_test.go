package main

import (
	"testing"

	"internal/sync-mesh/pkg/mutate"
)

// TestComputeConformAxisOnGarbageIsHonest pins the "never silently absent"
// contract: data that is not a PE/ELF/Mach-O at all must report WHY the axis
// could not be measured, not an empty/zero result that would read as "matches
// everything".
func TestComputeConformAxisOnGarbageIsHonest(t *testing.T) {
	axis := computeConformAxis([]byte("plain text, not an executable container"))
	if axis.Unavailable == "" {
		t.Error("conform axis on non-executable data has no Unavailable reason")
	}
	if axis.PopulationSource != "" || axis.AloneCount != 0 || len(axis.Alone) != 0 {
		t.Errorf("Unavailable axis still carries data fields: %+v", axis)
	}
}

// TestConformPopulationForIsCachedAndConsistent exercises the real path
// (walking this host's own native directories) twice for the SAME format and
// asserts the second call is the cached population, not a second walk — the
// walk is the expensive part and a per-request rebuild would make every
// Detection Challenge click slower than the scan itself for no reason.
// Accepts either outcome (population built, or honestly unavailable): CI
// hosts vary in what they mount under /bin, /usr/bin, /usr/sbin, and this test
// is about the CACHING contract, not about any one host having a population.
func TestConformPopulationForIsCachedAndConsistent(t *testing.T) {
	_, nativeFormat := nativePopulationDirs()
	if nativeFormat == mutate.FormatUnsupported {
		t.Skip("this host's OS has no configured native population directories")
	}

	p1, reason1 := conformPopulationFor(nativeFormat)
	p2, reason2 := conformPopulationFor(nativeFormat)

	if p1 != p2 {
		t.Error("conformPopulationFor returned a different *Population on the second call — not cached")
	}
	if reason1 != reason2 {
		t.Errorf("conformPopulationFor's failure reason changed between calls: %q vs %q", reason1, reason2)
	}
	if p1 == nil && reason1 == "" {
		t.Error("conformPopulationFor returned neither a population nor a reason")
	}
	if p1 != nil {
		if p1.Format != nativeFormat {
			t.Errorf("population format = %s, want %s (the native format this test asked for)", p1.Format, nativeFormat)
		}
		if p1.N == 0 {
			t.Error("population built with N == 0, should have been reported as an error instead")
		}
	}
}

// TestConformPopulationForMismatchedFormatIsHonest asks for a format this
// host's native directories cannot supply (PE, unless the test host happens
// to be Windows) with no $RD_CONFORM_POPULATION override and expects an
// honest, specific reason rather than a population built from the wrong
// container.
func TestConformPopulationForMismatchedFormatIsHonest(t *testing.T) {
	_, nativeFormat := nativePopulationDirs()
	if nativeFormat == mutate.FormatPE {
		t.Skip("this host's native format IS PE; the mismatch case does not apply here")
	}
	if operatorPopulationDirs() != nil {
		t.Skip("$RD_CONFORM_POPULATION is set in this environment; the native-mismatch path is not exercised")
	}
	pop, reason := conformPopulationFor(mutate.FormatPE)
	if pop != nil {
		t.Errorf("got a PE population on a non-Windows-native host with no override: %+v", pop)
	}
	if reason == "" {
		t.Error("expected an honest reason for the missing PE population, got none")
	}
}
