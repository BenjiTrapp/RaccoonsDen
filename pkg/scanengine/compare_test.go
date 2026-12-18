package scanengine

import "testing"

// TestCompareResultsAgainstTheDocumentedScenario operationalizes
// docs/GO_RUNTIME_FINGERPRINTS.md §1's by-hand table: a plain `go build` vs.
// the same program built with -ldflags "-s -w" strips the DWARF sections and
// (after the isDebugSectionName fix) should remove exactly the
// pe.compressed_debug_info finding — never pe.high_entropy_section, since
// that one must not have fired in the first place.
func TestCompareResultsAgainstTheDocumentedScenario(t *testing.T) {
	stripped := buildTinyLdflags(t, "windows", "amd64", "-s -w")
	unstripped := buildTiny(t, "windows", "amd64")

	b := NewBuiltin()
	before, err := b.Scan(unstripped, Options{})
	if err != nil {
		t.Fatalf("scan unstripped: %v", err)
	}
	after, err := b.Scan(stripped, Options{})
	if err != nil {
		t.Fatalf("scan stripped: %v", err)
	}

	d := CompareResults(before, after)

	if d.ScoreDelta > 0 {
		t.Errorf("stripping debug info made the score WORSE (delta %+.4f) — "+
			"-s -w must never be an own-goal", d.ScoreDelta)
	}
	var removedCompressedDebug, removedHighEntropy bool
	for _, f := range d.Removed {
		switch f.ID {
		case "pe.compressed_debug_info":
			removedCompressedDebug = true
		case "pe.high_entropy_section":
			removedHighEntropy = true
		}
	}
	if !removedCompressedDebug {
		t.Error("expected pe.compressed_debug_info in Delta.Removed: " +
			"the unstripped build should carry it, the stripped one should not")
	}
	if removedHighEntropy {
		t.Error("pe.high_entropy_section was present on the unstripped side at all — " +
			"the compressed-DWARF false positive is back")
	}
	for _, a := range d.Added {
		t.Errorf("stripping debug info added a finding it should not: %s (%.2f)", a.ID, a.Weight)
	}
}

// TestCompareResultsIdenticalInputsAreEmpty pins the trivial case: comparing a
// Result against itself must report no movement at all.
func TestCompareResultsIdenticalInputsAreEmpty(t *testing.T) {
	b := NewBuiltin()
	res, err := b.Scan([]byte("plain text, nothing to see here"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := CompareResults(res, res)
	if d.ScoreDelta != 0 || d.VerdictChanged || len(d.Added) != 0 || len(d.Removed) != 0 || len(d.Changed) != 0 {
		t.Errorf("comparing a Result against itself moved something: %+v", d)
	}
}

// buildTinyLdflags is buildTiny with explicit -ldflags, for the stripped side
// of the comparison.
func buildTinyLdflags(t *testing.T, goos, goarch, ldflags string) []byte {
	t.Helper()
	return buildTinyWith(t, goos, goarch, ldflags)
}
