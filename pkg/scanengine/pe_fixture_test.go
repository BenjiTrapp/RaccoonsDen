package scanengine

import (
	"os"
	"testing"
)

// A real PE exercises the parts of the analyser that a synthetic buffer cannot:
// a populated import table (hence a real imphash), many sections, and enough
// structure for entropy to mean something. It SKIPS when the operator-supplied
// fixture is absent, like the other fixture tests, because a missing third-party
// binary is not a broken build.
func TestAnalyzePEAgainstTheFixture(t *testing.T) {
	path := fixture(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if d := detect(data); d.Format != "pe" {
		t.Fatalf("fixture detected as %q, want pe", d.Format)
	}

	a := analyzePE(data)
	if a.imphash == "" {
		t.Error("imphash is empty for a PE with an import table")
	}
	if len(a.imphash) != 32 {
		t.Errorf("imphash %q is not a 32-hex md5", a.imphash)
	}
	// The fixture is a real engine DLL; its imports are ordinary. We assert the
	// analyser produced a coherent result (it parsed sections), not that any
	// particular finding fired — a heuristic that always fired on a signed vendor
	// binary would be the bug.
	if a.entryRVA == 0 {
		t.Error("entry RVA is zero; the optional header was not read")
	}
}

// The full pipeline over a real PE must be deterministic: two scans of the same
// bytes give one score and one finding set.
func TestBuiltinRealPEIsDeterministic(t *testing.T) {
	path := fixture(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	b := NewBuiltin()
	first, err := b.Scan(data, Options{})
	if err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	second, err := b.Scan(data, Options{})
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	if first.Score != second.Score || first.SHA256 != second.SHA256 {
		t.Errorf("non-deterministic scan: %.4f/%s vs %.4f/%s",
			first.Score, first.SHA256, second.Score, second.SHA256)
	}
	if len(first.Findings) != len(second.Findings) {
		t.Errorf("finding counts differ between identical scans: %d vs %d",
			len(first.Findings), len(second.Findings))
	}
	// Findings must be sorted worst-first so a reader sees the strongest reason.
	for i := 1; i < len(first.Findings); i++ {
		if first.Findings[i-1].Weight < first.Findings[i].Weight {
			t.Errorf("findings are not sorted by descending weight at index %d", i)
			break
		}
	}
}
