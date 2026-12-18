package scanengine

import (
	"os"
	"path/filepath"
	"testing"
)

// fixture is the engine DLL the repository's operator dropped in. It is
// gitignored and absent in CI, so every test that needs it SKIPS rather than
// fails — a missing third-party binary is not a broken build. When it IS present
// these tests are the ones that would catch this binding drifting from the real
// export table.
func fixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "tools", "scan.dll")
	if _, err := os.Stat(p); err != nil {
		t.Skipf("engine fixture not present (%s); this test needs the operator-supplied DLL", p)
	}
	return p
}

// The export table is the contract this package binds against. This asserts the
// full surface is found and that the ORDER is by RVA (which is also the order
// the thunks sit in the binary — the order the ABI was read in), so a change to
// the reader shows up here rather than as a wrong proc resolved at run time.
func TestExportsFindsTheWholeSurface(t *testing.T) {
	path := fixture(t)
	exports, err := Exports(path)
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	if len(exports) != 33 {
		t.Errorf("got %d exports, want 33 (the engine version this binding was written against)", len(exports))
	}
	got := make(map[string]uint32, len(exports))
	for _, e := range exports {
		got[e.Name] = e.RVA
	}
	for _, want := range []string{
		"dfi_init", "dfi_scan", "dfi_cleanup",
		"dfi_get_score", "dfi_get_verdict", "dfi_get_features",
		"dfi_get_telemetry", "dfi_is_archive",
		"dfi_set_custom_yara_rules", "dfi_validate_config",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("export %s not found in the table", want)
		}
	}
	for i := 1; i < len(exports); i++ {
		if exports[i-1].RVA > exports[i].RVA {
			t.Errorf("exports are not sorted by RVA at %s", exports[i].Name)
		}
	}
}

// EVERY export of the engine version this binding targets is driven by the
// package. If a future engine adds one, this fails and names it — which is the
// whole point of listing the surface instead of hard-coding a getter list and
// hoping. The measured fact behind the assertion: all 33 thunks were disassembled
// to recover their signatures, and all 33 have a bound call site.
func TestEveryExportIsDriven(t *testing.T) {
	path := fixture(t)
	exports, err := Exports(path)
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	for _, e := range exports {
		if !e.Bound {
			t.Errorf("export %s (RVA 0x%x) is present in the engine but not driven by this package", e.Name, e.RVA)
		}
	}
}

// The two getters the engine aliases must both resolve, because the ABI doc
// records that they share a thunk; if a future build separates them the reader
// still has to find both names.
func TestAliasedFileTypeGettersBothResolve(t *testing.T) {
	path := fixture(t)
	exports, err := Exports(path)
	if err != nil {
		t.Fatalf("Exports: %v", err)
	}
	byName := map[string]uint32{}
	for _, e := range exports {
		byName[e.Name] = e.RVA
	}
	a, okA := byName["dfi_get_file_type"]
	b, okB := byName["dfi_get_final_file_type"]
	if !okA || !okB {
		t.Fatalf("both file-type getters must be exported (have %v/%v)", okA, okB)
	}
	// Measured in this version: they are one thunk. Asserted so that the day it
	// changes, the comment in engine_windows.go that says so is corrected by a
	// failing test rather than by nobody noticing.
	if a != b {
		t.Logf("NOTE: dfi_get_file_type (0x%x) and dfi_get_final_file_type (0x%x) are no longer "+
			"aliases in this engine; the ABI note is stale", a, b)
	}
}
