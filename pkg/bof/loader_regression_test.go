package bof

// The end-to-end claim about the in-memory BOF path, in exported terms only, so
// it compiles everywhere and skips where there is no loader. The two defects it
// guards against are described in loader_regression_linux_test.go.

import (
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof/busybof"
)

// The end-to-end claim: every embedded BusyBOF tool loads, relocates and runs.
// Before the two fixes above this was a handful of them, and the rest answered
// nothing — which is indistinguishable from a hung implant.
func TestEveryEmbeddedBusyBofToolRuns(t *testing.T) {
	if !LoaderActive {
		t.Skip("no in-memory loader in this build (needs cgo)")
	}
	// The embedded BusyBOF tree is ELF only (bofs/x64, bofs/arm64 — no OS
	// dimension). On macOS the loader is real but Mach-O, so it refuses these
	// objects with "invalid magic number" — which is a true statement about the
	// objects, not about the loader. Running the sweep there would measure the
	// wrong thing.
	if runtime.GOOS != "linux" {
		t.Skipf("the embedded BusyBOF objects are ELF; %s needs Mach-O", runtime.GOOS)
	}
	tools := busybof.ListTools()
	// THREE CASES, AND ONLY ONE OF THEM IS A BUG.
	//
	// The objects are NOT committed: pkg/bof/busybof/bofs/{x64,arm64} hold only
	// .gitkeep, and scripts/build/build-busybof.sh populates them on demand
	// (it clones BusyBOF and cross-compiles). So an EMPTY tree is the designed
	// state of a fresh clone, and failing on it made CI permanently red while
	// saying nothing about the loader — measured: this test failed in CI for
	// days while passing locally, purely because the host happened to have the
	// objects built.
	//
	// A PARTIAL tree is different: something populated it and came up short,
	// which is a real breakage worth failing on.
	switch {
	case len(tools) == 0:
		t.Skip("the embedded BusyBOF tree is empty — the .o objects are build-on-demand and not " +
			"committed (bofs/{x64,arm64} hold only .gitkeep). Run " +
			"scripts/build/build-busybof.sh to populate them, then re-run with cgo. " +
			"Nothing about the loader is being measured here.")
	case len(tools) < 20:
		t.Fatalf("only %d embedded tools — the tree was populated but came up short, which is a "+
			"build problem rather than an empty tree", len(tools))
	}
	var failed []string
	for _, tool := range tools {
		obj, err := busybof.GetBOF(tool.Name)
		if err != nil {
			failed = append(failed, tool.CommandName+": "+err.Error())
			continue
		}
		// --help is the cheapest argument that exercises load → relocate → call
		// → cleanup without touching the filesystem.
		if res := Run(obj, "go", []byte("--help\x00")); res.Err != nil {
			failed = append(failed, tool.CommandName+": "+res.Err.Error())
		}
	}
	if len(failed) > 0 {
		t.Errorf("%d of %d tools failed in the loader:\n  %s", len(failed), len(tools),
			strings.Join(failed, "\n  "))
	}
}
