package main

// TestCatalogueKindMatchesTheFamilyExecutor is link 1 vs link 2 of B5's
// three-link guard: the catalogue's own declaration (persist.Technique.Kind)
// against the family's own declaration (command.FamilyArtefactKind). Link 3
// — the family's REAL apply output against that same family declaration —
// cannot run here: both families' real installs live in
// pkg/command/persist_apply_linux_test.go, //go:build linux, and this file
// is deliberately untagged so it compiles and runs on every platform
// (see TestPersistCommandPackageNotImportedByProductionController,
// persist_live_test.go, which only parses non-_test.go files, so this
// test-only double import is allowed).
//
// A controller-only comparison of these two links alone would stay green if
// both were wrong together — exactly the gap link 3 (in the Linux-only
// file) exists to close. This test is still worth having on its own: it is
// what catches the catalogue and the family's *declarations* drifting from
// EACH OTHER, independent of whether either one still agrees with the
// family's real output.
import (
	"runtime"
	"testing"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/persist"
)

func TestCatalogueKindMatchesTheFamilyExecutor(t *testing.T) {
	checked := 0
	for _, tq := range persist.Catalogue() {
		got, ok := command.FamilyArtefactKind(tq.Executor)
		if !ok {
			// Ruling R97: the skip is gated on the technique's OWN
			// Platform not matching this host's runtime.GOOS, not on
			// !ok alone. persist_apply_other.go registers only
			// "systemd-unit", so on darwin "shell-profile" is
			// genuinely unregistered for a Linux-only technique — that
			// is the environment limit (the same shape
			// scripts/test/live-test-persist-linux.sh calls out), and
			// it is skipped loudly rather than failed or silently
			// passed. But when tq.Platform DOES match this host, both
			// families are registered here, so !ok can only mean the
			// catalogue named an executor key that is wrong, not
			// merely absent — and an unconditional skip would hide
			// that on every platform, including the one where the
			// family actually exists to be checked against.
			if string(tq.Platform) == runtime.GOOS {
				t.Errorf("%s: executor key %q is not a registered family on this platform", tq.ID, tq.Executor)
				continue
			}
			t.Logf("%s: executor key %q is not a registered family on %s — skipping",
				tq.ID, tq.Executor, runtime.GOOS)
			continue
		}
		checked++
		if got != tq.Kind {
			t.Errorf("%s: catalogue declares Kind %q, family %q writes %q", tq.ID, tq.Kind, tq.Executor, got)
		}
	}
	// The sibling guard (TestRegisterPersistExecutorsWiresEveryCatalogueFamilyThroughToTheMesh,
	// persist_adapters_test.go) pins the same non-vacuity fact: "every
	// executor unregistered" and "every executor correct" must not be
	// the same green. Without this, a catalogue in which every
	// technique's Platform differed from runtime.GOOS would pass having
	// asserted nothing at all.
	if checked == 0 {
		t.Fatal("test setup: no technique's executor was checked against a registered family on this platform — " +
			"every comparison was skipped, so this run proved nothing")
	}
}
