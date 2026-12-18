package command

import (
	"context"
	"testing"

	"internal/sync-mesh/pkg/capmod"
	capmodplan "internal/sync-mesh/pkg/capmod/plan"
	"internal/sync-mesh/pkg/node"
)

// newFullyRegisteredExecutor builds the SAME executor NewHandler builds in
// production — core commands (handler.go) plus every gated group
// (registerOptional) — so the tier table is checked against the real
// registration surface, not a hand-copied subset of it. capprofile_full_test.go
// only exercises registerOptional (the gated groups); the core commands
// handler.go registers directly need a real *node.Node (NewFileHandler derefs
// it immediately), so this builds one rather than duplicating handler.go's
// registration list — duplicating it would let this file and handler.go drift
// apart silently, which is exactly the failure mode this task exists to avoid
// for the tier table itself.
func newFullyRegisteredExecutor(t *testing.T) *Executor {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n, err := node.NewNode(ctx, node.NodeConfig{})
	if err != nil {
		t.Fatalf("node.NewNode: %v", err)
	}
	t.Cleanup(func() { _ = n.Host().Close() })
	return NewHandler(n).Executor()
}

// Direction 1: every registered command carries a tier. A miss here means the
// Rust core's deliverable for that command is undefined (governing spec §9).
func TestEveryRegisteredCommandHasExactlyOneTier(t *testing.T) {
	e := newFullyRegisteredExecutor(t)
	if len(e.commands) == 0 {
		t.Fatal("precondition: newFullyRegisteredExecutor registered nothing — the enumeration under test has nothing to enumerate")
	}
	for name := range e.commands {
		tier, ok := TierOf(name)
		if !ok {
			t.Errorf("%s is registered but carries no tier — the Rust core's deliverable is "+
				"undefined for it (governing spec §9)", name)
			continue
		}
		switch tier {
		case TierA, TierB, TierC:
		default:
			t.Errorf("%s: tier %q is not one of the three", name, tier)
		}
	}
}

// Direction 2: the opposite drift, which the first test cannot see — a
// renamed or deleted command leaves a stale row that keeps claiming a tier.
func TestTheTierTableNamesNoCommandThatIsNotRegistered(t *testing.T) {
	e := newFullyRegisteredExecutor(t)
	for name := range tierTable {
		if _, ok := e.commands[name]; !ok {
			t.Errorf("tier table names %q, which NewHandler never registers (stale row — rename or delete it)", name)
		}
	}
}

// TestTierCountsMatchTheGoverningSpec compares the derived counts against the
// RULED counts — 20 Tier A / 20 Tier B / 27 Tier C — not the governing spec's
// original 24/10/33 estimate.
//
// That estimate (docs/superpowers/specs/2026-11-11-dual-core-capability-modules-design.md
// §9) predated the tree: it came from pre-implementation analysis, before
// pkg/capmod/plan's manifest landed and before `recon` split into twelve
// separate command names. The derivation in this file disagreed with it, was
// reported rather than forced to match, and was ruled 2026-11-17: the tree
// wins, and the spec's 24/10/33 is kept — additively, beside this measurement
// — in §9, not overwritten. See docs/CAPABILITY_MODULE_CONTRACT.md §11 for
// the full accounting.
//
// Fix round 1 (R7, same day) moved `bootstage` from A to C (it needs
// bofCache, a `!nocap_bof` dependency on pkg/bof — the same evidence that
// put `runrefl` and the whole `bof` group in C), moving the ruled counts from
// 21/20/26 to 20/20/27.
//
// With the number ruled, this test has nothing left to merely document — it
// asserts for real. Adding a command to tierTable without updating this
// comment and the three constants below, or adding a command to the registry
// without giving it the right tier, must turn this package red: that is the
// whole point of counting at all.
func TestTierCountsMatchTheGoverningSpec(t *testing.T) {
	const wantA, wantB, wantC = 20, 20, 27

	var gotA, gotB, gotC int
	for _, tier := range tierTable {
		switch tier {
		case TierA:
			gotA++
		case TierB:
			gotB++
		case TierC:
			gotC++
		}
	}

	if gotA != wantA || gotB != wantB || gotC != wantC {
		t.Errorf("tier counts: got A=%d B=%d C=%d (total=%d), want A=%d B=%d C=%d (total=%d) — "+
			"the ruled 20/20/27 (see docs/CAPABILITY_MODULE_CONTRACT.md §11); a new command "+
			"changed this without updating the ruling, or tierTable drifted",
			gotA, gotB, gotC, gotA+gotB+gotC, wantA, wantB, wantC, wantA+wantB+wantC)
	}
}

// Direction 3 (R9): the two name-direction tests above pin WHICH NAMES are
// registered against WHICH NAMES have a tier, and say nothing about WHICH
// TIER a gated command carries. If pkg/capmod/plan/manifest.go ever moves a
// command between a group's deliverable `Commands` list and its baked-only
// exclusions, no registered name changes at all — `tierTable` would silently
// keep claiming the old tier, and all three tests above would stay green,
// even though §11 explicitly leans on that manifest file as the authority
// for the gated Tier B/C split.
//
// This pins the gated half of tierTable against the manifest directly:
// every command the manifest lists under a VerdictDeliverable group's
// Commands is TierB; every command under a VerdictBakedOnly or VerdictPlane
// group's Commands is TierC; every one of a deliverable group's OWN named
// exclusions (ModuleExcludedCommands — smb, rly, bloodhound) is TierC.
//
// SAFE TO IMPORT pkg/capmod/plan FROM A _test.go HERE: pkg/capmod/importguard_test.go
// guards the rascal BINARY's dependency graph via
// importguard.Deps(t, "../../rascal/"), which runs `go list -deps` without
// `-test` — a test file's imports never reach that graph. Precedent:
// cmd/capmod-recon/main_test.go already imports capmodplan the same way.
func TestTierTableMatchesTheCapmodManifest(t *testing.T) {
	manifest := capmodplan.Manifest()
	if len(manifest) == 0 {
		t.Fatal("precondition: capmodplan.Manifest() returned nothing — the authority under test has nothing to check against")
	}

	for group, plan := range manifest {
		wantTier := TierB
		if plan.Verdict != capmod.VerdictDeliverable {
			wantTier = TierC // VerdictBakedOnly or VerdictPlane
		}
		for _, name := range plan.Commands {
			got, ok := TierOf(name)
			if !ok {
				t.Errorf("group %s (verdict %s): manifest command %q carries no tier at all",
					group, plan.Verdict, name)
				continue
			}
			if got != wantTier {
				t.Errorf("group %s (verdict %s): manifest command %q is tier %q, want %q — "+
					"the manifest and tierTable disagree on whether this command is delivered",
					group, plan.Verdict, name, got, wantTier)
			}
		}
	}

	// A deliverable group's own named exclusions (a stateful session, a
	// long-lived transport, a stream with no host-service equivalent) must
	// stay TierC even though their group's verdict is VerdictDeliverable —
	// that is the whole point of the exclusion list existing.
	for group, names := range ModuleExcludedCommands() {
		for _, name := range names {
			got, ok := TierOf(name)
			if !ok {
				t.Errorf("group %s: excluded command %q carries no tier at all", group, name)
				continue
			}
			if got != TierC {
				t.Errorf("group %s: excluded command %q is tier %q, want TierC — it is named as "+
					"baked-only inside an otherwise-deliverable group", group, name, got)
			}
		}
	}
}
