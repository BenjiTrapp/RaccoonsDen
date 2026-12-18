package main

// claimedArtefactIsUnrestorableSlot (persist_ops.go) used to gate purely
// on an artefact's SHAPE — {Kind: KindSlot, PreviousExisted: true,
// Previous: ""}, the exact literal ClaimFound's fresh-claim path writes
// for any KindSlot technique (lifecycle_claim.go) — and print Ruling
// R106's "NOT removable by this tool... remove the line by hand"
// sentence for every row of that shape. That was true for exactly one
// family in the live catalogue (shell-profile: shellProfileFamily.revert
// calls decodeShellProfilePrevious on the empty Previous, and that
// decode refuses before the file is ever opened — R105's gap). It
// stopped being true for every family the moment this task's own rows
// landed: vscodeExtRevertAdoptedSlot (pkg/command/persist_apply_vscodeext.go)
// CAN restore that exact shape, by re-deriving identifier.id and
// relativeLocation from the claimed directory's own package.json rather
// than from a stored Previous — B1 removed the whole-file-hash gate
// specifically so that re-derivation would be possible. The fix adds
// persist.FamilyRestoresAdoptedSlot, the catalogue's own per-family
// declaration of which side of that line a family is on, and narrows the
// predicate to ask it.
//
// The two tests below are this task's required falsification in both
// directions, at the predicate itself (fast, and does not depend on the
// mesh/ledger plumbing the full `persist adopt` tests below also
// exercise): the warning must NOT fire for vscode-extension, and must
// STILL fire for shell-profile. Before the fix, the first of these is
// RED (the predicate said true for every family); the second was already
// green and must STAY green after the fix narrows the predicate — a
// regression there would silently defang Ruling R106's own warning for
// the one family it is actually true for.
//
// The claim that vscode-extension's revert really can restore this shape
// (and that shell-profile's really cannot) is not re-proven here — that
// is pkg/command/persist_apply_vscodeext_test.go's
// TestRevertWorksFromAnAdoptedRowWithNoPrevious and
// controller/persist_claim_revert_linux_test.go's
// TestClaimedSlotRevertRefusesAndLeavesTheFileByteUnchanged, respectively,
// each exercising the REAL revert function against the REAL shape. This
// file instead pins that the WARNING'S OWN GATE agrees with what those
// two already proved — the same division of labour
// persist_kind_agreement_test.go draws between the catalogue's
// declaration and the family's real output.
import (
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// adoptedSlotShape is the exact artefact literal ClaimFound's fresh-claim
// path writes for any KindSlot technique: PreviousExisted true, Previous
// empty (lifecycle_claim.go). Built once here so every test below is
// provably testing the SAME shape rather than four independently
// hand-typed structs that could silently drift from each other one
// field at a time.
func adoptedSlotShape(locator string) persistwire.Artefact {
	return persistwire.Artefact{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true, Previous: ""}
}

// TestClaimedArtefactIsUnrestorableSlotIsFalseForVSCodeExtension is this
// task's required fix, pinned at the predicate: an adopted vscode-extension
// slot artefact (the exact shape ClaimFound writes) must NOT be reported
// unrestorable — vscodeExtRevertAdoptedSlot really can remove it.
func TestClaimedArtefactIsUnrestorableSlotIsFalseForVSCodeExtension(t *testing.T) {
	const locator = "/home/user/.vscode/extensions/acme.helper-1.0.0"
	e := persist.Entry{
		Family:    persist.FamilyVSCodeExtension,
		Artefacts: persistwire.Artefacts{adoptedSlotShape(locator)},
	}
	if claimedArtefactIsUnrestorableSlot(e, locator) {
		t.Error("claimedArtefactIsUnrestorableSlot = true for a vscode-extension adopted slot — " +
			"false: vscodeExtRevertAdoptedSlot can restore this exact shape (B1's own re-derivation), " +
			"so this would print Ruling R106's sentence telling the operator to do by hand something " +
			"the tool would have removed")
	}
}

// TestClaimedArtefactIsUnrestorableSlotIsTrueForShellProfile is the
// required fix's OTHER direction: the predicate's narrowing must not
// silently turn off Ruling R106's warning for the one family it is
// actually true for. shellProfileFamily.revert genuinely cannot restore
// this shape (R105's gap), so the warning must still fire.
func TestClaimedArtefactIsUnrestorableSlotIsTrueForShellProfile(t *testing.T) {
	const locator = "/home/user/.bashrc"
	e := persist.Entry{
		Family:    persist.FamilyShellProfile,
		Artefacts: persistwire.Artefacts{adoptedSlotShape(locator)},
	}
	if !claimedArtefactIsUnrestorableSlot(e, locator) {
		t.Error("claimedArtefactIsUnrestorableSlot = false for a shell-profile adopted slot — " +
			"true: shellProfileFamily.revert genuinely refuses this exact shape before it opens " +
			"anything (R105), so suppressing the warning here would be the opposite error, leaving " +
			"the operator to discover the stranded row only at `persist remove` time")
	}
}

// TestClaimedArtefactIsUnrestorableSlotIgnoresAHealthyInstalledSlot is a
// sanity check that the fix did not accidentally widen the predicate: a
// NORMAL installed slot row (Previous non-empty, as every real install
// writes) must never be reported unrestorable, for either family —
// Ruling R108's own point, restated at this task's new gate so it is not
// only pinned on the shell-profile row the pre-existing
// TestPersistAdoptDoesNotStateTheSlotCaveatWhenLiftingAnAlreadyHealthyRow
// covers end-to-end.
func TestClaimedArtefactIsUnrestorableSlotIgnoresAHealthyInstalledSlot(t *testing.T) {
	for _, fam := range []persist.Family{persist.FamilyShellProfile, persist.FamilyVSCodeExtension} {
		const locator = "/home/user/.healthy"
		e := persist.Entry{
			Family: fam,
			Artefacts: persistwire.Artefacts{
				{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true, Previous: "not-empty"},
			},
		}
		if claimedArtefactIsUnrestorableSlot(e, locator) {
			t.Errorf("%s: claimedArtefactIsUnrestorableSlot = true for a HEALTHY installed slot (non-empty Previous) — want false", fam)
		}
	}
}
