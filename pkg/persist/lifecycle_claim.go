package persist

import (
	"context"
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/persistwire"
)

// ClaimOpts is everything ClaimFound needs beyond the finding itself.
//
// There is deliberately no executor field anywhere on this struct — unlike
// Opts, which hands Install's dispatch to lookupExecutor(resolved.ExecutorKey).
// A claim is not an install: discover already found the artefact sitting on
// the host, so there is nothing left to dispatch. ClaimFound never reaches
// for a peer, a mesh, or a command line, and TestClaimFoundNeverDispatchesToTheHost
// pins that structurally — by the absence of any field capable of it, not by
// a fake that merely recorded no calls.
type ClaimOpts struct {
	// Found is discover's own verdict on the artefact being claimed.
	// ClaimFound reads Locator, TechniqueID and Ownership — Why drives
	// none of what gets written. There is nowhere on a stored row for
	// that text to go today (Ruling R106): Entry.Values is documented as
	// the resolved, non-secret PARAMS map, and refuseSecretValues scans
	// it on every Add, so it is the wrong home; Artefact is the
	// persisted wire format and must not grow for a display concern.
	// Surfacing WHY a claim did what it did to an operator is carried
	// forward to Task 6 (persist adopt's own output) and Task 14 (the
	// record column), not built here.
	Found Found

	// Engagement is the ledger's grouping key, exactly as Opts.Engagement
	// and DiscoverOpts.Engagement are: the human-facing name a Filter
	// selects by.
	Engagement string

	// Facts is this host's identity, exactly as Opts.Facts and
	// DiscoverOpts.Facts are. Fingerprint hashes it into the key the
	// ledger is addressed by.
	Facts HostFacts

	// Peer is who is recorded as reachable for this row — Opts.Peer's own
	// meaning: the peer that installed it, as of this call, not a
	// last-seen column (see RepointToPeer for why that distinction
	// matters at remove time).
	Peer string

	// Target is the identity a claimed row is filed under, Opts.Target's
	// own meaning.
	Target string

	// ClaimedBy is who ran the claim, Opts.InstalledBy's own meaning
	// under this verb's own name: nothing was installed here, something
	// already on the host was claimed.
	ClaimedBy string

	// DB, DBDamage, DBErr and OpenFile are SelectLedger's own three
	// parameters, passed straight through — Opts', RemoveOpts' and
	// DiscoverOpts' identical triple.
	DB       Ledger
	DBDamage *DamagedError
	DBErr    error
	OpenFile func() (Ledger, *DamagedError, error)
}

// ClaimFound turns one of Discover's findings into a ledger row that
// teardown can act on — recovering a row the ledger has lost (or never
// had at all) that discover can still find by marker or by a surviving
// artefact; without ClaimFound, that finding is reported and nothing more
// (discover.go's own doc: "nothing here writes to a ledger"). ClaimFound is
// the one function in this package that writes a row FOR a discovery; see
// RepointToPeer for the read-side association it is not.
//
// ClaimFound always lands a claimed row on StateInstalled (Ruling C4),
// never on a dedicated "host unreachable" state — an earlier StateOrphaned
// existed for exactly the case this doc used to motivate ClaimFound with,
// and was deleted (I-8, final review) because nothing anywhere ever wrote
// it: the spine spec's own intent for it ("marking them orphaned" on
// adoption) was superseded by this very ruling before it shipped.
//
// It never dispatches anything to the host (see ClaimOpts' own doc): the
// artefact is already there, so there is nothing to install, probe or
// verify by executor — only a ledger row to write for something that is
// already real.
//
// A claimed KindSlot artefact (clause 4, as Ruling R105 corrects the
// brief's own wording — "deletes rather than restores" is false of this
// codebase; see the construction site below for the full trace) is
// reachable by `persist remove` afterward — it has a row, a state, a
// locator — but NOT removable by this tool: the file's content around the
// claimed line was never recorded by discover, so decodeShellProfilePrevious
// (pkg/command) refuses the empty Previous this writes, before any file is
// ever opened, and removeEntry reports the row stranded rather than
// restoring or deleting anything. An operator must remove the line by hand
// at the artefact's own locator.
//
// The order mirrors Install's own fixed-order discipline (lifecycle.go):
// every refusal below runs BEFORE Add, for Install's own stated reason —
// refusing after Add would leave an intent row for a claim that was never
// attempted, an intent record with nothing behind it, exactly the row this
// subsystem exists to avoid. Nothing ClaimFound does ever deletes a row.
//
// The six refusals, in the order they run:
//
//  1. B4/D2/Ruling R68: OwnUnknownThirdParty has no basis for ownership at
//     all — claiming it is offering to delete a third party's autostart
//     entry the moment teardown runs.
//  2. Ruling R104: an empty Found.TechniqueID, refused here with its own
//     reason rather than left to land at CheckNewEntry (ledger.go:509),
//     which would refuse it too but with a message about the LEDGER, not
//     about the finding that is actually missing it. Clause 1 above
//     already catches today's only two producers of this (discover.go's
//     two unknown-third-party construction paths) — this check is what
//     keeps that true by construction, not by a sibling classification
//     happening to run first.
//  3. Clause 5: an empty Engagement, Peer or Target — the same shape
//     Discover's own refusals take, for the same reason: an empty Filter
//     field matches everything, and an empty Peer or Target would file
//     a claimed row under nothing an operator could ever find it by again.
//  4. Clause 5: Facts that fingerprint to "" — no host fact was available,
//     so remove could never find this row again either.
//
// Two more checks run here for the identical reason — before Add — though
// neither is one of the six the brief and R104 name:
//
//  5. The finding's TechniqueID actually naming a catalogue technique
//     (needed to read Kind for clause 4 above): before SelectLedger,
//     before Add, because a technique that cannot be resolved means
//     there is nothing safe to write yet.
//  6. Finding 1 (review round): the ledger reporting damaged, unreadable
//     rows, checked once the existing-row lookup has found nothing. This
//     is the ONE check here that cannot run before SelectLedger — the
//     damage is not knowable until the ledger is actually opened — but
//     it still runs before Add, which is the rule Install's discipline
//     actually states. Without it, a row that already covers this
//     locator but happens to be one of the ledger's undecodable rows is
//     invisible to the lookup, and Add would write a SECOND row for one
//     artefact — exactly the misattribution clause 2 forbids, arriving
//     by the damage path instead of a clean List miss.
func ClaimFound(ctx context.Context, opts ClaimOpts) (Result, error) {
	if opts.Found.Ownership == OwnUnknownThirdParty {
		return Result{}, fmt.Errorf(
			"persist claim: refusing %s — ownership is unknown-third-party, and an artefact with no basis for ownership must never become something teardown can delete",
			opts.Found.Locator)
	}
	if opts.Found.TechniqueID == "" {
		return Result{}, errors.New(
			"persist claim: the finding carries no technique ID, so its artefact kind cannot be read from the catalogue")
	}
	switch {
	case opts.Engagement == "":
		return Result{}, errors.New("persist claim: no engagement")
	case opts.Peer == "":
		return Result{}, errors.New("persist claim: no peer to claim the row for")
	case opts.Target == "":
		return Result{}, errors.New("persist claim: no target")
	}
	fp := Fingerprint(opts.Facts)
	if fp == "" {
		return Result{}, errors.New(
			"persist claim: no host fact was available to fingerprint this host, so remove could never find it again")
	}
	technique, ok := ByID(opts.Found.TechniqueID)
	if !ok {
		return Result{}, fmt.Errorf("persist claim: no technique %q in the catalogue, so its artefact kind cannot be read", opts.Found.TechniqueID)
	}

	ledger, damage, backend, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		return Result{}, fmt.Errorf("persist claim: %w", err)
	}

	existing, found, err := findClaimedRow(ledger, opts.Engagement, fp, opts.Found.Locator)
	if err != nil {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf("persist claim: looking for an existing row: %w", err)
	}
	if found {
		// Clause 2, the misattribution clause C4 names as the one that
		// matters most: a second row at this locator would make a later
		// `remove --all` act on it twice, and the second call would read
		// as "already removed" when it had in fact never been checked
		// even once. The row is lifted — handed back exactly as the
		// ledger already holds it — not written to: there is nothing to
		// Add or Confirm that is not already there.
		return Result{Entry: existing, Backend: backend, Damage: damage}, nil
	}
	if damage != nil && len(damage.Rows) > 0 {
		// Finding 1 (review round): findClaimedRow's "not found" is drawn
		// from List, which never includes a row the ledger could not
		// decode — so if the row that already covers this locator is one
		// of THOSE, found comes back false here through no fault of its
		// own, and writing a new one below would be a SECOND row for one
		// artefact: the exact misattribution clause 2 exists to forbid,
		// arriving by the damage path instead of a clean List miss.
		// discoverLedgerRows (discover.go) already treats this same
		// situation — damage present after a lookup finds nothing — as
		// ledgerDamaged, never a clean negative; RepointToPeer's own doc
		// puts the same rule in one sentence: "a damage check that did
		// not run proves nothing." This is the one refusal in this
		// function that cannot run before SelectLedger (damage is not
		// knowable until the ledger is actually opened), but it still
		// runs before Add — which is the rule Install's own discipline
		// actually states ("every refusal... runs BEFORE Add"), not
		// "before SelectLedger". The lift branch just above stays safe
		// regardless of this check: a row THIS function already found is
		// a row it found, whatever else in the ledger is unreadable.
		return Result{Backend: backend, Damage: damage}, fmt.Errorf(
			"persist claim: refusing to add a new row for %s — this ledger has unreadable row(s) that could not be checked, so I cannot tell whether this artefact already has one", opts.Found.Locator)
	}

	art := persistwire.Artefact{Kind: technique.Kind, Locator: opts.Found.Locator}
	if art.Kind == persistwire.KindSlot {
		// Clause 4, as Ruling R105 corrects it (the brief's own "deletes
		// rather than restores" is false of this codebase — see the
		// dispatch for the full trace): discover found the LINE, never
		// what the file held before it. scanHit carries only
		// {Locator, Marker}; for this family the locator names the
		// FILE, not the line, so the hash and the line
		// shellProfilePrevious.encode needs are both unrecoverable from
		// a discovery. PreviousExisted:true with an empty Previous is
		// the only shape persistwire's own validate() accepts for that
		// gap (KindSlot there refuses only the OPPOSITE pairing — a
		// non-empty Previous with PreviousExisted:false).
		//
		// The real consequence, so an operator can read it off this row
		// rather than discover it during teardown: shellProfileFamily's
		// revert() calls decodeShellProfilePrevious on this empty
		// Previous and that decode fails on its three-part shape check,
		// BEFORE the file is ever opened — removeEntry (lifecycle.go)
		// then reports this row STRANDED and leaves the file completely
		// untouched. A claimed slot is therefore reachable by `persist
		// remove` (it has a row, a state, a locator) but NOT removable
		// by this tool: the original content around our line was never
		// recorded, so an operator must remove the line by hand at
		// opts.Found.Locator. Proven against the real revert() verb,
		// executed on a real host, by
		// controller/persist_claim_revert_linux_test.go.
		art.PreviousExisted = true
	}
	artefacts := persistwire.Artefacts{art}

	added, err := ledger.Add(Entry{
		Engagement:  opts.Engagement,
		Fingerprint: fp,
		Peer:        opts.Peer,
		Target:      opts.Target,
		TechniqueID: technique.ID,
		Family:      technique.Family,
		InstalledBy: opts.ClaimedBy,
	})
	if err != nil {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf("persist claim: recording intent: %w", err)
	}

	if err := ledger.Confirm(added.ID, artefacts); err != nil {
		// The artefact is real — it is already on the host, discover
		// found it — so this is the only place left that can still say
		// so once the ledger write itself failed. Same shape Install's
		// own Confirm-failure branch uses (lifecycle.go), for the
		// identical reason: a caller reading only the error must not
		// lose the locator.
		added.Artefacts = artefacts
		return Result{Entry: added, Backend: backend, Damage: damage},
			fmt.Errorf("persist claim: confirming: %w\n%s", err, persistwire.EncodeArtefactLine(artefacts))
	}
	// Confirm does not hand back the row it just wrote, the same gap
	// Install's own re-read after Confirm closes (see Install).
	confirmed, gerr := ledger.Get(added.ID)
	if gerr != nil {
		added.State = StateInstalled
		added.Artefacts = artefacts
		return Result{Entry: added, Backend: backend, Damage: damage},
			fmt.Errorf("persist claim: confirmed, but re-reading the row failed: %w", gerr)
	}
	return Result{Entry: confirmed, Backend: backend, Damage: damage}, nil
}

// findClaimedRow is ClaimFound's own "look for an existing row" step: a
// match on engagement, fingerprint AND locator — the same three facts
// classifyHit (discover.go) matches an ours-likely finding against, so a
// finding discover already tied to a ledger row is never given a second
// one here. StateRemoved rows are skipped, the same way RepointToPeer
// skips them: a removed row is history, and reviving it as the answer to
// "is this artefact already claimed" would hand back a row whose own
// RemovedAt says the opposite of what is actually on the host right now.
func findClaimedRow(ledger Ledger, engagement, fp, locator string) (Entry, bool, error) {
	rows, err := ledger.List(Filter{Engagement: engagement, Fingerprint: fp})
	if err != nil {
		return Entry{}, false, err
	}
	for _, e := range rows {
		if e.State == StateRemoved {
			continue
		}
		for _, a := range e.Artefacts {
			if a.Locator == locator {
				// First match wins, with nothing here to say if more
				// than one readable row covered this locator. That
				// state is not one ClaimFound can create itself — the
				// lift branch above never adds a second row for a
				// locator it already found, and the damage refusal
				// above THAT one refuses Add outright rather than guess
				// past an unreadable row — so a duplicate here could
				// only be pre-existing data this function did not write,
				// which is outside what this lookup needs to detect.
				return e, true, nil
			}
		}
	}
	return Entry{}, false, nil
}
