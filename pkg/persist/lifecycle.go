package persist

import (
	"context"
	"errors"
	"fmt"

	"internal/sync-mesh/pkg/persistwire"
)

// Opts is everything Install needs beyond the catalogue entry itself.
type Opts struct {
	// Technique and Params are Resolve's own two inputs.
	Technique Technique
	Params    map[string]string

	// EngagementKey is the HMAC key Resolve and Marker both require. Resolve
	// uses it only to decide whether an engagement key was supplied at all;
	// Marker uses the bytes directly.
	EngagementKey []byte

	// Engagement is the ledger's grouping key for this install. It is a
	// separate concept from EngagementKey: this is the human-facing name a
	// Filter selects by; EngagementKey is the cryptographic secret Marker
	// is HMACed under.
	Engagement string

	// Facts is this host's identity, as the implant reported it. Fingerprint
	// hashes it into the key the ledger is addressed by.
	Facts HostFacts

	Peer string
	// Target is the identity Marker derives this install's per-host tag
	// from, and the ledger row's own Target field.
	Target      string
	InstalledBy string

	// DB, DBDamage and DBErr are SelectLedger's own three parameters,
	// passed straight through. The caller MUST map "no named engagement, no
	// PSK set" to ErrNoStore (R20): any OTHER error here is reported as a
	// damage row on EVERY install, because SelectLedger has no other way to
	// tell a store that is genuinely absent from one that should have been
	// there and failed to open.
	DB       Ledger
	DBDamage *DamagedError
	DBErr    error
	OpenFile func() (Ledger, *DamagedError, error)

	// PayloadCheck answers (bakedKey, known) about whether the payload this
	// install would run can call home at all without a PSK on its command
	// line (sanitizeArgs strips --psk from every persisted definition, so a
	// persisted rascal cannot authenticate unless a key was baked in at
	// build time). It takes no arguments because the answer is a fact about
	// the BUILD, not about this call: only the party that built or staged
	// the payload can know it.
	//
	// bakedKey says whether a PSK was actually compiled in; known says
	// whether the caller could tell at all. known=false means "I don't
	// know" — never "I know it has none" (that is bakedKey=false,
	// known=true). refuseWithoutCallback (below), shared with
	// ReconfigureOpts' identical field (Ruling R45), treats bakedKey=false,
	// known=false, and a nil PayloadCheck itself as the SAME refusal
	// (Ruling R43). AcceptNoCallback below is the one override.
	PayloadCheck func() (bakedKey bool, known bool)

	// AcceptNoCallback is D1's explicit override to PayloadCheck's refusal:
	// the payload really is not a rascal (an operator-supplied binary the
	// engagement rules allow persisting as-is), so there was never going to
	// be a callback to prove, and Install must not demand one.
	AcceptNoCallback bool
}

// RemoveOpts is what Remove and RemoveAll need to find the ledger that holds
// a row. It mirrors Opts' DB/DBDamage/DBErr/OpenFile triple — SelectLedger's
// own three parameters, passed straight through — and nothing else: unlike
// Install, Remove never resolves a technique, derives a marker or dispatches
// a probe, so none of Opts' other fields apply here.
type RemoveOpts struct {
	DB       Ledger
	DBDamage *DamagedError
	DBErr    error
	OpenFile func() (Ledger, *DamagedError, error)

	// TargetFingerprint is the fingerprint of the host this call is
	// actually dispatching the revert to — required, not merely checked
	// when set (Ruling R91): every caller already computes
	// persist.Fingerprint(facts) before building this struct (Opts.Facts
	// drives the identical computation for a fresh Install), so there is
	// no case where supplying it is a burden, and an optional field is
	// exactly the caller-remembering shape this check exists to remove.
	// removeEntry — the one place Remove and RemoveAll both route through
	// — refuses an empty value outright and refuses a value that does not
	// match the row's own Fingerprint, wrapping ErrWrongHost.
	TargetFingerprint string
}

// Result is what Install, Remove, RemoveAll and ClaimFound (lifecycle_claim.go)
// all report: the ledger row as it ended up, which backend holds it, and
// any damage SelectLedger found while choosing that backend.
type Result struct {
	Entry   Entry
	Backend string

	// Damage is SelectLedger's *DamagedError, surfaced rather than dropped
	// (R20): a damaged ledger is still a usable one, and the three-value
	// return shape SelectLedger has exists precisely so a caller cannot take
	// the ledger without being handed the report.
	Damage *DamagedError

	// Err is Install's own job, done by its ordinary error return — Install
	// never sets this field. Remove sets it to the identical value it also
	// returns, so a single Remove call can read either place. RemoveAll is
	// the field's real reason to exist: its own error return is for a
	// failure that stops the whole call before any row was attempted, and
	// one row's outcome (stranded, unverifiable, nothing to act on) has
	// nowhere else to travel without aborting every other row in the same
	// call (Finding 6 / TestRemoveAllReportsPerEntryRatherThanFailingWhole).
	Err error

	// ExposureWindow is set only by Reconfigure's slot path
	// (lifecycle_reconfigure.go): a slot cannot hold two values at once, so
	// reconfiguring one removes the old before installing the new, and
	// there is a real span in which NEITHER is on the host. It is a field
	// here, not a log line, so an operator deciding whether a reconfigure
	// is safe to run has it in hand. KindDiscrete's own install-before-
	// remove ordering never sets it: both artefacts can coexist, so there
	// is no such gap to report.
	ExposureWindow *ReconfigureWindow
}

// Install resolves, probes, records intent, dispatches to the executor and
// confirms or marks unknown — in that fixed order, and never any other:
// resolve -> fingerprint -> SelectLedger -> Probe -> Add intent -> executor
// Install -> Confirm or MarkUnknown.
//
// Intent is written before the executor ever runs (D4): dispatch to a peer
// is asynchronous, so an install that times out can still land on the host,
// and a row written only on success would leave that artefact with no record
// at all — exactly the "persistence nobody can remove" outcome this whole
// subsystem exists to prevent. Nothing this function ever deletes a row;
// every path that leaves one behind leaves it in a state teardown must treat
// as "may still be on the host".
func Install(ctx context.Context, opts Opts) (Result, error) {
	resolved, err := Resolve(opts.Technique, opts.Params, opts.EngagementKey)
	if err != nil {
		return Result{}, err
	}

	// D1's refusal (Ruling R43), checked here and nowhere later: before
	// fingerprinting, before SelectLedger opens or creates anything,
	// before Probe ever reaches the host, and before Add writes an intent
	// row. Refusing after Add would leave a row for an install that was
	// never attempted — an intent record with nothing behind it, which is
	// exactly the kind of row this subsystem exists to avoid. PayloadCheck
	// is a fact about the build alone, so it needs none of resolved/fp/
	// ledger to evaluate; checking it first means a build that cannot call
	// home is never charged for a ledger open or a host round trip it was
	// always going to be refused for.
	if err := refuseWithoutCallback(opts.PayloadCheck, opts.AcceptNoCallback, resolved.TechniqueID); err != nil {
		return Result{}, fmt.Errorf("persist install: %w", err)
	}

	fp := Fingerprint(opts.Facts)
	if fp == "" {
		// CheckNewEntry (ledger.go) refuses an empty fingerprint on Add too,
		// but failing here gives the real reason — no host fact was
		// available at all — before a ledger is even selected.
		return Result{}, errors.New("persist install: no host fact was available to fingerprint this host, so remove could never find it again")
	}
	marker, err := Marker(opts.EngagementKey, resolved.TechniqueID, opts.Target)
	if err != nil {
		return Result{}, fmt.Errorf("persist install: %w", err)
	}
	// Resolved carries no marker of its own (resolve.go): it is keyed on
	// host identity, which exists only from here on. It is folded into
	// Values, not passed to the executor separately, because that is the
	// one map the executor and the stored row both already carry — the
	// implant-side families read it back out as params["marker"]
	// (pkg/command/persist_apply.go).
	resolved.Values = withMarker(resolved.Values, marker)

	ledger, damage, backend, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		// SelectLedger's error means no usable ledger at all: nothing could
		// record what is about to be dispatched, so nothing may be
		// dispatched (R20).
		return Result{}, fmt.Errorf("persist install: %w", err)
	}

	exec, err := lookupExecutor(resolved.ExecutorKey)
	if err != nil {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf("persist install: %w", err)
	}

	probe, err := exec.Probe(ctx, resolved)
	if err != nil {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf("persist install: probing %s: %w", resolved.TechniqueID, err)
	}
	if probe.Occupied {
		// F6 / Review Focus 1: Occupied is a refusal, never a warning,
		// whatever Feasible says. Clobbering a real unit and then deleting
		// it on remove is the worst outcome this tool can produce.
		return Result{Backend: backend, Damage: damage}, fmt.Errorf(
			"persist install: refusing — the locator for %s is already occupied: %s", resolved.TechniqueID, probe.Reason)
	}
	if !probe.Feasible {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf(
			"persist install: refusing — %s is not feasible on this host: %s", resolved.TechniqueID, probe.Reason)
	}

	added, err := ledger.Add(Entry{
		Engagement:  opts.Engagement,
		Fingerprint: fp,
		Peer:        opts.Peer,
		Target:      opts.Target,
		TechniqueID: resolved.TechniqueID,
		Family:      opts.Technique.Family,
		Values:      resolved.Values,
		InstalledBy: opts.InstalledBy,
	})
	if err != nil {
		return Result{Backend: backend, Damage: damage}, fmt.Errorf("persist install: recording intent: %w", err)
	}

	arts, installErr := exec.Install(ctx, resolved)
	if installErr != nil {
		return markFailed(ledger, added, arts, installErr, backend, damage)
	}

	// I3 / installReconfigured's own mirror rule (lifecycle_reconfigure.go):
	// Install returning a nil error is not, on its own, proof the artefact
	// is actually there — the spec's anti-goal is explicit that every
	// executor must verify by reading back, and say what it found. The row
	// is still at StateIntent here, so a Verify failure is recorded through
	// markFailed exactly as an Install error would be; no second,
	// StateInstalled-aware downgrade path is needed.
	verdict, verr := exec.Verify(ctx, arts)
	if verr != nil || verdict != persistwire.VerdictPresent {
		reason := string(verdict)
		if verr != nil {
			reason = verr.Error()
		}
		return markFailed(ledger, added, arts, fmt.Errorf("installed but could not verify it present (%s)", reason), backend, damage)
	}

	if err := ledger.Confirm(added.ID, arts); err != nil {
		// The executor has already succeeded: arts names real artefacts on
		// the host, and this is the only place that can still say so once
		// the ledger write itself failed. Keep it on the returned Entry AND
		// fold the same artefact line the wire half uses (R29/R30) into the
		// error text — the error is the last channel left when the ledger
		// could not take the record, so it must carry what the ledger
		// could not.
		added.Artefacts = arts
		return Result{Entry: added, Backend: backend, Damage: damage},
			fmt.Errorf("persist install: confirming: %w\n%s", err, persistwire.EncodeArtefactLine(arts))
	}
	// Confirm takes only the id and the artefacts; it does not hand back the
	// row it just wrote, so InstalledAt (set inside Confirm) would otherwise
	// stay zero on a hand-patched copy forever — "the caller must remember
	// to re-read" is the exact shape this plan has rejected repeatedly
	// (R16, R17, R19, R20, R31), so Install re-reads it here instead of
	// leaving that to whichever task prints it.
	confirmed, gerr := ledger.Get(added.ID)
	if gerr != nil {
		// Confirm itself succeeded — the install is real and recorded — so
		// that must not be thrown away just because the read immediately
		// after it failed. Report the best copy available and say so.
		added.State = StateInstalled
		added.Artefacts = arts
		return Result{Entry: added, Backend: backend, Damage: damage},
			fmt.Errorf("persist install: confirmed, but re-reading the row failed: %w", gerr)
	}
	return Result{Entry: confirmed, Backend: backend, Damage: damage}, nil
}

// refuseWithoutCallback is D1's third requirement: Ruling R43's refusal
// policy, applied by BOTH Install and Reconfigure (Ruling R45 — a
// reconfigure's changes can rewrite "payload" to a build with no baked key
// just as easily as a fresh Install can supply one, so the row having
// passed this gate once at its ORIGINAL install says nothing about a NEW
// payload about to replace it). sanitizeArgs strips --psk from every
// persisted definition, so a persisted rascal cannot authenticate unless a
// key was baked in at build time, and persistence that can never
// authenticate is persistence that can never call home — the exact
// false-success class pkg/privesc hit with its sudo templates. Both verbs
// refuse that by default, naming the reason; acceptNoCallback is the one
// override, for the legitimate case where the payload is deliberately not
// a rascal.
//
// It takes the two Opts/ReconfigureOpts fields by value, not either options
// struct, so this stays the ONE policy both callers share rather than two
// copies that could drift — each caller still wraps the bare error
// returned here in its own convention ("persist install:" vs. "persist
// reconfigure: entry %s:").
//
// bakedKey=false, known=false, and payloadCheck==nil are ALL refused
// identically: none of them lets this call tell whether the payload can
// call home, which is the one fact this refusal exists to demand proof of.
func refuseWithoutCallback(payloadCheck func() (bakedKey bool, known bool), acceptNoCallback bool, techniqueID string) error {
	if acceptNoCallback {
		return nil
	}
	if payloadCheck == nil {
		return fmt.Errorf("refusing %s — no PayloadCheck was supplied, so this payload's ability to call home is unknown; pass AcceptNoCallback/--accept-no-callback if the payload is deliberately not a rascal", techniqueID)
	}
	bakedKey, known := payloadCheck()
	if !known {
		return fmt.Errorf("refusing %s — whether the payload has a build-time key could not be determined; pass AcceptNoCallback/--accept-no-callback if the payload is deliberately not a rascal", techniqueID)
	}
	if !bakedKey {
		return fmt.Errorf("refusing %s — the payload has no build-time pre-shared key, and sanitizeArgs strips --psk from every persisted definition, so the persisted copy could never authenticate to call home; pass AcceptNoCallback/--accept-no-callback if the payload is deliberately not a rascal", techniqueID)
	}
	return nil
}

// refuseWrongHost is removeEntry's and Reconfigure's shared ErrWrongHost
// policy (Ruling R91, folded into one function by Ruling R103a after
// review found the comparison and its message duplicated verbatim across
// the two call sites apart from their wrapping prefix). It follows
// refuseWithoutCallback's own shape immediately above, for the identical
// reason stated there: it takes the two VALUES being compared — the row
// and the dispatch target's fingerprint — not either options struct, so
// the comparison lives in exactly one place while each of the TWO
// refusal SITES keeps its own wrapping convention and, more importantly,
// its own position in the call sequence. Folding the sites themselves
// together would be wrong: removeEntry calls this first, before anything
// else it does; Reconfigure calls it immediately after the row is
// fetched, before the first host write — removeEntry's own copy of the
// check would run too late for Reconfigure's install-before-remove
// ordering (see both call sites' own docs). What folding INTO one
// function buys is that a later change to the comparison itself —
// normalisation, a length floor, a version-prefix check — reaches both
// sites at once instead of needing to be remembered twice.
//
// The empty-TargetFingerprint message names only the field: the
// rationale for why it is required lives in TargetFingerprint's own doc
// comment, not in a string an operator sees via printPersistErr and can
// take no action on.
func refuseWrongHost(entry Entry, targetFingerprint string) error {
	if targetFingerprint == "" {
		return errors.New("TargetFingerprint is required")
	}
	if entry.Fingerprint != targetFingerprint {
		return fmt.Errorf("%w (entry fingerprint %q, dispatch target %q)", ErrWrongHost, entry.Fingerprint, targetFingerprint)
	}
	return nil
}

// markFailed is Install's answer to the executor's Install returning an
// error. The row must end at StateUnknown, never StateInstalled: the
// implant may or may not have done something, and recording artefacts here
// must not be read as a confirmed success (the thing Confirm is for).
//
// When arts is non-empty too — R29's partial-success case, where the write
// half of a two-step apply landed before a later step failed — those
// artefacts are recorded on the row through Ledger.MarkUnknownWithArtefacts
// (Ruling R31: a required method, not an optional one a backend might lack),
// so remove still has a locator to act on.
func markFailed(ledger Ledger, added Entry, arts persistwire.Artefacts, installErr error, backend string, damage *DamagedError) (Result, error) {
	if len(arts) > 0 {
		if rerr := ledger.MarkUnknownWithArtefacts(added.ID, arts); rerr != nil {
			// The locator survives the recording failure the same way it
			// survives a Confirm failure above: kept on the returned
			// Entry, and folded into the error text with the same
			// renderer, so this is the third shape this descriptor can
			// travel in and still not drift from the other two.
			added.Artefacts = arts
			return Result{Entry: added, Backend: backend, Damage: damage},
				fmt.Errorf("persist install: %w (and recording its partial artefacts failed: %v)\n%s",
					installErr, rerr, persistwire.EncodeArtefactLine(arts))
		}
		added.State = StateUnknown
		added.Artefacts = arts
		return Result{Entry: added, Backend: backend, Damage: damage}, fmt.Errorf("persist install: %w", installErr)
	}
	if merr := ledger.MarkUnknown(added.ID); merr != nil {
		return Result{Entry: added, Backend: backend, Damage: damage},
			fmt.Errorf("persist install: %w (and marking the row unknown failed: %v)", installErr, merr)
	}
	added.State = StateUnknown
	return Result{Entry: added, Backend: backend, Damage: damage}, fmt.Errorf("persist install: %w", installErr)
}

// Remove undoes exactly one ledger row, using nothing but what the row
// itself recorded at install time (R27/R29): the technique's catalogue
// entry may have been renamed, reparameterised or dropped since, but the
// artefacts on the row are what is actually on the host, and the host does
// not know the catalogue moved on. Remove never calls Resolve and never
// reads a Technique's defaults for a locator — only entry.Artefacts, which
// is why a changed catalogue cannot steer it wrong
// (TestRemoveUsesOnlyTheLedgerArtefacts).
//
// The sequence is: read the row -> find its executor -> undo -> verify ->
// only on a confirmed absence, mark removed. Any step short of a confirmed
// absence leaves the row exactly as it was: persistwire.Verdict is
// three-state on purpose, and an unverified removal is not a removal
// (Finding 3).
func Remove(ctx context.Context, entryID string, opts RemoveOpts) (Result, error) {
	ledger, damage, backend, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		return Result{}, fmt.Errorf("persist remove: %w", err)
	}
	entry, err := ledger.Get(entryID)
	if err != nil {
		err = fmt.Errorf("persist remove: %w", annotateIfBackendFailed(err, damage))
		return Result{Backend: backend, Damage: damage, Err: err}, err
	}
	return removeEntry(ctx, ledger, entry, opts.TargetFingerprint, backend, damage)
}

// RemoveAll removes every row filter matches, one at a time, and never lets
// one row's outcome stop the rest: a host that is unreachable, a backend
// that failed to open, or a row with nothing to act on must not abort the
// teardown of every other row in the same call (Finding 6). Each row's own
// outcome travels on its Result (see Result.Err); the error RemoveAll itself
// returns is only for a failure that stops the whole call before any row
// could be attempted — no usable ledger at all, or List itself failing.
//
// filter is passed to List exactly as the caller gave it. Filter's zero
// value already matches everything, and RemoveAll must not narrow it to
// StateInstalled on its own: a row left at StateUnknown by
// MarkUnknownWithArtefacts carries a real, removable locator, and is
// exactly the row most likely to be stranded if it were silently skipped
// (Finding 2).
//
// The *DamagedError is returned on its own, the house shape OpenFileLedger,
// SelectLedger and RepointToPeer all use (Rulings R16/R19/R20/R22), rather than
// riding only on each per-row Result: when filter matches no readable row at
// all — every row in the ledger is undecodable, or the filter simply has
// nothing to show — results is empty and there is no row left to carry it
// on. An empty slice with the damage dropped would read as "nothing is
// recorded here, this host is clean", which is the exact inversion of
// Finding 1's point: the worse the ledger damage, the less this call must
// say about it, never more (Important 1).
func RemoveAll(ctx context.Context, filter Filter, opts RemoveOpts) ([]Result, *DamagedError, error) {
	ledger, damage, backend, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		return nil, nil, fmt.Errorf("persist remove: %w", err)
	}
	entries, err := ledger.List(filter)
	if err != nil {
		return nil, damage, fmt.Errorf("persist remove: listing: %w", err)
	}
	results := make([]Result, 0, len(entries))
	for _, e := range entries {
		result, _ := removeEntry(ctx, ledger, e, opts.TargetFingerprint, backend, damage)
		results = append(results, result)
	}
	return results, damage, nil
}

// ErrWrongHost is removeEntry's refusal when a row's own Fingerprint does
// not match targetFingerprint — the fingerprint of the host this call is
// actually dispatching to (RemoveOpts.TargetFingerprint /
// ReconfigureOpts.TargetFingerprint). It exists for the card that renders
// every host's ledger rows at once, side by side, with an action button on
// each: every console-side action resolves its target from the currently
// SELECTED peer, so a remove button on host A's row, clicked while host B's
// peer is selected, must not dispatch host B's revert against whatever
// happens to exist at host A's locator. The card may ALSO disable a foreign
// row as a courtesy, so an operator never even tries — but that disable is
// never the guard, only a convenience on top of it: this check is the
// guard, and it must keep refusing even if the card's own disable logic has
// a bug, is bypassed by hand, or is never built at all.
var ErrWrongHost = errors.New("persist: entry belongs to a different host than the dispatch target")

// removeEntry is the shared core of Remove and RemoveAll: given a row
// already read from the ledger, undo it, verify it, and record the outcome.
// It is the one place that decides a row is removable at all (Finding 2) and
// the one place allowed to call ledger.MarkRemoved (Finding 3) — neither
// Remove nor RemoveAll's loop touches the ledger directly, so that rule
// cannot be bypassed by a caller that forgets to check first.
//
// It is also the one place that enforces ErrWrongHost (Ruling R91), via
// the shared refuseWrongHost helper (Ruling R103a): targetFingerprint is
// required and must equal entry.Fingerprint, checked before anything else
// this function does — before the StateRemoved guard, before the
// no-artefacts guard, before any executor lookup or dispatch, and before
// any ledger mutation. RemoveAll calls this once per matched row, so
// putting the check HERE rather than in Remove covers both callers by
// construction; a refusal placed in Remove alone would be silently bypassed
// by RemoveAll, which never calls Remove (it shares this function instead).
// Reconfigure's own three call sites (reconfigureDiscrete, rollbackDiscrete,
// reconfigureSlot, all in lifecycle_reconfigure.go) all pass the value
// Reconfigure's own early refusal already checked against the OLD row's
// Fingerprint — so the check here never actually trips for them, but it
// still runs: a guard that only some callers can rely on is the exact
// caller-remembering shape this task exists to remove.
func removeEntry(ctx context.Context, ledger Ledger, entry Entry, targetFingerprint string, backend string, damage *DamagedError) (Result, error) {
	if werr := refuseWrongHost(entry, targetFingerprint); werr != nil {
		err := fmt.Errorf("persist remove: entry %s: %w", entry.ID, werr)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	if entry.State == StateRemoved {
		// Idempotent, the same way MarkRemoved itself is idempotent: a
		// retried teardown finds nothing left to do, and re-running the
		// executor against artefacts it already reverted risks acting on
		// a locator something else has since taken.
		return Result{Entry: entry, Backend: backend, Damage: damage}, nil
	}
	if len(entry.Artefacts) == 0 {
		// A bare StateIntent or StateUnknown never got a locator recorded
		// (Finding 2's second half), so there is nothing to hand an
		// executor. The row must stay exactly as it is — it may still be
		// on the host — and MarkRemoved must never be reached for it:
		// MarkRemoved does not itself check that anything was actually
		// removed, and marking this row removed would erase the one
		// signal telling the operator to go look (Finding 3).
		err := fmt.Errorf("persist remove: entry %s (%s) has no recorded artefacts; it may still be on the host, but there is nothing on the row to remove with", entry.ID, entry.TechniqueID)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	exec, err := lookupExecutor(executorKeyForRemoval(entry))
	if err != nil {
		err = fmt.Errorf("persist remove: entry %s: %w", entry.ID, err)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	if rerr := exec.Remove(ctx, entry.Artefacts); rerr != nil {
		// The row survives untouched: the locator is right here on entry,
		// and the revert did not happen. This is Finding 4's stranded
		// case (a user-scope systemd unit refusing to revert under a
		// drifted $HOME is the motivating example) — the operator must be
		// told the artefact is stranded, not handed a bare failure that
		// reads like any other error.
		err := fmt.Errorf("persist remove: entry %s is stranded — %s could not be reverted (locator: %s): %w",
			entry.ID, entry.TechniqueID, persistwire.EncodeArtefactLine(entry.Artefacts), rerr)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	verdict, verr := exec.Verify(ctx, entry.Artefacts)
	if verr != nil || verdict != persistwire.VerdictAbsent {
		// Three-state on purpose: "unknown" is never collapsed to either
		// absent or present. The revert may well have worked, but this
		// function cannot say so — and by Ruling R35 the row must not stay
		// at StateInstalled either: that would claim the artefact is
		// definitely still there with no trace an attempt was ever made,
		// so a later RemoveAll would run the executor on the same locator
		// a second time (the exact hazard the StateRemoved guard above
		// protects against, reached from the other side). The row moves to
		// StateUnknown instead — "may still be present" is the safe
		// reading on both sides of an attempted-but-unconfirmed removal —
		// via MarkRemovalUnverified, never MarkUnknown; see that method's
		// doc for why they are not the same call
		// (TestRemoveLeavesTheRowWhenVerifyIsUnknown).
		reason := string(verdict)
		if verr != nil {
			reason = verr.Error()
		}
		if merr := ledger.MarkRemovalUnverified(entry.ID); merr != nil {
			err := fmt.Errorf("persist remove: entry %s: reverted but could not be verified absent (%s), and recording that failed: %w", entry.ID, reason, merr)
			return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
		}
		// MarkRemovalUnverified does not hand the row back, the same gap
		// MarkRemoved's own success path below closes with a re-read.
		unverified, gerr := ledger.Get(entry.ID)
		if gerr != nil {
			entry.State = StateUnknown
			err := fmt.Errorf("persist remove: entry %s: reverted but could not be verified absent (%s); the row was moved to unknown, but re-reading it failed: %w", entry.ID, reason, gerr)
			return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
		}
		err := fmt.Errorf("persist remove: entry %s: reverted but could not be verified absent (%s); the ledger row is now %s so it is still treated as present",
			entry.ID, reason, unverified.State)
		return Result{Entry: unverified, Backend: backend, Damage: damage, Err: err}, err
	}

	if merr := ledger.MarkRemoved(entry.ID); merr != nil {
		err := fmt.Errorf("persist remove: entry %s: reverted and verified absent, but recording it failed: %w", entry.ID, merr)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	// MarkRemoved sets RemovedAt but does not hand the row back, the same
	// gap Install's own re-read after Confirm closes (see Install).
	removed, gerr := ledger.Get(entry.ID)
	if gerr != nil {
		entry.State = StateRemoved
		err := fmt.Errorf("persist remove: entry %s: removed and verified absent, but re-reading the row failed: %w", entry.ID, gerr)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	return Result{Entry: removed, Backend: backend, Damage: damage}, nil
}

// executorKeyForRemoval is Remove's honest route from a ledger row to the
// Executor that must undo it: the row stores TechniqueID and Family, not an
// executor key. ByID (via the techniqueByID seam, so a test can stand in a
// different catalogue) on TechniqueID is the direct path — it reads the
// catalogue's own Executor field for that technique — but a technique that
// was renamed or dropped since this row was written still names a real
// artefact on a real host, and refusing to remove it because the catalogue
// moved on is the anti-goal this task exists to avoid. Most techniques
// Catalogue ships set Executor equal to their own Family string (see
// technique.go), so Family is the fallback that keeps removal possible even
// when ByID finds nothing.
//
// That fallback is now provably imprecise for two rows, not merely in
// theory: dll-proxy-replace and dylib-proxy-replace (technique.go,
// Catalogue()) name an Executor ("dll-proxy-slot"/"dylib-proxy-slot") that
// differs from their Family ("dll-proxy"/"dylib-proxy") — spec §8.3's own
// two-key resolution for one execFamily implementation serving two artefact
// kinds. If a future release drops either row, a ledger entry for it
// resolves here to the FAMILY string ("dll-proxy") rather than its own
// Executor ("dll-proxy-slot"), and Remove dispatches a KindDiscrete revert
// against what is actually a KindSlot artefact. That revert REFUSES —
// every family's own revert rejects an artefact whose Kind does not match
// its own key (dllProxyFamily.revert, dylibProxyFamily.revert) — so the row
// STRANDS rather than having the wrong thing deleted out from under it,
// which is the safe direction. The safety comes from the KIND CHECK inside
// revert, not from this fallback returning the right key: for these two
// rows specifically, the key this function would return IS wrong, and
// nothing here corrects that — only revert's own refusal does.
func executorKeyForRemoval(e Entry) string {
	if t, ok := techniqueByID(e.TechniqueID); ok {
		return t.Executor
	}
	return string(e.Family)
}

// annotateIfBackendFailed is Finding 5: unionLedger.locate cannot see a
// backend that failed to open at all (SelectLedger's u.dead pseudo-rows), so
// Get for a row that lives in a backend which never opened comes back
// ErrNotFound — "no such entry" where the truth is "unlisted because a
// backend failed to open." damage already carries the real reason (it is
// the same *DamagedError this call is already surfacing via Result.Damage),
// so this only has to say enough that the two are not confused for each
// other.
func annotateIfBackendFailed(err error, damage *DamagedError) error {
	if !errors.Is(err, ErrNotFound) || damage == nil || len(damage.Rows) == 0 {
		return err
	}
	return fmt.Errorf("%w (the ledger also reports %d unreadable/unlisted row(s), see Damage — a backend that failed to open could explain an entry that looks absent rather than merely removed)", err, len(damage.Rows))
}

// withMarker returns values with "marker" set, copying rather than mutating
// the caller's map: Resolve returns a nil map for a technique with no
// params, and writing into a nil map panics.
func withMarker(values map[string]string, marker string) map[string]string {
	out := make(map[string]string, len(values)+1)
	for k, v := range values {
		out[k] = v
	}
	out["marker"] = marker
	return out
}
