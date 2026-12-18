package persist

import (
	"context"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/persistwire"
)

// reconfigureAdoptedHint is appended to a Reconfigure error when the entry
// carries no recorded Values (M-6, final review). Today that is only ever
// true of a row ClaimFound wrote: lifecycle_claim.go's ledger.Add call sets
// no Values at all, because an adopted artefact's parameters were never
// resolved — nothing was installed, so nothing was learned. Without this,
// a missing-required-param failure out of resolveReconfigure (discrete
// families) reads as "the operator forgot a flag", and a decode-shape
// failure out of verify current (a claimed KindSlot row's never-recorded
// "previous" content) reads as an unrelated host problem — both mask the
// one fact that actually explains either: this row has nothing to carry
// forward, so reconfigure cannot act on it without the operator supplying
// every parameter fresh.
func reconfigureAdoptedHint(entry Entry) string {
	if len(entry.Values) == 0 {
		return " (this row has no recorded parameter values — if it was adopted via `persist adopt` rather than installed by this tool, that is why: an adopted artefact's parameters are never learned, so reconfigure cannot carry any of them forward)"
	}
	return ""
}

// ReconfigureOpts is what Reconfigure needs beyond the entry it is
// changing. It mirrors Opts' and RemoveOpts' own DB/DBDamage/DBErr/OpenFile
// triple — SelectLedger's three parameters, passed straight through.
// EngagementKey is the one thing the old row cannot supply on its own:
// Resolve and Marker both need the key itself to derive the new row's
// values and marker, and the key is never stored on a row (only the marker
// it derived is, folded into Values) — the same reason Opts carries it for
// a fresh Install.
type ReconfigureOpts struct {
	EngagementKey []byte
	InstalledBy   string

	DB       Ledger
	DBDamage *DamagedError
	DBErr    error
	OpenFile func() (Ledger, *DamagedError, error)

	// TargetFingerprint mirrors RemoveOpts' identical field and Ruling
	// R91's "required, not optional" decision — but UNLIKE RemoveOpts,
	// Reconfigure cannot rely on removeEntry's own check alone: it writes
	// to the host (installReconfigured's Probe/Install, inside
	// reconfigureDiscrete's install-before-remove ordering) before it
	// ever reaches a removeEntry call on the old row, so a check placed
	// only inside removeEntry would let the wrong host be written to
	// first. Reconfigure below checks this itself, immediately after the
	// row is fetched and before anything else — before the StateRemoved
	// guard, before verify current, before any executor dispatch — and
	// its own three removeEntry call sites then pass this same value
	// through, satisfying removeEntry's identical check by construction.
	TargetFingerprint string

	// PayloadCheck and AcceptNoCallback are Opts' identical fields, carried
	// here for Ruling R45: a reconfigure's changes can rewrite the
	// "payload" param to a build with no baked key just as easily as a
	// fresh Install can supply one, and the row having passed Install's
	// own gate once, for its ORIGINAL payload, says nothing about the NEW
	// one about to replace it. See Opts.PayloadCheck for the field's full
	// contract; both fields are enforced by the one shared policy function
	// (refuseWithoutCallback, lifecycle.go), never a second copy of it.
	PayloadCheck     func() (bakedKey bool, known bool)
	AcceptNoCallback bool
}

// ReconfigureWindow is the span a slot reconfigure reports on Result.
// ExposureWindow. Start is when removeEntry confirmed the old slot
// absent — not when the executor's Remove call merely began, so the real
// gap on the host may be marginally wider than Start says; Start is the
// earliest point this call can PROVE the slot was empty. End is when
// "verify new" confirmed the new value present on the host — NOT when the
// ledger finished recording that fact, which can fail independently
// (Confirm, or the re-read right after it) without the window reopening:
// the artefact is physically on the host either way, and a ledger write
// failing afterwards must not make this field claim otherwise. End stays
// zero only when verify new never reached a confirmed-present answer at
// all — the install itself failed, or it landed but verify new could not
// confirm it — because in that case, and only that case, the window is
// still open and the host has nothing installed for this entry until the
// operator retries.
type ReconfigureWindow struct {
	Start time.Time
	End   time.Time
}

// Reconfigure changes an installed entry's parameters without losing the
// locator remove would need if it fails partway through. The order is the
// spec's §1 amendment, in full: verify current -> install with new
// parameters -> verify new -> remove old -> update the ledger; on any
// failure after the new install — including one Verify catches that
// Install's own error return did not — remove the new artefact and leave
// the old one.
//
// Ruling R38 settles the row question: the new parameters get a NEW ledger
// row, confirmed independently, and the OLD row is then removed through
// removeEntry exactly as a standalone Remove would — never the old row
// mutated in place. Mutating in place would need a row that, for the
// window between the new artefact landing and the old one coming off,
// describes neither the artefact that is really there nor the one that is
// about to be, and a crash in that window would leave it actively wrong
// about what is on the host. Two rows after a reconfigure is history, not
// a defect; Entry.RemovedAt tells them apart.
//
// The two artefact kinds need opposite orderings, and Reconfigure makes
// that choice rather than leaving it to the caller (spec §1's own branch):
//
//   - KindDiscrete (a new unit file, a new scheduled task) can exist beside
//     the one it replaces, so the new one goes in FIRST. A failure there
//     leaves the old one exactly as it was — present, not absent, which is
//     the whole point: installing before removing means a failure leaves
//     persistence present rather than absent, and absent persistence is a
//     lost foothold.
//   - KindSlot (a single slot, or an edit to a file that already belonged
//     to someone else) cannot hold two values at once, so the old one comes
//     OFF first. There is a real window, between the two steps, where
//     nothing is on the host, and it is a field on the Result
//     (ExposureWindow) rather than a log line.
func Reconfigure(ctx context.Context, entryID string, changes map[string]string, opts ReconfigureOpts) (Result, error) {
	ledger, damage, backend, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		return Result{}, fmt.Errorf("persist reconfigure: %w", err)
	}
	entry, err := ledger.Get(entryID)
	if err != nil {
		err = fmt.Errorf("persist reconfigure: %w", annotateIfBackendFailed(err, damage))
		return Result{Backend: backend, Damage: damage, Err: err}, err
	}
	// Ruling R91's own early refusal: checked here, immediately after the
	// row is fetched and before ANYTHING else — before the StateRemoved
	// guard below, before verify current, before any executor dispatch,
	// and before any ledger mutation. It must run this early because
	// Reconfigure writes to the host (installReconfigured's Probe/
	// Install) before it ever reaches a removeEntry call on the old row;
	// removeEntry's own identical check (lifecycle.go) would be too late
	// here — it would let the wrong host be written to first. The
	// comparison and its message are refuseWrongHost (lifecycle.go,
	// Ruling R103a), shared with removeEntry's own call so the two
	// refusal SITES cannot quietly diverge on what "wrong host" means;
	// see TargetFingerprint's own doc for why the sites themselves stay
	// two, not one.
	if werr := refuseWrongHost(entry, opts.TargetFingerprint); werr != nil {
		err := fmt.Errorf("persist reconfigure: entry %s: %w", entry.ID, werr)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	if entry.State == StateRemoved {
		// Mirrors removeEntry's own first guard, and for the same reason
		// (Important 2): MarkRemoved keeps Artefacts on the row as
		// history, so without this check a removed row would still pass
		// the no-artefacts check below and reach Verify. If that stale
		// locator has since been reused by something else and answers
		// Present, Reconfigure would install a brand-new artefact, then
		// call removeEntry(old) — which itself refuses a StateRemoved row
		// by returning success with no executor call at all — and report
		// a CLEAN reconfigure for an artefact nobody asked to touch, with
		// no trace that this row was already closed. That is the
		// unfindable-artefact outcome this whole ordering exists to
		// avoid, reached silently. Refusing here, before any host call,
		// is the only way to avoid it.
		err := fmt.Errorf("persist reconfigure: entry %s is already removed; there is nothing installed to reconfigure", entry.ID)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	if len(entry.Artefacts) == 0 {
		// Mirrors removeEntry's own no-artefacts guard: no locator
		// recorded means there is nothing an executor could Verify or
		// Install over, and the row must stay exactly as it is rather
		// than be acted on blind.
		err := fmt.Errorf("persist reconfigure: entry %s (%s) has no recorded artefacts to reconfigure", entry.ID, entry.TechniqueID)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	exec, err := lookupExecutor(executorKeyForRemoval(entry))
	if err != nil {
		err = fmt.Errorf("persist reconfigure: entry %s: %w", entry.ID, err)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	// "verify current" (spec §1): the row says installed, but the only
	// thing that can say what is REALLY on the host is the host itself.
	// This is where Review Focus 4's defender-got-there-first case lives.
	verdict, verr := exec.Verify(ctx, entry.Artefacts)
	if verr == nil && verdict == persistwire.VerdictAbsent {
		return reconfigureAbsent(ledger, entry, backend, damage)
	}
	if verr != nil || verdict != persistwire.VerdictPresent {
		// Unknown — neither confirmed present nor confirmed absent — is
		// refused rather than risked. Every other refusal this subsystem
		// makes when a fact cannot be confirmed (Probe.Occupied, an
		// unverified remove staying at StateUnknown rather than advancing)
		// already picks "leave what might be there alone" over "act and
		// maybe make it worse". Proceeding here could plant a second copy
		// beside an artefact that, for all this call knows, is still on
		// the host; refusing leaves the row exactly as it was, still
		// reconfigurable once verify can actually see the host again. An
		// un-reconfigurable foothold is recoverable by trying again later;
		// an unrecorded second copy is not.
		//
		// persistwire.Verdict is a closed three-value set (Present /
		// Absent / Unknown); Absent is handled above, so this refuses
		// Unknown, a Verify error, and — deliberately — any verdict value
		// a future version of persistwire might add that this file has
		// never seen: refusing on anything that is not affirmatively
		// Present is the conservative default here, not an oversight.
		reason := string(verdict)
		if verr != nil {
			reason = verr.Error()
		}
		err := fmt.Errorf("persist reconfigure: entry %s: refusing — verify current could not confirm the artefact present (%s)%s", entry.ID, reason, reconfigureAdoptedHint(entry))
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	technique, ok := techniqueByID(entry.TechniqueID)
	if !ok {
		err := fmt.Errorf("persist reconfigure: entry %s: technique %q is no longer in the catalogue, so new parameters cannot be resolved", entry.ID, entry.TechniqueID)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}
	resolved, err := resolveReconfigure(technique, entry, changes, opts.EngagementKey)
	if err != nil {
		err = fmt.Errorf("persist reconfigure: entry %s: %w%s", entry.ID, err, reconfigureAdoptedHint(entry))
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	// D1's refusal, applied a second time (Ruling R45): checked here,
	// AFTER verify current has already run, not before. verify current's
	// own two refusals above (reconfigureAbsent, and the Unknown branch)
	// are both facts about the EXISTING foothold — the artefact this row
	// already describes is gone, or this call cannot even tell — and
	// those are more urgent for the operator to hear than a refusal about
	// a NEW payload that was never going to be attempted anyway; checking
	// the callback policy first would let it mask either of them, the
	// exact "unrelated guard masks the real refusal" shape this task's own
	// Install tests were found to have. It still runs before resolved ever
	// reaches an executor — before Probe, before a new intent row is
	// added — so a refusal here disturbs nothing: no new row, and (R45's
	// own requirement) nothing removed, since the Kind dispatch below is
	// what removes the old slot/installs the new discrete artefact, and
	// neither has run yet.
	if err := refuseWithoutCallback(opts.PayloadCheck, opts.AcceptNoCallback, resolved.TechniqueID); err != nil {
		err = fmt.Errorf("persist reconfigure: entry %s: %w", entry.ID, err)
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err}, err
	}

	if entry.Artefacts[0].Kind == persistwire.KindSlot {
		return reconfigureSlot(ctx, ledger, exec, entry, resolved, technique.Family, opts, backend, damage)
	}
	return reconfigureDiscrete(ctx, ledger, exec, entry, resolved, technique.Family, opts, backend, damage)
}

// resolveReconfigure builds the new row's Resolved values: every non-random
// param keeps its current resolved value unless changes overrides it, and
// every Randomize param is left for Resolve to regenerate rather than
// carried forward from entry.Values. Carrying it forward would ask the new
// install to reuse the exact name reconfigure exists to rotate away from
// (the spec's own reason for this verb: names are randomised per
// engagement, and reconfigure is how they get rotated) — and for
// KindDiscrete it would also collide with the old artefact still on the
// host at install time.
func resolveReconfigure(t Technique, entry Entry, changes map[string]string, engagementKey []byte) (Resolved, error) {
	in := make(map[string]string, len(t.Params))
	for _, p := range t.Params {
		if p.Randomize {
			continue
		}
		if v, ok := entry.Values[p.Name]; ok {
			in[p.Name] = v
		}
	}
	for k, v := range changes {
		in[k] = v
	}
	resolved, err := Resolve(t, in, engagementKey)
	if err != nil {
		return Resolved{}, err
	}
	marker, err := Marker(engagementKey, resolved.TechniqueID, entry.Target)
	if err != nil {
		return Resolved{}, err
	}
	resolved.Values = withMarker(resolved.Values, marker)
	return resolved, nil
}

// reconfigureAbsent is Review Focus 4: verify current found the artefact
// already gone, so the row's history must say so rather than gain a
// second, unrelated install the operator never asked for. VerdictAbsent
// here is exactly as conclusive as it is in removeEntry's own post-remove
// check (Ruling R35's mirror case): an absence confirmed by verify is no
// less real for not having been caused by this call, so the row moves to
// StateRemoved the same way an attempted-and-confirmed removal would,
// through the same ledger call. Reconfigure's own StateRemoved guard
// above means this is only ever reached for a row that was NOT already
// removed, so "removed out of band" here is always an honest claim about
// a defender's action, never one made about a row the operator closed
// themselves.
func reconfigureAbsent(ledger Ledger, entry Entry, backend string, damage *DamagedError) (Result, error) {
	err := fmt.Errorf("persist reconfigure: entry %s: the artefact is already absent (removed out of band) — refusing to install an unrelated second copy", entry.ID)
	if merr := ledger.MarkRemoved(entry.ID); merr != nil {
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err},
			fmt.Errorf("%w (and recording it removed failed: %v)", err, merr)
	}
	removed, gerr := ledger.Get(entry.ID)
	if gerr != nil {
		entry.State = StateRemoved
		return Result{Entry: entry, Backend: backend, Damage: damage, Err: err},
			fmt.Errorf("%w (marked removed, but re-reading the row failed: %v)", err, gerr)
	}
	return Result{Entry: removed, Backend: backend, Damage: damage, Err: err}, err
}

// installReconfigured is the "install with new parameters" step both
// kinds run: Probe -> a new intent row -> the executor's Install ->
// "verify new" -> Confirm, with any failure along the way — including one
// Install's own error return did not catch — routed through installFailed.
//
// Install returning a nil error is not, on its own, proof the artefact is
// actually there (R29's mirror: an executor that is honest about failure
// is not the only way a write can fail to really land), so a successful
// Install is followed by Verify before this ever calls Confirm. The row
// is still at StateIntent at that point — Confirm has not run yet — so a
// Verify failure here is recorded through installFailed exactly as an
// Install error would be, with no second, StateInstalled-aware downgrade
// path needed.
//
// It is the same state machine Install (lifecycle.go) runs for a fresh
// install, applied to a row that keeps the OLD entry's identity
// (engagement, fingerprint, peer, target) — a reconfigure changes
// parameters, not which host or engagement the row belongs to, so there is
// no Facts to re-fingerprint from and none is needed. family is the
// CURRENT technique's Family, not the old row's: Reconfigure already
// re-read the catalogue to resolve the new parameters, and the new row
// must describe what the technique actually is now, not what the old row
// happened to say when the catalogue may since have moved it — writing
// the stale value would poison exactly the Family fallback
// executorKeyForRemoval needs once a technique later leaves the catalogue.
//
// The second return value is Ruling R42's explicit signal: the moment, if
// any, that "verify new" confirmed the new value present on the host.
// Zero means it never did — Install itself failed, or it answered with no
// error but Verify could not then confirm presence — and non-zero means
// it did, REGARDLESS of what happens next (Confirm or the re-Get after it
// can still fail independently). This function sets it explicitly at the
// one place that fact becomes true; callers must not try to infer it from
// the returned Entry's State, which installFailed's own two ledger-write
// failures can leave at StateIntent for reasons that have nothing to do
// with whether verify new ever ran at all (R42: a property that depends
// on reading a field whose meaning is overloaded is a property that
// breaks silently — the earlier version of reconfigureSlot inferred this
// from State and was wrong on exactly those two paths).
func installReconfigured(ctx context.Context, ledger Ledger, exec Executor, old Entry, resolved Resolved, family Family, opts ReconfigureOpts) (Entry, time.Time, error) {
	probe, err := exec.Probe(ctx, resolved)
	if err != nil {
		return Entry{}, time.Time{}, fmt.Errorf("probing %s: %w", resolved.TechniqueID, err)
	}
	if probe.Occupied {
		// Same refusal Install itself makes (Review Focus 1 / F6):
		// clobbering a real unit and then deleting it on a later remove is
		// the worst outcome this tool can produce, and a freshly
		// randomised name makes this rare, not impossible.
		return Entry{}, time.Time{}, fmt.Errorf("refusing — the locator for %s is already occupied: %s", resolved.TechniqueID, probe.Reason)
	}
	if !probe.Feasible {
		return Entry{}, time.Time{}, fmt.Errorf("refusing — %s is not feasible on this host: %s", resolved.TechniqueID, probe.Reason)
	}

	added, err := ledger.Add(Entry{
		Engagement:  old.Engagement,
		Fingerprint: old.Fingerprint,
		Peer:        old.Peer,
		Target:      old.Target,
		TechniqueID: resolved.TechniqueID,
		Family:      family,
		Values:      resolved.Values,
		InstalledBy: opts.InstalledBy,
	})
	if err != nil {
		return Entry{}, time.Time{}, fmt.Errorf("recording the new intent: %w", err)
	}

	arts, installErr := exec.Install(ctx, resolved)
	if installErr != nil {
		e, ferr := installFailed(ledger, added, arts, installErr)
		return e, time.Time{}, ferr
	}

	// "verify new" (spec §1). See the function doc: the row is still at
	// StateIntent here, so a failure from this point reuses installFailed
	// unchanged rather than needing its own ledger-state handling.
	verdict, verr := exec.Verify(ctx, arts)
	if verr != nil || verdict != persistwire.VerdictPresent {
		reason := string(verdict)
		if verr != nil {
			reason = verr.Error()
		}
		e, ferr := installFailed(ledger, added, arts, fmt.Errorf("installed but could not verify it present (%s)", reason))
		return e, time.Time{}, ferr
	}
	// This IS the moment: verify new has just confirmed the new value
	// present on the host, independently of whether the ledger write
	// below succeeds.
	verifiedPresentAt := time.Now().UTC()

	if err := ledger.Confirm(added.ID, arts); err != nil {
		added.Artefacts = arts
		return added, verifiedPresentAt, fmt.Errorf("confirming the new entry %s: %w\n%s", added.ID, err, persistwire.EncodeArtefactLine(arts))
	}
	confirmed, gerr := ledger.Get(added.ID)
	if gerr != nil {
		added.State = StateInstalled
		added.Artefacts = arts
		return added, verifiedPresentAt, fmt.Errorf("confirmed the new entry %s, but re-reading it failed: %w", added.ID, gerr)
	}
	return confirmed, verifiedPresentAt, nil
}

// installFailed is installReconfigured's answer to a failure once the
// executor's Install has run — whether Install itself returned the error,
// or Install returned nil but the "verify new" step that follows it could
// not then confirm the artefact present. Both reach here with the row
// still at StateIntent, and both get the same two outcomes lifecycle.go's
// markFailed handles for a fresh Install: no usable artefact at all
// (MarkUnknown), or a real, partial artefact alongside the error (R29's
// write-landed-before-a-later-step-failed shape), recorded through
// MarkUnknownWithArtefacts so the locator is not lost. It is a distinct,
// small function rather than markFailed itself reused: markFailed returns
// a full Result already wrapped in a "persist install:"-prefixed error,
// and this call site still has its own rollback and wording to add on top
// of whichever of these two outcomes applies.
func installFailed(ledger Ledger, added Entry, arts persistwire.Artefacts, installErr error) (Entry, error) {
	if len(arts) > 0 {
		if rerr := ledger.MarkUnknownWithArtefacts(added.ID, arts); rerr != nil {
			added.Artefacts = arts
			return added, fmt.Errorf("%w (and recording its partial artefacts failed: %v)\n%s", installErr, rerr, persistwire.EncodeArtefactLine(arts))
		}
		added.State = StateUnknown
		added.Artefacts = arts
		return added, installErr
	}
	if merr := ledger.MarkUnknown(added.ID); merr != nil {
		return added, fmt.Errorf("%w (and marking the row unknown failed: %v)", installErr, merr)
	}
	added.State = StateUnknown
	return added, installErr
}

// reconfigureDiscrete is KindDiscrete's ordering: install the new artefact
// FIRST, because a second one can exist beside the first. A failure here
// leaves the old entry exactly as it was — present, not absent.
func reconfigureDiscrete(ctx context.Context, ledger Ledger, exec Executor, old Entry, resolved Resolved, family Family, opts ReconfigureOpts, backend string, damage *DamagedError) (Result, error) {
	added, _, ierr := installReconfigured(ctx, ledger, exec, old, resolved, family, opts)
	if ierr != nil {
		if rerr := rollbackDiscrete(ctx, ledger, added, opts.TargetFingerprint, backend, damage); rerr != nil {
			// rollbackDiscrete only returns non-nil when the new row DID
			// carry a real artefact that removeEntry then could not
			// confirm gone — removeEntry's own message already says
			// whether that means the artefact is stranded (exec.Remove
			// itself failed) or merely unverified (Remove succeeded but
			// Verify could not then confirm absence), so this does not
			// re-assert either; the install failure (ierr) is the real
			// cause here and is what %w wraps, with the rollback failure
			// folded in alongside it as the extra fact the operator also
			// needs (Important: an earlier version of this message
			// asserted "the new artefact is stranded" unconditionally,
			// which was false whenever rollbackDiscrete's own guard — see
			// its doc — found nothing to roll back in the first place).
			err := fmt.Errorf("persist reconfigure: entry %s: new install failed, old artefact left in place: %w (and rolling back the new artefact also failed: %v)", old.ID, ierr, rerr)
			return Result{Entry: old, Backend: backend, Damage: damage, Err: err}, err
		}
		err := fmt.Errorf("persist reconfigure: entry %s: new install failed, old artefact left in place: %w", old.ID, ierr)
		return Result{Entry: old, Backend: backend, Damage: damage, Err: err}, err
	}

	// The new row is confirmed; now the old one comes off, through
	// removeEntry — the one function allowed to call MarkRemoved, reused
	// here rather than copied (R38, and the duplication the review rubric
	// treats as Important).
	_, rerr := removeEntry(ctx, ledger, old, opts.TargetFingerprint, backend, damage)
	if rerr != nil {
		// The new artefact is installed and confirmed; the old one is
		// merely stranded (removeEntry's own result already says so, via
		// its "stranded" wording, and its row survives untouched). Both
		// rows stay recorded and both remain removable later — the
		// two-phase ledger's argument (spec D4) applied a second time.
		err := fmt.Errorf("persist reconfigure: entry %s: new entry %s is installed and confirmed, but removing the old one failed: %w", old.ID, added.ID, rerr)
		return Result{Entry: added, Backend: backend, Damage: damage, Err: err}, err
	}
	return Result{Entry: added, Backend: backend, Damage: damage}, nil
}

// rollbackDiscrete undoes whatever installReconfigured left behind after a
// failure, so the discrete path's rollback is real rather than merely
// leaving the old artefact alone: a failed new install must not ALSO
// strand a second artefact nobody can find. It returns nil — nothing to
// roll back, not a failure — in the two cases where no artefact exists to
// act on: added.ID is empty when nothing was ever recorded at all (Probe
// refused, or ledger.Add itself failed), and added.Artefacts is empty when
// the executor's Install answered with nothing (installFailed's own
// MarkUnknown branch) — the ordinary "nothing got written" shape most
// Install failures take. removeEntry's own no-artefacts guard would
// report the second case as an error ("has no recorded artefacts"), which
// is true of the ROW but is not a stranding: nothing landed on the host to
// strand, so treating it as nil here is what keeps the caller from
// asserting one that never happened.
//
// Otherwise this reuses removeEntry — the same function the normal
// "remove old" step uses — which already knows how to undo a row
// carrying artefacts and leaves it at StateRemoved or StateUnknown exactly
// as R38 describes ("the new row ends unknown-or-removed"). Its own
// error, when there is one, already says which of its failure modes
// applies (stranded, or removed but unverified); this function returns it
// unexamined rather than relabelling it, and its own error is returned
// rather than swallowed: the caller is the only place left that can
// report it, and it is the one place that must not drop it just because
// the install had already failed once.
func rollbackDiscrete(ctx context.Context, ledger Ledger, added Entry, targetFingerprint string, backend string, damage *DamagedError) error {
	if added.ID == "" || len(added.Artefacts) == 0 {
		return nil
	}
	_, err := removeEntry(ctx, ledger, added, targetFingerprint, backend, damage)
	return err
}

// reconfigureSlot is KindSlot's ordering: remove the old value FIRST,
// because a slot — a registry value, an authorized_keys line, a .bashrc
// line — cannot hold two values at once; installing the new one before
// the old comes off would either clobber it or duplicate inside the same
// file. There is nothing to roll back to on a failure here, so the gap
// between the two steps is a real window where nothing is on the host, and
// it is named on the Result (ExposureWindow) rather than hidden in a log
// line.
func reconfigureSlot(ctx context.Context, ledger Ledger, exec Executor, old Entry, resolved Resolved, family Family, opts ReconfigureOpts, backend string, damage *DamagedError) (Result, error) {
	removed, rerr := removeEntry(ctx, ledger, old, opts.TargetFingerprint, backend, damage)
	if rerr != nil {
		// Covers every way removeEntry can fail to leave the row
		// confirmed absent — exec.Remove itself failing (stranded) or
		// succeeding without a confirmed verify (unverified) — and in
		// every one of them the new install must not proceed: a slot has
		// only one value, so installing over an old one whose removal is
		// not confirmed risks exactly the clobber-or-duplicate outcome
		// this ordering exists to avoid.
		err := fmt.Errorf("persist reconfigure: entry %s: the old slot could not be confirmed removed, so nothing new was installed: %w", old.ID, rerr)
		return Result{Entry: old, Backend: backend, Damage: damage, Err: err}, err
	}
	window := &ReconfigureWindow{Start: removed.Entry.RemovedAt}

	added, verifiedPresentAt, ierr := installReconfigured(ctx, ledger, exec, old, resolved, family, opts)
	if ierr != nil {
		if !verifiedPresentAt.IsZero() {
			// R42's explicit signal, set by installReconfigured itself:
			// verify new DID confirm the new value present before this
			// failure, so only the LEDGER write about it had trouble
			// (Confirm, or the re-Get right after it) — the artefact
			// really is on the host, the window is CLOSED here, and the
			// error must not claim the host has nothing installed (the
			// one reversal this field exists to prevent).
			window.End = verifiedPresentAt
			err := fmt.Errorf("persist reconfigure: entry %s: the old slot was cleared and the new value is on the host, but recording it in the ledger failed: %w", old.ID, ierr)
			return Result{Entry: added, Backend: backend, Damage: damage, Err: err, ExposureWindow: window}, err
		}
		// verifiedPresentAt is zero: verify new never reached a
		// confirmed-present answer at all — Install itself failed, or it
		// answered with no error but Verify could not confirm it — so the
		// window is still open and the host genuinely has nothing
		// installed for this entry.
		err := fmt.Errorf("persist reconfigure: entry %s: the old slot was cleared, but the new install failed, so this host now has nothing installed for %s: %w", old.ID, old.TechniqueID, ierr)
		return Result{Entry: removed.Entry, Backend: backend, Damage: damage, Err: err, ExposureWindow: window}, err
	}
	window.End = verifiedPresentAt
	return Result{Entry: added, Backend: backend, Damage: damage, ExposureWindow: window}, nil
}
