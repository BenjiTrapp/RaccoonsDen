package persist

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// removeTestEntry is intentFor's twin for this file's tests: a bare intent
// row, built with whatever TechniqueID and Family a test wants rather than
// intentFor's fixed "systemd-user" so each test can control exactly which
// Family key lookupExecutor is asked for.
func removeTestEntry(fingerprint, techniqueID string, family Family) Entry {
	return Entry{
		Engagement:  "eng-1",
		Fingerprint: fingerprint,
		Peer:        "peer-a",
		Target:      "host-a",
		TechniqueID: techniqueID,
		Family:      family,
		InstalledBy: "operator-1",
	}
}

// addInstalled is Add followed by Confirm, re-read so the returned Entry
// carries what Confirm actually set (InstalledAt, the artefacts) rather than
// a hand-patched copy — the same reason Install itself re-reads after Confirm.
func addInstalled(t *testing.T, l Ledger, e Entry, arts persistwire.Artefacts) Entry {
	t.Helper()
	added := mustAdd(t, l, e)
	if err := l.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get after Confirm: %v", err)
	}
	return got
}

// addUnknownWithArtefacts is Add followed by MarkUnknownWithArtefacts: R29's
// partial-success shape, where the row stays at StateUnknown but carries a
// real locator (Finding 2).
func addUnknownWithArtefacts(t *testing.T, l Ledger, e Entry, arts persistwire.Artefacts) Entry {
	t.Helper()
	added := mustAdd(t, l, e)
	if err := l.MarkUnknownWithArtefacts(added.ID, arts); err != nil {
		t.Fatalf("MarkUnknownWithArtefacts: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get after MarkUnknownWithArtefacts: %v", err)
	}
	return got
}

// testRemoveOpts mirrors testOpts (lifecycle_install_test.go): DB absent
// (ErrNoStore) so SelectLedger falls back to the plain file ledger alone.
// fingerprint is TargetFingerprint — required since Ruling R91 — and the
// caller passes the SAME fingerprint the fixture's own entry was created
// with, so every existing test in this file keeps exercising its own
// original behaviour rather than tripping the new ErrWrongHost refusal by
// accident; the wrong-host and empty-fingerprint cases below build their
// own RemoveOpts by hand instead of through this helper, specifically so
// they can mismatch or omit it on purpose.
func testRemoveOpts(path, fingerprint string) RemoveOpts {
	return RemoveOpts{
		DBErr:             ErrNoStore,
		TargetFingerprint: fingerprint,
		OpenFile: func() (Ledger, *DamagedError, error) {
			return OpenFileLedger(path)
		},
	}
}

// TestRemoveRefusesAnEntryBelongingToAnotherHost is Review Focus 4 / Ruling
// R91's whole point: a row fingerprinted to one host must not be acted on
// by a call whose TargetFingerprint names a different one — the exact
// cross-host mistake a card rendering every host's rows side by side can
// make when an action button resolves its target from the currently
// selected peer rather than the row it is actually attached to. Both the
// executor's Remove and its Verify are wired to record whether either ran
// at all: an error return alone is not what this refusal must deliver —
// the dispatch must never have happened.
func TestRemoveRefusesAnEntryBelongingToAnotherHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/wronghost.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-A", "fake-remove-wronghost-tech", "fake-remove-wronghost-family"), arts)

	var executorCalled bool
	withExecutor(t, "fake-remove-wronghost-family", &fakeExecutor{
		removeFn: func(context.Context, persistwire.Artefacts) error {
			executorCalled = true
			return nil
		},
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			executorCalled = true
			return persistwire.VerdictAbsent, nil
		},
	})

	opts := testRemoveOpts(path, "fp-B") // the row is fingerprinted "fp-A"
	result, err := Remove(context.Background(), entry.ID, opts)
	if !errors.Is(err, ErrWrongHost) {
		t.Fatalf("err = %v, want it to wrap ErrWrongHost", err)
	}
	if !strings.Contains(err.Error(), "fp-A") || !strings.Contains(err.Error(), "fp-B") {
		t.Errorf("err = %q, want it to name both the entry's fingerprint (fp-A) and the dispatch target (fp-B)", err)
	}
	if !strings.Contains(err.Error(), entry.ID) {
		t.Errorf("err = %q, want it to name the entry ID %s", err, entry.ID)
	}
	if executorCalled {
		t.Error("the executor was called despite the fingerprint mismatch — the refusal must happen before any dispatch")
	}
	if !reflect.DeepEqual(result.Entry, entry) {
		t.Errorf("result.Entry = %+v, want the row completely unchanged %+v", result.Entry, entry)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !reflect.DeepEqual(got, entry) {
		t.Errorf("on-disk entry = %+v, want unchanged %+v", got, entry)
	}
	if got.State != StateInstalled {
		t.Errorf("on-disk State = %q, want %q — refused, not removed, not marked unknown", got.State, StateInstalled)
	}
}

// TestRemoveRefusesAnEmptyTargetFingerprint is Ruling R91's "required, not
// checked when set" half: TargetFingerprint has no zero-value escape hatch
// a caller could forget to supply.
func TestRemoveRefusesAnEmptyTargetFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/notarget.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-notarget", "fake-remove-notarget-tech", "fake-remove-notarget-family"), arts)

	var executorCalled bool
	withExecutor(t, "fake-remove-notarget-family", &fakeExecutor{
		removeFn: func(context.Context, persistwire.Artefacts) error {
			executorCalled = true
			return nil
		},
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			executorCalled = true
			return persistwire.VerdictAbsent, nil
		},
	})

	opts := testRemoveOpts(path, "") // TargetFingerprint deliberately empty
	result, err := Remove(context.Background(), entry.ID, opts)
	if err == nil {
		t.Fatal("expected an error: TargetFingerprint was empty")
	}
	if !strings.Contains(err.Error(), "TargetFingerprint") {
		t.Errorf("err = %q, does not name the missing field", err)
	}
	if executorCalled {
		t.Error("the executor was called despite an empty TargetFingerprint")
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — refused, not removed", result.Entry.State, StateInstalled)
	}
}

// TestRemoveAcceptsAMatchingFingerprint is the refusal's positive case:
// without it, TestRemoveRefusesAnEntryBelongingToAnotherHost above could
// pass by refusing EVERYTHING, which would be worse than no check at all.
// The ordinary path — TargetFingerprint equal to the row's own — must
// still remove.
func TestRemoveAcceptsAMatchingFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/matchinghost.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-match", "fake-remove-match-tech", "fake-remove-match-family"), arts)

	var executorCalled bool
	withExecutor(t, "fake-remove-match-family", &fakeExecutor{
		removeFn: func(context.Context, persistwire.Artefacts) error {
			executorCalled = true
			return nil
		},
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	opts := testRemoveOpts(path, "fp-match") // matches the row's own Fingerprint
	result, err := Remove(context.Background(), entry.ID, opts)
	if err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !executorCalled {
		t.Fatal("the executor was never called — a matching fingerprint must still remove")
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q", result.Entry.State, StateRemoved)
	}
}

// TestRemoveUsesOnlyTheLedgerArtefacts is the whole point of this task: the
// technique's catalogue entry is made to answer differently between install
// and remove (techniqueByID swapped out from under it), and Remove must
// still hand the executor exactly the locator the row recorded at install
// time. A Remove that recomputed a locator from the catalogue instead of
// reading the row would see the NEW default here, not installedArts.
//
// The swapped technique's Executor is deliberately given a key DIFFERENT
// from Family, and the fake is registered under that Executor key, not the
// Family one: executorKeyForRemoval's primary route is ByID — read the
// catalogue's own Executor field for a technique that is still there — and
// Family is only its fallback for a technique the catalogue no longer has
// (see executorKeyForRemoval's doc). Every TechniqueID used elsewhere in
// this file is a catalogue miss, so Family-fallback coverage already comes
// from those; this is the one fixture standing in for the ByID-hit branch,
// so it must actually exercise it rather than let Executor == Family make
// the two branches indistinguishable.
func TestRemoveUsesOnlyTheLedgerArtefacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	installedArts := persistwire.Artefacts{
		{Kind: persistwire.KindDiscrete, Locator: "/home/op/.config/systemd/user/oldname7731.service"},
	}
	entry := addInstalled(t, l, removeTestEntry("fp-locator", "fake-remove-locator-tech", "fake-remove-locator-family"), installedArts)

	oldByID := techniqueByID
	techniqueByID = func(id string) (Technique, bool) {
		if id == "fake-remove-locator-tech" {
			// The catalogue "moved on": a different default for a param
			// that, were Remove to resolve it afresh, would produce a
			// locator other than installedArts. Executor is distinct from
			// Family on purpose — see the test's own doc comment.
			return Technique{
				ID:       id,
				Family:   "fake-remove-locator-family",
				Executor: "fake-remove-locator-executor",
				Params:   []Param{{Name: "name", Kind: KindName, Default: "brandnewname"}},
			}, true
		}
		return oldByID(id)
	}
	t.Cleanup(func() { techniqueByID = oldByID })

	var gotArts persistwire.Artefacts
	withExecutor(t, "fake-remove-locator-executor", &fakeExecutor{
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			gotArts = a
			return nil
		},
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	if _, err := Remove(context.Background(), entry.ID, testRemoveOpts(path, "fp-locator")); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !reflect.DeepEqual(gotArts, installedArts) {
		t.Errorf("executor received %#v, want the installed artefacts %#v", gotArts, installedArts)
	}
}

// TestRemoveVerifiesAbsentAfterwards pins that Remove does not take the
// executor's Remove succeeding as the end of the story: it calls Verify and
// only a confirmed absence moves the row to StateRemoved.
func TestRemoveVerifiesAbsentAfterwards(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/removeme.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-verify", "fake-remove-verify-tech", "fake-remove-verify-family"), arts)

	var verifyCalled bool
	withExecutor(t, "fake-remove-verify-family", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			verifyCalled = true
			return persistwire.VerdictAbsent, nil
		},
	})

	result, err := Remove(context.Background(), entry.ID, testRemoveOpts(path, "fp-verify"))
	if err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !verifyCalled {
		t.Fatal("Remove did not call Verify after the executor's Remove succeeded")
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q", result.Entry.State, StateRemoved)
	}
	if result.Entry.RemovedAt.IsZero() {
		t.Error("RemovedAt is zero on a verified removal")
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateRemoved {
		t.Errorf("on-disk State = %q, want %q", got.State, StateRemoved)
	}
}

// TestRemoveLeavesTheRowWhenVerifyIsUnknown is Finding 3's half the brief
// names directly, as refined by Ruling R35: an unverified removal is not a
// removal, so the row must never move to StateRemoved just because the
// executor's Remove call itself returned no error — but it also must not
// stay at StateInstalled, which would claim the artefact is definitely
// still there with no trace an attempt was made. The row moves to
// StateUnknown instead.
func TestRemoveLeavesTheRowWhenVerifyIsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/stayinstalled.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-unknown-verify", "fake-remove-unknown-tech", "fake-remove-unknown-family"), arts)

	withExecutor(t, "fake-remove-unknown-family", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictUnknown, nil
		},
	})

	result, err := Remove(context.Background(), entry.ID, testRemoveOpts(path, "fp-unknown-verify"))
	if err == nil {
		t.Fatal("expected an error: Verify could not confirm absence")
	}
	if result.Entry.State == StateRemoved {
		t.Fatal("State is removed — an unverified removal is not a removal")
	}
	if result.Entry.State != StateUnknown {
		t.Errorf("State = %q, want %q — the row must record that a removal was attempted but unconfirmed, not stay installed", result.Entry.State, StateUnknown)
	}
	if !result.Entry.RemovedAt.IsZero() {
		t.Error("RemovedAt is set despite Verify never confirming absence")
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, arts) {
		t.Errorf("Artefacts = %#v, want %#v — the locator must survive so a later remove can still find it", result.Entry.Artefacts, arts)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateUnknown {
		t.Errorf("on-disk State = %q, want %q", got.State, StateUnknown)
	}
}

// TestRemoveAllReportsPerEntryRatherThanFailingWhole is Finding 6: one
// entry's executor failing to revert must not stop the other entry from
// being removed, and both outcomes must be visible in the returned slice.
func TestRemoveAllReportsPerEntryRatherThanFailingWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	failArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/stranded.service"}}
	okArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/ok.service"}}
	failing := addInstalled(t, l, removeTestEntry("fp-bulk", "fake-bulk-fail-tech", "fake-bulk-fail-family"), failArts)
	ok := addInstalled(t, l, removeTestEntry("fp-bulk", "fake-bulk-ok-tech", "fake-bulk-ok-family"), okArts)

	withExecutor(t, "fake-bulk-fail-family", &fakeExecutor{
		removeFn: func(context.Context, persistwire.Artefacts) error {
			return errors.New("$HOME mismatch at revert time")
		},
	})
	withExecutor(t, "fake-bulk-ok-family", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	results, _, err := RemoveAll(context.Background(), Filter{Engagement: "eng-1"}, testRemoveOpts(path, "fp-bulk"))
	if err != nil {
		t.Fatalf("RemoveAll: %v — one entry's failure must not fail the whole call", err)
	}
	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2 — both entries must be reported", len(results))
	}

	byID := map[string]Result{}
	for _, r := range results {
		byID[r.Entry.ID] = r
	}
	if got := byID[failing.ID]; got.Entry.State == StateRemoved || got.Err == nil {
		t.Errorf("the failing entry's result = %+v, want State still %q and a non-nil Err", got, StateInstalled)
	}
	if got := byID[ok.ID]; got.Entry.State != StateRemoved || got.Err != nil {
		t.Errorf("the ok entry's result = %+v, want State %q and a nil Err", got, StateRemoved)
	}
}

// TestRemoveAllProceedsPastADamagedRowAndSurfacesTheDamage is Finding 1: one
// unreadable row in the file must not block removing the rest, and the
// damage must still reach the caller — both via Result.Damage on the good
// row, the same way Install's does, and via RemoveAll's own *DamagedError
// return.
func TestRemoveAllProceedsPastADamagedRowAndSurfacesTheDamage(t *testing.T) {
	path, goodID := damagedFile(t, badDescriptorRow)

	withExecutor(t, "systemd-unit", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	results, damage, err := RemoveAll(context.Background(), Filter{}, testRemoveOpts(path, "fp-good"))
	if err != nil {
		t.Fatalf("RemoveAll: %v — a damaged row must not block removing the rest", err)
	}
	if len(results) != 1 || results[0].Entry.ID != goodID {
		t.Fatalf("results = %+v, want only the good row %s", results, goodID)
	}
	if results[0].Entry.State != StateRemoved {
		t.Errorf("good row State = %q, want %q", results[0].Entry.State, StateRemoved)
	}
	if results[0].Damage == nil {
		t.Fatal("Result.Damage is nil; the damaged row's report was dropped")
	}
	if damage == nil {
		t.Fatal("RemoveAll's own *DamagedError return is nil; the damaged row's report was dropped")
	}
}

// TestRemoveAllSurfacesDamageEvenWhenNoRowMatches is Important 1: when the
// filter matches no readable row at all — here, every row in the file is
// the same single undecodable one — the results slice has nothing to carry
// Damage on, so an empty slice with the damage dropped would read as "this
// host is clean" instead of "this ledger has a row nobody can read". The
// *DamagedError return must still say so.
func TestRemoveAllSurfacesDamageEvenWhenNoRowMatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	if err := os.WriteFile(path, []byte("["+badDescriptorRow+"]"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// The fingerprint below is never consulted: every row is the same
	// undecodable one, so List returns nothing for removeEntry to ever
	// run its TargetFingerprint check against.
	results, damage, err := RemoveAll(context.Background(), Filter{}, testRemoveOpts(path, "fp-unused"))
	if err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("len(results) = %d, want 0 — there is no readable row to remove", len(results))
	}
	if damage == nil {
		t.Fatal("RemoveAll's *DamagedError return is nil — a ledger with one row, all of it unreadable, must not look clean")
	}
	if len(damage.Rows) != 1 {
		t.Errorf("damage.Rows = %+v, want exactly the one bad row", damage.Rows)
	}
}

// TestRemoveAllTreatsAnUnknownRowWithArtefactsAsRemovable is Finding 2's
// first half: a row left at StateUnknown by MarkUnknownWithArtefacts still
// names a real artefact on a real host, so RemoveAll must not skip it just
// because it never reached StateInstalled.
func TestRemoveAllTreatsAnUnknownRowWithArtefactsAsRemovable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/partial.service"}}
	entry := addUnknownWithArtefacts(t, l, removeTestEntry("fp-partial", "fake-partial-tech", "fake-partial-family"), arts)
	if entry.State != StateUnknown {
		t.Fatalf("setup: entry State = %q, want %q", entry.State, StateUnknown)
	}

	withExecutor(t, "fake-partial-family", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	results, _, err := RemoveAll(context.Background(), Filter{Engagement: "eng-1"}, testRemoveOpts(path, "fp-partial"))
	if err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1", len(results))
	}
	if results[0].Entry.State != StateRemoved {
		t.Errorf("an unknown row with recorded artefacts was not removed: State = %q", results[0].Entry.State)
	}
}

// TestRemoveAllReportsANoArtefactRowRatherThanDroppingItOrMarkingItRemoved is
// Finding 2's second half plus Finding 3: a bare intent row has nothing for
// an executor to act on, so it must appear in the results with a non-nil Err
// and must never be moved to StateRemoved — MarkRemoved does not check that
// anything was actually removed, so Remove is the one place that can refuse
// to call it for a row like this.
func TestRemoveAllReportsANoArtefactRowRatherThanDroppingItOrMarkingItRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	entry := mustAdd(t, l, removeTestEntry("fp-bare", "fake-bare-tech", "fake-bare-family"))

	results, _, err := RemoveAll(context.Background(), Filter{Engagement: "eng-1"}, testRemoveOpts(path, "fp-bare"))
	if err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("len(results) = %d, want 1 — a no-artefact row must be reported, not dropped", len(results))
	}
	got := results[0]
	if got.Entry.ID != entry.ID {
		t.Fatalf("results[0].Entry.ID = %q, want %q", got.Entry.ID, entry.ID)
	}
	if got.Entry.State == StateRemoved {
		t.Error("a row with no artefacts was marked removed — nothing was actually removed")
	}
	if got.Err == nil {
		t.Fatal("Err is nil; the operator is not told this row may still be on the host")
	}
	if !strings.Contains(got.Err.Error(), "no recorded artefacts") {
		t.Errorf("Err = %v, want it to explain there are no artefacts to remove with", got.Err)
	}
}

// TestRemoveReportsStrandedWhenTheExecutorFailsToRevert is Finding 4: the
// row must survive an executor failure exactly as it was, and the error must
// say the artefact is stranded rather than read like any other failure —
// the operator still has the locator and must act on it some other way.
func TestRemoveReportsStrandedWhenTheExecutorFailsToRevert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/home/op/.config/systemd/user/stuck.service"}}
	entry := addInstalled(t, l, removeTestEntry("fp-stuck", "fake-stuck-tech", "fake-stuck-family"), arts)

	withExecutor(t, "fake-stuck-family", &fakeExecutor{
		removeFn: func(context.Context, persistwire.Artefacts) error {
			return errors.New("$HOME at revert time does not match the unit's recorded directory")
		},
	})

	result, err := Remove(context.Background(), entry.ID, testRemoveOpts(path, "fp-stuck"))
	if err == nil {
		t.Fatal("expected an error: the executor failed to revert")
	}
	if !strings.Contains(err.Error(), "stranded") {
		t.Errorf("error %q does not say the artefact is stranded", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — the row must survive an executor failure", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, arts) {
		t.Errorf("Artefacts = %#v, want %#v — the locator must stay on the row", result.Entry.Artefacts, arts)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateInstalled {
		t.Errorf("on-disk State = %q, want %q", got.State, StateInstalled)
	}
}

// TestRemoveDistinguishesNotFoundFromAFailedBackend is Finding 5:
// unionLedger.locate cannot see a backend that failed to open at all, so an
// id that is merely unlisted because of that must not read exactly like "no
// such entry" with nothing to explain the difference.
func TestRemoveDistinguishesNotFoundFromAFailedBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	// "no-such-id" never reaches removeEntry (ledger.Get fails first), so
	// TargetFingerprint is never consulted here either.
	opts := testRemoveOpts(path, "fp-unused")
	opts.DBErr = errors.New("store: wrong key") // a real failure, not ErrNoStore

	result, err := Remove(context.Background(), "no-such-id", opts)
	if err == nil {
		t.Fatal("expected an error: the id does not exist in the file ledger either")
	}
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("error %v does not wrap ErrNotFound", err)
	}
	if result.Damage == nil {
		t.Fatal("Result.Damage is nil; the failed store's report was dropped")
	}
	if !strings.Contains(err.Error(), "unlisted") {
		t.Errorf("error %q does not explain that a backend failed to open, which could also explain the miss", err)
	}
}
