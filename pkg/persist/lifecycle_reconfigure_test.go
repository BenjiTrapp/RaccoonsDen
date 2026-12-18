package persist

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// withTechniqueByID is TestRemoveUsesOnlyTheLedgerArtefacts' swap pattern,
// pulled out for this file's own tests: Reconfigure re-resolves against the
// current catalogue (it is changing parameters, so it needs the param
// definitions, not just the executor key removeEntry alone would need), so
// every test here needs its fixture technique findable by techniqueByID.
func withTechniqueByID(t *testing.T, id string, technique Technique) {
	t.Helper()
	old := techniqueByID
	techniqueByID = func(lookupID string) (Technique, bool) {
		if lookupID == id {
			return technique, true
		}
		return old(lookupID)
	}
	t.Cleanup(func() { techniqueByID = old })
}

// testReconfigureOpts mirrors testOpts/testRemoveOpts: DB absent (ErrNoStore)
// so SelectLedger falls back to the plain file ledger alone. fingerprint is
// TargetFingerprint — required since Ruling R91 — and every call site below
// passes the SAME fingerprint its own fixture's entry was created with, so
// this file's existing tests keep exercising their own original behaviour
// rather than tripping the new ErrWrongHost refusal by accident; the
// wrong-host and empty-fingerprint cases build their own ReconfigureOpts by
// hand instead of through this helper, specifically so they can mismatch or
// omit it on purpose.
//
// AcceptNoCallback is true here, and honestly so (Ruling R45, mirroring
// testOpts' own identical note): every fixture technique in this file
// resolves "payload" to the literal string "/opt/old-payload" or
// "/opt/new-payload" (set directly on entry.Values or passed in changes),
// never the operator's own rascal defaulting to self, so there genuinely
// is no callback for any of these tests to prove — they are about
// Reconfigure's ordering, rollback and exposure-window behaviour, none of
// which is D1's concern. The tests that ARE about D1's refusal
// (TestReconfigureRefusesWhenTheNewPayloadHasNoBakedKey,
// TestReconfigureAcceptNoCallbackOverridesTheRefusal, below) set this back
// to false and mean it.
func testReconfigureOpts(path, fingerprint string) ReconfigureOpts {
	return ReconfigureOpts{
		EngagementKey:     []byte("engagement-key-material"),
		InstalledBy:       "operator-1",
		DBErr:             ErrNoStore,
		AcceptNoCallback:  true,
		TargetFingerprint: fingerprint,
		OpenFile: func() (Ledger, *DamagedError, error) {
			return OpenFileLedger(path)
		},
	}
}

// TestReconfigureRefusesAnEntryBelongingToAnotherHost mirrors Remove's
// identical test (lifecycle_remove_test.go): Reconfigure's own early
// refusal (Ruling R91) must trip immediately after the row is fetched —
// before verify current, before the catalogue is even consulted, and
// before any executor dispatch. It must run this early: a KindDiscrete
// reconfigure installs the new artefact BEFORE removing the old one, so a
// refusal placed any later would have already written to the wrong host.
func TestReconfigureRefusesAnEntryBelongingToAnotherHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/reconfwronghost.service"}}
	entry := removeTestEntry("fp-A", "fake-reconfig-wronghost-tech", "fake-reconfig-wronghost-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "reconfwronghost"}
	old := addInstalled(t, l, entry, arts)

	withTechniqueByID(t, "fake-reconfig-wronghost-tech", Technique{
		ID:       "fake-reconfig-wronghost-tech",
		Family:   "fake-reconfig-wronghost-family",
		Executor: "fake-reconfig-wronghost-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})
	withExecutor(t, "fake-reconfig-wronghost-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			t.Fatal("verify must never run when the dispatch target does not match the entry's host")
			return persistwire.VerdictUnknown, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("install must never run when the dispatch target does not match the entry's host")
			return nil, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			t.Fatal("remove must never run when the dispatch target does not match the entry's host")
			return nil
		},
	})

	opts := testReconfigureOpts(path, "fp-B") // the row is fingerprinted "fp-A"
	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if !errors.Is(err, ErrWrongHost) {
		t.Fatalf("err = %v, want it to wrap ErrWrongHost", err)
	}
	if !strings.Contains(err.Error(), "fp-A") || !strings.Contains(err.Error(), "fp-B") {
		t.Errorf("err = %q, want it to name both the entry's fingerprint (fp-A) and the dispatch target (fp-B)", err)
	}
	if !strings.Contains(err.Error(), old.ID) {
		t.Errorf("err = %q, want it to name the entry ID %s", err, old.ID)
	}
	if !reflect.DeepEqual(result.Entry, old) {
		t.Errorf("result.Entry = %+v, want the row completely unchanged %+v", result.Entry, old)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !reflect.DeepEqual(got, old) {
		t.Errorf("on-disk entry = %+v, want unchanged %+v", got, old)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1 — a refused reconfigure must not have added a new row", len(rows))
	}
}

// TestReconfigureRefusesAnEmptyTargetFingerprint is Ruling R91's "required,
// not checked when set" half, mirrored from Remove's identical test.
func TestReconfigureRefusesAnEmptyTargetFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/reconfnotarget.service"}}
	entry := removeTestEntry("fp-reconf-notarget", "fake-reconfig-notarget-tech", "fake-reconfig-notarget-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "reconfnotarget"}
	old := addInstalled(t, l, entry, arts)

	withTechniqueByID(t, "fake-reconfig-notarget-tech", Technique{
		ID:       "fake-reconfig-notarget-tech",
		Family:   "fake-reconfig-notarget-family",
		Executor: "fake-reconfig-notarget-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})
	withExecutor(t, "fake-reconfig-notarget-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			t.Fatal("verify must never run when TargetFingerprint is empty")
			return persistwire.VerdictUnknown, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("install must never run when TargetFingerprint is empty")
			return nil, nil
		},
	})

	opts := testReconfigureOpts(path, "") // TargetFingerprint deliberately empty
	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if err == nil {
		t.Fatal("expected an error: TargetFingerprint was empty")
	}
	if !strings.Contains(err.Error(), "TargetFingerprint") {
		t.Errorf("err = %q, does not name the missing field", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — refused, not reconfigured", result.Entry.State, StateInstalled)
	}
}

// TestReconfigureAcceptsAMatchingFingerprint is the refusal's positive
// case, mirrored from Remove's identical test: without it, the two
// refusal tests above could pass by refusing EVERYTHING, which would be
// worse than no check at all. The ordinary path — TargetFingerprint equal
// to the row's own — must still reconfigure.
func TestReconfigureAcceptsAMatchingFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/reconfmatchold.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-reconf-match", "fake-reconfig-match-tech", "fake-reconfig-match-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "reconfmatchold"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-match-tech", Technique{
		ID:       "fake-reconfig-match-tech",
		Family:   "fake-reconfig-match-family",
		Executor: "fake-reconfig-match-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/reconfmatchnew.service"
	newArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	present := map[string]bool{oldLocator: true}
	withExecutor(t, "fake-reconfig-match-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && present[a[0].Locator] {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			present[newLocator] = true
			return newArts, nil
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			if len(a) == 1 {
				present[a[0].Locator] = false
			}
			return nil
		},
	})

	opts := testReconfigureOpts(path, "fp-reconf-match") // matches the row's own Fingerprint
	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, newArts) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, newArts)
	}
}

// TestReconfigureOfAnAdoptedRowExplainsWhyRatherThanBlamingTheOperator is
// M-6, final review: ClaimFound (lifecycle_claim.go) writes a row with no
// Values at all — an adopted artefact's parameters were never resolved —
// so reconfiguring it without supplying every param fresh used to fail
// with a message that reads exactly like an operator who forgot a flag
// ("bashrc requires param \"payload\""), never mentioning that the row
// cannot have learned anything to carry forward. Nothing reaches the
// host either way (resolveReconfigure's own refusal runs before any
// executor call), so this is a message-only regression test. Deliberately
// does NOT set entry.Values, the one thing that reproduces the defect —
// every OTHER test in this file sets it (see the comment two lines below
// testReconfigureOpts) precisely so they do NOT exercise this path by
// accident.
func TestReconfigureOfAnAdoptedRowExplainsWhyRatherThanBlamingTheOperator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	// Deliberately named with NO "adopt" substring anywhere (unlike the
	// finding's own vocabulary) — this test's whole point is that the
	// EXPLANATION, not the fixture's own name, is what has to carry the
	// word; a fixture named "...adopted..." would satisfy the assertion
	// below regardless of whether the fix under test did anything at
	// all, exactly the guard-that-cannot-fail shape fix-shared.md warns
	// about (caught here by falsifying this test before trusting it).
	locator := "/home/u/.bashrc"
	arts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator}}
	entry := removeTestEntry("fp-noval", "fake-reconfig-noval-tech", "fake-reconfig-noval-family")
	old := addInstalled(t, l, entry, arts)

	withTechniqueByID(t, "fake-reconfig-noval-tech", Technique{
		ID:       "fake-reconfig-noval-tech",
		Family:   "fake-reconfig-noval-family",
		Executor: "fake-reconfig-noval-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
		},
	})
	withExecutor(t, "fake-reconfig-noval-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("install must never run: resolveReconfigure should refuse first")
			return nil, nil
		},
	})

	opts := testReconfigureOpts(path, "fp-noval")
	// changes deliberately omits "payload" too — this test is about the
	// MESSAGE when it is missing, not about whether supplying it would
	// fix things.
	_, err = Reconfigure(context.Background(), old.ID, map[string]string{}, opts)
	if err == nil {
		t.Fatal("expected an error: payload is required and neither entry.Values nor changes carry it")
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "requires param") {
		t.Fatalf("err = %v, want it to still name the missing param", err)
	}
	if !strings.Contains(low, "adopt") {
		t.Errorf("err = %v, want it to explain the row was adopted and never learned its "+
			"parameters, not just that a param is missing", err)
	}
}

func TestReconfigureDiscreteInstallsNewThenRemovesOld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/unitA7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-swap", "fake-reconfig-swap-tech", "fake-reconfig-swap-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "unitA7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-swap-tech", Technique{
		ID:       "fake-reconfig-swap-tech",
		Family:   "fake-reconfig-swap-family",
		Executor: "fake-reconfig-swap-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/unitB9981.service"
	newArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	var order []string
	// present is keyed by locator and driven by the fake's own
	// install/remove hooks, never by a raw call count: this sequence now
	// runs THREE Verify calls (current, new, and removeEntry's own
	// post-remove check on the old locator again), and a positional fake
	// would silently hand the wrong verdict to whichever call the next
	// change adds or reorders.
	present := map[string]bool{oldLocator: true}
	withExecutor(t, "fake-reconfig-swap-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) != 1 {
				t.Fatalf("verify got %d artefacts, want 1", len(a))
			}
			if present[a[0].Locator] {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(_ context.Context, r Resolved) (persistwire.Artefacts, error) {
			order = append(order, "install")
			if r.Values["name"] == "unitA7731" {
				t.Error("the new install reused the OLD random name — reconfigure exists to rotate it")
			}
			present[newLocator] = true
			return newArts, nil
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			order = append(order, "remove")
			if len(a) == 1 {
				present[a[0].Locator] = false
			}
			return nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-swap"))
	if err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"install", "remove"}) {
		t.Errorf("order = %v, want [install remove] — a discrete artefact can exist beside the one it replaces", order)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, newArts) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, newArts)
	}
	if result.Entry.Values["payload"] != "/opt/new-payload" {
		t.Errorf("Values[payload] = %q, want the changed value", result.Entry.Values["payload"])
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get old: %v", err)
	}
	if oldRow.State != StateRemoved {
		t.Errorf("old row State = %q, want %q", oldRow.State, StateRemoved)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("len(rows) = %d, want 2 (R38: a new row, not the old one mutated)", len(rows))
	}
}

// TestReconfigureDiscreteRollsBackLeavingTheOldPresent: the new install
// fails after writing something real (R29's partial-success shape) — the
// rollback must remove the NEW artefact, never touch the old one, and the
// old row must survive exactly as it was.
func TestReconfigureDiscreteRollsBackLeavingTheOldPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/unitOld7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-rollback", "fake-reconfig-rollback-tech", "fake-reconfig-rollback-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "unitOld7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-rollback-tech", Technique{
		ID:       "fake-reconfig-rollback-tech",
		Family:   "fake-reconfig-rollback-family",
		Executor: "fake-reconfig-rollback-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/unitNew9981.service"
	partialArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	var removeCalls []persistwire.Artefacts
	withExecutor(t, "fake-reconfig-rollback-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && a[0].Locator == oldLocator {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return partialArts, errors.New("systemctl enable --now failed")
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			removeCalls = append(removeCalls, a)
			return nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-rollback"))
	if err == nil {
		t.Fatal("expected an error: the new install failed")
	}
	if result.Entry.ID != old.ID {
		t.Errorf("Entry.ID = %q, want the OLD entry %q", result.Entry.ID, old.ID)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — the old entry must survive untouched", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, oldArts) {
		t.Errorf("Artefacts = %#v, want the OLD artefacts %#v", result.Entry.Artefacts, oldArts)
	}

	if len(removeCalls) != 1 {
		t.Fatalf("exec.Remove called %d time(s), want exactly 1 (the rollback of the failed new artefact)", len(removeCalls))
	}
	if !reflect.DeepEqual(removeCalls[0], partialArts) {
		t.Errorf("rollback removed %#v, want the NEW partial artefact %#v — the old one must stay in place", removeCalls[0], partialArts)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get old: %v", err)
	}
	if oldRow.State != StateInstalled {
		t.Errorf("on-disk old row State = %q, want %q", oldRow.State, StateInstalled)
	}

	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("len(rows) = %d, want 2 — the new row is kept as history, not deleted", len(rows))
	}
	var newRowState State
	for _, r := range rows {
		if r.ID != old.ID {
			newRowState = r.State
		}
	}
	if newRowState != StateRemoved {
		t.Errorf("the failed new row ended %q, want %q — its artefact was rolled back and confirmed gone", newRowState, StateRemoved)
	}
}

// TestReconfigureDiscreteReportsAStrandedRollback is Important 3: when the
// new install fails AND the rollback itself cannot revert the new
// artefact, that artefact is now stranded on top of the original failure
// — and the operator must be told both facts, not just the first one
// (which alone reads as "nothing new is on the host").
func TestReconfigureDiscreteReportsAStrandedRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/strandold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-strand", "fake-reconfig-strand-tech", "fake-reconfig-strand-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "strandold7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-strand-tech", Technique{
		ID:       "fake-reconfig-strand-tech",
		Family:   "fake-reconfig-strand-family",
		Executor: "fake-reconfig-strand-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/strandnew9981.service"
	partialArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	installErr := errors.New("systemctl enable --now failed")
	withExecutor(t, "fake-reconfig-strand-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && a[0].Locator == oldLocator {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return partialArts, installErr
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			// The rollback's own attempt to undo the NEW artefact fails —
			// it is stranded, on top of the new install having failed.
			return errors.New("$HOME mismatch at revert time")
		},
	})

	_, err = Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-strand"))
	if err == nil {
		t.Fatal("expected an error: the new install failed")
	}
	if !strings.Contains(err.Error(), "stranded") {
		t.Errorf("error %q does not say the new artefact is stranded", err)
	}
	if !strings.Contains(err.Error(), "systemctl enable --now failed") {
		t.Errorf("error %q lost the original install failure", err)
	}
	// R41b: the install failure is the chain's cause and must be the one
	// %w wraps — the rollback failure is additional context, folded in
	// with %v the same way every other "and this also failed" message in
	// this file already does (e.g. reconfigureAbsent, installFailed).
	if !errors.Is(err, installErr) {
		t.Error("errors.Is(err, installErr) is false — the install failure must be properly wrapped, not just rendered as text")
	}
}

// TestReconfigureDiscreteRollsBackWithNoArtefactsToRollBack is the round-2
// Important finding: Install failing with the ordinary "nothing got
// written" shape — a non-nil error and NO artefact at all — leaves
// installFailed's MarkUnknown branch with nothing for rollbackDiscrete to
// act on. That must not be reported as a stranding: nothing ever landed
// on the host to strand, and exec.Remove must never even be called for it.
func TestReconfigureDiscreteRollsBackWithNoArtefactsToRollBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/noartold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-noart", "fake-reconfig-noart-tech", "fake-reconfig-noart-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "noartold7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-noart-tech", Technique{
		ID:       "fake-reconfig-noart-tech",
		Family:   "fake-reconfig-noart-family",
		Executor: "fake-reconfig-noart-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	withExecutor(t, "fake-reconfig-noart-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && a[0].Locator == oldLocator {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			// The ordinary shape: Install fails outright with no partial
			// artefact at all — nothing landed on the host.
			return nil, errors.New("writing the new unit failed")
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			t.Fatal("exec.Remove must never run when there is nothing to roll back")
			return nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-noart"))
	if err == nil {
		t.Fatal("expected an error: the new install failed")
	}
	if strings.Contains(err.Error(), "stranded") {
		t.Errorf("error %q wrongly claims a stranding — nothing ever landed on the host to strand", err)
	}
	if strings.Contains(err.Error(), "rolling back") {
		t.Errorf("error %q wrongly claims a rollback was attempted — there was nothing to roll back, so none was", err)
	}
	if !strings.Contains(err.Error(), "writing the new unit failed") {
		t.Errorf("error %q lost the original install failure", err)
	}
	if result.Entry.ID != old.ID {
		t.Errorf("Entry.ID = %q, want the OLD entry %q", result.Entry.ID, old.ID)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — the old entry must still be reported present", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, oldArts) {
		t.Errorf("Artefacts = %#v, want the OLD artefacts %#v", result.Entry.Artefacts, oldArts)
	}
}

// TestReconfigureDiscreteRollsBackWhenVerifyNewCannotConfirmTheInstall is
// Important 1's discrete half: Install can return a nil error without the
// artefact actually having landed (R29's mirror on the success side), and
// without a "verify new" step that false success would be confirmed and
// the old foothold deliberately destroyed. With the fix, this is treated
// exactly like an Install error: the new artefact is rolled back and the
// old one survives untouched.
func TestReconfigureDiscreteRollsBackWhenVerifyNewCannotConfirmTheInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/verifynewold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-verifynew", "fake-reconfig-verifynew-tech", "fake-reconfig-verifynew-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "verifynewold7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-verifynew-tech", Technique{
		ID:       "fake-reconfig-verifynew-tech",
		Family:   "fake-reconfig-verifynew-family",
		Executor: "fake-reconfig-verifynew-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/verifynewnew9981.service"
	newArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	var removeCalls []persistwire.Artefacts
	withExecutor(t, "fake-reconfig-verifynew-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && a[0].Locator == oldLocator {
				return persistwire.VerdictPresent, nil
			}
			// The executor's Install (below) claims success, but the new
			// artefact does not actually verify present — the exact
			// shape "verify new" exists to catch.
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return newArts, nil // nil error: Install itself claims success
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			removeCalls = append(removeCalls, a)
			return nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-verifynew"))
	if err == nil {
		t.Fatal("expected an error: verify new could not confirm the install")
	}
	if result.Entry.ID != old.ID {
		t.Errorf("Entry.ID = %q, want the OLD entry %q", result.Entry.ID, old.ID)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — the old entry must survive untouched, exactly as a rejected install would", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, oldArts) {
		t.Errorf("Artefacts = %#v, want the OLD artefacts %#v", result.Entry.Artefacts, oldArts)
	}

	if len(removeCalls) != 1 {
		t.Fatalf("exec.Remove called %d time(s), want exactly 1 (rolling back the unverified new artefact)", len(removeCalls))
	}
	if !reflect.DeepEqual(removeCalls[0], newArts) {
		t.Errorf("rollback removed %#v, want the NEW artefact %#v — the old one must stay in place", removeCalls[0], newArts)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get old: %v", err)
	}
	if oldRow.State != StateInstalled {
		t.Errorf("on-disk old row State = %q, want %q", oldRow.State, StateInstalled)
	}
}

// TestReconfigureSlotRemovesThenInstallsAndNamesTheWindow: a slot cannot
// hold two values, so the old one must come off BEFORE the new one goes on
// — and the gap between the two is reported on the Result, not only logged.
func TestReconfigureSlotRemovesThenInstallsAndNamesTheWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	locator := "/home/op/.bashrc"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "export A=1", PreviousExisted: true}}
	entry := removeTestEntry("fp-slotwindow", "fake-reconfig-slotwindow-tech", "fake-reconfig-slotwindow-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-slotwindow-tech", Technique{
		ID:       "fake-reconfig-slotwindow-tech",
		Family:   "fake-reconfig-slotwindow-family",
		Executor: "fake-reconfig-slotwindow-exec",
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
	})

	newArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator}}
	var order []string
	// The slot's old and new artefacts share one locator, so a single
	// present/absent flag — flipped only by the fake's own remove/install
	// hooks, never by a call counter — is enough to answer every one of
	// the three Verify calls this sequence now makes (current, the
	// post-remove check inside removeEntry, and "verify new") correctly.
	present := true
	withExecutor(t, "fake-reconfig-slotwindow-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			if present {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			order = append(order, "remove")
			present = false
			return nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			order = append(order, "install")
			present = true
			return newArts, nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-slotwindow"))
	if err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"remove", "install"}) {
		t.Errorf("order = %v, want [remove install] — a slot cannot hold two values at once", order)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
	if result.ExposureWindow == nil {
		t.Fatal("ExposureWindow is nil — the gap between removing the old slot and installing the new one must be named on the Result, not only logged")
	}
	if result.ExposureWindow.Start.IsZero() {
		t.Error("ExposureWindow.Start is zero")
	}
	if result.ExposureWindow.End.IsZero() {
		t.Error("ExposureWindow.End is zero — the new install succeeded, so the window must be closed")
	}
	if result.ExposureWindow.End.Before(result.ExposureWindow.Start) {
		t.Errorf("ExposureWindow.End (%s) is before Start (%s)", result.ExposureWindow.End, result.ExposureWindow.Start)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get old: %v", err)
	}
	if oldRow.State != StateRemoved {
		t.Errorf("old row State = %q, want %q", oldRow.State, StateRemoved)
	}
}

// TestReconfigureSlotLeavesTheWindowOpenWhenVerifyNewCannotConfirmTheInstall
// is Important 1's slot consequence: window.End must not close on an
// install the host never actually confirmed, or the one field whose whole
// purpose is telling the operator when the host was bare would say
// "closed" while the host is still bare.
func TestReconfigureSlotLeavesTheWindowOpenWhenVerifyNewCannotConfirmTheInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	locator := "/home/op/.profile"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "export C=3", PreviousExisted: true}}
	entry := removeTestEntry("fp-slotverifynew", "fake-reconfig-slotverifynew-tech", "fake-reconfig-slotverifynew-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-slotverifynew-tech", Technique{
		ID:       "fake-reconfig-slotverifynew-tech",
		Family:   "fake-reconfig-slotverifynew-family",
		Executor: "fake-reconfig-slotverifynew-exec",
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
	})

	newArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator}}
	present := true
	withExecutor(t, "fake-reconfig-slotverifynew-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			if present {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			present = false
			return nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			// Install claims success, but the host write silently did not
			// land — present is deliberately left false here, the exact
			// shape "verify new" exists to catch.
			return newArts, nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-slotverifynew"))
	if err == nil {
		t.Fatal("expected an error: verify new could not confirm the install")
	}
	if result.ExposureWindow == nil {
		t.Fatal("ExposureWindow is nil")
	}
	if result.ExposureWindow.Start.IsZero() {
		t.Error("ExposureWindow.Start is zero")
	}
	if !result.ExposureWindow.End.IsZero() {
		t.Error("ExposureWindow.End is non-zero — the new install was never confirmed present, so the window must still be open")
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q — the old slot's removal already completed", result.Entry.State, StateRemoved)
	}
}

// TestReconfigureSlotClosesTheWindowWhenConfirmFailsAfterVerifyNewSucceeded
// is Minor R41a: verify new DID confirm the new value present, but the
// ledger write recording that (Confirm) then failed. The artefact is
// physically on the host either way, so the window must close here, and
// the error must not claim the host has nothing installed — the one
// reversal ExposureWindow exists to prevent. failingLedger (lifecycle_
// install_test.go) fails exactly Confirm and nothing else, so every other
// call in the sequence (Add, the real Remove/Verify on the old row) stays
// real.
func TestReconfigureSlotClosesTheWindowWhenConfirmFailsAfterVerifyNewSucceeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	locator := "/home/op/.bash_profile"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "export D=4", PreviousExisted: true}}
	entry := removeTestEntry("fp-slotconfirmfail", "fake-reconfig-slotconfirmfail-tech", "fake-reconfig-slotconfirmfail-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-slotconfirmfail-tech", Technique{
		ID:       "fake-reconfig-slotconfirmfail-tech",
		Family:   "fake-reconfig-slotconfirmfail-family",
		Executor: "fake-reconfig-slotconfirmfail-exec",
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
	})

	newArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator}}
	present := true
	withExecutor(t, "fake-reconfig-slotconfirmfail-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			if present {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			present = false
			return nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			present = true
			return newArts, nil
		},
	})

	opts := testReconfigureOpts(path, "fp-slotconfirmfail")
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failConfirm: true}
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if err == nil {
		t.Fatal("expected an error: Confirm was made to fail")
	}
	if strings.Contains(err.Error(), "nothing installed") {
		t.Errorf("error %q wrongly claims the host has nothing installed — verify new confirmed the value present", err)
	}
	if result.ExposureWindow == nil {
		t.Fatal("ExposureWindow is nil")
	}
	if result.ExposureWindow.Start.IsZero() {
		t.Error("ExposureWindow.Start is zero")
	}
	if result.ExposureWindow.End.IsZero() {
		t.Error("ExposureWindow.End is zero — verify new confirmed the new value present, so the window must be closed even though the ledger write failed")
	}
}

// TestReconfigureSlotLeavesTheWindowOpenWhenRecordingThePartialInstallFails
// is R42's other half: the shape round 3's fix left vulnerable to the
// stale-State inference it has now replaced with an explicit signal.
// exec.Install itself fails with R29's partial-write shape (arts alongside
// an error) — verify new never runs at all — AND the ledger write that
// should have recorded that partial artefact (MarkUnknownWithArtefacts)
// ALSO fails. Both failures leave the new row's returned Entry at
// StateIntent, the SAME state installReconfigured's success-but-Confirm-
// failed path leaves it at — the exact ambiguity R42 identified. The
// window must stay open here, and the message must not claim the new
// value is on the host, because verify new never confirmed anything.
// failingLedger{failMarkUnknownWithArtefacts: true} is the same tool
// TestInstallKeepsTheArtefactsWhenRecordingAPartialSuccessFails
// (lifecycle_install_test.go) already uses for the identical shape on a
// fresh Install.
func TestReconfigureSlotLeavesTheWindowOpenWhenRecordingThePartialInstallFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	locator := "/home/op/.profile2"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "export E=5", PreviousExisted: true}}
	entry := removeTestEntry("fp-slotpartialrecordfail", "fake-reconfig-slotpartialrecordfail-tech", "fake-reconfig-slotpartialrecordfail-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-slotpartialrecordfail-tech", Technique{
		ID:       "fake-reconfig-slotpartialrecordfail-tech",
		Family:   "fake-reconfig-slotpartialrecordfail-family",
		Executor: "fake-reconfig-slotpartialrecordfail-exec",
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
	})

	partialArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator}}
	present := true
	withExecutor(t, "fake-reconfig-slotpartialrecordfail-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			if present {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			present = false
			return nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			// R29's partial-write shape: the write landed, a later step
			// (an activation, say) failed — "verify new" never even runs.
			return partialArts, errors.New("activation failed")
		},
	})

	opts := testReconfigureOpts(path, "fp-slotpartialrecordfail")
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failMarkUnknownWithArtefacts: true}
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if err == nil {
		t.Fatal("expected an error: the install itself failed and recording that also failed")
	}
	if strings.Contains(err.Error(), "the new value is on the host") {
		t.Errorf("error %q wrongly claims the new value is on the host — the install itself failed, verify new never ran", err)
	}
	if result.ExposureWindow == nil {
		t.Fatal("ExposureWindow is nil")
	}
	if !result.ExposureWindow.End.IsZero() {
		t.Error("ExposureWindow.End is non-zero — the install itself failed, so the window must still be open")
	}
}

// TestReconfigureSlotRestoresPreviousOnFailure: there is nothing to roll
// back to for a slot, so when the new install fails after the old one came
// off, the old row's removal (which is what restores Previous on the host)
// must still have completed, and the exposure window must be reported as
// still open.
func TestReconfigureSlotRestoresPreviousOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	locator := "/home/op/.zshrc"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, Previous: "export B=2", PreviousExisted: true}}
	entry := removeTestEntry("fp-slotfail", "fake-reconfig-slotfail-tech", "fake-reconfig-slotfail-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-slotfail-tech", Technique{
		ID:       "fake-reconfig-slotfail-tech",
		Family:   "fake-reconfig-slotfail-family",
		Executor: "fake-reconfig-slotfail-exec",
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
	})

	var removeCalls []persistwire.Artefacts
	present := true
	withExecutor(t, "fake-reconfig-slotfail-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			if present {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			removeCalls = append(removeCalls, a)
			present = false
			return nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return nil, errors.New("writing the new line failed")
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-slotfail"))
	if err == nil {
		t.Fatal("expected an error: the new install failed")
	}

	if len(removeCalls) != 1 {
		t.Fatalf("exec.Remove called %d time(s), want exactly 1", len(removeCalls))
	}
	if !reflect.DeepEqual(removeCalls[0], oldArts) {
		t.Errorf("exec.Remove received %#v, want the old artefact %#v carrying Previous, so the host is restored to what it held before", removeCalls[0], oldArts)
	}

	if result.Entry.ID != old.ID {
		t.Errorf("Entry.ID = %q, want %q", result.Entry.ID, old.ID)
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q — the old slot's removal (which restores Previous) completed even though the follow-up install failed", result.Entry.State, StateRemoved)
	}

	if result.ExposureWindow == nil {
		t.Fatal("ExposureWindow is nil — there is a real, still-open gap during which nothing is installed")
	}
	if result.ExposureWindow.Start.IsZero() {
		t.Error("ExposureWindow.Start is zero")
	}
	if !result.ExposureWindow.End.IsZero() {
		t.Error("ExposureWindow.End is non-zero — the new install never succeeded, so the window must still be open")
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if oldRow.State != StateRemoved {
		t.Errorf("on-disk State = %q, want %q", oldRow.State, StateRemoved)
	}
}

// TestReconfigureOnAnAbsentArtefactReportsRatherThanReinstalling is Review
// Focus 4: the defender removed the artefact out-of-band before the
// reconfigure reached it. Reconfigure must report the absence and must
// never install a second copy the operator never asked for.
func TestReconfigureOnAnAbsentArtefactReportsRatherThanReinstalling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/goneunit.service"}}
	entry := removeTestEntry("fp-gone", "fake-reconfig-gone-tech", "fake-reconfig-gone-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "goneunit"}
	old := addInstalled(t, l, entry, arts)

	withTechniqueByID(t, "fake-reconfig-gone-tech", Technique{
		ID:       "fake-reconfig-gone-tech",
		Family:   "fake-reconfig-gone-family",
		Executor: "fake-reconfig-gone-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	withExecutor(t, "fake-reconfig-gone-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor's Install must never run once verify current reports the artefact already gone")
			return nil, nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-gone"))
	if err == nil {
		t.Fatal("expected an error: the artefact was already absent")
	}
	if result.Entry.ID != old.ID {
		t.Errorf("Entry.ID = %q, want %q", result.Entry.ID, old.ID)
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q — a verified absence is as conclusive as a removal this call performed itself", result.Entry.State, StateRemoved)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1 — reconfigure must not have installed a second, unrelated copy", len(rows))
	}
}

// TestReconfigureRefusesAnAlreadyRemovedEntry is Important 2: MarkRemoved
// keeps Artefacts on the row as history, so a StateRemoved row still
// passes the no-artefacts check. Without a dedicated guard, Reconfigure
// would call Verify on that stale locator, and if something else has since
// taken it and answers Present, would install a new artefact and then
// call removeEntry on the old row — which refuses a StateRemoved row by
// returning success with NO executor call — reporting a clean reconfigure
// for an artefact nobody asked to touch. The fix refuses up front, before
// any host call at all.
func TestReconfigureRefusesAnAlreadyRemovedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/alreadygone.service"}}
	entry := removeTestEntry("fp-removed", "fake-reconfig-removed-tech", "fake-reconfig-removed-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "alreadygone"}
	old := addInstalled(t, l, entry, arts)
	if err := l.MarkRemoved(old.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}
	removedEntry, err := l.Get(old.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if removedEntry.State != StateRemoved || len(removedEntry.Artefacts) == 0 {
		t.Fatalf("setup: entry = %+v, want StateRemoved with artefacts still recorded", removedEntry)
	}

	withTechniqueByID(t, "fake-reconfig-removed-tech", Technique{
		ID:       "fake-reconfig-removed-tech",
		Family:   "fake-reconfig-removed-family",
		Executor: "fake-reconfig-removed-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})
	withExecutor(t, "fake-reconfig-removed-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			t.Fatal("verify must never run against an already-removed row")
			return persistwire.VerdictUnknown, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("install must never run against an already-removed row")
			return nil, nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-removed"))
	if err == nil {
		t.Fatal("expected an error: the entry is already removed")
	}
	if result.Entry.State != StateRemoved {
		t.Errorf("State = %q, want %q", result.Entry.State, StateRemoved)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1 — nothing new was installed", len(rows))
	}
}

// TestReconfigureRefusesOnUnknownVerifyCurrent pins the dispatch's own
// question: when verify current cannot confirm the artefact present
// either way, Reconfigure refuses rather than risks a second copy. No
// Install call, no new row, and the old row is unchanged on disk.
func TestReconfigureRefusesOnUnknownVerifyCurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/uncertain.service"}}
	entry := removeTestEntry("fp-unknown-current", "fake-reconfig-unknown-tech", "fake-reconfig-unknown-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "uncertain"}
	old := addInstalled(t, l, entry, arts)

	withTechniqueByID(t, "fake-reconfig-unknown-tech", Technique{
		ID:       "fake-reconfig-unknown-tech",
		Family:   "fake-reconfig-unknown-family",
		Executor: "fake-reconfig-unknown-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})
	withExecutor(t, "fake-reconfig-unknown-exec", &fakeExecutor{
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictUnknown, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("install must never run when verify current could not confirm the artefact present")
			return nil, nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-unknown-current"))
	if err == nil {
		t.Fatal("expected an error: verify current reported unknown")
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q — refusing must leave the row exactly as it was", result.Entry.State, StateInstalled)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if oldRow.State != StateInstalled {
		t.Errorf("on-disk State = %q, want %q — nothing on disk changed either", oldRow.State, StateInstalled)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1 — no new row was created", len(rows))
	}
}

// TestReconfigureNewRowUsesTheCurrentTechniquesFamilyNotTheOldRowsStale is
// Minor 6: the old row's Family is whatever the catalogue said when it was
// installed; the new row must describe what the technique actually is
// NOW, per the catalogue Reconfigure already re-reads to resolve the new
// parameters — not the old row's stale value, which would poison the
// Family fallback executorKeyForRemoval needs once a technique leaves the
// catalogue again.
func TestReconfigureNewRowUsesTheCurrentTechniquesFamilyNotTheOldRowsStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/stalefamilyold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	// The row's own Family, as it was recorded at install time — distinct
	// from what the catalogue says now, set up below.
	entry := removeTestEntry("fp-stalefamily", "fake-reconfig-stalefamily-tech", "fake-reconfig-stalefamily-old-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "stalefamilyold7731"}
	old := addInstalled(t, l, entry, oldArts)

	const currentFamily Family = "fake-reconfig-stalefamily-NEW-family"
	withTechniqueByID(t, "fake-reconfig-stalefamily-tech", Technique{
		ID:       "fake-reconfig-stalefamily-tech",
		Family:   currentFamily,
		Executor: "fake-reconfig-stalefamily-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/stalefamilynew9981.service"
	newArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	present := map[string]bool{oldLocator: true}
	withExecutor(t, "fake-reconfig-stalefamily-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) != 1 {
				t.Fatalf("verify got %d artefacts, want 1", len(a))
			}
			if present[a[0].Locator] {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			present[newLocator] = true
			return newArts, nil
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			if len(a) == 1 {
				present[a[0].Locator] = false
			}
			return nil
		},
	})

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, testReconfigureOpts(path, "fp-stalefamily"))
	if err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if result.Entry.Family != currentFamily {
		t.Errorf("new row Family = %q, want the CURRENT technique's Family %q, not the old row's stale one", result.Entry.Family, currentFamily)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	newRow, err := fresh.Get(result.Entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if newRow.Family != currentFamily {
		t.Errorf("on-disk new row Family = %q, want %q", newRow.Family, currentFamily)
	}
}

// TestReconfigureRefusesWhenTheNewPayloadHasNoBakedKey is Ruling R45: the
// same D1 refusal Install enforces on a fresh install (refuseWithoutCallback,
// lifecycle.go), applied a SECOND time here, because changes can rewrite
// "payload" to a build with no baked key just as easily as a fresh Install
// can supply one — the old row having passed this gate once, for its
// ORIGINAL payload, says nothing about the new one about to replace it.
//
// Nothing may be disturbed by a refusal: no new row, and — the important
// half, called out explicitly by the ruling — the OLD artefact must not
// have been removed either. A refusal that already tore down the old slot
// or unit before failing to install its replacement would be worse than no
// refusal at all, so both installFn and removeFn here are t.Fatal: this
// call must stop before the Kind dispatch (reconfigureSlot/
// reconfigureDiscrete) that would touch either.
func TestReconfigureRefusesWhenTheNewPayloadHasNoBakedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/nobakedkeyold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-nobakedkey", "fake-reconfig-nobakedkey-tech", "fake-reconfig-nobakedkey-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "nobakedkeyold7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-nobakedkey-tech", Technique{
		ID:       "fake-reconfig-nobakedkey-tech",
		Family:   "fake-reconfig-nobakedkey-family",
		Executor: "fake-reconfig-nobakedkey-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	withExecutor(t, "fake-reconfig-nobakedkey-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) == 1 && a[0].Locator == oldLocator {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor's Install must never run when the new payload cannot call home and AcceptNoCallback was not set")
			return nil, nil
		},
		removeFn: func(context.Context, persistwire.Artefacts) error {
			t.Fatal("the OLD artefact must never be removed when the new payload's refusal has not been overridden")
			return nil
		},
	})

	opts := testReconfigureOpts(path, "fp-nobakedkey")
	opts.AcceptNoCallback = false
	opts.PayloadCheck = func() (bakedKey bool, known bool) { return false, true }

	_, err = Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload-no-key"}, opts)
	if err == nil {
		t.Fatal("Reconfigure succeeded although the new payload has no build-time PSK and cannot call home")
	}
	if !strings.Contains(err.Error(), "no build-time pre-shared key") {
		t.Errorf("error %q does not name the bakedKey=false reason, specifically", err)
	}
	if !strings.Contains(err.Error(), "accept-no-callback") {
		t.Errorf("error %q does not name the override an operator could use", err)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	oldRow, err := fresh.Get(old.ID)
	if err != nil {
		t.Fatalf("Get old: %v", err)
	}
	if oldRow.State != StateInstalled {
		t.Errorf("old row State = %q, want %q — a refused reconfigure must not have removed it", oldRow.State, StateInstalled)
	}
	if !reflect.DeepEqual(oldRow.Artefacts, oldArts) {
		t.Errorf("old row Artefacts = %#v, want untouched %#v", oldRow.Artefacts, oldArts)
	}
	rows, err := fresh.List(Filter{Engagement: "eng-1"})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 {
		t.Errorf("len(rows) = %d, want 1 — a refused reconfigure must not have added a new row", len(rows))
	}
}

// TestReconfigureAcceptNoCallbackOverridesTheRefusal is the override's
// Reconfigure half (Ruling R45): the new payload really is not a rascal,
// and the reconfigure must proceed exactly as it would have before this
// ruling existed.
func TestReconfigureAcceptNoCallbackOverridesTheRefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	oldLocator := "/etc/systemd/system/acceptoverrideold7731.service"
	oldArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: oldLocator}}
	entry := removeTestEntry("fp-acceptoverride", "fake-reconfig-acceptoverride-tech", "fake-reconfig-acceptoverride-family")
	entry.Values = map[string]string{"payload": "/opt/old-payload", "name": "acceptoverrideold7731"}
	old := addInstalled(t, l, entry, oldArts)

	withTechniqueByID(t, "fake-reconfig-acceptoverride-tech", Technique{
		ID:       "fake-reconfig-acceptoverride-tech",
		Family:   "fake-reconfig-acceptoverride-family",
		Executor: "fake-reconfig-acceptoverride-exec",
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "name", Kind: KindName, Randomize: true},
		},
	})

	newLocator := "/etc/systemd/system/acceptoverridenew9981.service"
	newArts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: newLocator}}
	present := map[string]bool{oldLocator: true}
	withExecutor(t, "fake-reconfig-acceptoverride-exec", &fakeExecutor{
		verifyFn: func(_ context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
			if len(a) != 1 {
				t.Fatalf("verify got %d artefacts, want 1", len(a))
			}
			if present[a[0].Locator] {
				return persistwire.VerdictPresent, nil
			}
			return persistwire.VerdictAbsent, nil
		},
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			present[newLocator] = true
			return newArts, nil
		},
		removeFn: func(_ context.Context, a persistwire.Artefacts) error {
			if len(a) == 1 {
				present[a[0].Locator] = false
			}
			return nil
		},
	})

	opts := testReconfigureOpts(path, "fp-acceptoverride")
	// Deliberately no PayloadCheck at all: AcceptNoCallback must override
	// the refusal even when there is nothing else to ask.
	opts.PayloadCheck = nil
	opts.AcceptNoCallback = true

	result, err := Reconfigure(context.Background(), old.ID, map[string]string{"payload": "/opt/new-payload"}, opts)
	if err != nil {
		t.Fatalf("Reconfigure: %v — AcceptNoCallback should have overridden the refusal", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, newArts) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, newArts)
	}
}
