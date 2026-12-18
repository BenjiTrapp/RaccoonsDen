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

// fakeExecutor is a minimal in-memory stand-in for Executor, the console-side
// counterpart to pkg/command's fakeExecFamily: it exercises Install's and
// Remove's dispatch logic (ordering, ledger state transitions, refusals)
// without talking to any peer transport. removeFn and verifyFn default to a
// no-op success and VerdictUnknown respectively, same as installFn/probeFn's
// zero-value behaviour below, so a test that only cares about Install never
// has to set them.
type fakeExecutor struct {
	installFn func(context.Context, Resolved) (persistwire.Artefacts, error)
	probeFn   func(context.Context, Resolved) (ProbeVerdict, error)
	removeFn  func(context.Context, persistwire.Artefacts) error
	verifyFn  func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error)
}

func (f *fakeExecutor) Install(ctx context.Context, r Resolved) (persistwire.Artefacts, error) {
	return f.installFn(ctx, r)
}

func (f *fakeExecutor) Remove(ctx context.Context, a persistwire.Artefacts) error {
	if f.removeFn != nil {
		return f.removeFn(ctx, a)
	}
	return nil
}

func (f *fakeExecutor) Verify(ctx context.Context, a persistwire.Artefacts) (persistwire.Verdict, error) {
	if f.verifyFn != nil {
		return f.verifyFn(ctx, a)
	}
	return persistwire.VerdictUnknown, nil
}

func (f *fakeExecutor) Probe(ctx context.Context, r Resolved) (ProbeVerdict, error) {
	if f.probeFn != nil {
		return f.probeFn(ctx, r)
	}
	return ProbeVerdict{Feasible: true}, nil
}

// withExecutor registers e under key for the duration of the test, then
// restores whatever (if anything) was there before, so a fake from one test
// never leaks into another's lookup — the same shape pkg/command's
// withExecFamily takes for execFamilies.
func withExecutor(t *testing.T, key string, e Executor) {
	t.Helper()
	old, had := executors[key]
	Register(key, e)
	t.Cleanup(func() {
		if had {
			executors[key] = old
		} else {
			delete(executors, key)
		}
	})
}

// fakeTechnique is a catalogue entry built for these tests alone: its ID is
// not in the real Catalogue, so refuseSecretValues' techniqueByID lookup
// simply finds nothing and allows it through, same as any technique the
// catalogue has not (yet) added. Its Executor key is the one argument that
// matters — it decides which registered fakeExecutor Install dispatches to.
func fakeTechnique(executorKey string) Technique {
	return Technique{
		ID:       "fake-technique",
		Platform: PlatformLinux,
		Family:   FamilySystemdUnit,
		Scope:    ScopeUser,
		Params:   []Param{{Name: "payload", Kind: KindPath, Required: true}},
		Executor: executorKey,
	}
}

func testFacts() HostFacts { return HostFacts{Hostname: "host-under-test"} }

// testOpts builds Opts wired to a plain file ledger at path: DB is absent
// (ErrNoStore) so SelectLedger falls back to the file alone, never a
// unionLedger — the simplest ledger shape, and the one TestInstallWritesIntentBeforeCallingTheExecutor
// needs to reopen and query mid-install.
//
// AcceptNoCallback is true here, and honestly so (Ruling R43): fakeTechnique's
// payload param is always the literal path "/opt/x" (see fakeTechnique and
// this func), never the operator's own rascal, so there genuinely is no
// callback for any of these tests to prove — they are about Install's
// ordering, ledger state transitions and refusals, none of which is D1's
// concern. A test that IS about D1's refusal (callback_test.go) sets this
// back to false and means it.
func testOpts(path, executorKey string) Opts {
	return Opts{
		Technique:        fakeTechnique(executorKey),
		Params:           map[string]string{"payload": "/opt/x"},
		EngagementKey:    []byte("engagement-key-material"),
		Engagement:       "eng-1",
		Facts:            testFacts(),
		Peer:             "peer-a",
		Target:           "host-under-test",
		InstalledBy:      "operator-1",
		DBErr:            ErrNoStore,
		AcceptNoCallback: true,
		OpenFile: func() (Ledger, *DamagedError, error) {
			return OpenFileLedger(path)
		},
	}
}

func TestInstallWritesIntentBeforeCallingTheExecutor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	var sawIntent bool
	withExecutor(t, "fake-install-order", &fakeExecutor{
		installFn: func(_ context.Context, r Resolved) (persistwire.Artefacts, error) {
			// A fresh handle on the SAME file, so this proves the row
			// reached disk before this call, not merely some in-memory
			// value Install itself still holds.
			fresh, _, err := OpenFileLedger(path)
			if err != nil {
				t.Fatalf("reopening the ledger from inside Install: %v", err)
			}
			rows, err := fresh.List(Filter{Engagement: "eng-1", States: []State{StateIntent}})
			if err != nil {
				t.Fatalf("listing: %v", err)
			}
			sawIntent = len(rows) == 1 && rows[0].TechniqueID == r.TechniqueID
			return persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/fake/order.service"}}, nil
		},
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	if _, err := Install(context.Background(), testOpts(path, "fake-install-order")); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !sawIntent {
		t.Error("the executor's Install ran before an intent row existed in the ledger")
	}
}

func TestInstallConfirmsWithTheArtefactsOnSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-confirm", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return want, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	result, err := Install(context.Background(), testOpts(path, "fake-confirm"))
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, want) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, want)
	}
	if result.Entry.InstalledAt.IsZero() {
		// Important 4 (Ruling R33 part 1): Confirm itself sets InstalledAt,
		// but it does not hand the row back — a hand-patched copy of added
		// would leave this zero forever unless Install re-reads the row.
		t.Error("Result.Entry.InstalledAt is zero on a successful install — Confirm set it, but it was not read back")
	}

	// Confirmed on disk, not only in the value Install happened to return.
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := l.Get(result.Entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateInstalled || !reflect.DeepEqual(got.Artefacts, want) {
		t.Errorf("on-disk row = %+v, want installed with %v", got, want)
	}
}

func TestInstallMarksUnknownWhenTheExecutorTimesOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	withExecutor(t, "fake-timeout", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return nil, context.DeadlineExceeded
		},
	})

	result, err := Install(context.Background(), testOpts(path, "fake-timeout"))
	if err == nil {
		t.Fatal("expected an error when the executor times out")
	}
	if result.Entry.State != StateUnknown {
		t.Errorf("State = %q, want %q", result.Entry.State, StateUnknown)
	}
	if len(result.Entry.Artefacts) != 0 {
		t.Errorf("Artefacts = %v, want none: the executor reported nothing", result.Entry.Artefacts)
	}

	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := l.Get(result.Entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateUnknown {
		t.Errorf("on-disk state = %q, want %q: a timed-out install may still have landed on the host", got.State, StateUnknown)
	}
}

func TestInstallRefusesWithoutAWritableLedger(t *testing.T) {
	withExecutor(t, "fake-no-ledger", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor must never run without a usable ledger to record it")
			return nil, nil
		},
	})
	opts := testOpts(filepath.Join(t.TempDir(), "unused.json"), "fake-no-ledger")
	opts.OpenFile = nil // no file fallback either: SelectLedger has nothing at all to offer

	if _, err := Install(context.Background(), opts); err == nil {
		t.Fatal("Install succeeded with no usable ledger")
	}
}

func TestInstallRefusesWhenProbeSaysInfeasible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	withExecutor(t, "fake-infeasible", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor must never run after Probe refuses")
			return nil, nil
		},
		probeFn: func(context.Context, Resolved) (ProbeVerdict, error) {
			return ProbeVerdict{Feasible: false, Reason: "scope=system needs root"}, nil
		},
	})

	if _, err := Install(context.Background(), testOpts(path, "fake-infeasible")); err == nil {
		t.Fatal("Install succeeded although Probe reported the technique infeasible")
	}

	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rows, err := l.List(Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("a refused install left %d row(s) behind", len(rows))
	}
}

// TestInstallRefusesWhenTheGeneratedNameAlreadyExists is Review Focus 1:
// Probe reporting the locator occupied must stop the install before it ever
// reaches the host, and the error must name the colliding locator.
// Clobbering a real unit and then deleting it on remove is the worst outcome
// this tool can have.
func TestInstallRefusesWhenTheGeneratedNameAlreadyExists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	const collidingLocator = "/etc/systemd/system/qwerty1234.service"
	withExecutor(t, "fake-occupied", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor must never run once Probe reports the locator occupied")
			return nil, nil
		},
		probeFn: func(context.Context, Resolved) (ProbeVerdict, error) {
			return ProbeVerdict{Feasible: true, Occupied: true, Reason: "already present: " + collidingLocator}, nil
		},
	})

	_, err := Install(context.Background(), testOpts(path, "fake-occupied"))
	if err == nil {
		t.Fatal("Install succeeded although Probe reported the locator already occupied")
	}
	if !strings.Contains(err.Error(), collidingLocator) {
		t.Errorf("error %q does not name the colliding locator", err)
	}

	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rows, err := l.List(Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("a refused install left %d row(s) behind — it must not have proceeded to Add", len(rows))
	}
}

// TestInstallRecordsArtefactsOnAPartialSuccessWithoutConfirmingThem is R29's
// console-side half: the executor can return artefacts ALONGSIDE an error
// (the write landed, a later activation step failed). Install must keep
// those artefacts on the ledger row so remove has a locator to act on, and
// must not let recording them turn a failed install into StateInstalled.
func TestInstallRecordsArtefactsOnAPartialSuccessWithoutConfirmingThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	partial := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-partial", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return partial, errors.New("systemctl enable --now failed")
		},
	})

	result, err := Install(context.Background(), testOpts(path, "fake-partial"))
	if err == nil {
		t.Fatal("expected an error: the executor reported a failed activation")
	}
	if result.Entry.State == StateInstalled {
		t.Fatal("a failed install must never be recorded as installed")
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, partial) {
		t.Errorf("Artefacts = %#v, want the partial artefacts %#v — remove has nothing to act on otherwise",
			result.Entry.Artefacts, partial)
	}

	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := l.Get(result.Entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State == StateInstalled {
		t.Error("on-disk row ended up installed despite the failed activation")
	}
	if !reflect.DeepEqual(got.Artefacts, partial) {
		t.Errorf("on-disk artefacts = %#v, want %#v", got.Artefacts, partial)
	}
}

// failingLedger wraps a real Ledger and overrides only the methods named in
// its fields, so a test that needs a ledger WRITE to fail still exercises
// every other behaviour against the real thing — no fake Ledger exists
// anywhere else in this repo, and inventing a full one risks drifting from
// what fileLedger/unionLedger actually do. Embedding promotes every method
// not explicitly overridden below.
type failingLedger struct {
	Ledger
	failConfirm                  bool
	failMarkUnknownWithArtefacts bool
	failGet                      bool
	failList                     bool
}

func (f *failingLedger) Confirm(id string, artefacts persistwire.Artefacts) error {
	if f.failConfirm {
		return errors.New("simulated ledger write failure")
	}
	return f.Ledger.Confirm(id, artefacts)
}

func (f *failingLedger) MarkUnknownWithArtefacts(id string, artefacts persistwire.Artefacts) error {
	if f.failMarkUnknownWithArtefacts {
		return errors.New("simulated ledger write failure")
	}
	return f.Ledger.MarkUnknownWithArtefacts(id, artefacts)
}

func (f *failingLedger) Get(id string) (Entry, error) {
	if f.failGet {
		return Entry{}, errors.New("simulated ledger read failure")
	}
	return f.Ledger.Get(id)
}

// List fails on demand too — discover_test.go uses this to simulate a
// ledger that opened successfully (SelectLedger succeeded) but could not
// then be read, a narrower failure than the ledger never having opened at
// all.
func (f *failingLedger) List(filter Filter) ([]Entry, error) {
	if f.failList {
		return nil, errors.New("simulated ledger list failure")
	}
	return f.Ledger.List(filter)
}

// wrappedFileLedgerOpener is testOpts' OpenFile, but with the real
// *fileLedger it opens passed through wrap first — the seam the tests below
// use to make exactly one Ledger method fail while every other call on the
// same ledger (Add, the underlying reads) stays real.
func wrappedFileLedgerOpener(path string, wrap func(Ledger) Ledger) func() (Ledger, *DamagedError, error) {
	return func() (Ledger, *DamagedError, error) {
		l, damage, err := OpenFileLedger(path)
		if err != nil {
			return nil, nil, err
		}
		return wrap(l), damage, nil
	}
}

// TestInstallKeepsTheArtefactsWhenConfirmFails is Important 1's first path
// (lifecycle.go's Confirm-failure branch): the executor has ALREADY
// succeeded — arts names real artefacts on the host — and the ledger write
// recording that is what failed. Losing arts here would be the headline
// anti-goal (persistence nobody can remove) reached by a route R29/R31 did
// not close: the row stays at StateIntent, so the operator learns
// "something may be there" and is handed nothing to remove.
func TestInstallKeepsTheArtefactsWhenConfirmFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-confirm-fails", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return want, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	opts := testOpts(path, "fake-confirm-fails")
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failConfirm: true}
	})

	result, err := Install(context.Background(), opts)
	if err == nil {
		t.Fatal("expected an error: Confirm was made to fail")
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, want) {
		t.Errorf("Result.Entry.Artefacts = %#v, want %#v — this is the only record left of what the executor actually did on the host",
			result.Entry.Artefacts, want)
	}
	got, ok := persistwire.ParseArtefactLine(err.Error())
	if !ok {
		t.Fatalf("error text %q carries no parseable artefact line", err.Error())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("error-text artefacts = %#v, want %#v", got, want)
	}
}

// TestInstallKeepsTheArtefactsWhenRecordingAPartialSuccessFails is Important
// 1's second path: markFailed's own MarkUnknownWithArtefacts call failing.
// It already fails loudly (installErr survives in the returned error)
// rather than silently, but the locator was equally lost before this fix.
func TestInstallKeepsTheArtefactsWhenRecordingAPartialSuccessFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	partial := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/partial.service"}}
	withExecutor(t, "fake-partial-record-fails", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			return partial, errors.New("systemctl enable --now failed")
		},
	})

	opts := testOpts(path, "fake-partial-record-fails")
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failMarkUnknownWithArtefacts: true}
	})

	result, err := Install(context.Background(), opts)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, partial) {
		t.Errorf("Result.Entry.Artefacts = %#v, want %#v", result.Entry.Artefacts, partial)
	}
	got, ok := persistwire.ParseArtefactLine(err.Error())
	if !ok {
		t.Fatalf("error text %q carries no parseable artefact line", err.Error())
	}
	if !reflect.DeepEqual(got, partial) {
		t.Errorf("error-text artefacts = %#v, want %#v", got, partial)
	}
}

// TestInstallReportsAConfirmedInstallEvenWhenTheFollowingGetFails is
// Important 4's edge case (Ruling R33 part 1): Confirm itself succeeds —
// the install is real — but the re-Get Install now does right after it
// fails. That must not throw away a genuinely confirmed install; Install
// falls back to a patched copy and says so via a non-nil error.
func TestInstallReportsAConfirmedInstallEvenWhenTheFollowingGetFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-get-fails", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return want, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	opts := testOpts(path, "fake-get-fails")
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failGet: true}
	})

	result, err := Install(context.Background(), opts)
	if err == nil {
		t.Fatal("expected an error: the re-Get after Confirm was made to fail")
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q: Confirm itself succeeded and must not be thrown away", result.Entry.State, StateInstalled)
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, want) {
		t.Errorf("Artefacts = %#v, want %#v", result.Entry.Artefacts, want)
	}
}

// TestInstallMarksUnknownWhenVerifyCannotConfirmPresence is I3: Install's own
// nil error from exec.Install is not, on its own, proof the artefact is
// actually there — installReconfigured already runs Verify before Confirm
// for the identical reason, and the plain Install path disagreed with it
// until now. A write that lands but a read-back that cannot confirm it
// present must be treated the same way a failed Install itself is: the row
// stays unverifiable, never StateInstalled, and the artefact the executor
// DID report is kept on the row so remove still has a locator to act on.
func TestInstallMarksUnknownWhenVerifyCannotConfirmPresence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/unverified.service"}}
	withExecutor(t, "fake-verify-fails", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return arts, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictAbsent, nil
		},
	})

	result, err := Install(context.Background(), testOpts(path, "fake-verify-fails"))
	if err == nil {
		t.Fatal("expected an error: Install reported success but Verify could not confirm it present")
	}
	if !strings.Contains(err.Error(), "could not verify it present") {
		t.Errorf("error %q does not say why", err)
	}
	if result.Entry.State == StateInstalled {
		t.Fatal("an install Verify could not confirm present must never be recorded as installed")
	}
	if !reflect.DeepEqual(result.Entry.Artefacts, arts) {
		t.Errorf("Artefacts = %#v, want %#v — remove must still have the locator the executor reported", result.Entry.Artefacts, arts)
	}

	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := l.Get(result.Entry.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State == StateInstalled {
		t.Error("on-disk row ended up installed despite the failed read-back verify")
	}
	if !reflect.DeepEqual(got.Artefacts, arts) {
		t.Errorf("on-disk artefacts = %#v, want %#v", got.Artefacts, arts)
	}
}

// TestInstallSurfacesDamageFromASelectLedgerThatFoundAFailedStore is
// Important 2: SelectLedger's *DamagedError must reach Result.Damage, not
// be dropped — and "a damaged ledger is a usable ledger" means the install
// itself must still succeed. testOpts' own DBErr (ErrNoStore) is precisely
// the one value SelectLedger treats as "nothing to report", so this test
// deliberately overrides it with a store error that is NOT ErrNoStore.
func TestInstallSurfacesDamageFromASelectLedgerThatFoundAFailedStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-damage", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return want, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	opts := testOpts(path, "fake-damage")
	opts.DBErr = errors.New("store: wrong key")

	result, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("Install: %v — a damaged ledger is still a usable one", err)
	}
	if result.Damage == nil {
		t.Fatal("Result.Damage is nil; SelectLedger's damage report was dropped")
	}
	foundStoreRow := false
	for _, r := range result.Damage.Rows {
		if r.Backend == BackendStore {
			foundStoreRow = true
		}
	}
	if !foundStoreRow {
		t.Errorf("Damage.Rows = %+v, want a row naming the store backend", result.Damage.Rows)
	}
	if result.Backend != BackendFile {
		t.Errorf("Backend = %q, want %q", result.Backend, BackendFile)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q: the install itself must still succeed despite the damage", result.Entry.State, StateInstalled)
	}
}
