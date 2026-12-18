package persist

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/persistwire"
)

// fakeCheckinSource is CheckinSource's test double. It records the
// fingerprint and time it was last asked about, and how many times it was
// asked, so a test can pin VerifyCallback's own contract (Entry.Fingerprint,
// never Entry.Peer; genuine polling rather than a single lookup) rather than
// only its headline present/absent/unknown answer. flipAfterCalls, when
// non-zero, makes SeenSince answer false until that many calls have been
// made and true from then on — the shape a real check-in arriving partway
// through a wait takes, without depending on wall-clock timing.
type fakeCheckinSource struct {
	seen           bool
	err            error
	flipAfterCalls int

	calls int
	gotFP string
	gotT  time.Time
}

func (f *fakeCheckinSource) SeenSince(fp string, t time.Time) (bool, error) {
	f.calls++
	f.gotFP, f.gotT = fp, t
	if f.flipAfterCalls > 0 && f.calls >= f.flipAfterCalls {
		return true, f.err
	}
	return f.seen, f.err
}

// withCallbackPollInterval shortens VerifyCallback's poll interval for the
// duration of the test, restoring it on cleanup — the same package-variable
// swap withTechniqueByID (lifecycle_reconfigure_test.go) uses, so a test
// that exercises a real wait does not pay for the multi-second production
// interval.
func withCallbackPollInterval(t *testing.T, d time.Duration) {
	t.Helper()
	old := callbackPollInterval
	callbackPollInterval = d
	t.Cleanup(func() { callbackPollInterval = old })
}

// callbackTestEntry is addInstalled (lifecycle_remove_test.go) with a fixed
// shape, so each test here only has to vary the one fact it cares about:
// the fingerprint CheckinSource is asked about.
func callbackTestEntry(t *testing.T, l Ledger, fingerprint string) Entry {
	t.Helper()
	return addInstalled(t, l, Entry{
		Engagement:  "eng-1",
		Fingerprint: fingerprint,
		Peer:        "peer-a",
		Target:      "host-a",
		TechniqueID: "fake-callback-technique",
		Family:      FamilySystemdUnit,
		InstalledBy: "operator-1",
	}, persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}})
}

func TestCallbackVerifyIsPresentWhenACheckinArrivesInTheWindow(t *testing.T) {
	withCallbackPollInterval(t, 2*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-1")

	source := &fakeCheckinSource{seen: true}
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 50*time.Millisecond, source)
	if err != nil {
		t.Fatalf("VerifyCallback: %v", err)
	}
	if verdict != persistwire.VerdictPresent {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictPresent)
	}
	if source.gotFP != entry.Fingerprint {
		t.Errorf("SeenSince was asked about fp %q, want the entry's fingerprint %q — a check keyed on peer id answers a question nobody holding the NEW peer after a reboot can use",
			source.gotFP, entry.Fingerprint)
	}
	// since is fixed at InstalledAt and reused for every poll, never
	// recomputed from "now minus window" — pinned as an exact equality,
	// not merely a lower bound, so a since that drifted later (e.g. back
	// to a "now minus window" computation) would also be caught.
	if !source.gotT.Equal(entry.InstalledAt) {
		t.Errorf("SeenSince was asked about t=%s, want exactly InstalledAt=%s — a check-in from before the install proves nothing, and the anchor must not drift as the wait goes on",
			source.gotT, entry.InstalledAt)
	}
}

func TestCallbackVerifyIsAbsentWhenNoneArrives(t *testing.T) {
	withCallbackPollInterval(t, 2*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-2")

	source := &fakeCheckinSource{seen: false}
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 20*time.Millisecond, source)
	if err != nil {
		t.Fatalf("VerifyCallback: %v", err)
	}
	if verdict != persistwire.VerdictAbsent {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictAbsent)
	}
	if source.calls < 2 {
		t.Errorf("SeenSince was called %d time(s), want at least 2 — VerifyCallback must actually wait out the window, not ask once and give up", source.calls)
	}
}

// TestCallbackVerifyIsPresentWhenACheckinArrivesPartwayThroughTheWindow is
// Important 1 (task-12 review round 2): a one-shot lookup made right after
// Install would ask "has it checked in yet?" before whatever triggers the
// persisted invocation — a reboot, a timer, the next login — has had any
// chance to fire, and report a confident Absent for a question it never
// waited to answer. The fake starts false and flips to true only after
// several calls, so this can only pass if VerifyCallback actually polls.
func TestCallbackVerifyIsPresentWhenACheckinArrivesPartwayThroughTheWindow(t *testing.T) {
	withCallbackPollInterval(t, 2*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-flip")

	source := &fakeCheckinSource{flipAfterCalls: 5}
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 200*time.Millisecond, source)
	if err != nil {
		t.Fatalf("VerifyCallback: %v", err)
	}
	if verdict != persistwire.VerdictPresent {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictPresent)
	}
	if source.calls < 5 {
		t.Errorf("SeenSince was called %d time(s), want at least 5 — a single lookup would have reported Absent before the check-in ever arrived", source.calls)
	}
}

// TestCallbackVerifyIsUnknownWhenTheWaitIsCancelled pins the other new half
// of Important 1's fix: a cancelled ctx means THIS CALL stopped looking, not
// that nothing arrived, so it must report Unknown — never Absent — and it
// must stop promptly rather than waiting out the full window regardless.
func TestCallbackVerifyIsUnknownWhenTheWaitIsCancelled(t *testing.T) {
	withCallbackPollInterval(t, 2*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-cancel")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	source := &fakeCheckinSource{seen: false}
	start := time.Now()
	verdict, err := VerifyCallback(ctx, l, entry.ID, 500*time.Millisecond, source)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected an error: the wait was cancelled before the window elapsed")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q — a cancelled wait means WE stopped looking, not that nothing arrived", verdict, persistwire.VerdictUnknown)
	}
	if elapsed >= 500*time.Millisecond {
		t.Errorf("VerifyCallback took %s, want well under the 500ms window — it must stop waiting once ctx is done, not run the window out regardless", elapsed)
	}
}

// TestCallbackVerifyGuaranteesAtLeastOneExtraPollEvenWhenTheWindowIsShorterThanTheInterval
// is Ruling R55 finding 2: controller/persist.go's meshCheckinSource makes
// its FIRST call to SeenSince structurally incapable of confirming (an
// implementation-specific property no CheckinSource interface documents,
// but one a real implementation can legitimately have). A window shorter
// than callbackPollInterval would, without a pinned minimum, call
// SeenSince exactly once and find the deadline already past — a
// guaranteed Absent regardless of what the host actually did, with
// nothing short of a later caller remembering to pick "a long enough
// window" to prevent it: the exact shape this plan has rejected
// repeatedly (R16, R19, R20, R31, R42, R45). The fake mimics that
// shape (false on call 1, true from call 2 on); the window here is far
// shorter than the poll interval, pinning that VerifyCallback still gets
// a SECOND look rather than accepting the first, structurally-unable-to-
// confirm answer as final.
func TestCallbackVerifyGuaranteesAtLeastOneExtraPollEvenWhenTheWindowIsShorterThanTheInterval(t *testing.T) {
	withCallbackPollInterval(t, 50*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-short-window")

	source := &fakeCheckinSource{flipAfterCalls: 2}
	// window=0: the deadline is already due the instant VerifyCallback
	// starts, before the first SeenSince call even runs — the
	// deterministic version of "a window shorter than the poll
	// interval", with no race against how fast that first call returns.
	start := time.Now()
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 0, source)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("VerifyCallback: %v", err)
	}
	if verdict != persistwire.VerdictPresent {
		t.Errorf("verdict = %q, want %q — a window shorter than the poll interval must not silently become a guaranteed Absent", verdict, persistwire.VerdictPresent)
	}
	if source.calls < 2 {
		t.Errorf("SeenSince was called %d time(s), want at least 2", source.calls)
	}
	// The guaranteed extra poll must wait a FULL callbackPollInterval,
	// not race straight to a near-zero "whatever is left of the window"
	// wait and busy-loop the gap away — that would make the guarantee
	// real in outcome but pathological in behaviour (hammering
	// SeenSince in a tight loop until the count catches up).
	if elapsed < 25*time.Millisecond {
		t.Errorf("VerifyCallback took only %s before its guaranteed second poll, want close to the %s poll interval, not a near-instant busy-loop", elapsed, callbackPollInterval)
	}
}

// TestCallbackVerifyIsUnknownWhenTheCheckinSourceErrors pins the half of
// CheckinSource that errored could not distinguish "nothing arrived" from
// "I could not look", and reporting that as Absent would hide persistence
// that may be very much alive behind a lookup failure that says nothing
// about the host. The error here is permanent (every call fails), so this
// also pins the "last attempt still failing at the deadline" half of the
// retry-on-error design in VerifyCallback's own doc.
func TestCallbackVerifyIsUnknownWhenTheCheckinSourceErrors(t *testing.T) {
	withCallbackPollInterval(t, 2*time.Millisecond)
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-3")

	source := &fakeCheckinSource{err: errors.New("mesh index unreachable")}
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 20*time.Millisecond, source)
	if err == nil {
		t.Fatal("expected an error: the CheckinSource could not look at all")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q — a lookup failure must never be read as a confirmed absence", verdict, persistwire.VerdictUnknown)
	}
	if source.calls < 2 {
		t.Errorf("SeenSince was called %d time(s), want at least 2 — a single error must be retried, not taken as the final answer immediately", source.calls)
	}
}

// TestCallbackVerifyRefusesAnAlreadyRemovedEntry mirrors Reconfigure's own
// StateRemoved guard: the row already says nothing is installed, so
// waiting on a check-in from it is a question about an artefact this
// console no longer believes exists.
func TestCallbackVerifyRefusesAnAlreadyRemovedEntry(t *testing.T) {
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-4")
	if err := l.MarkRemoved(entry.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	source := &fakeCheckinSource{seen: true}
	verdict, err := VerifyCallback(context.Background(), l, entry.ID, 5*time.Minute, source)
	if err == nil {
		t.Fatal("expected an error: the entry is already removed")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q", verdict, persistwire.VerdictUnknown)
	}
	if source.gotFP != "" {
		t.Error("the CheckinSource must never be consulted for an already-removed entry")
	}
}

// TestCallbackVerifyIsUnknownWhenTheLedgerCannotReadTheEntry is Minor 3
// (task-12 review round 2, folded in by Ruling R46): the third of the
// three-state discipline's paths — a ledger Get failure — had no test of
// its own, even though the other two (a CheckinSource error, an
// already-removed row) did. failingLedger (lifecycle_install_test.go)
// fails exactly Get and nothing else.
func TestCallbackVerifyIsUnknownWhenTheLedgerCannotReadTheEntry(t *testing.T) {
	l, _ := openTestLedger(t)
	entry := callbackTestEntry(t, l, "host-fingerprint-getfails")

	failing := &failingLedger{Ledger: l, failGet: true}
	source := &fakeCheckinSource{seen: true}
	verdict, err := VerifyCallback(context.Background(), failing, entry.ID, 5*time.Millisecond, source)
	if err == nil {
		t.Fatal("expected an error: Get was made to fail")
	}
	if verdict != persistwire.VerdictUnknown {
		t.Errorf("verdict = %q, want %q — a ledger read failure must never be read as a confirmed absence", verdict, persistwire.VerdictUnknown)
	}
	if source.calls != 0 {
		t.Error("the CheckinSource must never be consulted when the ledger row itself could not be read")
	}
}

// TestRefuseWithoutCallbackNamesTheRealReason is Important 2 (task-12
// review round 2): the three refusal branches must each report THEIR OWN
// reason, not merely a reason that happens to share the override substring
// every message also carries — a bug that always returned the
// nil-PayloadCheck message, never actually calling payloadCheck, would
// otherwise pass every test that only checked for "accept-no-callback".
// It also exercises the case R43 named as the one that matters most:
// PayloadCheck == nil with AcceptNoCallback == false, which — before this
// task — was the permissive default (F5), and whose refusal is the exact
// property D1 exists to make happen. refuseWithoutCallback is
// package-private; this is what a package-private test is for.
func TestRefuseWithoutCallbackNamesTheRealReason(t *testing.T) {
	cases := []struct {
		name             string
		payloadCheck     func() (bakedKey bool, known bool)
		acceptNoCallback bool
		wantErr          bool
		wantSubstring    string
	}{
		{
			name:             "nil PayloadCheck, no override — refuses, naming the missing check",
			payloadCheck:     nil,
			acceptNoCallback: false,
			wantErr:          true,
			wantSubstring:    "no PayloadCheck was supplied",
		},
		{
			name:             "known=false — refuses, naming the undetermined key",
			payloadCheck:     func() (bool, bool) { return false, false },
			acceptNoCallback: false,
			wantErr:          true,
			wantSubstring:    "could not be determined",
		},
		{
			name:             "bakedKey=false, known=true — refuses, naming the missing key",
			payloadCheck:     func() (bool, bool) { return false, true },
			acceptNoCallback: false,
			wantErr:          true,
			wantSubstring:    "no build-time pre-shared key",
		},
		{
			name:             "bakedKey=true, known=true — allows",
			payloadCheck:     func() (bool, bool) { return true, true },
			acceptNoCallback: false,
			wantErr:          false,
		},
		{
			name:             "nil PayloadCheck, override on — allows regardless",
			payloadCheck:     nil,
			acceptNoCallback: true,
			wantErr:          false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := refuseWithoutCallback(c.payloadCheck, c.acceptNoCallback, "some-technique")
			if !c.wantErr {
				if err != nil {
					t.Errorf("expected no refusal, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected a refusal, got nil")
			}
			if !strings.Contains(err.Error(), c.wantSubstring) {
				t.Errorf("error %q does not contain %q", err, c.wantSubstring)
			}
		})
	}
}

// TestInstallRefusesSelfPayloadWithoutABakedKey is the spec's D1, and the
// headline reason this task exists: a PayloadCheck that honestly answers
// "no build-time key" must stop the install before anything is written,
// naming the reason — not merely warn.
func TestInstallRefusesSelfPayloadWithoutABakedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	withExecutor(t, "fake-no-baked-key", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) {
			t.Fatal("the executor must never run when the payload cannot call home and AcceptNoCallback was not set")
			return nil, nil
		},
	})

	opts := testOpts(path, "fake-no-baked-key")
	opts.AcceptNoCallback = false
	opts.PayloadCheck = func() (bakedKey bool, known bool) { return false, true }

	_, err := Install(context.Background(), opts)
	if err == nil {
		t.Fatal("Install succeeded although the payload has no build-time PSK and cannot call home")
	}
	if !strings.Contains(err.Error(), "no build-time pre-shared key") {
		t.Errorf("error %q does not name the bakedKey=false reason, specifically", err)
	}
	if !strings.Contains(err.Error(), "accept-no-callback") {
		t.Errorf("error %q does not name the override an operator could use", err)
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

// TestAcceptNoCallbackOverridesTheRefusal is D1's third requirement: the
// explicit override, for the legitimate case where the payload really is
// not a rascal and there was never going to be a callback to prove.
func TestAcceptNoCallbackOverridesTheRefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	want := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/fake.service"}}
	withExecutor(t, "fake-accept-no-callback", &fakeExecutor{
		installFn: func(context.Context, Resolved) (persistwire.Artefacts, error) { return want, nil },
		verifyFn: func(context.Context, persistwire.Artefacts) (persistwire.Verdict, error) {
			return persistwire.VerdictPresent, nil
		},
	})

	opts := testOpts(path, "fake-accept-no-callback")
	// Deliberately no PayloadCheck at all: AcceptNoCallback must override
	// the refusal even when there is nothing else to ask.
	opts.PayloadCheck = nil
	opts.AcceptNoCallback = true

	result, err := Install(context.Background(), opts)
	if err != nil {
		t.Fatalf("Install: %v — AcceptNoCallback should have overridden the refusal", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("State = %q, want %q", result.Entry.State, StateInstalled)
	}
}
