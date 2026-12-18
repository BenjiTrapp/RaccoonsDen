package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/tui"
)

// ---------------------------------------------------------------------------
// TestPersistUsageNamesEveryVerb — the brief's own first test. An operator
// who types bare `persist` is the one person this project cannot afford to
// leave guessing which verbs exist; the usage text must name every one of
// them, not only the ones that predate this task.
// ---------------------------------------------------------------------------

func TestPersistUsageNamesEveryVerb(t *testing.T) {
	out := captureStdout(t, func() { runPersist(nil) })
	for _, verb := range []string{"install", "remove", "reconfigure", "discover", "ledger", "probe"} {
		if !strings.Contains(out, verb) {
			t.Errorf("persist usage does not mention %q:\n%s", verb, out)
		}
	}
}

// ---------------------------------------------------------------------------
// TestInstallRequiresASelectedPeer — R57's console-side install dispatches
// to a live peer; without one selected there is no host to fingerprint,
// probe or install anything on, and the refusal must fire before any mesh
// round trip is even attempted.
// ---------------------------------------------------------------------------

func TestInstallRequiresASelectedPeer(t *testing.T) {
	mu.Lock()
	prev := selectedPeer
	selectedPeer = ""
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prev; mu.Unlock() })

	// No scripts registered at all: if install dispatched anything before
	// refusing for lack of a peer, the unscripted call itself would be the
	// failure this test saw — a different bug wearing this test's name.
	mesh := newFakeMesh()

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"install", "systemd-user", "--payload=/opt/.rascal"})
	})
	// Asserted as an EXACT match, not merely a substring: a substring
	// check alone would still pass if the early return were deleted and
	// execution went on to gather host facts or attempt a dispatch that
	// then failed for some OTHER reason — persistSelectedPeer's own
	// warning text would still have been printed by the time that
	// happened, making the test blind to exactly the regression it is
	// meant to catch. Only an exact match proves nothing further ran.
	want := tui.Warn("No peer selected. Use "+tui.Cmd("use <peerID>")+tui.Yellow+" first") + "\n"
	if out != want {
		t.Errorf("persist install with no peer selected:\ngot:  %q\nwant: %q (nothing further attempted)", out, want)
	}
}

// ---------------------------------------------------------------------------
// TestRemoveAllRequiresAnExplicitConfirmation — Finding 9 / the brief's own
// named test. `remove --all` tears down every ledger entry for the
// selected host; dllhunt's --verify-load warning (repl.go:1310) warns
// before it runs — this verb goes one step further and REFUSES to run at
// all until the operator passes a separate, explicit --confirm.
// ---------------------------------------------------------------------------

func TestRemoveAllRequiresAnExplicitConfirmation(t *testing.T) {
	mu.Lock()
	prev := selectedPeer
	selectedPeer = "peer-under-test"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prev; mu.Unlock() })

	// Nothing scripted: the confirmation gate must sit BEFORE the first
	// mesh round trip (gathering host facts to scope the filter), so an
	// unscripted dispatch would itself prove the gate was skipped.
	mesh := newFakeMesh()

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all"})
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "--confirm") {
		t.Errorf("persist remove --all without --confirm did not demand an explicit confirmation:\n%s", out)
	}
	// "removed now" only ever appears in the post-run summary line
	// (persistRemoveAllCmd); the warning's own wording ("mark each row
	// removed") is deliberately NOT matched here — asserting on a
	// substring the warning fixture itself contains would make this
	// check pass even if the confirmation gate were deleted outright.
	if strings.Contains(lower, "removed now") {
		t.Errorf("persist remove --all appears to have proceeded without confirmation:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// TestProbeStillNeedsNoLedgerAndWritesNothing — Ruling R57: probe stays a
// peer command, unchanged and read-only. It must still forward raw to the
// peer (so the card's grey-out, which depends on probe sharing technique
// IDs with the catalogue, keeps working) and it must never open, create or
// write the console-side ledger.
// ---------------------------------------------------------------------------

func TestProbeStillNeedsNoLedgerAndWritesNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prev := selectedPeer
	selectedPeer = "peer-a"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prev; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-a", "persist probe", "systemd-user: feasible\nbashrc: feasible", nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"probe"})
	})
	if !strings.Contains(out, "feasible") {
		t.Errorf("persist probe did not forward the peer's reply unchanged:\n%s", out)
	}

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Errorf("persist probe touched the ledger at %s (stat err = %v), want it left untouched", path, serr)
	}
}

// ---------------------------------------------------------------------------
// TestCmdhelpEntryListsTheNewVerbs — the brief's own named test, and R57's
// own documentation requirement: the help entry must name every new verb
// AND say plainly that `persist ledger` is authoritative while `status` is
// not, so an operator reading `persist -h` is not left trusting the legacy
// read-only check over the real teardown record.
// ---------------------------------------------------------------------------

func TestCmdhelpEntryListsTheNewVerbs(t *testing.T) {
	e, ok := cmdHelpRegistry["persist"]
	if !ok {
		t.Fatal("cmdHelpRegistry has no \"persist\" entry")
	}
	blob := strings.Join(e.synopsis, "\n") + "\n" + e.note
	for _, verb := range []string{"install", "remove", "reconfigure", "discover", "ledger"} {
		if !strings.Contains(blob, verb) {
			t.Errorf("cmdhelp persist entry does not mention verb %q:\n%s", verb, blob)
		}
	}
	if !strings.Contains(e.note, "ledger") || !strings.Contains(strings.ToLower(e.note), "authoritative") {
		t.Errorf("cmdhelp persist note does not say ledger is the authoritative teardown view: %q", e.note)
	}
	if !strings.Contains(e.note, "status") {
		t.Errorf("cmdhelp persist note does not call out status's own limits: %q", e.note)
	}
}

// ---------------------------------------------------------------------------
// TestPersistInstallRefusesWithoutProofOfCallbackByDefaultAndAcceptsOverride
// is Finding 1 — the dispatch's own "HARD REQUIREMENT": 14a built
// payloadCheckForBuild with no production caller, so a default of
// AcceptNoCallback: true (or a nil PayloadCheck) here would ship D1
// defeated by inertia rather than by a decision. This drives the REAL
// production call site (persistInstallCmd), not persist.Install directly
// (persist_adapters_test.go's TestPayloadCheckForBuildComposesWithPersistInstallsD1Refusal
// already covers that layer) — proving the wiring at THIS file is what
// actually refuses by default and what the override actually changes.
// ---------------------------------------------------------------------------

func TestPersistInstallRefusesWithoutProofOfCallbackByDefaultAndAcceptsOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-finding-1")

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-a"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-a", "persist facts", persistwire.EncodeFactsReply("", "install-host", "linux/amd64", ""), nil)
	withRegisteredPersistExecutors(t, mesh)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"install", "systemd-user", "--payload=/opt/.rascal"})
	})
	if !strings.Contains(out, "refusing") {
		t.Fatalf("install without --staged/--accept-no-callback did not refuse for lack of proof the payload can call home:\n%s", out)
	}

	out2 := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"install", "systemd-user", "--payload=/opt/.rascal", "--accept-no-callback"})
	})
	if strings.Contains(out2, "refusing") {
		t.Fatalf("install with --accept-no-callback still refused for lack of a callback proof:\n%s", out2)
	}
	// It got past D1's gate — it must now fail for an UNRELATED reason
	// (no probe-locator/apply script registered on this fake), proving
	// the override actually changed behaviour rather than this test's
	// own setup happening to dodge the refusal some other way.
	if !strings.Contains(out2, "no script for") {
		t.Fatalf("expected the override to proceed to dispatch and hit the fake's own unscripted-call error, got:\n%s", out2)
	}
}

// ---------------------------------------------------------------------------
// Ruling R58 / Finding 12 — `persist verify-callback`. Decision D1 names
// this the proof level an artefact-only round trip cannot reach ("a
// family with only an artefact-level round trip is not accepted as
// working"), and Task 17's script runs it once per family — without this
// verb that step has nothing to call. Two properties are required: the
// default window must be able to actually observe something (not a
// padded single poll), and a negative result must say plainly that it is
// not proof the persistence is broken.
// ---------------------------------------------------------------------------

// TestVerifyCallbackDefaultWindowIsLongEnoughToObserveSomething is a pure,
// fast check on the constant itself — no mesh, no ledger, no waiting.
// VerifyCallback (pkg/persist/callback.go) guarantees at least two polls
// at its own package-private pollinterval (2s today) before accepting a
// deadline-based answer; a window of a second or two would make that
// guaranteed minimum indistinguishable from the deadline, which is
// exactly "a guaranteed negative dressed as a measurement" — the wording
// Ruling R58 uses. The floor asserted here is deliberately a comfortable
// multiple of that, not the exact internal value (which this package
// cannot see — it is unexported in pkg/persist).
func TestVerifyCallbackDefaultWindowIsLongEnoughToObserveSomething(t *testing.T) {
	if defaultVerifyCallbackWindow < 30*time.Second {
		t.Fatalf("defaultVerifyCallbackWindow = %s, want comfortably more than a couple of poll intervals so a negative is an actual measurement, not a padded single poll",
			defaultVerifyCallbackWindow)
	}
}

// TestVerifyCallbackSaysANegativeIsNotProofThePersistenceIsBroken drives
// the real production path (persistVerifyCallbackCmd → persist.Ledger →
// persist.VerifyCallback → meshCheckinSource) against a fake mesh where
// nothing ever checks in, with --window shortened so the test does not
// have to wait out the real 90s default. VerifyCallback's own minimum of
// two polls at its real ~2s poll interval still applies regardless of
// --window (Ruling R16/R19-style guarantee — see callback.go's
// minCallbackPolls), so this test takes a couple of seconds, not 90.
func TestVerifyCallbackSaysANegativeIsNotProofThePersistenceIsBroken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-verify", Fingerprint: "fp1:hostname:deadbeef",
		Peer: "peer-installer", TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/verify-me.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `[]`, nil) // nothing is ever connected, so nothing ever checks in

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"verify-callback", added.ID, "--window=10ms"})
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "not proof") {
		t.Errorf("verify-callback's negative result did not say it is not proof the persistence is broken:\n%s", out)
	}
	if strings.Contains(lower, "broken") && !strings.Contains(lower, "not proof the persistence is broken") {
		t.Errorf("verify-callback's wording asserts \"broken\" without the \"not proof\" qualifier attached to it:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// Ruling R59 — `persist remove --all` is deliberately scoped to the
// selected peer's host (not a true engagement-wide sweep — see
// persistRemoveAllCmd's own doc for why), but that scope must be visible
// to the operator at every exit, not only in a code comment: the
// confirmation warning, the nothing-matched case AND the completion
// summary must all name the host and point at the engagement-wide view.
// ---------------------------------------------------------------------------

func TestRemoveAllNamesTheHostScopeInWarningAndWhenNothingMatches(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-scope"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-scope", "persist facts", persistwire.EncodeFactsReply("", "scope-host", "linux/amd64", ""), nil)

	// Warning path (no --confirm): must name the host this call is scoped to
	// AND point at the engagement-wide view, not merely demand --confirm.
	warnOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all"})
	})
	lowerWarn := strings.ToLower(warnOut)
	if !strings.Contains(lowerWarn, "peer-scope") {
		t.Errorf("remove --all's confirmation warning does not name the host it is scoped to:\n%s", warnOut)
	}
	if !strings.Contains(lowerWarn, "ledger --all") {
		t.Errorf("remove --all's confirmation warning does not point at the engagement-wide view:\n%s", warnOut)
	}

	// Confirmed run with nothing in the ledger at all: the exact
	// false-success moment the ruling names — "no entries matched" read
	// alone could pass for "this engagement is clean".
	emptyOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	lowerEmpty := strings.ToLower(emptyOut)
	if !strings.Contains(lowerEmpty, "ledger --all") {
		t.Errorf("remove --all with nothing matched does not point at the engagement-wide view, which is exactly how a clean HOST gets misread as a clean ENGAGEMENT:\n%s", emptyOut)
	}
}

// TestRemoveAllSummaryNamesTheHostScopeAfterRemovingSomething is the
// above test's sibling for the THIRD exit point: the post-run summary
// after entries were actually removed. Drives a real entry through the
// registered mesh executors (contract 6) rather than asserting on the
// warning text alone, so this proves the scope line survives the actual
// removal path, not only the early-return branches.
func TestRemoveAllSummaryNamesTheHostScopeAfterRemovingSomething(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-scope-2"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	// persistRemoveAllCmd scopes its Filter.Engagement to
	// getActiveEngagement(), and Ledger.Add refuses an empty engagement
	// outright — both sides need the SAME name for this row to be found.
	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-scope-test"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	mesh.on("peer-scope-2", "persist facts", persistwire.EncodeFactsReply("", "scope-host-2", "linux/amd64", ""), nil)

	facts := persist.HostFacts{Hostname: "scope-host-2", BootPlatform: "linux/amd64"}
	fp := persist.Fingerprint(facts)

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-scope-test", Fingerprint: fp, Peer: "peer-scope-2",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/scope-remove-me.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	mesh.on("peer-scope-2", `persist revert --exec="systemd-unit" --artefact="`+art.Encode()+`"`, persistwire.EncodeRevertedReply("systemd-unit"), nil)
	mesh.on("peer-scope-2", `persist verify --exec="systemd-unit" --artefact="`+art.Encode()+`"`, persistwire.EncodeVerdictReply(persistwire.VerdictAbsent), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "removed now") {
		t.Fatalf("expected the entry to be reported removed, got:\n%s", out)
	}
	if !strings.Contains(lower, "peer-scope-2") || !strings.Contains(lower, "ledger --all") {
		t.Errorf("remove --all's completion summary does not name the host scope and point at the engagement-wide view:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// The third concern from the review: findings 2, 3 and 8 each sit
// squarely in the false-success class the controller named explicitly —
// damage dropped, a per-entry failure reported as success, a timeout
// read as a refusal. Each gets its own test here rather than waiting for
// a review pass to ask for it.
// ---------------------------------------------------------------------------

// TestPrintPersistErrDistinguishesATimeoutFromAGenuineRefusal is Finding
// 8, isolated to the one function responsible for it: a dispatch that
// timed out waiting for a reply can still have completed on the host
// (D4 — the ledger is written as intent before the dispatch for exactly
// this reason), which must read differently from an ordinary refusal
// that never dispatched at all. Reading a timeout as a confident refusal
// is the exact "may still be installed" vs "definitely not installed"
// confusion Finding 8 exists to prevent.
func TestPrintPersistErrDistinguishesATimeoutFromAGenuineRefusal(t *testing.T) {
	timeoutOut := captureStdout(t, func() {
		printPersistErr(os.Stdout, fmt.Errorf("persist mesh: apply systemd-unit: %w", errMeshDispatchTimeout))
	})
	lowerTimeout := strings.ToLower(timeoutOut)
	if !strings.Contains(lowerTimeout, "timed out") || !strings.Contains(lowerTimeout, "may have completed") {
		t.Errorf("printPersistErr did not distinguish a dispatch timeout from a refusal:\n%s", timeoutOut)
	}

	refusalOut := captureStdout(t, func() {
		printPersistErr(os.Stdout, errors.New("persist install: refusing — the locator is already occupied"))
	})
	if strings.Contains(strings.ToLower(refusalOut), "may have completed") {
		t.Errorf("printPersistErr rendered an ordinary refusal as if it were a dispatch timeout that may still have completed:\n%s", refusalOut)
	}
}

// TestPersistLedgerSurfacesDamageRatherThanDroppingIt is Finding 2: a row
// the file ledger could not read is kept in the file and excluded from
// List, but OpenFileLedger's own *DamagedError still names it. Dropping
// that report would let `persist ledger` print a short, clean-looking
// list and read as "nothing else is here" when the truth is "something
// else could not be checked" — the exact false-success shape the ruling
// calls out for damage specifically.
func TestPersistLedgerSurfacesDamageRatherThanDroppingIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevStore := engStore
	engStore = nil
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); engStore = prevStore; mu.Unlock() })

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// A row that parses as JSON but has no "engagement" field fails
	// CheckStoredIdentity — exactly OpenFileLedger's "kept in the file,
	// excluded from List" shape (ledger.go's parseRow/unreadableOf).
	bad := `[{"id":"row-1","technique_id":"systemd-user","state":"installed"}]`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatalf("write damaged ledger: %v", err)
	}

	out := captureStdout(t, func() {
		runPersistMesh(newFakeMesh(), []string{"ledger"})
	})
	if !strings.Contains(out, "unreadable") {
		t.Errorf("persist ledger did not surface the damaged row — reads as if the ledger held nothing else:\n%s", out)
	}
}

// TestRemoveAllCountsAPerEntryDispatchFailureAsFailedNotRemoved is
// Finding 3's own warning made concrete: RemoveAll's aggregate error is
// nil even when some entries fail, so this proves the per-entry
// classification in persistRemoveAllCmd actually separates a failed
// entry from a removed one, in a single mixed run — not merely that each
// case looks right in isolation.
func TestRemoveAllCountsAPerEntryDispatchFailureAsFailedNotRemoved(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-mixed"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-mixed-test"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	mesh.on("peer-mixed", "persist facts", persistwire.EncodeFactsReply("", "mixed-host", "linux/amd64", ""), nil)

	facts := persist.HostFacts{Hostname: "mixed-host", BootPlatform: "linux/amd64"}
	fp := persist.Fingerprint(facts)

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	// Entry A: revert succeeds and verifies absent — must be counted
	// removed.
	addedA, err := ledger.Add(persist.Entry{
		Engagement: "eng-mixed-test", Fingerprint: fp, Peer: "peer-mixed",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add A: %v", err)
	}
	artA := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/mixed-a.service"}}
	if err := ledger.Confirm(addedA.ID, artA); err != nil {
		t.Fatalf("Confirm A: %v", err)
	}
	mesh.on("peer-mixed", `persist revert --exec="systemd-unit" --artefact="`+artA.Encode()+`"`, persistwire.EncodeRevertedReply("systemd-unit"), nil)
	mesh.on("peer-mixed", `persist verify --exec="systemd-unit" --artefact="`+artA.Encode()+`"`, persistwire.EncodeVerdictReply(persistwire.VerdictAbsent), nil)

	// Entry B: deliberately no revert/verify script at all — the
	// dispatch itself fails, and that failure must be counted as
	// FAILED, never silently folded into "removed now".
	addedB, err := ledger.Add(persist.Entry{
		Engagement: "eng-mixed-test", Fingerprint: fp, Peer: "peer-mixed",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add B: %v", err)
	}
	artB := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/mixed-b.service"}}
	if err := ledger.Confirm(addedB.ID, artB); err != nil {
		t.Fatalf("Confirm B: %v", err)
	}

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "1 removed now, 0 already clean, 1 failed (of 2)") {
		t.Errorf("remove --all did not correctly separate the successful entry from the failed one:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// Task review round 1 — four Importants, all the same shape: an
// operator-facing message that claims more than the data behind it
// supports.
// ---------------------------------------------------------------------------

// TestRemoveByIDReportsAlreadyRemovedRatherThanClaimingThisCallDidIt is
// Important 1: removeEntry returns a nil error for a row already
// StateRemoved (idempotent by design, lifecycle.go), so persist.Remove
// succeeding is not on its own proof THIS call did anything. `remove
// <id>` is the verb an operator types most.
//
// Ruling R91: this call must actually reach removeEntry's idempotent
// StateRemoved guard, not refuse earlier with ErrWrongHost — so, unlike
// before this task, the row's Fingerprint must be the real fp that the
// scripted "persist facts" reply produces, and that script is now
// required at all (persistRemoveCmd gathers host facts before dispatch).
func TestRemoveByIDReportsAlreadyRemovedRatherThanClaimingThisCallDidIt(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-idempotent"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "idempotent-host", BootPlatform: "linux/amd64"})
	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-idempotent", Fingerprint: fp, Peer: "peer-idempotent",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/idem.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	// Removed BEFORE this test's own call — removeEntry's StateRemoved
	// guard (lifecycle.go) returns immediately, no executor involved at
	// all, which is why this fakeMesh needs no scripts beyond "persist
	// facts" (gatherHostFacts, now required before that guard is ever
	// reached).
	if err := ledger.MarkRemoved(added.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	mesh := newFakeMesh()
	mesh.on("peer-idempotent", "persist facts", persistwire.EncodeFactsReply("", "idempotent-host", "linux/amd64", ""), nil)
	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", added.ID})
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "already removed") {
		t.Errorf("remove <id> on an already-removed row did not say so:\n%s", out)
	}
	// tui.Ok("removed") is the EXACT glyph+word this call must not use
	// for a row it did not touch — "already removed" is printed through
	// tui.Info, a different glyph entirely, so this check cannot pass by
	// accident.
	if strings.Contains(out, tui.Ok("removed")) {
		t.Errorf("remove <id> claimed success for a row that was already removed before this call:\n%s", out)
	}
}

// TestWeakFingerprintNoteFiresAtInstallAndRemoveAllSites is Important
// 2(a) and the review's own named Finding 6 surface test: weakFingerprintNote
// is new code in this file, and this is the test that would have caught
// its absence from remove --all — install already had it; remove --all
// is the one verb that acts on every row a fingerprint matches in a
// single call, making the same gap more dangerous there, not less.
func TestWeakFingerprintNoteFiresAtInstallAndRemoveAllSites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-finding-6")

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-weak"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	// Hostname + boot-platform only: no machine-id, no primary MAC — the
	// weak basis Finding 6 warns about.
	mesh.on("peer-weak", "persist facts", persistwire.EncodeFactsReply("", "weak-host", "linux/amd64", ""), nil)

	wantNote := "rests on hostname, boot-platform alone"

	installOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"install", "systemd-user", "--payload=/opt/.rascal"})
	})
	if !strings.Contains(installOut, wantNote) {
		t.Errorf("install did not warn about a weak fingerprint:\n%s", installOut)
	}

	removeAllOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	if !strings.Contains(removeAllOut, wantNote) {
		t.Errorf("remove --all did not warn about a weak fingerprint:\n%s", removeAllOut)
	}
}

// TestWeakFingerprintNoteFiresAtRemoveAndReconfigureSites is Ruling R102:
// persistRemoveCmd (the single-id path, not --all) and persistReconfigureCmd
// now compute a fingerprint whose EQUALITY is load-bearing for the
// wrong-host refusal (Ruling R91), so they must warn about a weak basis
// exactly as install and remove --all already do. The note is printed
// before either command ever looks the entry id up, so a bogus id is
// enough to reach it — this test is about the warning firing, not about
// either call going on to succeed.
func TestWeakFingerprintNoteFiresAtRemoveAndReconfigureSites(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-weak-ids"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mesh := newFakeMesh()
	// Hostname + boot-platform only: no machine-id, no primary MAC — the
	// weak basis Finding 6 warns about, the same fixture shape the
	// install/remove-all sibling test above uses.
	mesh.on("peer-weak-ids", "persist facts", persistwire.EncodeFactsReply("", "weak-ids-host", "linux/amd64", ""), nil)

	wantNote := "rests on hostname, boot-platform alone"

	removeOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "no-such-id"})
	})
	if !strings.Contains(removeOut, wantNote) {
		t.Errorf("remove <id> did not warn about a weak fingerprint:\n%s", removeOut)
	}

	reconfigureOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"reconfigure", "no-such-id", "--payload=/opt/.other", "--accept-no-callback"})
	})
	if !strings.Contains(reconfigureOut, wantNote) {
		t.Errorf("reconfigure did not warn about a weak fingerprint:\n%s", reconfigureOut)
	}
}

// TestWeakFingerprintNoteTreatsAnUnparseableFingerprintAsUnknownNotStrong
// is I7: a hand-edited file-ledger row's Fingerprint column only has to be
// non-empty (CheckStoredIdentity), so a value FingerprintFacts cannot parse
// at all is a real input this function must handle — and before this fix
// it returned "", reading identically to a STRONG, machine-id-backed
// fingerprint. pkg/persist/discover.go's fingerprintCaveat already states
// the correct rule for the identical situation (R49): an unparseable basis
// is unknown, not strong, so it must say so rather than stay silent.
func TestWeakFingerprintNoteTreatsAnUnparseableFingerprintAsUnknownNotStrong(t *testing.T) {
	note := weakFingerprintNote("not-a-fingerprint-this-package-ever-produced")
	if note == "" {
		t.Fatal("weakFingerprintNote returned \"\" for an unparseable fingerprint — that reads identically to a STRONG, machine-id-backed one")
	}
	if !strings.Contains(note, "could not be parsed") {
		t.Errorf("note %q does not say the fingerprint could not be parsed", note)
	}
}

// TestRemoveAllWarnsWhenNoEngagementFilterIsInEffect is Important 2(b):
// List treats an empty Filter.Engagement as no filter at all
// (pkg/persist/ledger.go), so in ad-hoc mode the old "not every host in
// engagement \"(ad-hoc)\"" wording named a scope NARROWER than the one
// that actually ran — the dangerous direction R59 was issued over. A
// strong fingerprint is used here (deliberately distinct from the weak
// one the sibling test above exercises) so this test cannot pass by
// accidentally tripping the OTHER warning instead.
func TestRemoveAllWarnsWhenNoEngagementFilterIsInEffect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-adhoc"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = ""
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-adhoc", "persist facts",
		persistwire.EncodeFactsReply("4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c", "adhoc-host", "linux/amd64", "02:42:ac:11:00:02"), nil)

	warnOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all"})
	})
	if strings.Contains(warnOut, `engagement "(ad-hoc)"`) {
		t.Errorf("remove --all's warning names a scope narrower than the empty-filter sweep it actually runs:\n%s", warnOut)
	}
	if !strings.Contains(strings.ToLower(warnOut), "no engagement filter") {
		t.Errorf("remove --all's warning does not say plainly that no engagement filter is in effect:\n%s", warnOut)
	}

	runOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	if !strings.Contains(strings.ToLower(runOut), "no engagement filter") {
		t.Errorf("remove --all's confirmed run does not restate that no engagement filter is in effect:\n%s", runOut)
	}
	// R61: the nothing-matched line must not name an engagement that
	// does not exist in ad-hoc mode either — the exact wording is
	// "...OTHER host in engagement \"\"; ..." when the ad-hoc check is
	// skipped, so this checks for "host in engagement", not a generic
	// "this engagement" phrase the actual format string never uses.
	if strings.Contains(runOut, "host in engagement") {
		t.Errorf("remove --all's nothing-matched line names an (empty) engagement in ad-hoc mode, where there is none:\n%s", runOut)
	}
}

// TestRemoveAllSummaryDoesNotNameAnEngagementInAdHocMode is R61's third
// bullet: the completion summary, after entries were actually removed,
// also said "other hosts in this engagement" unconditionally — wrong in
// ad-hoc mode for the identical reason as the warning and the
// nothing-matched line above. Drives a real removal (contract 6,
// registered executors) rather than asserting on text alone, so the fix
// is proven on the path that actually ran, not only the early-return
// branches.
func TestRemoveAllSummaryDoesNotNameAnEngagementInAdHocMode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-adhoc-summary"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = ""
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	withRegisteredPersistExecutors(t, mesh)
	mesh.on("peer-adhoc-summary", "persist facts", persistwire.EncodeFactsReply("", "adhoc-summary-host", "linux/amd64", ""), nil)

	facts := persist.HostFacts{Hostname: "adhoc-summary-host", BootPlatform: "linux/amd64"}
	fp := persist.Fingerprint(facts)

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-whatever-this-row-happened-to-be-under", Fingerprint: fp, Peer: "peer-adhoc-summary",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/adhoc-summary.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	mesh.on("peer-adhoc-summary", `persist revert --exec="systemd-unit" --artefact="`+art.Encode()+`"`, persistwire.EncodeRevertedReply("systemd-unit"), nil)
	mesh.on("peer-adhoc-summary", `persist verify --exec="systemd-unit" --artefact="`+art.Encode()+`"`, persistwire.EncodeVerdictReply(persistwire.VerdictAbsent), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"remove", "--all", "--confirm"})
	})
	if !strings.Contains(strings.ToLower(out), "removed now") {
		t.Fatalf("expected the entry to be reported removed, got:\n%s", out)
	}
	if strings.Contains(out, "hosts in engagement") {
		t.Errorf("remove --all's completion summary names an (empty) engagement in ad-hoc mode, where there is none:\n%s", out)
	}
}

// TestVerifyCallbackPresentVerdictDoesNotClaimCertainty is Important 3's
// first half: meshCheckinSource's own doc states that an unrelated
// session sharing this exact fingerprint, connecting after the first
// poll, reads identically to a genuine check-in — "a positive result
// should still be read as 'likely', not cryptographically certain." A
// pure render test: no mesh, no ledger, no waiting.
func TestVerifyCallbackPresentVerdictDoesNotClaimCertainty(t *testing.T) {
	out := captureStdout(t, func() {
		printVerifyCallbackVerdict(os.Stdout, persistwire.VerdictPresent, nil)
	})
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "likely") {
		t.Errorf("verify-callback's Present verdict does not qualify itself as likely rather than certain:\n%s", out)
	}
	if strings.Contains(lower, "confirmed") {
		t.Errorf("verify-callback's Present verdict uses an unqualified \"confirmed\" claim:\n%s", out)
	}
}

// TestVerifyCallbackPrintsWeakFingerprintCaveat is Important 3's second
// half: the whole verdict is fingerprint-matched, not only the negative
// direction, so the weak-fingerprint caveat must print regardless of
// which verdict eventually comes back. Driven on the fast Absent path
// (nothing ever connects) rather than a timing-dependent Present one,
// since the caveat is printed before VerifyCallback is even called.
func TestVerifyCallbackPrintsWeakFingerprintCaveat(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	fp := persist.Fingerprint(persist.HostFacts{Hostname: "verify-weak-host", BootPlatform: "linux/amd64"})

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	added, err := ledger.Add(persist.Entry{
		Engagement: "eng-verify-weak", Fingerprint: fp, Peer: "peer-verify-weak",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/verify-weak.service"}}
	if err := ledger.Confirm(added.ID, art); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	mesh := newFakeMesh()
	mesh.onDirect("peerlist", `[]`, nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"verify-callback", added.ID, "--window=10ms"})
	})
	if !strings.Contains(out, "rests on hostname, boot-platform alone") {
		t.Errorf("verify-callback did not print the weak-fingerprint caveat:\n%s", out)
	}
}

// TestDiscoverDoesNotClaimAHostIsCleanWhenTheSweepNeverRan is Important
// 4: persist.Discover returns (nil, error) for four hard refusals,
// including no engagement key — reached here by leaving MESH_PSK unset.
// The old code printed the error and then unconditionally fell through
// to "nothing found at any catalogue-known position", an affirmative
// clean result for a sweep that never scanned anything.
func TestDiscoverDoesNotClaimAHostIsCleanWhenTheSweepNeverRan(t *testing.T) {
	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-no-sweep"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-no-sweep"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	t.Setenv("MESH_PSK", "") // no engagement key: Discover refuses before ever scanning

	mesh := newFakeMesh()
	mesh.on("peer-no-sweep", "persist facts", persistwire.EncodeFactsReply("", "no-sweep-host", "linux/amd64", ""), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"discover"})
	})
	lower := strings.ToLower(out)
	if strings.Contains(lower, "nothing found at any catalogue-known position") {
		t.Errorf("discover printed an affirmative clean result for a sweep that never ran:\n%s", out)
	}
	if !strings.Contains(lower, "did not complete") {
		t.Errorf("discover did not say plainly that the sweep did not complete:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// Ruling R60's own named surface test, Finding 10: f.Why was a single
// unconditional fmt.Println whose deletion no test in the repository
// would notice. This drives Discover end to end through a scripted Scan
// source and checks the EXACT Why text for a classified hit appears.
// ---------------------------------------------------------------------------

func TestDiscoverRendersFoundWhyVerbatim(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-finding-10")

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-why"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-why-test"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	mesh := newFakeMesh()
	mesh.on("peer-why", "persist facts", persistwire.EncodeFactsReply("", "why-host", "linux/amd64", ""), nil)
	mesh.on("peer-why", `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: "/etc/systemd/system/foreign.service", Marker: ""}}), nil)
	mesh.on("peer-why", `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"discover"})
	})
	wantWhy := "no engagement marker and no ledger row matched /etc/systemd/system/foreign.service"
	if !strings.Contains(out, wantWhy) {
		t.Errorf("discover did not render Found.Why verbatim:\nwant substring %q\ngot:\n%s", wantWhy, out)
	}
}

// ---------------------------------------------------------------------------
// Re-review round — new Important: persist ledger's ad-hoc notice named a
// breadth wider than the filter actually has whenever a host was ALSO
// scoped (the normal `use <peer>` then `persist ledger` workflow). Fixed
// to say BOTH facts, after scoping has run, and pinned here since
// nothing did before.
// ---------------------------------------------------------------------------

// TestLedgerAdHocNoticeNamesBothTheMissingEngagementAndTheHostScope
// proves the notice's words match the listing's actual data: two rows
// for two DIFFERENT hosts, under two DIFFERENT engagements, in ad-hoc
// mode (no active engagement). A host-scoped listing must show only the
// selected host's own row and say so; `--all` must show both and say
// the wider thing instead.
func TestLedgerAdHocNoticeNamesBothTheMissingEngagementAndTheHostScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-ledger-scope"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = ""
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	path, err := persist.DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	myFP := persist.Fingerprint(persist.HostFacts{Hostname: "ledger-scope-host", BootPlatform: "linux/amd64"})
	addedMine, err := ledger.Add(persist.Entry{
		Engagement: "eng-a", Fingerprint: myFP, Peer: "peer-ledger-scope",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add mine: %v", err)
	}
	// A DIFFERENT host, under a DIFFERENT engagement — a host-scoped
	// listing must NOT include this row even though no engagement
	// filter is active.
	otherFP := persist.Fingerprint(persist.HostFacts{Hostname: "some-other-ledger-host", BootPlatform: "linux/amd64"})
	addedOther, err := ledger.Add(persist.Entry{
		Engagement: "eng-b", Fingerprint: otherFP, Peer: "peer-other",
		TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add other: %v", err)
	}

	mesh := newFakeMesh()
	mesh.on("peer-ledger-scope", "persist facts", persistwire.EncodeFactsReply("", "ledger-scope-host", "linux/amd64", ""), nil)

	// Host-scoped path (no --all): both facts named, breadth NOT
	// overstated, and the listing itself proves the narrower claim true.
	scopedOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"ledger"})
	})
	lowerScoped := strings.ToLower(scopedOut)
	if !strings.Contains(lowerScoped, "no active engagement") {
		t.Errorf("host-scoped ad-hoc ledger listing did not say no engagement filter is in effect:\n%s", scopedOut)
	}
	if !strings.Contains(lowerScoped, "still scoped to") {
		t.Errorf("host-scoped ad-hoc ledger listing did not say it is still scoped to the selected host:\n%s", scopedOut)
	}
	if strings.Contains(lowerScoped, "every engagement's rows in this ledger, not just one") {
		t.Errorf("host-scoped ad-hoc ledger listing claimed the unscoped breadth while still scoped to one host:\n%s", scopedOut)
	}
	if !strings.Contains(scopedOut, addedMine.ID) {
		t.Errorf("host-scoped listing is missing this host's own row %s:\n%s", addedMine.ID, scopedOut)
	}
	if strings.Contains(scopedOut, addedOther.ID) {
		t.Errorf("host-scoped listing in ad-hoc mode leaked another host's row %s — the notice's \"still scoped\" claim would be false:\n%s", addedOther.ID, scopedOut)
	}

	// --all path: the wider claim is now true, and both rows appear.
	allOut := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"ledger", "--all"})
	})
	lowerAll := strings.ToLower(allOut)
	if !strings.Contains(lowerAll, "every engagement's rows in this ledger, not just one") {
		t.Errorf("ledger --all in ad-hoc mode did not claim the unscoped breadth it actually has:\n%s", allOut)
	}
	if !strings.Contains(allOut, addedMine.ID) || !strings.Contains(allOut, addedOther.ID) {
		t.Errorf("ledger --all did not list both hosts' rows:\n%s", allOut)
	}
}

// ---------------------------------------------------------------------------
// Minor, folded in: persistAnnotateLookupErr was one errors.Is short of
// the distinction it claims — annotateIfBackendFailed (pkg/persist)
// gates its identical clause on errors.Is(err, ErrNotFound) specifically,
// because ErrUnreadable means the row WAS found, just damaged; appending
// "may be unlisted rather than genuinely absent" to THAT case would
// contradict what the error already says. This function had no covering
// test at all before this fix.
// ---------------------------------------------------------------------------

func TestPersistAnnotateLookupErrOnlyAppliesToNotFound(t *testing.T) {
	damage := &persist.DamagedError{Rows: []persist.Unreadable{{ID: "other-row", Reason: "boom"}}}

	notFound := fmt.Errorf("wrapped: %w", persist.ErrNotFound)
	got := persistAnnotateLookupErr(notFound, damage)
	if !strings.Contains(got, "may be unlisted rather than genuinely absent") {
		t.Errorf("ErrNotFound with damage present was not annotated: %q", got)
	}

	unreadable := fmt.Errorf("wrapped: %w", persist.ErrUnreadable)
	got = persistAnnotateLookupErr(unreadable, damage)
	if strings.Contains(got, "may be unlisted rather than genuinely absent") {
		t.Errorf("ErrUnreadable (the row WAS found, just damaged) was wrongly annotated as possibly unlisted: %q", got)
	}
	if got != unreadable.Error() {
		t.Errorf("ErrUnreadable's message was altered: got %q, want %q", got, unreadable.Error())
	}
}

// ---------------------------------------------------------------------------
// Review round 1 — Finding 5. TestPersistConsoleVerbsMatchTheDispatch
// reaches persistAdoptCmd through runPersistWebOp with an empty rest, and
// the AST guards prove both switches HAVE a case labelled "adopt" — but
// nothing actually EXECUTES runPersistMesh's own case with a real
// locator argument. A mutation that passes `args` (["adopt", locator])
// instead of `rest` ([locator]) compiles, both guards stay green, and
// locator becomes the literal string "adopt" instead of the operator's
// real argument — silently wrong, and nothing in the suite would have
// caught it before this test.
// ---------------------------------------------------------------------------

// TestAdoptDispatchesThroughRunPersistMeshWithTheOperatorsLocatorNotTheVerbItself
// drives the REPL's own switch (runPersistMesh), end to end through a
// real Discover sweep and a real ClaimFound, and asserts the claimed
// locator is the operator's own argument — never the literal verb word
// "adopt" a `rest`-for-`args` mix-up would produce.
func TestAdoptDispatchesThroughRunPersistMeshWithTheOperatorsLocatorNotTheVerbItself(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MESH_PSK", "test-psk-for-adopt-mesh-dispatch")

	mu.Lock()
	prevPeer := selectedPeer
	selectedPeer = "peer-adopt-mesh"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); selectedPeer = prevPeer; mu.Unlock() })

	mu.Lock()
	prevEng := activeEngagement
	activeEngagement = "eng-adopt-mesh"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); activeEngagement = prevEng; mu.Unlock() })

	const peer = "peer-adopt-mesh"
	const locator = "/etc/systemd/system/mesh-dispatch-claim.service"
	const target = "adopt-mesh-host"
	mesh := newFakeMesh()
	mesh.on(peer, "persist facts", persistwire.EncodeFactsReply("", target, "linux/amd64", ""), nil)

	key := persistEngagementKey()
	marker, err := persist.Marker(key, "systemd-user", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	mesh.on(peer, `persist scan --exec="systemd-unit"`,
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}}), nil)
	mesh.on(peer, `persist scan --exec="shell-profile"`, persistwire.NoLocatorsFoundReply("shell-profile"), nil)

	out := captureStdout(t, func() {
		runPersistMesh(mesh, []string{"adopt", locator})
	})
	if !strings.Contains(out, "adopted") {
		t.Fatalf("runPersistMesh's own adopt case did not claim the real finding:\n%s", out)
	}
	if !strings.Contains(out, locator) {
		t.Errorf("output does not name the claimed locator %q — a rest-for-args mix-up would claim the literal word \"adopt\" instead:\n%s", locator, out)
	}
	if strings.Contains(out, "no artefact at") {
		t.Errorf("adopt reported no match at all — args passed instead of rest would make the locator the literal string \"adopt\":\n%s", out)
	}
}
