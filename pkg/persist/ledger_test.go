package persist

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

func openTestLedger(t *testing.T) (Ledger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	return l, path
}

func intentFor(fingerprint string) Entry {
	return Entry{
		Engagement:  "eng-1",
		Fingerprint: fingerprint,
		Peer:        "peer-a",
		Target:      "unit-a",
		TechniqueID: "systemd-user",
		Family:      FamilySystemdUnit,
		Values:      map[string]string{"payload": "/opt/a", "name": "qwerty1234"},
		InstalledBy: "operator-1",
	}
}

func mustAdd(t *testing.T, l Ledger, e Entry) Entry {
	t.Helper()
	got, err := l.Add(e)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	return got
}

var oneUnit = persistwire.Artefacts{
	{Kind: persistwire.KindDiscrete, Locator: "/home/u/.config/systemd/user/qwerty1234.service"},
}

// TestStatesListsExactlyTheFourConstants pins States() against the const
// block it is meant to enumerate (mirroring ruling R116's
// TestTiersListsExactlyTheThreeConstants and ruling R117's
// TestKindsListsExactlyTheNineConstants). This still cannot catch a FIFTH
// State constant added to the type without ALSO being added here — Go has
// no reflection over a type's own const declarations, the same inherent
// limit Tiers()/Kinds() already document. What it DOES close: States()
// itself drifting from the four constants that exist today — and, ranged
// over by the persistence card's PC_STATE_ACTIONS guard
// (TestEveryLedgerStateHasARenderedActionSet, static/persistcard_test.go)
// instead of that guard keeping its own hand-written copy, a State added
// to the const block AND here is picked up automatically by that test,
// with no edit to it, and fails loudly if the card's action table was not
// updated to match.
func TestStatesListsExactlyTheFourConstants(t *testing.T) {
	want := []State{StateIntent, StateInstalled, StateUnknown, StateRemoved}
	got := States()
	if len(got) != len(want) {
		t.Fatalf("States() = %v, want %v", got, want)
	}
	seen := map[State]bool{}
	for _, s := range got {
		seen[s] = true
	}
	for _, s := range want {
		if !seen[s] {
			t.Errorf("States() is missing constant %q", s)
		}
	}
}

func TestAddWritesAnIntentRowBeforeAnythingElse(t *testing.T) {
	l, path := openTestLedger(t)

	// A caller cannot skip the intent state by asking for another one: the
	// row must exist as intent before the install is attempted.
	e := intentFor("fp-1")
	e.State = StateInstalled
	added := mustAdd(t, l, e)

	if added.ID == "" {
		t.Fatal("Add returned an entry with no ID, so nothing could Confirm it")
	}
	if added.State != StateIntent {
		t.Errorf("State = %q, want %q", added.State, StateIntent)
	}

	// Read it back through a second handle on the file, so this proves the
	// row reached disk rather than being held in memory.
	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(added.ID)
	if err != nil {
		t.Fatalf("Get after Add: %v", err)
	}
	if got.State != StateIntent {
		t.Errorf("on-disk State = %q, want %q", got.State, StateIntent)
	}
	if len(got.Artefacts) != 0 {
		t.Errorf("an intent row has artefacts %v; none exist before the install answers", got.Artefacts)
	}
	if !got.InstalledAt.IsZero() {
		t.Errorf("InstalledAt = %v on an intent row; nothing is installed yet", got.InstalledAt)
	}
	if got.TechniqueID != "systemd-user" || got.Fingerprint != "fp-1" || got.Values["name"] != "qwerty1234" {
		t.Errorf("the intent row does not carry what the install was asked to do: %+v", got)
	}
}

// TestAddRefusesWhatWouldLeaveARowNobodyCanFind is the Minor (re-rated
// MUST-NOT-SHIP): the test used to check for a leftover row ONLY inside
// `if _, err := os.Stat(path); err == nil` — but CheckNewEntry refuses
// BEFORE Add's save path ever runs (ledger.go), so the ledger file is
// never created at all on a refusal, os.Stat always fails, and the row-
// count assertion inside that guard never ran. A test that cannot fail
// is an Important defect in this project; this re-opens the ledger and
// asserts on List after EVERY refusal, unconditionally, so a future
// regression that let a bad entry slip through SAVE (not merely past the
// `err == nil` check in the loop above) would actually be caught here.
// TestAddRefusesWhatWouldLeaveARowNobodyCanFind is the Minor (re-rated
// MUST-NOT-SHIP): the test used to check for a leftover row ONLY inside
// `if _, err := os.Stat(path); err == nil` — but CheckNewEntry refuses
// BEFORE Add's save path ever runs (ledger.go), so the ledger file is
// never created at all on a refusal, os.Stat always fails, and the row-
// count assertion inside that guard never ran. A test that cannot fail
// is an Important defect in this project; this re-opens the ledger and
// asserts on List after EVERY refusal, unconditionally, so a future
// regression that let a bad entry slip through SAVE (not merely past the
// `err == nil` check in the loop above) would actually be caught here.
func TestAddRefusesWhatWouldLeaveARowNobodyCanFind(t *testing.T) {
	l, path := openTestLedger(t)

	cases := map[string]func(*Entry){
		"caller-chosen ID": func(e *Entry) { e.ID = "mine" },
		"no engagement":    func(e *Entry) { e.Engagement = "" },
		"no fingerprint":   func(e *Entry) { e.Fingerprint = "" },
		"no technique":     func(e *Entry) { e.TechniqueID = "" },
	}
	for name, mutate := range cases {
		e := intentFor("fp-1")
		mutate(&e)
		if _, err := l.Add(e); err == nil {
			t.Errorf("%s: Add accepted it", name)
		}

		fresh, _, err := OpenFileLedger(path)
		if err != nil {
			t.Fatalf("%s: reopening the ledger: %v", name, err)
		}
		rows, err := fresh.List(Filter{})
		if err != nil {
			t.Fatalf("%s: List: %v", name, err)
		}
		if len(rows) != 0 {
			t.Errorf("%s: a refused Add left %d row(s) on disk — nobody could ever find or remove them", name, len(rows))
		}
	}
}

func TestAddAssignsDistinctIDs(t *testing.T) {
	l, _ := openTestLedger(t)
	a := mustAdd(t, l, intentFor("fp-1"))
	b := mustAdd(t, l, intentFor("fp-1"))
	if a.ID == b.ID {
		t.Errorf("two installs share ID %q; the second would overwrite the first's teardown record", a.ID)
	}
}

func TestConfirmMovesIntentToInstalledAndStoresArtefacts(t *testing.T) {
	l, path := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))

	arts := persistwire.Artefacts{
		{Kind: persistwire.KindDiscrete, Locator: "/home/u/.config/systemd/user/qwerty1234.service"},
		{Kind: persistwire.KindSlot, Locator: "/home/u/.bashrc", Previous: "export A=1", PreviousExisted: true},
	}
	if err := l.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateInstalled {
		t.Errorf("State = %q, want %q", got.State, StateInstalled)
	}
	if got.InstalledAt.IsZero() {
		t.Error("InstalledAt is not set after Confirm")
	}
	if !reflect.DeepEqual(got.Artefacts, arts) {
		t.Errorf("Artefacts = %+v, want %+v", got.Artefacts, arts)
	}
}

func TestConfirmRefusesAnAnswerThatCouldNotBeRemovedLater(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))

	// An installed row with nothing to remove, or with a descriptor the
	// implant would reject at revert time, is the unremovable artefact in
	// disguise. Refusing leaves the row as intent, which is still findable.
	bad := map[string]persistwire.Artefacts{
		"none":                nil,
		"no locator":          {{Kind: persistwire.KindDiscrete}},
		"discrete + previous": {{Kind: persistwire.KindDiscrete, Locator: "/x", Previous: "v", PreviousExisted: true}},
		"unknown kind":        {{Kind: "mystery", Locator: "/x"}},
	}
	for name, arts := range bad {
		if err := l.Confirm(added.ID, arts); err == nil {
			t.Errorf("%s: Confirm accepted it", name)
		}
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateIntent {
		t.Errorf("State = %q after refused Confirms, want %q", got.State, StateIntent)
	}
}

func TestConfirmOnlyAppliesToARowThatIsStillWaitingOnTheHost(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	other := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/different"}}
	if err := l.Confirm(added.ID, other); err == nil {
		t.Error("a second Confirm replaced the recorded artefacts")
	}
	if err := l.Confirm("no-such-id", oneUnit); !errors.Is(err, ErrNotFound) {
		t.Errorf("Confirm of a missing ID = %v, want ErrNotFound", err)
	}
	got, _ := l.Get(added.ID)
	if !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("artefacts changed to %+v", got.Artefacts)
	}
}

func TestMarkUnknownKeepsTheRowSoATimedOutInstallIsNotLost(t *testing.T) {
	l, path := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))

	if err := l.MarkUnknown(added.ID); err != nil {
		t.Fatalf("MarkUnknown: %v", err)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	all, err := fresh.List(Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("%d rows after MarkUnknown, want 1: the host may still carry the artefact", len(all))
	}
	got := all[0]
	if got.State != StateUnknown {
		t.Errorf("State = %q, want %q", got.State, StateUnknown)
	}
	if got.TechniqueID != "systemd-user" || got.Values["name"] != "qwerty1234" || got.Fingerprint != "fp-1" {
		t.Errorf("MarkUnknown dropped what a later removal needs: %+v", got)
	}

	// The answer can still arrive late, and then it must be recordable.
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Errorf("Confirm after MarkUnknown: %v", err)
	}
}

func TestMarkUnknownCannotDowngradeAnInstalledRow(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if err := l.MarkUnknown(added.ID); err == nil {
		t.Error("MarkUnknown accepted an installed row")
	}
	if err := l.MarkUnknown("no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkUnknown of a missing ID = %v, want ErrNotFound", err)
	}
}

// TestMarkRemovalUnverifiedMovesAnInstalledRowToUnknown pins
// MarkRemovalUnverified's whole reason to exist: unlike MarkUnknown, it
// MUST accept an installed row, because that is precisely the row Remove
// calls it on — an attempted-but-unconfirmed removal, not "no answer ever
// came". The artefacts must survive, so a later remove still has a locator.
func TestMarkRemovalUnverifiedMovesAnInstalledRowToUnknown(t *testing.T) {
	l, path := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	if err := l.MarkRemovalUnverified(added.ID); err != nil {
		t.Fatalf("MarkRemovalUnverified: %v", err)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := fresh.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateUnknown {
		t.Errorf("State = %q, want %q", got.State, StateUnknown)
	}
	if !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("Artefacts = %+v, want %+v — the locator must survive", got.Artefacts, oneUnit)
	}
}

// TestMarkRemovalUnverifiedAcceptsAnAlreadyUnknownRow covers the row
// MarkUnknownWithArtefacts leaves behind (R29/R31): it already carries
// artefacts at StateUnknown, and a second unconfirmed removal attempt on it
// must be a no-op, not a refusal.
func TestMarkRemovalUnverifiedAcceptsAnAlreadyUnknownRow(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.MarkUnknownWithArtefacts(added.ID, oneUnit); err != nil {
		t.Fatalf("MarkUnknownWithArtefacts: %v", err)
	}

	if err := l.MarkRemovalUnverified(added.ID); err != nil {
		t.Fatalf("MarkRemovalUnverified: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateUnknown {
		t.Errorf("State = %q, want %q", got.State, StateUnknown)
	}
	if !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("Artefacts = %+v, want %+v", got.Artefacts, oneUnit)
	}
}

// TestMarkRemovalUnverifiedRefusesARowThatWasNeverConfirmed: a bare intent
// row was never installed, so there is nothing an attempted removal could
// have acted on; MarkRemovalUnverified is not a generic "make this row
// unknown" escape hatch.
func TestMarkRemovalUnverifiedRefusesARowThatWasNeverConfirmed(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))

	if err := l.MarkRemovalUnverified(added.ID); err == nil {
		t.Error("MarkRemovalUnverified accepted a bare intent row")
	}
	if err := l.MarkRemovalUnverified("no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkRemovalUnverified of a missing ID = %v, want ErrNotFound", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateIntent {
		t.Errorf("a refused MarkRemovalUnverified changed State to %q", got.State)
	}
}

func TestMarkRemovedKeepsTheRecordAndStampsIt(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if err := l.MarkRemoved(added.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateRemoved || got.RemovedAt.IsZero() {
		t.Errorf("State = %q, RemovedAt = %v; want removed and stamped", got.State, got.RemovedAt)
	}
	if !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("removal discarded the artefact record: %+v", got.Artefacts)
	}

	// A retried teardown must not move the original removal time.
	first := got.RemovedAt
	if err := l.MarkRemoved(added.ID); err != nil {
		t.Fatalf("second MarkRemoved: %v", err)
	}
	again, _ := l.Get(added.ID)
	if !again.RemovedAt.Equal(first) {
		t.Errorf("RemovedAt moved from %v to %v", first, again.RemovedAt)
	}
	if err := l.MarkRemoved("no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkRemoved of a missing ID = %v, want ErrNotFound", err)
	}
}

// TestMarkRemovedRefusesABareIntentRow is the re-rated Minor: every
// sibling write (Confirm, MarkUnknown, MarkRemovalUnverified) guards
// which states it accepts; MarkRemoved did not, so a bare StateIntent
// row with no artefacts could be marked removed — erasing the one signal
// telling the operator to go look, for a row that may still be on the
// host with nothing ever recorded about where.
func TestMarkRemovedRefusesABareIntentRow(t *testing.T) {
	l, _ := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))

	if err := l.MarkRemoved(added.ID); err == nil {
		t.Fatal("MarkRemoved accepted a bare intent row")
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != StateIntent {
		t.Errorf("a refused MarkRemoved changed State to %q", got.State)
	}
}

func TestGetOfAnUnknownIDIsErrNotFound(t *testing.T) {
	l, _ := openTestLedger(t)
	if _, err := l.Get("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v, want ErrNotFound", err)
	}
}

func TestSecretValuesAreNeverPersisted(t *testing.T) {
	const secret = "hunter2-correct-horse"
	tq := Technique{
		ID: "with-secret", Executor: "x-exec", Scope: ScopeRoot,
		Params: []Param{
			{Name: "payload", Kind: KindPath, Required: true},
			{Name: "token", Kind: KindName, Required: true, Secret: true},
		},
	}
	resolved, err := Resolve(tq, map[string]string{"payload": "/opt/a", "token": secret}, testKey)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	l, path := openTestLedger(t)
	e := intentFor("fp-1")
	e.TechniqueID = resolved.TechniqueID
	e.Values = resolved.Values
	added := mustAdd(t, l, e)
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Error("the secret value is in the ledger file")
	}
}

func TestAddRefusesAValueTheCatalogueCallsSecret(t *testing.T) {
	// Resolve already keeps secrets out of Values, but Entry.Values is a map
	// anyone can fill. The ledger holds the only teardown record, so it must
	// not become the place a secret ends up on disk if a caller bypasses
	// Resolve.
	const secret = "hunter2-correct-horse"
	prev := techniqueByID
	techniqueByID = func(id string) (Technique, bool) {
		if id != "with-secret" {
			return prev(id)
		}
		return Technique{ID: id, Params: []Param{
			{Name: "payload", Kind: KindPath},
			{Name: "token", Kind: KindName, Secret: true},
		}}, true
	}
	t.Cleanup(func() { techniqueByID = prev })

	l, path := openTestLedger(t)
	e := intentFor("fp-1")
	e.TechniqueID = "with-secret"
	e.Values = map[string]string{"payload": "/opt/a", "token": secret}
	_, err := l.Add(e)
	if err == nil {
		t.Fatal("Add accepted a value for a Secret param")
	}
	if strings.Contains(err.Error(), secret) {
		t.Error("the error message repeats the secret")
	}
	if raw, rerr := os.ReadFile(path); rerr == nil && strings.Contains(string(raw), secret) {
		t.Error("the secret reached the ledger file")
	}
}

func TestLedgerSurvivesReopen(t *testing.T) {
	l, path := openTestLedger(t)
	a := mustAdd(t, l, intentFor("fp-1"))
	b := mustAdd(t, l, intentFor("fp-2"))
	if err := l.Confirm(a.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if err := l.MarkUnknown(b.ID); err != nil {
		t.Fatalf("MarkUnknown: %v", err)
	}
	before, err := l.List(Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	reopened, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	after, err := reopened.List(Filter{})
	if err != nil {
		t.Fatalf("List after reopen: %v", err)
	}
	if len(after) != 2 || !reflect.DeepEqual(before, after) {
		t.Errorf("rows changed across reopen:\n before %+v\n after  %+v", before, after)
	}
}

func TestNonUTF8BytesInAnArtefactSurviveAWriteAndReopenByteForByte(t *testing.T) {
	// Previous is the only copy of what a slot held, and real values are not
	// always UTF-8: a Latin-1 comment in authorized_keys, an unpaired UTF-16
	// surrogate in a registry value. encoding/json would swap these for U+FFFD
	// without an error, so the ledger must store the descriptor, not marshal
	// the struct.
	arts := persistwire.Artefacts{
		{
			Kind:            persistwire.KindSlot,
			Locator:         "/home/u/.ssh/authorized_keys\xff",
			Previous:        "ssh-ed25519 AAAAC3Nz user@caf\xe9 \xed\xa0\x80 \x00\xfe",
			PreviousExisted: true,
		},
	}

	l, path := openTestLedger(t)
	added := mustAdd(t, l, intentFor("fp-1"))
	if err := l.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	reopened, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := reopened.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Artefacts) != 1 {
		t.Fatalf("got %d artefacts, want 1", len(got.Artefacts))
	}
	if got.Artefacts[0].Previous != arts[0].Previous {
		t.Errorf("Previous = %q, want %q", got.Artefacts[0].Previous, arts[0].Previous)
	}
	if got.Artefacts[0].Locator != arts[0].Locator {
		t.Errorf("Locator = %q, want %q", got.Artefacts[0].Locator, arts[0].Locator)
	}
	if !got.Artefacts[0].PreviousExisted {
		t.Error("PreviousExisted lost")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if strings.ContainsRune(string(raw), '\uFFFD') {
		t.Error("the ledger file contains U+FFFD, so a lossy encoding was used somewhere")
	}
}

func TestListFiltersByFingerprintAndState(t *testing.T) {
	l, _ := openTestLedger(t)
	a := mustAdd(t, l, intentFor("fp-1"))
	b := mustAdd(t, l, intentFor("fp-1"))
	c := mustAdd(t, l, intentFor("fp-2"))
	other := intentFor("fp-1")
	other.Engagement = "eng-2"
	d := mustAdd(t, l, other)

	if err := l.Confirm(a.ID, oneUnit); err != nil {
		t.Fatal(err)
	}
	if err := l.MarkUnknown(b.ID); err != nil {
		t.Fatal(err)
	}
	if err := l.Confirm(c.ID, oneUnit); err != nil {
		t.Fatal(err)
	}

	ids := func(f Filter) []string {
		t.Helper()
		rows, err := l.List(f)
		if err != nil {
			t.Fatalf("List(%+v): %v", f, err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}

	if got := ids(Filter{}); !reflect.DeepEqual(got, []string{a.ID, b.ID, c.ID, d.ID}) {
		t.Errorf("no filter = %v, want every row in the order added", got)
	}
	if got := ids(Filter{Fingerprint: "fp-1"}); !reflect.DeepEqual(got, []string{a.ID, b.ID, d.ID}) {
		t.Errorf("fingerprint fp-1 = %v", got)
	}
	if got := ids(Filter{Fingerprint: "fp-1", States: []State{StateInstalled}}); !reflect.DeepEqual(got, []string{a.ID}) {
		t.Errorf("fp-1 installed = %v", got)
	}
	if got := ids(Filter{States: []State{StateInstalled, StateUnknown}}); !reflect.DeepEqual(got, []string{a.ID, b.ID, c.ID}) {
		t.Errorf("installed or unknown = %v", got)
	}
	if got := ids(Filter{Engagement: "eng-2"}); !reflect.DeepEqual(got, []string{d.ID}) {
		t.Errorf("engagement eng-2 = %v", got)
	}
	if got := ids(Filter{Fingerprint: "fp-3"}); len(got) != 0 {
		t.Errorf("unmatched fingerprint = %v, want none", got)
	}
}

func TestAnUnreadableLedgerIsNeverOverwritten(t *testing.T) {
	// A write over a file we failed to parse would replace every other
	// engagement's teardown records with one row.
	path := filepath.Join(t.TempDir(), "persistence.json")
	garbage := []byte(`{"rows": [ not json`)
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	l, damaged, err := OpenFileLedger(path)
	if err == nil {
		t.Error("OpenFileLedger accepted a file it cannot parse")
	}
	if l != nil || damaged != nil {
		t.Errorf("a failed open returned a ledger (%v) or a damage report (%v)", l, damaged)
	}
	if got, _ := os.ReadFile(path); !reflect.DeepEqual(got, garbage) {
		t.Error("the unparsable file was modified")
	}
}

func TestDefaultFileLedgerPathIsUnderTheRaccoonsDenDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// USERPROFILE as well, because os.UserHomeDir reads a DIFFERENT
	// variable per platform and this test used to override only unix's.
	// Measured on a Windows host (Ruling R89): it failed there with the
	// real profile path, which is the function behaving correctly and the
	// test asserting a unix-only assumption. DefaultFileLedgerPath itself
	// needed no change.
	t.Setenv("USERPROFILE", home)
	got, err := DefaultFileLedgerPath()
	if err != nil {
		t.Fatalf("DefaultFileLedgerPath: %v", err)
	}
	if want := filepath.Join(home, ".raccoons-den", "persistence.json"); got != want {
		t.Errorf("path = %q, want %q", got, want)
	}
}

// damagedFile writes a ledger holding one good installed row and the given
// extra raw rows, and returns the good entry's ID.
func damagedFile(t *testing.T, extra ...string) (path, goodID string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "persistence.json")
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	good := mustAdd(t, l, intentFor("fp-good"))
	if err := l.Confirm(good.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Splice the damaged rows in after the good one, as a list element each.
	body := strings.TrimSpace(string(raw))
	body = strings.TrimSuffix(body, "]")
	for _, x := range extra {
		body += ",\n" + x
	}
	body += "\n]"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, good.ID
}

const badDescriptorRow = `{"id":"badrow1","engagement":"eng-1","fingerprint":"fp-bad","technique_id":"systemd-user","artefacts":"not!base64","state":"installed"}`

func TestAnUnreadableRowDoesNotBlockTheReadableOnes(t *testing.T) {
	path, goodID := damagedFile(t, badDescriptorRow)

	l, damaged, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v; damage must not be the error", err)
	}
	if damaged == nil {
		t.Fatal("no damage report for a file with an unreadable row")
	}
	if l == nil {
		t.Fatal("no Ledger returned: one bad row must not stop remove reaching the good ones")
	}
	if len(damaged.Rows) != 1 || damaged.Rows[0].ID != "badrow1" || damaged.Rows[0].Reason == "" {
		t.Errorf("damage report = %+v, want badrow1 with a reason", damaged.Rows)
	}
	if !strings.Contains(damaged.Error(), "badrow1") {
		t.Errorf("error text %q does not name the row", damaged.Error())
	}

	rows, err := l.List(Filter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != goodID {
		t.Fatalf("List = %+v, want only the good row %s", rows, goodID)
	}
	if !reflect.DeepEqual(rows[0].Artefacts, oneUnit) {
		t.Errorf("the good row's artefacts = %+v", rows[0].Artefacts)
	}

	again, err := l.Unreadable()
	if err != nil || len(again) != 1 || again[0].ID != "badrow1" {
		t.Errorf("Unreadable() = %+v, %v", again, err)
	}

	// Naming the bad row is "we have a record we cannot read", not "no
	// record", and no mutation may be applied to it.
	if _, err := l.Get("badrow1"); !errors.Is(err, ErrUnreadable) || errors.Is(err, ErrNotFound) {
		t.Errorf("Get(bad) = %v, want ErrUnreadable and not ErrNotFound", err)
	}
	if err := l.Confirm("badrow1", oneUnit); !errors.Is(err, ErrUnreadable) {
		t.Errorf("Confirm(bad) = %v, want ErrUnreadable", err)
	}
	if err := l.MarkRemoved("badrow1"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("MarkRemoved(bad) = %v, want ErrUnreadable", err)
	}
	if err := l.MarkUnknown("badrow1"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("MarkUnknown(bad) = %v, want ErrUnreadable", err)
	}
}

func TestEveryKindOfDamageIsReportedByPositionAndNeverBlocksTheGoodRow(t *testing.T) {
	path, goodID := damagedFile(t,
		badDescriptorRow, // index 1
		`{"id":"newer","engagement":"e","fingerprint":"f","technique_id":"t","state":"installed","from_the_future":true}`, // 2
		`{"engagement":"e","fingerprint":"f","technique_id":"t","state":"installed"}`,                                     // 3: no id
		`7`, // 4: not a row at all
	)
	l, damaged, err := OpenFileLedger(path)
	if err != nil || damaged == nil {
		t.Fatalf("OpenFileLedger error = %v, damage = %v; want no error and a damage report", err, damaged)
	}
	var idx []int
	for _, r := range damaged.Rows {
		idx = append(idx, r.Index)
		if r.Reason == "" {
			t.Errorf("row %d has no reason", r.Index)
		}
	}
	if !reflect.DeepEqual(idx, []int{1, 2, 3, 4}) {
		t.Errorf("damaged indexes = %v, want [1 2 3 4]", idx)
	}
	rows, _ := l.List(Filter{})
	if len(rows) != 1 || rows[0].ID != goodID {
		t.Errorf("List = %+v, want only %s", rows, goodID)
	}
}

func TestUnreadableRowsSurviveALaterWriteInPlace(t *testing.T) {
	// A rewrite that dropped a damaged row would turn "a record we cannot
	// read" into "no record", which is the failure the ledger exists to
	// prevent. A newer version's row must also come back out unshed.
	newer := `{"id":"newer","engagement":"e","fingerprint":"f","technique_id":"t","state":"installed","from_the_future":true}`
	path, goodID := damagedFile(t, badDescriptorRow, newer)

	l, _, _ := OpenFileLedger(path)
	added := mustAdd(t, l, intentFor("fp-2"))
	if err := l.MarkRemoved(goodID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"badrow1", "not!base64", "from_the_future"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("after a write the file no longer contains %q", want)
		}
	}

	reopened, damaged, err := OpenFileLedger(path)
	if err != nil || damaged == nil || len(damaged.Rows) != 2 {
		t.Errorf("reopen after write: error = %v, damage = %v, want 2 damaged rows", err, damaged)
	}
	got, _ := reopened.Get(added.ID)
	if got.State != StateIntent {
		t.Errorf("the row added to a damaged ledger is %q", got.State)
	}
	// Order is part of the record: the damaged rows stay where they were.
	var order []string
	var all []json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		var id struct{ ID string }
		_ = json.Unmarshal(r, &id)
		order = append(order, id.ID)
	}
	if len(order) != 4 || order[0] != goodID || order[1] != "badrow1" || order[2] != "newer" || order[3] != added.ID {
		t.Errorf("row order = %v", order)
	}
}

func TestDamageThatAppearsAfterOpenIsStillReported(t *testing.T) {
	l, path := openTestLedger(t)
	mustAdd(t, l, intentFor("fp-1"))
	if bad, err := l.Unreadable(); err != nil || len(bad) != 0 {
		t.Fatalf("clean ledger: Unreadable() = %+v, %v", bad, err)
	}
	raw, _ := os.ReadFile(path)
	body := strings.TrimSuffix(strings.TrimSpace(string(raw)), "]") + ",\n" + badDescriptorRow + "\n]"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bad, err := l.Unreadable()
	if err != nil || len(bad) != 1 || bad[0].ID != "badrow1" {
		t.Errorf("Unreadable() = %+v, %v; the handle was opened before the damage", bad, err)
	}
	if rows, _ := l.List(Filter{}); len(rows) != 1 {
		t.Errorf("List = %d rows, want the 1 readable one", len(rows))
	}
}

func TestACleanLedgerOpensWithNoError(t *testing.T) {
	path, _ := damagedFile(t)
	l, damaged, err := OpenFileLedger(path)
	if err != nil || damaged != nil || l == nil {
		t.Errorf("clean ledger: ledger %v, damage %v, error %v; want a ledger and neither", l, damaged, err)
	}
}

func TestOpenSeparatesAFailureToOpenFromDamageToRows(t *testing.T) {
	// The two outcomes need different handling: failure means stop, damage
	// means carry on with the readable rows and tell the operator. They are
	// separate results so that `if err != nil { return err }` is correct and
	// still cannot swallow the damage.
	notAList := filepath.Join(t.TempDir(), "persistence.json")
	if err := os.WriteFile(notAList, []byte(`{"id":"this is an object, not a list"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	l, damaged, err := OpenFileLedger(notAList)
	if err == nil || l != nil || damaged != nil {
		t.Errorf("not a list: ledger %v, damage %v, error %v; want nil, nil, error", l, damaged, err)
	}

	oneBad, _ := damagedFile(t, badDescriptorRow)
	l, damaged, err = OpenFileLedger(oneBad)
	if err != nil {
		t.Errorf("one bad row: error %v; damage is not an open failure", err)
	}
	if l == nil {
		t.Error("one bad row: no ledger")
	}
	if damaged == nil || len(damaged.Rows) != 1 {
		t.Errorf("one bad row: damage = %v, want one row", damaged)
	}
	if l != nil {
		if rows, _ := l.List(Filter{}); len(rows) != 1 {
			t.Errorf("one bad row: List returned %d rows, want the 1 good one", len(rows))
		}
	}
}

func TestAddRefusesAnyStringThatEncodingJSONWouldSilentlyRewrite(t *testing.T) {
	// json.Marshal swaps an invalid byte for U+FFFD without an error. A Linux
	// path can legitimately hold such a byte, so a stored Values["payload"]
	// would differ from what was installed and remove would look in the wrong
	// place. These are identifiers the console builds, so refusing is right.
	bad := "/opt/\xff\xfe-payload"
	cases := map[string]func(*Entry){
		"Values value": func(e *Entry) { e.Values["payload"] = bad },
		"Values key":   func(e *Entry) { e.Values[bad] = "x" },
		"Peer":         func(e *Entry) { e.Peer = bad },
		"Target":       func(e *Entry) { e.Target = bad },
		"Fingerprint":  func(e *Entry) { e.Fingerprint = bad },
		"InstalledBy":  func(e *Entry) { e.InstalledBy = bad },
		"TechniqueID":  func(e *Entry) { e.TechniqueID = bad },
		"Engagement":   func(e *Entry) { e.Engagement = bad },
		"Family":       func(e *Entry) { e.Family = Family(bad) },
	}
	for name, mutate := range cases {
		l, _ := openTestLedger(t)
		e := intentFor("fp-1")
		mutate(&e)
		if _, err := l.Add(e); err == nil {
			t.Errorf("%s: Add accepted invalid UTF-8, which would be stored as U+FFFD", name)
		}
		if rows, _ := l.List(Filter{}); len(rows) != 0 {
			t.Errorf("%s: a refused Add left %d rows behind", name, len(rows))
		}
	}
}

func TestTwoHandlesOnOnePathDoNotLoseARow(t *testing.T) {
	// Two console processes share nothing but the file. Each Add is a
	// read-modify-write, so without a cross-handle lock a writer landing
	// between another's load and rename drops that writer's intent row, and
	// with randomised names nothing can ever find the persistence again.
	path := filepath.Join(t.TempDir(), "persistence.json")
	a, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}

	const perHandle = 25
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		ids  = map[string]bool{}
		errs []error
	)
	for h, l := range []Ledger{a, b} {
		for i := 0; i < perHandle; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e := intentFor("fp-" + string(rune('a'+h)))
				added, err := l.Add(e)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
					return
				}
				ids[added.ID] = true
			}()
		}
	}
	wg.Wait()
	for _, err := range errs {
		t.Errorf("Add failed under contention: %v", err)
	}

	fresh, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := fresh.List(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	onDisk := map[string]bool{}
	for _, r := range rows {
		onDisk[r.ID] = true
	}
	for id := range ids {
		if !onDisk[id] {
			t.Errorf("row %s was acknowledged by Add and is not in the file", id)
		}
	}
	if len(rows) != 2*perHandle {
		t.Errorf("file holds %d rows, want %d", len(rows), 2*perHandle)
	}
	if left, _ := filepath.Glob(path + "*.tmp"); len(left) != 0 {
		t.Errorf("temp files left behind: %v", left)
	}
}

func TestAReadableRowThatNoFilterCouldMatchIsReportedNotSilentlyDropped(t *testing.T) {
	// A row that parses but that no Filter{States: ...} or fingerprint match
	// can select would be persistence remove never sees. "instaled" is the
	// realistic way this happens.
	cases := map[string]string{
		"typo in state":      `{"id":"typo","engagement":"eng-1","fingerprint":"fp-x","technique_id":"systemd-user","state":"instaled"}`,
		"empty state":        `{"id":"nostate","engagement":"eng-1","fingerprint":"fp-x","technique_id":"systemd-user","state":""}`,
		"missing state":      `{"id":"nostate","engagement":"eng-1","fingerprint":"fp-x","technique_id":"systemd-user"}`,
		"empty fingerprint":  `{"id":"nofp","engagement":"eng-1","fingerprint":"","technique_id":"systemd-user","state":"installed"}`,
		"empty engagement":   `{"id":"noeng","engagement":"","fingerprint":"fp-x","technique_id":"systemd-user","state":"installed"}`,
		"empty technique id": `{"id":"notech","engagement":"eng-1","fingerprint":"fp-x","technique_id":"","state":"installed"}`,
	}
	for name, rawRow := range cases {
		t.Run(name, func(t *testing.T) {
			path, goodID := damagedFile(t, rawRow)
			l, damaged, err := OpenFileLedger(path)
			if err != nil {
				t.Fatalf("OpenFileLedger: %v", err)
			}
			if damaged == nil || len(damaged.Rows) != 1 {
				t.Fatalf("damage = %v, want exactly the one unactionable row reported", damaged)
			}
			if damaged.Rows[0].Index != 1 {
				t.Errorf("reported at index %d, want 1", damaged.Rows[0].Index)
			}
			rows, _ := l.List(Filter{})
			if len(rows) != 1 || rows[0].ID != goodID {
				t.Errorf("List = %+v, want only the good row", rows)
			}
			if _, err := l.Get(damaged.Rows[0].ID); !errors.Is(err, ErrUnreadable) {
				t.Errorf("Get of the bad row = %v, want ErrUnreadable", err)
			}

			// A later write must keep it where it was.
			if err := l.MarkRemoved(goodID); err != nil {
				t.Fatal(err)
			}
			_, again, err := OpenFileLedger(path)
			if err != nil || again == nil || len(again.Rows) != 1 || again.Rows[0].ID != damaged.Rows[0].ID {
				t.Errorf("after a rewrite, damage = %v, error %v; the row should still be there, still reported", again, err)
			}
		})
	}
}

func TestEveryRealStateIsReadable(t *testing.T) {
	// The other side of the check above: tightening state must not reject
	// the four states the ledger itself writes.
	var extra []string
	for i, s := range []State{StateIntent, StateInstalled, StateUnknown, StateRemoved} {
		extra = append(extra, `{"id":"s`+string(rune('0'+i))+`","engagement":"e","fingerprint":"f","technique_id":"t","state":"`+string(s)+`"}`)
	}
	path, _ := damagedFile(t, extra...)
	_, damaged, err := OpenFileLedger(path)
	if err != nil || damaged != nil {
		t.Errorf("damage %v, error %v; every state the ledger writes must read back", damaged, err)
	}
}
