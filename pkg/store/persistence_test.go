//go:build !nosqlite

package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

func openLedger(t *testing.T, s *Store) persist.Ledger {
	t.Helper()
	l, damage, err := s.PersistLedger()
	if err != nil {
		t.Fatalf("PersistLedger: %v", err)
	}
	if damage != nil {
		t.Fatalf("unexpected damage on a clean store: %v", damage)
	}
	return l
}

func persistIntent(engagement, fingerprint string) persist.Entry {
	return persist.Entry{
		Engagement:  engagement,
		Fingerprint: fingerprint,
		Peer:        "peer-a",
		Target:      "unit-a",
		TechniqueID: "systemd-user",
		Family:      persist.FamilySystemdUnit,
		Values:      map[string]string{"payload": "/opt/a", "name": "qwerty1234"},
		InstalledBy: "operator-1",
	}
}

func mustAddEntry(t *testing.T, l persist.Ledger, e persist.Entry) persist.Entry {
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

// insertRaw writes a row around the ledger, the way an older or newer version,
// or someone with sqlite3 and the key, could leave one.
func insertRaw(t *testing.T, s *Store, id, engagement, fingerprint, technique, state, params, artefacts, installedAt string) {
	t.Helper()
	_, err := s.db.Exec(`INSERT INTO persistence
		(id, engagement, fingerprint, technique_id, state, params, artefacts, installed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, engagement, fingerprint, technique, state, params, artefacts, installedAt)
	if err != nil {
		t.Fatalf("insert raw row %s: %v", id, err)
	}
}

func rowCount(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM persistence`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func TestPersistenceRowRoundTrip(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)

	added := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	if added.ID == "" || added.State != persist.StateIntent {
		t.Fatalf("Add = %+v, want an assigned ID and intent", added)
	}

	// Previous is the only copy of what a slot held, and it is not UTF-8 here:
	// the descriptor must carry it byte for byte.
	arts := persistwire.Artefacts{
		{Kind: persistwire.KindDiscrete, Locator: "/home/u/\xff\xfe.service"},
		{Kind: persistwire.KindSlot, Locator: "/home/u/.ssh/authorized_keys", Previous: "ssh-rsa \xff\xfe old-key\n", PreviousExisted: true},
	}
	if err := l.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != persist.StateInstalled {
		t.Errorf("state = %q, want installed", got.State)
	}
	if !reflect.DeepEqual(got.Artefacts, arts) {
		t.Errorf("artefacts changed on the way through the DB:\n got %#v\nwant %#v", got.Artefacts, arts)
	}
	if got.InstalledAt.IsZero() || time.Since(got.InstalledAt) > time.Minute {
		t.Errorf("InstalledAt = %v, want about now", got.InstalledAt)
	}
	want := persistIntent("eng-1", "fp-1")
	if got.Engagement != want.Engagement || got.Fingerprint != want.Fingerprint || got.Peer != want.Peer ||
		got.Target != want.Target || got.TechniqueID != want.TechniqueID || got.Family != want.Family ||
		got.InstalledBy != want.InstalledBy || !reflect.DeepEqual(got.Values, want.Values) {
		t.Errorf("fields changed on the way through the DB: %+v", got)
	}

	// What is on disk is the encoded descriptor, not a marshalled Artefacts.
	var stored string
	if err := s.db.QueryRow(`SELECT artefacts FROM persistence WHERE id = ?`, added.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != arts.Encode() {
		t.Errorf("stored artefacts = %q, want the Encode() descriptor %q", stored, arts.Encode())
	}
}

func TestPersistenceSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	l := openLedger(t, s)
	a := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	if err := l.Confirm(a.ID, oneUnit); err != nil {
		t.Fatal(err)
	}
	s.Close(true)

	s2, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s2.Close(false) })
	got, err := openLedger(t, s2).Get(a.ID)
	if err != nil {
		t.Fatalf("Get after reopen: %v", err)
	}
	if got.State != persist.StateInstalled || !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("after reopen = %+v", got)
	}
}

func TestListByFingerprintAndState(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)

	a := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	b := mustAddEntry(t, l, persistIntent("eng-1", "fp-2"))
	c := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	for _, id := range []string{a.ID, b.ID} {
		if err := l.Confirm(id, oneUnit); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.MarkRemoved(a.ID); err != nil {
		t.Fatal(err)
	}

	ids := func(f persist.Filter) []string {
		t.Helper()
		es, err := l.List(f)
		if err != nil {
			t.Fatalf("List(%+v): %v", f, err)
		}
		var out []string
		for _, e := range es {
			out = append(out, e.ID)
		}
		return out
	}

	if got, want := ids(persist.Filter{}), []string{a.ID, b.ID, c.ID}; !reflect.DeepEqual(got, want) {
		t.Errorf("all = %v, want %v in insertion order", got, want)
	}
	if got, want := ids(persist.Filter{Fingerprint: "fp-1"}), []string{a.ID, c.ID}; !reflect.DeepEqual(got, want) {
		t.Errorf("fp-1 = %v, want %v", got, want)
	}
	if got, want := ids(persist.Filter{States: []persist.State{persist.StateInstalled}}), []string{b.ID}; !reflect.DeepEqual(got, want) {
		t.Errorf("installed = %v, want %v", got, want)
	}
	if got, want := ids(persist.Filter{Fingerprint: "fp-1", States: []persist.State{persist.StateIntent, persist.StateRemoved}}), []string{a.ID, c.ID}; !reflect.DeepEqual(got, want) {
		t.Errorf("fp-1 intent|removed = %v, want %v", got, want)
	}
	if got := ids(persist.Filter{Engagement: "eng-other"}); len(got) != 0 {
		t.Errorf("another engagement = %v, want none", got)
	}
}

// Review Focus 3. Two engagements can install the same technique on the same
// host. If (engagement, fingerprint, technique_id) were unique, the second
// install would either fail or replace the first's teardown record, and the
// first engagement's artefact would be on the host with nothing to remove it.
func TestTwoEngagementsOnTheSameHostCoexist(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)

	a := mustAddEntry(t, l, persistIntent("eng-a", "fp-shared"))
	b := mustAddEntry(t, l, persistIntent("eng-b", "fp-shared"))
	if a.ID == b.ID {
		t.Fatalf("both installs got ID %s", a.ID)
	}
	for _, id := range []string{a.ID, b.ID} {
		if err := l.Confirm(id, oneUnit); err != nil {
			t.Fatalf("Confirm %s: %v", id, err)
		}
	}

	rows, err := l.List(persist.Filter{Fingerprint: "fp-shared"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows for the shared host, want 2", len(rows))
	}

	if err := l.MarkRemoved(a.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}
	gotA, _ := l.Get(a.ID)
	gotB, _ := l.Get(b.ID)
	if gotA.State != persist.StateRemoved {
		t.Errorf("eng-a = %s, want removed", gotA.State)
	}
	if gotB.State != persist.StateInstalled {
		t.Errorf("eng-b = %s, want still installed: removing one engagement's install must not touch the other's", gotB.State)
	}

	// The same engagement installing again after a removal is a third row, not
	// a replacement of the first: removed rows are history.
	again := mustAddEntry(t, l, persistIntent("eng-a", "fp-shared"))
	all, _ := l.List(persist.Filter{Fingerprint: "fp-shared"})
	if len(all) != 3 || again.ID == a.ID {
		t.Errorf("after a reinstall there are %d rows, want 3", len(all))
	}
	if g, _ := l.Get(a.ID); g.State != persist.StateRemoved {
		t.Errorf("the reinstall changed the earlier row to %s", g.State)
	}
}

func TestPersistenceLifecycleMatchesTheFileLedger(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)

	// Add forces intent and assigns the ID.
	e := persistIntent("eng-1", "fp-1")
	e.State = persist.StateInstalled
	added := mustAddEntry(t, l, e)
	if added.State != persist.StateIntent {
		t.Errorf("state = %s, want intent regardless of the caller", added.State)
	}
	withID := persistIntent("eng-1", "fp-1")
	withID.ID = "mine"
	if _, err := l.Add(withID); err == nil {
		t.Error("Add accepted a caller-chosen ID")
	}

	// Confirm with nothing has nothing for remove to act on.
	if err := l.Confirm(added.ID, nil); err == nil {
		t.Error("Confirm accepted an empty artefact list")
	}
	if g, _ := l.Get(added.ID); g.State != persist.StateIntent {
		t.Errorf("a refused Confirm moved the row to %s", g.State)
	}

	if err := l.MarkUnknown(added.ID); err != nil {
		t.Fatalf("MarkUnknown: %v", err)
	}
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("late answer on an unknown row: %v", err)
	}
	// A second answer must not replace the first.
	other := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/elsewhere"}}
	if err := l.Confirm(added.ID, other); err == nil {
		t.Error("a second Confirm replaced the first answer")
	}
	if err := l.MarkUnknown(added.ID); err == nil {
		t.Error("an installed row became unknown")
	}
	if g, _ := l.Get(added.ID); !reflect.DeepEqual(g.Artefacts, oneUnit) {
		t.Errorf("artefacts = %v, want the first answer", g.Artefacts)
	}

	if err := l.MarkRemoved(added.ID); err != nil {
		t.Fatal(err)
	}
	first, _ := l.Get(added.ID)
	time.Sleep(2 * time.Millisecond)
	if err := l.MarkRemoved(added.ID); err != nil {
		t.Fatalf("retried MarkRemoved: %v", err)
	}
	second, _ := l.Get(added.ID)
	if first.RemovedAt.IsZero() || !first.RemovedAt.Equal(second.RemovedAt) {
		t.Errorf("RemovedAt moved on retry: %v -> %v", first.RemovedAt, second.RemovedAt)
	}

	// Removed rows are history, not deleted.
	if n := rowCount(t, s); n != 1 {
		t.Errorf("rows = %d, want the removed row kept", n)
	}

	for name, err := range map[string]error{
		"Confirm":     l.Confirm("nope", oneUnit),
		"MarkUnknown": l.MarkUnknown("nope"),
		"MarkRemoved": l.MarkRemoved("nope"),
	} {
		if !errors.Is(err, persist.ErrNotFound) {
			t.Errorf("%s of a missing ID = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := l.Get("nope"); !errors.Is(err, persist.ErrNotFound) {
		t.Errorf("Get of a missing ID = %v, want ErrNotFound", err)
	}
}

// TestMarkRemovedRefusesABareIntentRow mirrors the file ledger's own
// identical fix (pkg/persist/ledger_test.go) — the re-rated Minor: every
// sibling write (Confirm, MarkUnknown, MarkRemovalUnverified) guards
// which states it accepts; MarkRemoved did not, so a bare StateIntent row
// with no artefacts could be marked removed, erasing the one signal
// telling the operator to go look. The two backends must not disagree
// about which rows accept this.
func TestMarkRemovedRefusesABareIntentRow(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)
	added := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))

	if err := l.MarkRemoved(added.ID); err == nil {
		t.Fatal("MarkRemoved accepted a bare intent row")
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != persist.StateIntent {
		t.Errorf("a refused MarkRemoved changed State to %q", got.State)
	}
}

// TestMarkUnknownWithArtefactsRecordsThemWithoutConfirming is Ruling R31's
// store-backed coverage: MarkUnknownWithArtefacts must behave exactly like
// the file ledger's (pkg/persist/ledger.go) — the row ends at StateUnknown,
// carrying the artefacts, never StateInstalled — and share Confirm's and
// MarkUnknown's own guard, so the three answers cannot disagree about which
// rows accept them. The compiler already proves persistLedger HAS this
// method (it is required on the Ledger interface now); this proves it
// BEHAVES correctly.
func TestMarkUnknownWithArtefactsRecordsThemWithoutConfirming(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)
	added := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))

	partial := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/partial.service"}}
	if err := l.MarkUnknownWithArtefacts(added.ID, partial); err != nil {
		t.Fatalf("MarkUnknownWithArtefacts: %v", err)
	}

	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != persist.StateUnknown {
		t.Errorf("state = %q, want %q: a failed install must never read as a confirmed success", got.State, persist.StateUnknown)
	}
	if !reflect.DeepEqual(got.Artefacts, partial) {
		t.Errorf("artefacts = %#v, want %#v — remove has nothing to act on otherwise", got.Artefacts, partial)
	}
	if !got.InstalledAt.IsZero() {
		t.Errorf("InstalledAt = %v, want zero: this was never confirmed as a success", got.InstalledAt)
	}

	// A real answer can still land on top of an unknown-with-artefacts row,
	// the same as it can on a plain MarkUnknown row.
	full := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/full.service"}}
	if err := l.Confirm(added.ID, full); err != nil {
		t.Fatalf("Confirm after MarkUnknownWithArtefacts: %v", err)
	}
	if g, _ := l.Get(added.ID); g.State != persist.StateInstalled || !reflect.DeepEqual(g.Artefacts, full) {
		t.Errorf("after the late Confirm = %+v, want installed with %v", g, full)
	}

	// Once a row is no longer intent or unknown, it refuses — an installed
	// row must never be downgraded to carrying a different, stale artefact.
	if err := l.MarkUnknownWithArtefacts(added.ID, partial); err == nil {
		t.Error("MarkUnknownWithArtefacts accepted an installed row")
	}
	if g, _ := l.Get(added.ID); g.State != persist.StateInstalled || !reflect.DeepEqual(g.Artefacts, full) {
		t.Errorf("a refused MarkUnknownWithArtefacts changed the row: %+v", g)
	}

	if err := l.MarkUnknownWithArtefacts("nope", partial); !errors.Is(err, persist.ErrNotFound) {
		t.Errorf("MarkUnknownWithArtefacts of a missing ID = %v, want ErrNotFound", err)
	}
	if err := l.MarkUnknownWithArtefacts(mustAddEntry(t, l, persistIntent("eng-1", "fp-2")).ID, nil); err == nil {
		t.Error("MarkUnknownWithArtefacts accepted an empty artefact list — remove would have nothing to act on")
	}
}

// TestMarkRemovalUnverifiedMovesAnInstalledRowToUnknown is Ruling R35's
// store-backed coverage: MarkRemovalUnverified must behave exactly like the
// file ledger's (pkg/persist/ledger.go) — an installed row moves to
// StateUnknown with its artefacts intact, an already-unknown row accepts it
// too (idempotent), and a row that was never confirmed at all refuses it
// without being mutated. The compiler already proves persistLedger HAS this
// method (it is required on the Ledger interface now); this proves it
// BEHAVES correctly — nothing before this test ever invoked the store
// backend's implementation at all.
func TestMarkRemovalUnverifiedMovesAnInstalledRowToUnknown(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)
	added := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	if err := l.MarkRemovalUnverified(added.ID); err != nil {
		t.Fatalf("MarkRemovalUnverified: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != persist.StateUnknown {
		t.Errorf("state = %q, want %q: an unverified removal is not a removal", got.State, persist.StateUnknown)
	}
	if !reflect.DeepEqual(got.Artefacts, oneUnit) {
		t.Errorf("artefacts = %#v, want %#v — a later remove must still have a locator", got.Artefacts, oneUnit)
	}

	// Idempotent: a row MarkUnknownWithArtefacts already left at
	// StateUnknown accepts a second unconfirmed removal attempt too.
	if err := l.MarkRemovalUnverified(added.ID); err != nil {
		t.Fatalf("MarkRemovalUnverified on an already-unknown row: %v", err)
	}
	if g, err := l.Get(added.ID); err != nil || g.State != persist.StateUnknown || !reflect.DeepEqual(g.Artefacts, oneUnit) {
		t.Errorf("after the second MarkRemovalUnverified = %+v, %v", g, err)
	}

	// A bare intent row was never confirmed, so there is nothing an
	// attempted removal could have acted on; the guard must refuse it
	// without touching the row.
	bare := mustAddEntry(t, l, persistIntent("eng-1", "fp-2"))
	if err := l.MarkRemovalUnverified(bare.ID); err == nil {
		t.Error("MarkRemovalUnverified accepted a bare intent row")
	}
	if g, err := l.Get(bare.ID); err != nil || g.State != persist.StateIntent {
		t.Errorf("a refused MarkRemovalUnverified changed the row: %+v, %v", g, err)
	}

	if err := l.MarkRemovalUnverified("nope"); !errors.Is(err, persist.ErrNotFound) {
		t.Errorf("MarkRemovalUnverified of a missing ID = %v, want ErrNotFound", err)
	}
}

func TestPersistenceAddRefusesWhatWouldLeaveARowNobodyCanFind(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)

	bad := map[string]func(*persist.Entry){
		"no engagement":          func(e *persist.Entry) { e.Engagement = "" },
		"no fingerprint":         func(e *persist.Entry) { e.Fingerprint = "" },
		"no technique":           func(e *persist.Entry) { e.TechniqueID = "" },
		"non-UTF-8 engagement":   func(e *persist.Entry) { e.Engagement = "eng\xff" },
		"non-UTF-8 fingerprint":  func(e *persist.Entry) { e.Fingerprint = "fp\xff" },
		"non-UTF-8 peer":         func(e *persist.Entry) { e.Peer = "p\xff" },
		"non-UTF-8 target":       func(e *persist.Entry) { e.Target = "t\xff" },
		"non-UTF-8 technique":    func(e *persist.Entry) { e.TechniqueID = "x\xff" },
		"non-UTF-8 installed by": func(e *persist.Entry) { e.InstalledBy = "o\xff" },
		"non-UTF-8 value":        func(e *persist.Entry) { e.Values["payload"] = "/opt/\xff" },
		"non-UTF-8 value name":   func(e *persist.Entry) { e.Values["na\xffme"] = "x" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			e := persistIntent("eng-1", "fp-1")
			mutate(&e)
			if _, err := l.Add(e); err == nil {
				t.Error("Add accepted it")
			}
		})
	}
	if n := rowCount(t, s); n != 0 {
		t.Errorf("%d row(s) written by refused Adds", n)
	}
}

// Values holds UTF-8 the DB can store as it is; make sure what comes back is
// what went in, including characters JSON would escape.
func TestPersistenceValuesRoundTrip(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)
	e := persistIntent("eng-1", "fp-1")
	e.Values = map[string]string{"payload": `C:\Users\ü<&>"x"`, "name": "日本語"}
	added := mustAddEntry(t, l, e)
	got, _ := l.Get(added.ID)
	if !reflect.DeepEqual(got.Values, e.Values) {
		t.Errorf("values = %v, want %v", got.Values, e.Values)
	}
	// The caller's map is not aliased into the ledger.
	e.Values["payload"] = "changed"
	if g, _ := l.Get(added.ID); g.Values["payload"] == "changed" {
		t.Error("the ledger aliases the caller's map")
	}
}

// Ruling R15, for the DB. Each of these rows exists but cannot be acted on as
// it stands. Skipping it would be persistence nobody knows about; failing on it
// would stop remove cleaning up the rows that are fine.
func TestUnreadableRowsAreKeptReportedAndExcluded(t *testing.T) {
	good := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/x"}}.Encode()

	cases := []struct {
		name                                                  string
		id, engagement, fingerprint, technique, state, params string
		artefacts, installedAt                                string
		reason                                                string
	}{
		{"undecodable descriptor", "bad-desc", "eng-1", "fp-1", "systemd-user", "installed", "", "!!not-a-descriptor!!", "0", ""},
		{"unrecognised state", "bad-state", "eng-1", "fp-1", "systemd-user", "halfway", "", "", "0", "state"},
		{"empty state", "bad-state-empty", "eng-1", "fp-1", "systemd-user", "", "", "", "0", "state"},
		{"no engagement", "bad-eng", "", "fp-1", "systemd-user", "installed", "", good, "0", "engagement"},
		{"no fingerprint", "bad-fp", "eng-1", "", "systemd-user", "installed", "", good, "0", "fingerprint"},
		{"no technique", "bad-tech", "eng-1", "fp-1", "", "installed", "", good, "0", "technique_id"},
		{"undecodable params", "bad-params", "eng-1", "fp-1", "systemd-user", "installed", "{not json", good, "0", ""},
		{"params of the wrong shape", "bad-params2", "eng-1", "fp-1", "systemd-user", "installed", `["a"]`, good, "0", ""},
		{"installed_at that is not a time", "bad-time", "eng-1", "fp-1", "systemd-user", "installed", "", good, "yesterday", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.db")
			s, err := Open(path, testKey())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close(false) })

			l := openLedger(t, s)
			readable := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
			insertRaw(t, s, tc.id, tc.engagement, tc.fingerprint, tc.technique, tc.state, tc.params, tc.artefacts, tc.installedAt)
			after := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))

			// Reported at open, in its own result.
			l2, damage, err := s.PersistLedger()
			if err != nil {
				t.Fatalf("PersistLedger on a store with one damaged row failed: %v", err)
			}
			if damage == nil || len(damage.Rows) != 1 || damage.Rows[0].ID != tc.id {
				t.Fatalf("damage = %+v, want exactly %s", damage, tc.id)
			}
			if tc.reason != "" && !strings.Contains(damage.Rows[0].Reason, tc.reason) {
				t.Errorf("reason = %q, want it to name %q", damage.Rows[0].Reason, tc.reason)
			}
			if damage.Rows[0].Reason == "" {
				t.Error("the damage has no reason")
			}
			if !strings.Contains(damage.Error(), tc.id) {
				t.Errorf("damage text does not name the row: %v", damage)
			}

			// Excluded from List even when it matches the filter, and the
			// readable rows on both sides of it are still served.
			rows, err := l2.List(persist.Filter{})
			if err != nil {
				t.Fatalf("List failed because of one damaged row: %v", err)
			}
			if len(rows) != 2 || rows[0].ID != readable.ID || rows[1].ID != after.ID {
				t.Errorf("List = %v, want the two readable rows", rows)
			}
			byFp, _ := l2.List(persist.Filter{Fingerprint: tc.fingerprint})
			for _, r := range byFp {
				if r.ID == tc.id {
					t.Error("a filtered List returned the damaged row")
				}
			}

			// Kept: still in the table, untouched, even after writes.
			if n := rowCount(t, s); n != 3 {
				t.Errorf("rows = %d, want 3: the damaged row must be kept", n)
			}
			var state, artefacts string
			if err := s.db.QueryRow(`SELECT state, artefacts FROM persistence WHERE id = ?`, tc.id).Scan(&state, &artefacts); err != nil {
				t.Fatalf("damaged row gone: %v", err)
			}
			if state != tc.state || artefacts != tc.artefacts {
				t.Errorf("damaged row was rewritten: state %q artefacts %q", state, artefacts)
			}

			// Distinct from "not found", and nothing acts on it.
			if _, err := l2.Get(tc.id); !errors.Is(err, persist.ErrUnreadable) {
				t.Errorf("Get = %v, want ErrUnreadable", err)
			}
			for name, err := range map[string]error{
				"Confirm":     l2.Confirm(tc.id, oneUnit),
				"MarkUnknown": l2.MarkUnknown(tc.id),
				"MarkRemoved": l2.MarkRemoved(tc.id),
			} {
				if !errors.Is(err, persist.ErrUnreadable) {
					t.Errorf("%s of a damaged row = %v, want ErrUnreadable", name, err)
				}
			}
			if n := rowCount(t, s); n != 3 {
				t.Errorf("rows = %d after refused writes, want 3", n)
			}

			// Unreadable re-reads, so it agrees with what the open said.
			bad, err := l2.Unreadable()
			if err != nil || len(bad) != 1 || bad[0].ID != tc.id {
				t.Errorf("Unreadable = %v, %v", bad, err)
			}
		})
	}
}

// Damage that appears after the ledger was opened is still caught by
// Unreadable, which is what a long-running console polls.
func TestDamageAppearingAfterOpenIsStillReported(t *testing.T) {
	s := openTemp(t)
	l := openLedger(t, s)
	mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	if bad, err := l.Unreadable(); err != nil || len(bad) != 0 {
		t.Fatalf("clean ledger: Unreadable = %v, %v", bad, err)
	}
	insertRaw(t, s, "late", "eng-1", "fp-1", "systemd-user", "halfway", "", "", "0")
	bad, err := l.Unreadable()
	if err != nil || len(bad) != 1 || bad[0].ID != "late" {
		t.Errorf("Unreadable = %v, %v, want the late row", bad, err)
	}
	if rows, _ := l.List(persist.Filter{}); len(rows) != 1 {
		t.Errorf("List = %d rows, want 1", len(rows))
	}
}

// Several damaged rows are all reported, not just the first.
func TestEveryDamagedRowIsReported(t *testing.T) {
	s := openTemp(t)
	insertRaw(t, s, "one", "eng-1", "fp-1", "systemd-user", "halfway", "", "", "0")
	insertRaw(t, s, "two", "", "fp-1", "systemd-user", "installed", "", "", "0")
	_, damage, err := s.PersistLedger()
	if err != nil {
		t.Fatal(err)
	}
	if damage == nil || len(damage.Rows) != 2 {
		t.Fatalf("damage = %+v, want both rows", damage)
	}
}

// Two consoles on the same engagement are two handles on one database file.
// Confirm is read-state, check, write: unless that is one transaction, both
// consoles see "intent" and both record an answer, and the second replaces the
// one the host acted on.
func TestConcurrentConfirmsAcrossHandlesRecordOneAnswer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	open := func() persist.Ledger {
		s, err := Open(path, testKey())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close(false) })
		return openLedger(t, s)
	}
	a, b := open(), open()
	added := mustAddEntry(t, a, persistIntent("eng-1", "fp-1"))

	const rounds = 8
	ids := []string{added.ID}
	for i := 1; i < rounds; i++ {
		ids = append(ids, mustAddEntry(t, a, persistIntent("eng-1", "fp-1")).ID)
	}
	for _, id := range ids {
		var wg sync.WaitGroup
		var mu sync.Mutex
		var wins int
		for i, l := range []persist.Ledger{a, b} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/from-" + string(rune('a'+i))}}
				if err := l.Confirm(id, arts); err == nil {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if wins != 1 {
			t.Errorf("row %s: %d consoles recorded an answer, want exactly 1", id, wins)
		}
	}
}

func TestConcurrentAddsAcrossHandlesLoseNoRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	var ledgers []persist.Ledger
	for i := 0; i < 3; i++ {
		s, err := Open(path, testKey())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close(false) })
		ledgers = append(ledgers, openLedger(t, s))
	}
	const each = 15
	var wg sync.WaitGroup
	errs := make(chan error, 3*each)
	for _, l := range ledgers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if _, err := l.Add(persistIntent("eng-1", "fp-1")); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("Add: %v", err)
	}
	rows, err := ledgers[0].List(persist.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3*each {
		t.Errorf("rows = %d, want %d: a concurrent Add lost a record", len(rows), 3*each)
	}
}

// An intent row has to be on disk before the install is dispatched. The store
// opens with synchronous=NORMAL, which does not sync a WAL commit, so the ledger
// raises it for its own writes and puts it back. Probe from inside write and
// mutate, the two paths every ledger write goes through.
func TestLedgerWritesAreSyncedAndTheSettingIsRestored(t *testing.T) {
	s := openTemp(t)
	l := &persistLedger{s: s, now: time.Now}
	pragma := func(q interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) int {
		var n int
		if err := q.QueryRowContext(context.Background(), `PRAGMA synchronous`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	before := pragma(s.db)
	var inWrite int
	if err := l.write(func(ctx context.Context, c *sql.Conn) error {
		inWrite = pragma(c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if inWrite < 2 {
		t.Errorf("synchronous inside a ledger write = %d, want FULL (2): an intent row could be lost to a power cut", inWrite)
	}
	if after := pragma(s.db); after != before {
		t.Errorf("synchronous = %d after a ledger write, was %d: the setting leaked into every other write", after, before)
	}

	added, err := l.Add(persistIntent("eng-1", "fp-1"))
	if err != nil {
		t.Fatal(err)
	}
	var inMutate int
	if err := l.mutate(added.ID, func(ctx context.Context, c *sql.Conn, cur persist.Entry) error {
		inMutate = pragma(c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if inMutate < 2 {
		t.Errorf("synchronous inside mutate = %d, want FULL (2)", inMutate)
	}

	// Restored when the write fails too.
	_ = l.write(func(ctx context.Context, c *sql.Conn) error { return errors.New("boom") })
	if after := pragma(s.db); after != before {
		t.Errorf("synchronous = %d after a failed write, was %d", after, before)
	}
}

func TestPersistLedgerOnNoStore(t *testing.T) {
	var s *Store
	l, damage, err := s.PersistLedger()
	if err == nil || l != nil || damage != nil {
		t.Errorf("a nil store gave %v, %v, %v; want only an error", l, damage, err)
	}
	// Absent, not failed: SelectLedger must not report it as damage.
	if !errors.Is(err, persist.ErrNoStore) {
		t.Errorf("err = %v, want persist.ErrNoStore", err)
	}
}

// The real pair, end to end: an install recorded in the file while there was
// no store must still be listed and removable once the engagement's store is
// open and preferred, and new installs must land in the store.
func TestFileRowStaysRemovableOnceTheRealStoreIsPreferred(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "persistence.json")
	openFile := func() (persist.Ledger, *persist.DamagedError, error) { return persist.OpenFileLedger(filePath) }

	// No store: the file is the only ledger.
	earlier, _, backend, err := persist.SelectLedger(nil, nil, nil, openFile)
	if err != nil || backend != persist.BackendFile {
		t.Fatalf("file-only select: %q, %v", backend, err)
	}
	old := mustAddEntry(t, earlier, persistIntent("eng-1", "fp-1"))
	if err := earlier.Confirm(old.ID, oneUnit); err != nil {
		t.Fatal(err)
	}

	s := openTemp(t)
	db, damage, err := s.PersistLedger()
	if err != nil || damage != nil {
		t.Fatalf("PersistLedger: %v, %v", damage, err)
	}
	l, damage, backend, err := persist.SelectLedger(db, damage, err, openFile)
	if err != nil || damage != nil || backend != persist.BackendStore {
		t.Fatalf("select: %q, %v, %v", backend, damage, err)
	}

	fresh := mustAddEntry(t, l, persistIntent("eng-1", "fp-1"))
	if _, err := db.Get(fresh.ID); err != nil {
		t.Errorf("the new install was not recorded in the store: %v", err)
	}

	rows, err := l.List(persist.Filter{Fingerprint: "fp-1", States: []persist.State{persist.StateIntent, persist.StateInstalled, persist.StateUnknown}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != fresh.ID || rows[1].ID != old.ID {
		t.Fatalf("List = %v, want the store's row, then the file's", rows)
	}
	if err := l.MarkRemoved(old.ID); err != nil {
		t.Fatalf("MarkRemoved of the file's row: %v", err)
	}
	if got, _ := earlier.Get(old.ID); got.State != persist.StateRemoved {
		t.Errorf("file row = %s, want removed", got.State)
	}
	if got, _ := db.Get(fresh.ID); got.State != persist.StateIntent {
		t.Errorf("store row = %s, want untouched", got.State)
	}
}
