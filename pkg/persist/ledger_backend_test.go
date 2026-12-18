package persist

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fileOpener stands in for OpenFileLedger at a temp path, and records whether
// the fallback was reached at all.
func fileOpener(t *testing.T, path string, opened *bool) func() (Ledger, *DamagedError, error) {
	t.Helper()
	return func() (Ledger, *DamagedError, error) {
		if opened != nil {
			*opened = true
		}
		return OpenFileLedger(path)
	}
}

func storeLedger(t *testing.T) Ledger {
	t.Helper()
	l, _ := openTestLedger(t)
	return l
}

func TestSelectLedgerPrefersTheStore(t *testing.T) {
	db := storeLedger(t)
	path := filepath.Join(t.TempDir(), "persistence.json")

	got, damage, backend, err := SelectLedger(db, nil, nil, fileOpener(t, path, nil))
	if err != nil {
		t.Fatalf("SelectLedger: %v", err)
	}
	if backend != BackendStore {
		t.Errorf("backend = %q, want %q", backend, BackendStore)
	}
	if damage != nil {
		t.Errorf("damage = %v, want none", damage)
	}

	// New records go to the store, not the file.
	added := mustAdd(t, got, intentFor("fp-1"))
	if _, err := db.Get(added.ID); err != nil {
		t.Errorf("the new record is not in the store: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file ledger was written at %s although the store was usable", path)
	}
}

func TestSelectLedgerFallsBackToTheFileWhenTheStoreIsAbsent(t *testing.T) {
	// Absent is not failed: a console with no named engagement has no store,
	// and that is normal, so there is nothing to report.
	cases := map[string]struct {
		db  Ledger
		err error
	}{
		"no store at all":                {nil, nil},
		"a store that says it is absent": {nil, fmt.Errorf("%w: nosqlite build", ErrNoStore)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "persistence.json")
			got, damage, backend, err := SelectLedger(tc.db, nil, tc.err, fileOpener(t, path, nil))
			if err != nil {
				t.Fatalf("SelectLedger: %v", err)
			}
			if backend != BackendFile {
				t.Errorf("backend = %q, want %q", backend, BackendFile)
			}
			if damage != nil {
				t.Errorf("damage = %v: an absent store is not damage", damage)
			}
			if got == nil {
				t.Fatal("no ledger returned")
			}
			assertWritesTheFileLedger(t, got, path)
		})
	}
}

func assertWritesTheFileLedger(t *testing.T, got Ledger, path string) {
	t.Helper()
	// It is a working ledger on the path, not just a non-nil value.
	added, err := got.Add(intentFor("fp-1"))
	if err != nil {
		t.Fatalf("Add on the fallback: %v", err)
	}
	reopened, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Get(added.ID); err != nil {
		t.Errorf("the fallback did not write the file ledger: %v", err)
	}
}

// Ruling R20. A store that was meant to be there and failed (wrong key, bad
// schema) holds rows that are now unlisted. Falling back to the file is right
// for the install, but if nothing says so, "no rows for this host" reads as
// "the host is clean". It is reported the way an unreadable file ledger is.
func TestSelectLedgerReportsAStoreThatFailedNotJustOneThatIsAbsent(t *testing.T) {
	cases := map[string]struct {
		db  Ledger
		err error
	}{
		"the store could not open": {nil, errors.New("store: schema: disk full")},
		"a ledger beside an error": {storeLedger(t), errors.New("store: key mismatch")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "persistence.json")
			got, damage, backend, err := SelectLedger(tc.db, nil, tc.err, fileOpener(t, path, nil))
			if err != nil {
				t.Fatalf("SelectLedger: %v", err)
			}
			if backend != BackendFile {
				t.Errorf("backend = %q, want %q: the install still has to be recorded", backend, BackendFile)
			}
			if damage == nil || len(damage.Rows) != 1 || damage.Rows[0].Backend != BackendStore {
				t.Fatalf("damage = %+v, want one store row saying it could not be read", damage)
			}
			if !strings.Contains(damage.Rows[0].Reason, tc.err.Error()) {
				t.Errorf("reason %q does not carry why the store failed", damage.Rows[0].Reason)
			}
			if tc.db != nil {
				// The ledger that came beside the error was not used.
				if _, ok := got.(*fileLedger); ok {
					t.Error("expected a wrapper that keeps reporting the store")
				}
			}
			assertWritesTheFileLedger(t, got, path)

			// Unreadable keeps saying so after the first report.
			bad, err := got.Unreadable()
			if err != nil || len(bad) != 1 || bad[0].Backend != BackendStore {
				t.Errorf("Unreadable = %v, %v, want the store still reported", bad, err)
			}
			if !strings.Contains(damage.Error(), "store") {
				t.Errorf("the report text does not mention the store: %s", damage.Error())
			}
		})
	}

	t.Run("file rows beside it are tagged and still served", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "persistence.json")
		raw := `[{"id":"bad","engagement":"e","fingerprint":"f","technique_id":"t","state":"halfway"}]`
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, damage, _, err := SelectLedger(nil, nil, errors.New("store: key mismatch"), fileOpener(t, path, nil))
		if err != nil || damage == nil || len(damage.Rows) != 2 {
			t.Fatalf("= %+v, %v, want the file's bad row and the store", damage, err)
		}
		seen := map[string]bool{}
		for _, r := range damage.Rows {
			seen[r.Backend] = true
		}
		if !seen[BackendFile] || !seen[BackendStore] {
			t.Errorf("rows = %+v, want one per backend", damage.Rows)
		}
	})
}

// A failed Add on the preferred backend is the caller's refusal to install. If
// it were retried on the file, one engagement's rows would be split across two
// backends for a reason nobody chose.
type failingAdd struct {
	Ledger
	err error
}

func (f failingAdd) Add(Entry) (Entry, error) { return Entry{}, f.err }

func TestAddFailureOnTheStoreIsNotRetriedOnTheFile(t *testing.T) {
	boom := errors.New("disk is full")
	db := failingAdd{Ledger: storeLedger(t), err: boom}
	path := filepath.Join(t.TempDir(), "persistence.json")
	u, _, backend, err := SelectLedger(db, nil, nil, fileOpener(t, path, nil))
	if err != nil || backend != BackendStore {
		t.Fatalf("%q, %v", backend, err)
	}

	if _, err := u.Add(intentFor("fp-1")); !errors.Is(err, boom) {
		t.Fatalf("Add = %v, want the store's error so the install is refused", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the failed Add was written to the file ledger")
	}
	file, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if rows, _ := file.List(Filter{}); len(rows) != 0 {
		t.Errorf("file ledger has %d row(s) after a refused Add", len(rows))
	}
}

// The case the whole function exists for: with no ledger at all the install
// must not go ahead, because randomised names mean an unrecorded artefact
// can never be found again.
func TestSelectLedgerErrorsWhenNeitherIsWritable(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A parent that is a file: the real OpenFileLedger fails to create it.
	unwritable := filepath.Join(blocker, "persistence.json")

	storeErr := errors.New("no engagement store")
	got, damage, backend, err := SelectLedger(nil, nil, storeErr, fileOpener(t, unwritable, nil))
	if err == nil {
		t.Fatal("SelectLedger returned no error with no usable ledger: install would go ahead unrecorded")
	}
	if got != nil {
		t.Errorf("ledger = %v alongside an error", got)
	}
	if damage != nil || backend != "" {
		t.Errorf("damage = %v, backend = %q alongside an error", damage, backend)
	}
	// The operator needs both reasons to fix either one.
	if !strings.Contains(err.Error(), storeErr.Error()) {
		t.Errorf("error %q does not say why the store was unusable", err)
	}
	if !strings.Contains(err.Error(), "mkdir") {
		t.Errorf("error %q does not say why the file ledger was unusable", err)
	}
}

func TestSelectLedgerWithNoFallbackAndNoStoreRefuses(t *testing.T) {
	got, _, _, err := SelectLedger(nil, nil, nil, nil)
	if err == nil || got != nil {
		t.Errorf("= %v, %v, want a refusal", got, err)
	}
}

// Ruling R16 carried through the selector: the damage of every backend in use
// comes out as its own result, so a caller cannot reach the ledger without
// being handed the report.
func TestSelectLedgerCarriesDamageFromBothBackends(t *testing.T) {
	badRow := func(id string) string {
		return `[{"id":"` + id + `","engagement":"e","fingerprint":"f","technique_id":"t","state":"halfway"}]`
	}

	t.Run("file only", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "persistence.json")
		if err := os.WriteFile(path, []byte(badRow("bad")), 0o600); err != nil {
			t.Fatal(err)
		}
		got, damage, backend, err := SelectLedger(nil, nil, nil, fileOpener(t, path, nil))
		if err != nil || got == nil || backend != BackendFile {
			t.Fatalf("= %v, %q, %v", got, backend, err)
		}
		if damage == nil || len(damage.Rows) != 1 || damage.Rows[0].ID != "bad" {
			t.Errorf("damage = %+v, want the file's bad row", damage)
		}
	})

	t.Run("a damaged store is still the store, and says where", func(t *testing.T) {
		storeDamage := &DamagedError{Path: "/eng/store.db", Rows: []Unreadable{{ID: "r1", Index: 4, Reason: "bad state"}}}
		got, damage, backend, err := SelectLedger(storeLedger(t), storeDamage, nil, fileOpener(t, filepath.Join(t.TempDir(), "p.json"), nil))
		if err != nil || got == nil || backend != BackendStore {
			t.Fatalf("= %v, %q, %v", got, backend, err)
		}
		if damage == nil || len(damage.Rows) != 1 {
			t.Fatalf("damage = %+v", damage)
		}
		if r := damage.Rows[0]; r.ID != "r1" || r.Backend != BackendStore || r.Path != "/eng/store.db" {
			t.Errorf("row = %+v, want it tagged with the store and its path", r)
		}
	})

	t.Run("both damaged: one report, each row says which backend", func(t *testing.T) {
		storePath := filepath.Join(t.TempDir(), "store-ledger.json")
		filePath := filepath.Join(t.TempDir(), "persistence.json")
		if err := os.WriteFile(storePath, []byte(badRow("in-store")), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filePath, []byte(badRow("in-file")), 0o600); err != nil {
			t.Fatal(err)
		}
		db, dbDamage, err := OpenFileLedger(storePath) // stands in for the store
		if err != nil {
			t.Fatal(err)
		}
		got, damage, _, err := SelectLedger(db, dbDamage, nil, fileOpener(t, filePath, nil))
		if err != nil {
			t.Fatal(err)
		}
		if damage == nil || len(damage.Rows) != 2 {
			t.Fatalf("damage = %+v, want both rows in one report", damage)
		}
		want := map[string]string{"in-store": storePath, "in-file": filePath}
		backends := map[string]string{"in-store": BackendStore, "in-file": BackendFile}
		for _, r := range damage.Rows {
			if r.Path != want[r.ID] || r.Backend != backends[r.ID] {
				t.Errorf("row %s tagged %s/%s, want %s/%s", r.ID, r.Backend, r.Path, backends[r.ID], want[r.ID])
			}
		}
		if text := damage.Error(); !strings.Contains(text, storePath) || !strings.Contains(text, filePath) {
			t.Errorf("the report text does not name both files: %s", text)
		}

		// Unreadable re-reads and says the same, so a polling console agrees.
		bad, err := got.Unreadable()
		if err != nil || len(bad) != 2 {
			t.Fatalf("Unreadable = %v, %v", bad, err)
		}
		for _, r := range bad {
			if r.Path != want[r.ID] || r.Backend != backends[r.ID] {
				t.Errorf("Unreadable row %s tagged %s/%s", r.ID, r.Backend, r.Path)
			}
		}
	})

	// A file ledger that is not a list of rows at all cannot name any row, but
	// it must not stop the store's rows being removed, and must not vanish.
	t.Run("a file that cannot be parsed does not block the store, and is reported", func(t *testing.T) {
		db := storeLedger(t)
		kept := mustAdd(t, db, intentFor("fp-1"))
		if err := db.Confirm(kept.ID, oneUnit); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		filePath := filepath.Join(t.TempDir(), "persistence.json")
		if err := os.WriteFile(filePath, []byte("{not a list"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, damage, backend, err := SelectLedger(db, nil, nil, fileOpener(t, filePath, nil))
		if err != nil || backend != BackendStore {
			t.Fatalf("= %q, %v: an unreadable file ledger stopped a working store", backend, err)
		}
		if damage == nil || len(damage.Rows) != 1 || damage.Rows[0].Backend != BackendFile {
			t.Fatalf("damage = %+v, want the file reported", damage)
		}
		rows, err := got.List(Filter{})
		if err != nil || len(rows) != 1 || rows[0].ID != kept.ID {
			t.Errorf("List = %v, %v, want the store's row", rows, err)
		}
		if err := got.MarkRemoved(kept.ID); err != nil {
			t.Errorf("MarkRemoved of a store row: %v", err)
		}
		if bad, _ := got.Unreadable(); len(bad) != 1 || bad[0].Backend != BackendFile {
			t.Errorf("Unreadable = %v, want the file still reported", bad)
		}
	})
}

// With one backend the result is that backend, not a wrapper around it, so
// every guarantee the single-backend tests give still holds.
func TestSelectLedgerWithOneBackendIsThatBackend(t *testing.T) {
	db := storeLedger(t)
	got, _, _, err := SelectLedger(db, nil, nil, nil)
	if err != nil || got != db {
		t.Errorf("store alone = %v, %v, want the store itself", got, err)
	}

	path := filepath.Join(t.TempDir(), "persistence.json")
	got, _, backend, err := SelectLedger(nil, nil, nil, fileOpener(t, path, nil))
	if err != nil || backend != BackendFile {
		t.Fatal(err)
	}
	if _, ok := got.(*fileLedger); !ok {
		t.Errorf("file alone = %T, want the file ledger itself", got)
	}
}

// The reason SelectLedger reads both backends. A record written while no store
// was open is an artefact on a host; opening a store later must not make it
// vanish from status or from remove.
func TestRowWrittenToTheFileIsRemovableOnceTheStoreIsPreferred(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "persistence.json")

	// Last week: no store, so the record goes to the file.
	lastWeek, _, backend, err := SelectLedger(nil, nil, nil, fileOpener(t, filePath, nil))
	if err != nil || backend != BackendFile {
		t.Fatalf("setup: %q, %v", backend, err)
	}
	old := mustAdd(t, lastWeek, intentFor("fp-1"))
	if err := lastWeek.MarkUnknown(old.ID); err != nil {
		t.Fatal(err)
	}

	// Today: the store exists and is preferred.
	db := storeLedger(t)
	fresh := mustAdd(t, db, intentFor("fp-1"))
	today, _, backend, err := SelectLedger(db, nil, nil, fileOpener(t, filePath, nil))
	if err != nil || backend != BackendStore {
		t.Fatalf("%q, %v", backend, err)
	}

	rows, err := today.List(Filter{Fingerprint: "fp-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].ID != fresh.ID || rows[1].ID != old.ID {
		t.Fatalf("List = %v, want the store's row then last week's file row", ids(rows))
	}
	if got, err := today.Get(old.ID); err != nil || got.State != StateUnknown {
		t.Errorf("Get(file row) = %+v, %v", got, err)
	}

	// The late answer arrives for the file's row; then it is torn down.
	if err := today.Confirm(old.ID, oneUnit); err != nil {
		t.Fatalf("Confirm of a file row through the preferred ledger: %v", err)
	}
	if err := today.MarkRemoved(old.ID); err != nil {
		t.Fatalf("MarkRemoved of a file row through the preferred ledger: %v", err)
	}

	// It was the file that changed, and the store's row was left alone.
	reopened, _, err := OpenFileLedger(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := reopened.Get(old.ID); got.State != StateRemoved || len(got.Artefacts) != 1 {
		t.Errorf("file row = %+v, want removed with the artefacts it was confirmed with", got)
	}
	if got, _ := db.Get(fresh.ID); got.State != StateIntent {
		t.Errorf("the store's row is %s, want untouched", got.State)
	}

	// Confirm and MarkUnknown route by id too.
	if err := today.MarkUnknown(fresh.ID); err != nil {
		t.Errorf("MarkUnknown of a store row: %v", err)
	}
	if got, _ := db.Get(fresh.ID); got.State != StateUnknown {
		t.Errorf("store row = %s, want unknown", got.State)
	}
	again := mustAdd(t, lastWeek, intentFor("fp-2"))
	if err := today.Confirm(again.ID, oneUnit); err != nil {
		t.Errorf("Confirm of a file row added by another handle: %v", err)
	}
	if _, err := today.Get("no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get of a missing id = %v, want ErrNotFound", err)
	}
	if err := today.MarkRemoved("no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("MarkRemoved of a missing id = %v, want ErrNotFound", err)
	}
}

func ids(es []Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

// A damaged row in one backend is held, not absent: it must come back as
// ErrUnreadable, not ErrNotFound, whichever backend it is in.
func TestUnionKeepsUnreadableDistinctFromNotFound(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "persistence.json")
	raw := `[{"id":"bad","engagement":"e","fingerprint":"f","technique_id":"t","state":"halfway"}]`
	if err := os.WriteFile(filePath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _, _, err := SelectLedger(storeLedger(t), nil, nil, fileOpener(t, filePath, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Get("bad"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("Get = %v, want ErrUnreadable", err)
	}
	for name, err := range map[string]error{
		"Confirm":     u.Confirm("bad", oneUnit),
		"MarkUnknown": u.MarkUnknown("bad"),
		"MarkRemoved": u.MarkRemoved("bad"),
	} {
		if !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s = %v, want ErrUnreadable", name, err)
		}
	}
}

// Two backends holding one id is refused for anything aimed at that id, and
// both rows still list.
func TestUnionRefusesAnIdHeldByBothBackends(t *testing.T) {
	db := storeLedger(t)
	inStore := mustAdd(t, db, intentFor("fp-1"))

	// The same id in the file, as a copied or hand-edited ledger could have.
	filePath := filepath.Join(t.TempDir(), "persistence.json")
	raw := `[{"id":"` + inStore.ID + `","engagement":"eng-1","fingerprint":"fp-1","technique_id":"systemd-user","state":"intent"}]`
	if err := os.WriteFile(filePath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _, _, err := SelectLedger(db, nil, nil, fileOpener(t, filePath, nil))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := u.Get(inStore.ID); !errors.Is(err, ErrAmbiguousID) {
		t.Errorf("Get = %v, want ErrAmbiguousID", err)
	}
	for name, err := range map[string]error{
		"Confirm":     u.Confirm(inStore.ID, oneUnit),
		"MarkUnknown": u.MarkUnknown(inStore.ID),
		"MarkRemoved": u.MarkRemoved(inStore.ID),
	} {
		if !errors.Is(err, ErrAmbiguousID) {
			t.Errorf("%s = %v, want ErrAmbiguousID", name, err)
		}
	}
	if got, _ := db.Get(inStore.ID); got.State != StateIntent {
		t.Errorf("the store row became %s: an ambiguous id was acted on", got.State)
	}
	rows, err := u.List(Filter{})
	if err != nil || len(rows) != 2 {
		t.Errorf("List = %v, %v, want both rows still visible", ids(rows), err)
	}
}
