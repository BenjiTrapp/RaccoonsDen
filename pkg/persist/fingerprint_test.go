package persist

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var fullFacts = HostFacts{
	MachineID:    "4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c",
	Hostname:     "web-01",
	BootPlatform: "linux/amd64",
	PrimaryMAC:   "02:42:ac:11:00:02",
}

func TestFingerprintIsStableAcrossPeerIDChange(t *testing.T) {
	// The fingerprint takes no peer at all, so "same host, new peer" is the
	// same call. What can still go wrong is the digest depending on something
	// other than the facts, so it is called repeatedly.
	want := Fingerprint(fullFacts)
	if want == "" {
		t.Fatal("full facts produced no fingerprint")
	}
	for i := 0; i < 200; i++ {
		if got := Fingerprint(fullFacts); got != want {
			t.Fatalf("call %d: fingerprint changed from %q to %q for the same facts", i, want, got)
		}
	}

	// A returning rascal reads machine-id with its trailing newline, or
	// reports the hostname in another case. That is the same host.
	again := fullFacts
	again.MachineID += "\n"
	again.Hostname = "WEB-01"
	again.PrimaryMAC = "02:42:AC:11:00:02"
	if got := Fingerprint(again); got != want {
		t.Errorf("formatting differences changed the fingerprint: %q vs %q", got, want)
	}
}

func TestFingerprintChangesWithTheMachine(t *testing.T) {
	base := Fingerprint(fullFacts)
	cases := map[string]func(*HostFacts){
		"machine id":    func(f *HostFacts) { f.MachineID = "ffffffffffffffffffffffffffffffff" },
		"hostname":      func(f *HostFacts) { f.Hostname = "web-02" },
		"boot platform": func(f *HostFacts) { f.BootPlatform = "linux/arm64" },
		"primary mac":   func(f *HostFacts) { f.PrimaryMAC = "02:42:ac:11:00:03" },
	}
	for name, change := range cases {
		f := fullFacts
		change(&f)
		if got := Fingerprint(f); got == base {
			t.Errorf("changing the %s left the fingerprint unchanged", name)
		}
	}
}

func TestFingerprintToleratesAMissingFact(t *testing.T) {
	// A container has no /etc/machine-id.
	f := fullFacts
	f.MachineID = ""
	fp := Fingerprint(f)
	if fp == "" {
		t.Fatal("a missing machine id left no usable fingerprint")
	}

	// The test pins which facts were used, because a digest alone cannot say.
	got, ok := FingerprintFacts(fp)
	if !ok {
		t.Fatalf("cannot read the contributing facts from %q", fp)
	}
	want := []string{FactHostname, FactBootPlatform, FactPrimaryMAC}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("contributing facts = %v, want %v", got, want)
	}

	// Not comparable with the same machine's full fingerprint, and that must
	// be visible in the value rather than rely on the digests happening to
	// differ.
	full := Fingerprint(fullFacts)
	fullFactsUsed, _ := FingerprintFacts(full)
	if reflect.DeepEqual(got, fullFactsUsed) {
		t.Errorf("a three-fact and a four-fact fingerprint report the same fact set %v", got)
	}
	if fp == full {
		t.Error("a three-fact fingerprint equals the four-fact one")
	}

	// The digest is bound to the slot as well as the value: "web-01" as a
	// hostname and "web-01" as a machine id are not the same host.
	byHost := Fingerprint(HostFacts{Hostname: "web-01"})
	byID := Fingerprint(HostFacts{MachineID: "web-01"})
	if byHost == byID {
		t.Error("the same string in different facts produced the same fingerprint")
	}
}

func TestFingerprintOfNoFactsIsEmpty(t *testing.T) {
	// A digest of nothing would be one value shared by every host, and every
	// host's rows would be adopted by every other.
	if got := Fingerprint(HostFacts{}); got != "" {
		t.Errorf("no facts gave fingerprint %q, want none", got)
	}
	if got := Fingerprint(HostFacts{MachineID: " \n", Hostname: "\t"}); got != "" {
		t.Errorf("blank facts gave fingerprint %q, want none", got)
	}
	if _, ok := FingerprintFacts(""); ok {
		t.Error("the empty string was read as a fingerprint")
	}
	if _, ok := FingerprintFacts("not-a-fingerprint"); ok {
		t.Error("an unrecognised string was read as a fingerprint")
	}
}

func TestFingerprintValuesCannotBlurIntoEachOther(t *testing.T) {
	// A MachineID that carries the separator and the next fact's name frames
	// exactly like a MachineID of "a" followed by a Hostname of "c" unless the
	// hashed input also holds each value's length. Only the digests are
	// compared: the fact-name labels differ regardless, so comparing whole
	// fingerprints would pass with or without the length prefix.
	embedded := Fingerprint(HostFacts{MachineID: "a\x00hostname\x00c"})
	separate := Fingerprint(HostFacts{MachineID: "a", Hostname: "c"})
	if digestOf(t, embedded) == digestOf(t, separate) {
		t.Error("a value embedding another fact's framing hashed the same as that fact set")
	}
}

func digestOf(t *testing.T, fp string) string {
	t.Helper()
	parts := strings.Split(fp, ":")
	if len(parts) != 3 {
		t.Fatalf("%q is not a fingerprint", fp)
	}
	return parts[2]
}

func installedFor(t *testing.T, l Ledger, fp, peer string) Entry {
	t.Helper()
	e := intentFor(fp)
	e.Peer = peer
	added := mustAdd(t, l, e)
	if err := l.Confirm(added.ID, oneUnit); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	return added
}

func TestRepointToPeerReassociatesRowsWithTheNewPeer(t *testing.T) {
	l, _ := openTestLedger(t)
	fp := Fingerprint(fullFacts)
	other := Fingerprint(HostFacts{MachineID: "someone-else"})

	installed := installedFor(t, l, fp, "peer-old")
	pending := mustAdd(t, l, func() Entry { e := intentFor(fp); e.Peer = "peer-old"; return e }())
	unknown := mustAdd(t, l, func() Entry { e := intentFor(fp); e.Peer = "peer-old"; return e }())
	if err := l.MarkUnknown(unknown.ID); err != nil {
		t.Fatal(err)
	}
	gone := installedFor(t, l, fp, "peer-old")
	if err := l.MarkRemoved(gone.ID); err != nil {
		t.Fatal(err)
	}
	elsewhere := installedFor(t, l, other, "peer-other")

	got, damage, err := RepointToPeer(l, "eng-1", fp, "peer-new")
	if err != nil {
		t.Fatalf("RepointToPeer: %v", err)
	}
	if damage != nil {
		t.Errorf("a clean ledger reported damage: %v", damage)
	}

	// A removed row is history: nothing is on the host, so it is not shown as
	// something the new peer can act on.
	var gotIDs []string
	for _, e := range got {
		gotIDs = append(gotIDs, e.ID)
		if e.Peer != "peer-new" {
			t.Errorf("row %s has peer %q, want peer-new", e.ID, e.Peer)
		}
		if e.Fingerprint != fp {
			t.Errorf("row %s belongs to fingerprint %q, not the host repointed", e.ID, e.Fingerprint)
		}
	}
	wantIDs := []string{installed.ID, pending.ID, unknown.ID}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Errorf("repointed %v, want %v", gotIDs, wantIDs)
	}

	// The rest of each row is as the ledger holds it: remove acts on the
	// artefacts.
	if !reflect.DeepEqual(got[0].Artefacts, oneUnit) {
		t.Errorf("repointed installed row lost its artefacts: %v", got[0].Artefacts)
	}

	// RepointToPeer is a read-side association (R21). Peer in the ledger is the peer
	// that installed the row; the live mesh, not a column that goes stale when
	// the process restarts, says which peer reaches the host now. Storing the
	// new peer would store something that cannot stay true.
	back, err := l.Get(elsewhere.ID)
	if err != nil || back.Peer != "peer-other" {
		t.Errorf("another host's row changed: %+v, %v", back, err)
	}
	again, err := l.Get(installed.ID)
	if err != nil || again.Peer != "peer-old" {
		t.Errorf("RepointToPeer wrote to the ledger: %+v, %v", again, err)
	}
}

// TestRepointToPeerDoesNotWriteToTheLedger restates Ruling R21 as a test at
// the new name: the read-side association persists nothing. The ledger
// file's own bytes, read straight off disk before and after the call, must
// be identical — not merely "the row I happen to check still has peer-old",
// which TestRepointToPeerReassociatesRowsWithTheNewPeer already covers
// above, but every byte of the file, so a write this test does not think
// to look for cannot slip past it either.
func TestRepointToPeerDoesNotWriteToTheLedger(t *testing.T) {
	l, path := openTestLedger(t)
	fp := Fingerprint(fullFacts)
	installedFor(t, l, fp, "peer-old")

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the ledger file before RepointToPeer: %v", err)
	}

	if _, _, err := RepointToPeer(l, "eng-1", fp, "peer-new"); err != nil {
		t.Fatalf("RepointToPeer: %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the ledger file after RepointToPeer: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("RepointToPeer changed the ledger file on disk — before:\n%s\nafter:\n%s", before, after)
	}
}

func TestRepointToPeerRefusesWithoutAnEngagementFingerprintOrPeer(t *testing.T) {
	l, _ := openTestLedger(t)
	installedFor(t, l, "fp-1", "peer-a")
	installedFor(t, l, "fp-2", "peer-b")

	// An empty Filter field matches everything, so an empty engagement or
	// fingerprint here would hand one host the rows of all of them.
	cases := map[string][3]string{
		"engagement":  {"", "fp-1", "peer-new"},
		"fingerprint": {"eng-1", "", "peer-new"},
		"peer":        {"eng-1", "fp-1", ""},
	}
	for name, c := range cases {
		got, _, err := RepointToPeer(l, c[0], c[1], c[2])
		if err == nil {
			t.Errorf("RepointToPeer with no %s returned %d rows and no error", name, len(got))
		}
	}
}

func TestRepointToPeerWithNothingToRepointIsNotAnError(t *testing.T) {
	l, _ := openTestLedger(t)
	installedFor(t, l, "fp-1", "peer-a")
	got, damage, err := RepointToPeer(l, "eng-1", "fp-unseen", "peer-new")
	if err != nil || damage != nil || len(got) != 0 {
		t.Errorf("RepointToPeer on an unseen host = %v, %v, %v; want nothing and no error", got, damage, err)
	}
}

func TestRepointToPeerReturnsOnlyTheNamedEngagementsRows(t *testing.T) {
	// The file ledger is cross-engagement. Two engagements can hold rows on
	// one host, and removing one engagement's must leave the other's installed.
	l, _ := openTestLedger(t)
	fp := Fingerprint(fullFacts)

	mine := installedFor(t, l, fp, "peer-old")
	other := intentFor(fp)
	other.Engagement = "eng-2"
	theirs := mustAdd(t, l, other)
	if err := l.Confirm(theirs.ID, oneUnit); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		engagement string
		want       string
	}{{"eng-1", mine.ID}, {"eng-2", theirs.ID}} {
		got, _, err := RepointToPeer(l, c.engagement, fp, "peer-new")
		if err != nil {
			t.Fatalf("RepointToPeer %s: %v", c.engagement, err)
		}
		if len(got) != 1 || got[0].ID != c.want || got[0].Engagement != c.engagement {
			t.Errorf("RepointToPeer %s = %+v, want only row %s", c.engagement, got, c.want)
		}
	}
	if got, _, err := RepointToPeer(l, "eng-3", fp, "peer-new"); err != nil || len(got) != 0 {
		t.Errorf("RepointToPeer for an engagement with no rows = %v, %v", got, err)
	}
}

func damageRow(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		t.Fatal(err)
	}
	raws = append(raws, json.RawMessage(`{"id":"bad1","state":"mystery"}`))
	if b, err = json.Marshal(raws); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRepointToPeerServesReadableRowsAndReportsTheDamage(t *testing.T) {
	l, path := openTestLedger(t)
	fp := "fp-1"
	good := installedFor(t, l, fp, "peer-old")
	damageRow(t, path)

	// Unreadable rows have no trustworthy fingerprint, so they cannot be
	// matched to this host. The readable rows are still served (R15), and the
	// damage comes back as its own result (R22) because an empty result from
	// a damaged ledger does not mean the host holds nothing.
	got, damage, err := RepointToPeer(l, "eng-1", fp, "peer-new")
	if err != nil {
		t.Fatalf("RepointToPeer on a damaged ledger: %v", err)
	}
	if len(got) != 1 || got[0].ID != good.ID || got[0].Peer != "peer-new" {
		t.Errorf("RepointToPeer = %+v, want the one readable row on peer-new", got)
	}
	if damage == nil || len(damage.Rows) != 1 || damage.Rows[0].ID != "bad1" {
		t.Fatalf("damage = %+v, want the one unreadable row, bad1", damage)
	}
	if damage.Path != path {
		t.Errorf("damage path = %q, want %q", damage.Path, path)
	}
}

func TestRepointToPeerReportsDamageEvenWhenNothingReadableMatches(t *testing.T) {
	// The case the report exists for: no rows repointed, and the empty result
	// must not read as "this host holds nothing".
	l, path := openTestLedger(t)
	installedFor(t, l, "fp-other", "peer-a")
	damageRow(t, path)

	got, damage, err := RepointToPeer(l, "eng-1", "fp-1", "peer-new")
	if err != nil || len(got) != 0 {
		t.Fatalf("RepointToPeer = %v, %v; want no rows and no error", got, err)
	}
	if damage == nil {
		t.Error("an empty result from a damaged ledger came back with no damage report")
	}
}

type listFails struct {
	Ledger
	err error
}

func (f listFails) List(Filter) ([]Entry, error) { return nil, f.err }

func TestRepointToPeerReportsAFailureToReadTheLedger(t *testing.T) {
	l, _ := openTestLedger(t)
	boom := errors.New("disk gone")
	got, _, err := RepointToPeer(listFails{l, boom}, "eng-1", "fp-1", "peer-new")
	if !errors.Is(err, boom) {
		t.Errorf("RepointToPeer error = %v, want it to wrap %v", err, boom)
	}
	if len(got) != 0 {
		t.Errorf("RepointToPeer returned rows %v beside an error", got)
	}
}

type unreadableFails struct {
	Ledger
	err error
}

func (f unreadableFails) Unreadable() ([]Unreadable, error) { return nil, f.err }

func TestRepointToPeerReportsAFailureToCheckForDamage(t *testing.T) {
	// If the damage check itself fails, "no damage" would be a guess.
	l, _ := openTestLedger(t)
	installedFor(t, l, "fp-1", "peer-a")
	boom := errors.New("disk gone")
	got, damage, err := RepointToPeer(unreadableFails{l, boom}, "eng-1", "fp-1", "peer-new")
	if !errors.Is(err, boom) || len(got) != 0 || damage != nil {
		t.Errorf("RepointToPeer = %v, %v, %v; want only an error wrapping %v", got, damage, err, boom)
	}
}

func TestRepointToPeerNamesWhereTheDamageIsForAUnionLedger(t *testing.T) {
	// A union has no single location, so the report's header path has to come
	// from the rows. A blank one reads "persist ledger:  has N unreadable".
	storePath := filepath.Join(t.TempDir(), "store-ledger.json")
	filePath := filepath.Join(t.TempDir(), "persistence.json")
	db, _, err := OpenFileLedger(storePath) // stands in for the store
	if err != nil {
		t.Fatal(err)
	}
	fp := "fp-1"
	installedFor(t, db, fp, "peer-old")
	installedFor(t, mustOpenFile(t, filePath), fp, "peer-old")
	damageRow(t, filePath)

	u, selDamage, _, err := SelectLedger(db, nil, nil, func() (Ledger, *DamagedError, error) { return OpenFileLedger(filePath) })
	if err != nil || u == nil {
		t.Fatalf("SelectLedger: %v", err)
	}
	if selDamage == nil {
		t.Fatal("setup: SelectLedger saw no damage")
	}

	got, damage, err := RepointToPeer(u, "eng-1", fp, "peer-new")
	if err != nil {
		t.Fatalf("RepointToPeer: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("repointed %d rows, want the readable row from each backend", len(got))
	}
	if damage == nil || len(damage.Rows) != 1 {
		t.Fatalf("damage = %+v, want the file's one unreadable row", damage)
	}
	if damage.Path == "" || !strings.Contains(damage.Path, filePath) {
		t.Errorf("header path = %q, want it to name %s", damage.Path, filePath)
	}
	if msg := damage.Error(); strings.Contains(msg, "persist ledger:  has") || !strings.Contains(msg, filePath) {
		t.Errorf("damage message has a blank or missing path: %q", msg)
	}
}

func mustOpenFile(t *testing.T, path string) Ledger {
	t.Helper()
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
