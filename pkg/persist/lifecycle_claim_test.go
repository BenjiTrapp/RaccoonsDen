package persist

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// claimFacts and claimFP are this file's own fixed host identity — not
// fullFacts (fingerprint_test.go's), so a change to that fixture can never
// silently change what these tests fingerprint against.
var claimFacts = HostFacts{Hostname: "claim-under-test"}

func claimFP() string { return Fingerprint(claimFacts) }

// addRow is this file's own installedFor: it builds a row directly through
// Add+Confirm, with every field the caller cares about explicit, rather than
// intentFor's fixed systemd-user shape (fingerprint_test.go), because
// TestClaimFoundLiftsAnExistingRowRatherThanDuplicatingIt needs the
// existing row's Artefacts to carry a SPECIFIC locator it can plant Found
// against.
func addRow(t *testing.T, l Ledger, e Entry, arts persistwire.Artefacts) Entry {
	t.Helper()
	added := mustAdd(t, l, e)
	if err := l.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	got, err := l.Get(added.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	return got
}

// baseClaimOpts is a ClaimOpts that ClaimFound must accept outright: every
// field clause 5 and R104 refuse is present, the finding names a real
// catalogue technique, and the ledger is a fresh file at path. Each refusal
// test below takes a copy and breaks exactly one field.
func baseClaimOpts(path string) ClaimOpts {
	return ClaimOpts{
		Found: Found{
			Locator:     "/home/u/.bashrc",
			TechniqueID: "bashrc",
			Ownership:   OwnOursConfirmed,
			Why:         "the engagement marker recovered from /home/u/.bashrc matches technique bashrc",
		},
		Engagement: "eng-1",
		Facts:      claimFacts,
		Peer:       "peer-a",
		Target:     "target-a",
		ClaimedBy:  "operator-1",
		DBErr:      ErrNoStore,
		OpenFile: func() (Ledger, *DamagedError, error) {
			return OpenFileLedger(path)
		},
	}
}

func claimLedgerPath(t *testing.T) string {
	return filepath.Join(t.TempDir(), "persistence.json")
}

// ---------------------------------------------------------------------------
// Clause 1 — refuse OwnUnknownThirdParty outright.
// ---------------------------------------------------------------------------

func TestClaimFoundRefusesAnUnknownThirdPartyFinding(t *testing.T) {
	path := claimLedgerPath(t)
	opts := baseClaimOpts(path)
	opts.Found.Ownership = OwnUnknownThirdParty
	// TechniqueID is deliberately left non-empty (baseClaimOpts' own
	// "bashrc"), unlike a real discover.go finding of this ownership
	// (which always leaves it empty) — so this test isolates clause 1's
	// OWN refusal rather than letting R104's separate empty-TechniqueID
	// refusal mask it. Falsified: with clause 1's check removed and
	// TechniqueID left non-empty, ClaimFound actually succeeds, so the
	// t.Fatal immediately below ("ClaimFound accepted...") is what catches
	// it — the ledger-untouched assertion further down never even runs in
	// that case, because t.Fatal stops the test first.

	_, err := ClaimFound(context.Background(), opts)
	if err == nil {
		t.Fatal("ClaimFound accepted an unknown-third-party finding")
	}

	l, _, oerr := opts.OpenFile()
	if oerr != nil {
		t.Fatalf("reopening ledger: %v", oerr)
	}
	rows, lerr := l.List(Filter{})
	if lerr != nil {
		t.Fatalf("List: %v", lerr)
	}
	if len(rows) != 0 {
		t.Errorf("a refused claim left %d row(s) in the ledger, want none — three-state discipline means a refusal leaves the ledger exactly as it was", len(rows))
	}
}

// ---------------------------------------------------------------------------
// Clause 2 — an existing row is lifted, not duplicated.
// ---------------------------------------------------------------------------

func TestClaimFoundLiftsAnExistingRowRatherThanDuplicatingIt(t *testing.T) {
	path := claimLedgerPath(t)
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	fp := claimFP()
	locator := "/home/u/.bashrc"

	existing := addRow(t, l, Entry{
		Engagement:  "eng-1",
		Fingerprint: fp,
		Peer:        "peer-old",
		Target:      "target-a",
		TechniqueID: "bashrc",
		Family:      FamilyShellProfile,
	}, persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true}})

	opts := baseClaimOpts(path)
	opts.Found.Locator = locator
	opts.Found.Ownership = OwnOursLikely

	result, err := ClaimFound(context.Background(), opts)
	if err != nil {
		t.Fatalf("ClaimFound: %v", err)
	}
	if result.Entry.ID != existing.ID {
		t.Errorf("ClaimFound returned entry %s, want the existing row %s lifted rather than a new one", result.Entry.ID, existing.ID)
	}

	rows, lerr := l.List(Filter{Engagement: "eng-1", Fingerprint: fp})
	if lerr != nil {
		t.Fatalf("List: %v", lerr)
	}
	if len(rows) != 1 {
		t.Fatalf("ledger holds %d row(s) for this locator after ClaimFound, want exactly 1 — a second row at one locator is the misattribution C4 forbids (a later remove --all would act twice)", len(rows))
	}
}

// TestClaimFoundRefusesToAddWhenTheLedgerIsDamaged is Finding 1 (review
// round): findClaimedRow's "not found" is drawn from List, which never
// includes a row the ledger could not decode. If the row that already
// covers this locator happens to be one of those, "found" comes back
// false through no fault of its own, and writing a new one would be a
// SECOND row for one artefact — exactly clause 2's misattribution,
// arriving by the damage path instead of a clean List miss.
//
// This plants an UNRELATED, readable row (a different fingerprint
// entirely) so the ledger is not empty, then damages the file the same
// way fingerprint_test.go's own damage tests do (damageRow). The only
// way this call could still succeed is by ignoring the damage and adding
// a new row anyway — there is no real match for this locator to lift,
// readable or not.
func TestClaimFoundRefusesToAddWhenTheLedgerIsDamaged(t *testing.T) {
	path := claimLedgerPath(t)
	l, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	mustAdd(t, l, intentFor("unrelated-fp")) // readable, but nothing to do with this claim
	damageRow(t, path)

	opts := baseClaimOpts(path)

	_, err = ClaimFound(context.Background(), opts)
	if err == nil {
		t.Fatal("ClaimFound added a new row despite the ledger reporting rows it could not read")
	}
	if !strings.Contains(err.Error(), "could not be checked") {
		t.Errorf("error %q does not name the damage as the reason for refusing", err)
	}

	l2, _, oerr := OpenFileLedger(path)
	if oerr != nil {
		t.Fatalf("reopening ledger: %v", oerr)
	}
	rows, lerr := l2.List(Filter{})
	if lerr != nil {
		t.Fatalf("List: %v", lerr)
	}
	if len(rows) != 1 {
		t.Errorf("ledger holds %d readable row(s) after a refused claim, want exactly the 1 unrelated row it started with — "+
			"a claim refused for damage must not have added one of its own", len(rows))
	}
}

// ---------------------------------------------------------------------------
// Clause 3 — no existing row means a new one, StateInstalled, nothing
// dispatched to the host.
// ---------------------------------------------------------------------------

func TestClaimFoundWritesARowForAnOrphanWithNoLedgerEntry(t *testing.T) {
	path := claimLedgerPath(t)
	opts := baseClaimOpts(path)
	opts.Found.TechniqueID = "systemd-user" // KindDiscrete: clause 4 covers the slot shape separately
	opts.Found.Locator = "/home/u/.config/systemd/user/qwerty1234.service"

	result, err := ClaimFound(context.Background(), opts)
	if err != nil {
		t.Fatalf("ClaimFound: %v", err)
	}
	if result.Entry.State != StateInstalled {
		t.Errorf("claimed entry state = %q, want %q", result.Entry.State, StateInstalled)
	}
	if len(result.Entry.Artefacts) != 1 || result.Entry.Artefacts[0].Locator != opts.Found.Locator {
		t.Errorf("claimed entry artefacts = %+v, want one artefact at %q", result.Entry.Artefacts, opts.Found.Locator)
	}
	// Finding 9 (review round): Peer and Target are not interchangeable
	// strings — a swap between them misattributes the row to the wrong
	// target, which is one of the three things C4 forbids by name, and
	// Target is load-bearing for discover's own ours-likely matching
	// (classifyHit, discover.go). baseClaimOpts' own Peer ("peer-a") and
	// Target ("target-a") are deliberately distinct so a swap is visible
	// here rather than passing by coincidence.
	if result.Entry.Peer != opts.Peer {
		t.Errorf("claimed entry peer = %q, want %q", result.Entry.Peer, opts.Peer)
	}
	if result.Entry.Target != opts.Target {
		t.Errorf("claimed entry target = %q, want %q", result.Entry.Target, opts.Target)
	}
	if result.Entry.Engagement != opts.Engagement {
		t.Errorf("claimed entry engagement = %q, want %q", result.Entry.Engagement, opts.Engagement)
	}
	if result.Entry.InstalledBy != opts.ClaimedBy {
		t.Errorf("claimed entry installed_by = %q, want %q (ClaimedBy)", result.Entry.InstalledBy, opts.ClaimedBy)
	}

	l, _, oerr := opts.OpenFile()
	if oerr != nil {
		t.Fatalf("reopening ledger: %v", oerr)
	}
	rows, lerr := l.List(Filter{})
	if lerr != nil {
		t.Fatalf("List: %v", lerr)
	}
	if len(rows) != 1 {
		t.Fatalf("ledger holds %d row(s) after claiming an orphan with none recorded, want exactly 1", len(rows))
	}
}

// ---------------------------------------------------------------------------
// Clause 4 — a claimed KindSlot artefact records PreviousExisted:true with
// an empty Previous (Ruling R105 corrects the brief's own wording here: see
// ClaimFound's doc comment for the real consequence this shape carries).
// ---------------------------------------------------------------------------

func TestClaimFoundRecordsASlotAsUnrestorable(t *testing.T) {
	path := claimLedgerPath(t)
	opts := baseClaimOpts(path)
	opts.Found.TechniqueID = "bashrc" // KindSlot in the catalogue (technique.go)
	opts.Found.Locator = "/home/u/.bashrc"

	result, err := ClaimFound(context.Background(), opts)
	if err != nil {
		t.Fatalf("ClaimFound: %v", err)
	}
	want := persistwire.Artefacts{{
		Kind:            persistwire.KindSlot,
		Locator:         opts.Found.Locator,
		Previous:        "",
		PreviousExisted: true,
	}}
	if !reflect.DeepEqual(result.Entry.Artefacts, want) {
		t.Errorf("claimed slot artefact = %+v, want %+v — PreviousExisted:true with an empty Previous is the only "+
			"shape persistwire.validate accepts for a slot whose prior content discover never recorded "+
			"(ClaimFound's own doc comment states what that means for a later revert)", result.Entry.Artefacts, want)
	}
}

// ---------------------------------------------------------------------------
// Clause 5 (empty Engagement/Peer/Target/unfingerprintable Facts) and
// Ruling R104 (empty TechniqueID) — one table, five refusals, each its own
// row so each can be shown to red on its own.
// ---------------------------------------------------------------------------

func TestClaimFoundRefusesIncompleteOpts(t *testing.T) {
	cases := []struct {
		name    string
		breakIt func(*ClaimOpts)
		// wantMsg pins each row to its OWN up-front refusal's exact
		// wording, not merely "an error came back": several of these
		// fields are ALSO checked later, by a different mechanism, for
		// a different reason (ByID's catalogue lookup rejects an empty
		// TechniqueID too; CheckNewEntry, ledger.go:509, rejects an
		// empty Engagement or Fingerprint on Add) — so a bare err!=nil
		// assertion would still pass with this clause's own up-front
		// check deleted, masked by that later, generic refusal landing
		// AFTER SelectLedger/Add instead of before it. Pinning the
		// message is what makes each row red on removal of ITS OWN
		// check, which is the whole reason Install's discipline (and
		// R104's own argument) insists these run up front rather than
		// being left to whatever catches them later.
		wantMsg string
		// wantNotMsg, when non-empty, additionally asserts the error does
		// NOT contain this substring — R104's actual complaint for the
		// "technique id" row specifically: CheckNewEntry (ledger.go:509)
		// would otherwise be the one to catch an empty TechniqueID, with
		// a message that names the LEDGER rather than the finding that
		// is actually missing it.
		wantNotMsg string
	}{
		{"technique id", func(o *ClaimOpts) { o.Found.TechniqueID = "" }, "the finding carries no technique ID", "persist ledger:"},
		{"engagement", func(o *ClaimOpts) { o.Engagement = "" }, "no engagement", ""},
		{"peer", func(o *ClaimOpts) { o.Peer = "" }, "no peer to claim the row for", ""},
		{"target", func(o *ClaimOpts) { o.Target = "" }, "no target", ""},
		{"facts", func(o *ClaimOpts) { o.Facts = HostFacts{} }, "no host fact was available to fingerprint this host", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := claimLedgerPath(t)
			opts := baseClaimOpts(path)
			c.breakIt(&opts)

			_, err := ClaimFound(context.Background(), opts)
			if err == nil {
				t.Fatalf("ClaimFound accepted an opts with no %s", c.name)
			}
			if !strings.Contains(err.Error(), c.wantMsg) {
				t.Errorf("missing %s: error %q does not carry this refusal's own reason (%q) — "+
					"it must be refused here, up front, not merely happen to be caught later by a "+
					"different, generic check", c.name, err, c.wantMsg)
			}
			if c.wantNotMsg != "" && strings.Contains(err.Error(), c.wantNotMsg) {
				t.Errorf("missing %s: error %q names %q — R104 wants this refused here, before Add, "+
					"so the message names the finding, not the ledger", c.name, err, c.wantNotMsg)
			}

			l, _, oerr := opts.OpenFile()
			if oerr != nil {
				t.Fatalf("reopening ledger: %v", oerr)
			}
			rows, lerr := l.List(Filter{})
			if lerr != nil {
				t.Fatalf("List: %v", lerr)
			}
			if len(rows) != 0 {
				t.Errorf("a claim refused for missing %s left %d row(s) in the ledger, want none", c.name, len(rows))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// ClaimOpts carries no Executor-shaped or *exec*-named field. This proves
// exactly that and no more (Finding 5, review round): it would not catch a
// dispatch-capable field of a plain func type named something other than
// "exec" (say, "Send"), and it says nothing about whether ClaimFound's OWN
// body calls lookupExecutor internally the way Install does
// (lifecycle.go:190) — reading lifecycle_claim.go by hand is what rules
// that out. The behavioural complement — proof that calling ClaimFound
// against a real file leaves that file untouched — lives in
// controller/persist_claim_revert_linux_test.go's post-claim byte-compare
// (it reads the file immediately after ClaimFound returns, before revert
// is ever invoked, and asserts it is byte-identical to what was there
// before). This test is the structural half; that one is the behavioural
// half, and neither substitutes for the other.
// ---------------------------------------------------------------------------

func TestClaimFoundNeverDispatchesToTheHost(t *testing.T) {
	typ := reflect.TypeOf(ClaimOpts{})
	executorType := reflect.TypeOf((*Executor)(nil)).Elem()
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Implements(executorType) {
			t.Fatalf("ClaimOpts.%s (%s) can satisfy the Executor interface — a claim must have nothing on it capable of dispatching to the host", f.Name, f.Type)
		}
		if strings.Contains(strings.ToLower(f.Name), "exec") {
			t.Fatalf("ClaimOpts has a field named %q — a claim must carry nothing that names an executor to call", f.Name)
		}
	}
}
