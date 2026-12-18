package persist

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// scanReply is one fakeScanSource entry: what a family's scan reply looks
// like, success or error, exactly as persistScanVerb would have produced
// it. Tests build it with persistwire's REAL encoder so Discover's parser
// is exercised against the SAME shape the implant actually emits, not a
// hand-rolled string that could silently drift from it.
type scanReply struct {
	out string
	err error
}

// fakeScanSource is a minimal in-memory stand-in for ScanSource: it hands
// back whatever reply each test configured for a given family key, without
// a mesh, a peer or a real implant anywhere in the loop.
type fakeScanSource struct {
	byFamily map[string]scanReply
}

// newFakeScanSource starts every family the real catalogue has today at
// "nothing found" — the shared persistwire.NoLocatorsFoundReply sentinel,
// the same one persistScanVerb itself produces — so a test only has to
// override the one family it cares about.
//
// Keyed by EXECUTOR key, because that is what ScanSource.Scan is handed —
// but Discover now asks for ONE key per FAMILY (the lexicographically
// smallest), not one per key, which is the final review's Important 2.
// Both keys of each proxy family are still listed here, deliberately: a
// real implant answers either one identically (one scan() per family,
// reachable from neither key's own kind), so a fake that only answered
// the key Discover happens to pick would stop modelling the implant the
// moment that choice changed.
func newFakeScanSource() *fakeScanSource {
	return &fakeScanSource{byFamily: map[string]scanReply{
		string(FamilySystemdUnit):  {out: persistwire.NoLocatorsFoundReply(string(FamilySystemdUnit))},
		string(FamilyShellProfile): {out: persistwire.NoLocatorsFoundReply(string(FamilyShellProfile))},
		"dll-proxy":                {out: persistwire.NoLocatorsFoundReply("dll-proxy")},
		"dll-proxy-slot":           {out: persistwire.NoLocatorsFoundReply("dll-proxy-slot")},
		"dylib-proxy":              {out: persistwire.NoLocatorsFoundReply("dylib-proxy")},
		"dylib-proxy-slot":         {out: persistwire.NoLocatorsFoundReply("dylib-proxy-slot")},
		"vscode-extension":         {out: persistwire.NoLocatorsFoundReply("vscode-extension")},
	}}
}

func (f *fakeScanSource) setReply(family, out string, err error) {
	f.byFamily[family] = scanReply{out: out, err: err}
}

func (f *fakeScanSource) Scan(_ context.Context, _, execKey string) (string, error) {
	r, ok := f.byFamily[execKey]
	if !ok {
		return "", fmt.Errorf("fakeScanSource: no reply configured for %q", execKey)
	}
	return r.out, r.err
}

// findByLocator is this test file's one assertion helper: Discover's order
// is not part of its contract, so tests look a Found up by its Locator
// rather than assuming a position in the slice.
func findByLocator(found []Found, locator string) *Found {
	for i := range found {
		if found[i].Locator == locator {
			return &found[i]
		}
	}
	return nil
}

// discoverTestOpts builds a DiscoverOpts with every field a test does not
// care about defaulted sanely: no store (ErrNoStore, SelectLedger falls
// back to the file at path), testFacts() for the host identity (reused
// from lifecycle_install_test.go — the house rule is one fake per shape,
// not a second set).
func discoverTestOpts(path string, engagementKey []byte, target string, scan ScanSource) DiscoverOpts {
	return DiscoverOpts{
		Engagement:    "eng-1",
		EngagementKey: engagementKey,
		Target:        target,
		Facts:         testFacts(),
		Peer:          "peer-a",
		Scan:          scan,
		DBErr:         ErrNoStore,
		OpenFile: func() (Ledger, *DamagedError, error) {
			return OpenFileLedger(path)
		},
	}
}

// TestOwnershipsListsExactlyTheThreeConstants pins Ownerships() against
// the const block it is meant to enumerate (Task 14 review Finding 4,
// mirroring ruling R116's Tiers() and ruling R117's Kinds()). This still
// cannot catch a FOURTH Ownership constant added to the type without ALSO
// being added here — Go has no reflection over a type's own const
// declarations, the same inherent limit Tiers()/Kinds()/States() already
// document. What it DOES close: Ownerships() itself drifting from the
// three constants that exist today — and, ranged over by the persistence
// card's own allowlist test (TestFindingRowOnlyAdoptsTheTwoNamedOwnershipClasses,
// static/persistcard_test.go) instead of that guard keeping its own
// hand-written copy, a fourth class added to the const block AND here is
// picked up automatically by that test, with no edit to it, and fails
// loudly (an adopt button attached by default) if the card's allowlist
// was not updated to name it explicitly.
func TestOwnershipsListsExactlyTheThreeConstants(t *testing.T) {
	want := []Ownership{OwnOursConfirmed, OwnOursLikely, OwnUnknownThirdParty}
	got := Ownerships()
	if len(got) != len(want) {
		t.Fatalf("Ownerships() = %v, want %v", got, want)
	}
	seen := map[Ownership]bool{}
	for _, o := range got {
		seen[o] = true
	}
	for _, o := range want {
		if !seen[o] {
			t.Errorf("Ownerships() is missing constant %q", o)
		}
	}
}

func TestMarkerMatchGivesOursConfirmed(t *testing.T) {
	engagementKey := []byte("engagement-key-material-01")
	target := "db01.internal.example"
	// Locator, marker and technique ID are deliberately unrelated strings
	// (a random-looking unit name, an HMAC digest, a catalogue word) so an
	// assertion on one cannot pass because it coincidentally matches
	// another — the trap the dispatch calls out by name.
	locator := "/etc/systemd/system/qxkrv19fae.service"
	marker, err := Marker(engagementKey, "systemd-system", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}

	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: marker},
	}), nil)

	path := filepath.Join(t.TempDir(), "persistence.json")
	found, err := Discover(context.Background(), discoverTestOpts(path, engagementKey, target, scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnOursConfirmed {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnOursConfirmed)
	}
	if match.TechniqueID != "systemd-system" {
		t.Errorf("TechniqueID = %q, want %q", match.TechniqueID, "systemd-system")
	}
	if match.Why == "" {
		t.Error("Why is empty")
	}
}

// TestATwoKeyFamilyIsSweptOnceAndReportsEachArtefactOnce is the final
// review's Important 2: Discover grouped by EXECUTOR KEY while its own
// doc comment said "per family", which was the same thing until Task 12
// gave the proxy families two registered keys each. The real implant
// answers both keys from ONE scan() — the kind is not even reachable
// inside it — so every proxy artefact came back twice: once
// ours-confirmed under the marker-matching key and once ours-likely
// under the sibling, the second carrying "its marker did not match or
// none was found" about an artefact whose marker had just matched. On a
// real Windows host, where dllProxyFamily.scan sweeps every trigger
// directory, it also ran that whole sweep twice.
//
// The fake therefore returns the SAME hit for both keys, which is what
// the implant does; the assertion is that exactly one Found comes back
// for the locator, with the strong classification.
func TestATwoKeyFamilyIsSweptOnceAndReportsEachArtefactOnce(t *testing.T) {
	engagementKey := []byte("engagement-key-material-02")
	target := "win01.internal.example"
	locator := `C:\App\dxgi.dll`
	marker, err := Marker(engagementKey, "dll-proxy-replace", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}
	reply := persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: marker}})

	scan := newFakeScanSource()
	scan.setReply("dll-proxy", reply, nil)
	scan.setReply("dll-proxy-slot", reply, nil)

	path := filepath.Join(t.TempDir(), "persistence.json")
	found, err := Discover(context.Background(), discoverTestOpts(path, engagementKey, target, scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	var hits []Found
	for _, f := range found {
		if f.Locator == locator {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("Discover reported %s %d times, want exactly 1 — the dll-proxy family's two "+
			"executor keys are one family and one sweep: %+v", locator, len(hits), hits)
	}
	if hits[0].Ownership != OwnOursConfirmed {
		t.Errorf("Ownership = %q, want %q", hits[0].Ownership, OwnOursConfirmed)
	}
	if hits[0].TechniqueID != "dll-proxy-replace" {
		t.Errorf("TechniqueID = %q, want the technique whose marker matched", hits[0].TechniqueID)
	}
}

// TestLedgerRowWithoutMarkerGivesOursLikely also pins the weak-fingerprint
// decision (dispatch question 4): testFacts() derives a fingerprint from
// hostname alone, and that basis must be SURFACED in Why, never silently
// upgraded into a stronger claim than the evidence supports.
func TestLedgerRowWithoutMarkerGivesOursLikely(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}

	facts := testFacts()
	fp := Fingerprint(facts)
	target := "svc-app-host"
	// Locator deliberately keeps the substring "bashrc" (it names a real
	// dotfile, ".bashrc") — that overlap with the technique ID is
	// unavoidable and harmless here, because every assertion below
	// compares struct fields exactly rather than substring-searching one
	// against another. What the trap actually needs is the MARKER kept
	// textually unrelated to both, which it is: "" below.
	locator := "/home/svc-app/.bashrc"
	added, err := ledger.Add(Entry{
		Engagement:  "eng-1",
		Fingerprint: fp,
		Peer:        "peer-a",
		Target:      target,
		TechniqueID: "bashrc",
		Family:      FamilyShellProfile,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true}}
	if err := ledger.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	// The scanned marker is "" — not the engagement's own marker and not a
	// coincidental match — so only the ledger row can explain this find.
	scan := newFakeScanSource()
	scan.setReply(string(FamilyShellProfile), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	// A DIFFERENT engagement key from whatever Install would have used:
	// proves the classification came from the ledger row, not a lucky
	// marker recomputation.
	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("unrelated-engagement-key-xyz"), target, scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnOursLikely {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnOursLikely)
	}
	if match.TechniqueID != "bashrc" {
		t.Errorf("TechniqueID = %q, want %q — the ledger row names it directly", match.TechniqueID, "bashrc")
	}
	if !strings.Contains(match.Why, "hostname") {
		t.Errorf("Why = %q, want it to name the fingerprint's weak (hostname-only) basis", match.Why)
	}
}

// TestForeignArtefactIsReportedAsUnknownThirdParty: a planted
// legitimate-looking unit in a catalogue position is REPORTED and its
// Ownership is UnknownThirdParty — never claimed.
func TestForeignArtefactIsReportedAsUnknownThirdParty(t *testing.T) {
	locator := "/etc/systemd/system/nginx-watchdog.service"
	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	path := filepath.Join(t.TempDir(), "persistence.json")
	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-02"), "db01.internal.example", scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("a planted third-party unit must still be REPORTED, not dropped: %+v", found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnUnknownThirdParty)
	}
	if match.Why == "" {
		t.Error("Why is empty")
	}
}

// TestDiscoverWorksWithTheLedgerDeleted is R47/spec §3: discover is the
// recovery path for when the ledger itself is gone, so it must still
// classify from the engagement marker alone when NO ledger is available at
// all — not merely an empty one. DBErr here is NOT ErrNoStore and OpenFile
// is nil, so SelectLedger has nothing to fall back to and genuinely fails;
// Discover must still succeed.
func TestDiscoverWorksWithTheLedgerDeleted(t *testing.T) {
	engagementKey := []byte("engagement-key-material-03")
	target := "worker07.internal.example"
	locator := "/etc/systemd/system/mjkphqz203.service"
	marker, err := Marker(engagementKey, "systemd-user", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}

	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: marker},
	}), nil)

	opts := discoverTestOpts("unused", engagementKey, target, scan)
	opts.DBErr = errors.New("store: unreachable") // NOT ErrNoStore: a real failure
	opts.OpenFile = nil                           // and no file fallback either

	found, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatalf("Discover: %v — it must work even with no ledger at all (R47)", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnOursConfirmed {
		t.Errorf("Ownership = %q, want %q — the marker alone is enough with no ledger available", match.Ownership, OwnOursConfirmed)
	}
}

// TestEveryFoundCarriesAWhy: the operator is about to delete things;
// "because" is mandatory. Exercised across all three Ownership classes at
// once so no single code path can leave Why empty unnoticed.
func TestEveryFoundCarriesAWhy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	facts := testFacts()
	fp := Fingerprint(facts)
	engagementKey := []byte("engagement-key-material-04")
	target := "edge03.internal.example"

	confirmedLocator := "/etc/systemd/system/yvbxpqr581.service"
	confirmedMarker, err := Marker(engagementKey, "systemd-system", target)
	if err != nil {
		t.Fatalf("Marker: %v", err)
	}

	likelyLocator := "/home/svc-edge/.zshrc"
	added, err := ledger.Add(Entry{
		Engagement: "eng-1", Fingerprint: fp, Peer: "peer-a", Target: target,
		TechniqueID: "zshrc", Family: FamilyShellProfile,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := ledger.Confirm(added.ID, persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: likelyLocator, PreviousExisted: true}}); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	thirdPartyLocator := "/etc/systemd/system/cron-sync.service"

	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: confirmedLocator, Marker: confirmedMarker},
		{Locator: thirdPartyLocator, Marker: ""},
	}), nil)
	scan.setReply(string(FamilyShellProfile), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: likelyLocator, Marker: ""},
	}), nil)

	found, err := Discover(context.Background(), discoverTestOpts(path, engagementKey, target, scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(found) != 3 {
		t.Fatalf("len(found) = %d, want 3: %+v", len(found), found)
	}
	seen := map[Ownership]bool{}
	for _, f := range found {
		seen[f.Ownership] = true
		if f.Why == "" {
			t.Errorf("Found %+v carries no Why — the operator is about to decide whether to delete this", f)
		}
	}
	for _, want := range []Ownership{OwnOursConfirmed, OwnOursLikely, OwnUnknownThirdParty} {
		if !seen[want] {
			t.Errorf("no Found had Ownership %q; the fixture did not exercise it", want)
		}
	}
}

// TestDiscoverReportsAPartiallyFailedScanWithoutSwallowingWhatItDidFind is
// R48's console-side half: a family's scan can come back with hits ALONGSIDE
// an error (persistScanVerb now folds them into the error text). Discover
// must report both — the hits it did get, and that the sweep was
// incomplete — rather than silently returning a clean, falsely-complete
// result.
func TestDiscoverReportsAPartiallyFailedScanWithoutSwallowingWhatItDidFind(t *testing.T) {
	locator := "/etc/systemd/system/partial7731.service"
	foldedErr := fmt.Errorf("persist scan systemd-unit: /home/other/.config/systemd/user: permission denied\n%s",
		persistwire.EncodeScanLines([]persistwire.ScanHit{{Locator: locator, Marker: ""}}))

	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), "", foldedErr)

	path := filepath.Join(t.TempDir(), "persistence.json")
	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-05"), "edge09.internal.example", scan))
	if err == nil {
		t.Fatal("expected Discover to report that the sweep was incomplete")
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("the hit the partially-failed scan DID recover must still be reported, not discarded alongside the error: %+v", found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnUnknownThirdParty)
	}
}

// TestOursLikelyFlagsALedgerRowThatWasRemovedButIsPresentAgain is the
// dispatch's fifth decision (which ledger states feed ours-likely): a row
// the ledger believes was removed and verified absent, found present on
// the host again, is exactly the "genuinely interesting finding" the
// dispatch calls out — it must still classify as OursLikely (it really is
// the artefact this engagement once installed) but Why must flag the
// contradiction rather than reading like an ordinary match.
func TestOursLikelyFlagsALedgerRowThatWasRemovedButIsPresentAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	facts := testFacts()
	fp := Fingerprint(facts)
	target := "svc-removed-host"
	locator := "/etc/systemd/system/oldwatcher774.service"

	added, err := ledger.Add(Entry{
		Engagement: "eng-1", Fingerprint: fp, Peer: "peer-a", Target: target,
		TechniqueID: "systemd-system", Family: FamilySystemdUnit,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	arts := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: locator}}
	if err := ledger.Confirm(added.ID, arts); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if err := ledger.MarkRemoved(added.ID); err != nil {
		t.Fatalf("MarkRemoved: %v", err)
	}

	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-06"), target, scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnOursLikely {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnOursLikely)
	}
	if !strings.Contains(strings.ToLower(match.Why), "removed") {
		t.Errorf("Why = %q, want it to flag that the ledger believed this was removed", match.Why)
	}
}

// TestDiscoverRefusesAnEmptyEngagement is the Critical finding: an empty
// Engagement is no filter at all to ledger.go's List (an empty Filter
// field matches every row), so without this refusal every OTHER
// engagement's rows on a host would classify as ours-likely — exactly
// what RepointToPeer already refuses, and for the identical reason
// (fingerprint.go: "an empty engagement or fingerprint would repoint the
// whole ledger for one host").
func TestDiscoverRefusesAnEmptyEngagement(t *testing.T) {
	scan := newFakeScanSource()
	opts := discoverTestOpts(filepath.Join(t.TempDir(), "persistence.json"), []byte("engagement-key-material-07"), "host-under-test", scan)
	opts.Engagement = ""

	found, err := Discover(context.Background(), opts)
	if err == nil {
		t.Fatal("expected Discover to refuse an empty Engagement")
	}
	if found != nil {
		t.Errorf("found = %+v, want nil on refusal", found)
	}
}

// TestLedgerRowFromAnotherEngagementIsNotOursLikely is the Critical
// finding's compounding half: proof, not just prose, that the engagement
// filter Discover passes to List actually keeps a DIFFERENT engagement's
// row at the same locator from contaminating this engagement's result.
// Before R49's fix this was untested; an empty-Engagement guard alone
// would not have caught a filter that silently stopped being passed
// through.
func TestLedgerRowFromAnotherEngagementIsNotOursLikely(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	facts := testFacts()
	fp := Fingerprint(facts)
	target := "shared-host-05"
	locator := "/home/svc-shared/.zshrc"

	// Planted under a DIFFERENT engagement, same fingerprint, same
	// target, same locator — the only field that must decide this is
	// Engagement.
	added, err := ledger.Add(Entry{
		Engagement: "eng-2", Fingerprint: fp, Peer: "peer-b", Target: target,
		TechniqueID: "zshrc", Family: FamilyShellProfile,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := ledger.Confirm(added.ID, persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true}}); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	scan := newFakeScanSource()
	scan.setReply(string(FamilyShellProfile), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	opts := discoverTestOpts(path, []byte("engagement-key-material-08"), target, scan)
	opts.Engagement = "eng-1" // this call's own engagement, NOT the planted row's

	found, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q — a different engagement's row must not make this ours-likely", match.Ownership, OwnUnknownThirdParty)
	}
}

// TestLedgerRowForADifferentTargetIsNotOursLikely is Important 1: D2's
// ledger basis is "a row exists for THIS target and position", not for
// the locator alone. A row recorded against a different target must not
// make an artefact ours-likely even when the engagement and fingerprint
// both match — the exact gap a weak, hostname-collided fingerprint would
// otherwise fall through.
func TestLedgerRowForADifferentTargetIsNotOursLikely(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	ledger, _, err := OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	facts := testFacts()
	fp := Fingerprint(facts)
	locator := "/home/svc-other/.bashrc"

	added, err := ledger.Add(Entry{
		Engagement: "eng-1", Fingerprint: fp, Peer: "peer-a", Target: "container-blue",
		TechniqueID: "bashrc", Family: FamilyShellProfile,
	})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := ledger.Confirm(added.ID, persistwire.Artefacts{{Kind: persistwire.KindSlot, Locator: locator, PreviousExisted: true}}); err != nil {
		t.Fatalf("Confirm: %v", err)
	}

	scan := newFakeScanSource()
	scan.setReply(string(FamilyShellProfile), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	// This call is for a DIFFERENT target — same fingerprint (the weak,
	// collidable basis), same engagement, same locator.
	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-09"), "container-red", scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q — a row for a different target must not make this ours-likely", match.Ownership, OwnUnknownThirdParty)
	}
	// R50: the demotion is right, but the sentence must stay true — a
	// row DID match the locator, only the target differed, so Why must
	// name both targets and must not claim no row matched at all.
	if !strings.Contains(match.Why, "container-blue") || !strings.Contains(match.Why, "container-red") {
		t.Errorf("Why = %q, want it to name both the row's target (container-blue) and this call's target (container-red)", match.Why)
	}
	if strings.Contains(match.Why, "no ledger row matched") {
		t.Errorf("Why = %q, falsely claims no ledger row matched — one did, only the target differed", match.Why)
	}
}

// TestDiscoverTreatsAnUnrecognisedScanReplyAsAnIncompleteSweep is
// Important 2: a success reply that is neither the implant's own "no X
// locators found" sentinel nor anything ParseScanLines can read must not
// be read as zero hits. Silently doing so would tell the operator a host
// is clean when the sweep actually could not say anything at all — the
// same silent-partial-answer failure R48 already rules out, arriving by
// the success path instead of the error path.
func TestDiscoverTreatsAnUnrecognisedScanReplyAsAnIncompleteSweep(t *testing.T) {
	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), "this is not a scan reply this reader has ever seen", nil)

	path := filepath.Join(t.TempDir(), "persistence.json")
	_, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-10"), "host-under-test", scan))
	if err == nil {
		t.Fatal("expected Discover to report the sweep as incomplete for an unrecognised reply, not silently report zero hits")
	}
}

// TestThirdPartyWhyNamesAnUnavailableLedgerWhenNoneCouldBeConsulted is
// Important 3's first half: when NO ledger could be opened at all, an
// unknown-third-party Why must say so, rather than reading as though a
// clean ledger had been checked and found nothing.
func TestThirdPartyWhyNamesAnUnavailableLedgerWhenNoneCouldBeConsulted(t *testing.T) {
	locator := "/etc/systemd/system/unrelated-watcher.service"
	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	opts := discoverTestOpts("unused", []byte("engagement-key-material-11"), "host-under-test", scan)
	opts.DBErr = errors.New("store: unreachable") // NOT ErrNoStore: a real failure
	opts.OpenFile = nil                           // and no file fallback either

	found, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnUnknownThirdParty)
	}
	if !strings.Contains(match.Why, "no ledger was available") {
		t.Errorf("Why = %q, want it to say no ledger was available to check against", match.Why)
	}
}

// TestThirdPartyWhyFlagsLedgerDamageWhenRowsAreUnreadable is Important
// 3's second half: a ledger that opened but has unreadable rows must not
// read, in an unknown-third-party Why, the same as a ledger that was
// cleanly checked — an unreadable row is one that MIGHT have explained
// the artefact as ours-likely, so suppressing that fact would turn a
// genuine unknown into a confident "definitely not ours". Reuses
// ledger_test.go's own damagedFile/badDescriptorRow fixtures rather than
// inventing a second way to corrupt a ledger file.
func TestThirdPartyWhyFlagsLedgerDamageWhenRowsAreUnreadable(t *testing.T) {
	path, _ := damagedFile(t, badDescriptorRow)

	locator := "/etc/systemd/system/unrelated-watcher2.service"
	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	found, err := Discover(context.Background(), discoverTestOpts(path, []byte("engagement-key-material-12"), "host-under-test", scan))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnUnknownThirdParty)
	}
	if !strings.Contains(match.Why, "unreadable") {
		t.Errorf("Why = %q, want it to flag the ledger's unreadable row(s)", match.Why)
	}
}

// TestThirdPartyWhyFlagsLedgerDamageWhenListingFailsAfterTheLedgerOpened
// isolates the specific edge Important 3 named: SelectLedger succeeding
// (a usable ledger genuinely opened) followed by List itself failing —
// narrower than, and previously indistinguishable from, "no ledger at
// all". Uses failingLedger (lifecycle_install_test.go) rather than a
// second fake Ledger.
func TestThirdPartyWhyFlagsLedgerDamageWhenListingFailsAfterTheLedgerOpened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persistence.json")
	locator := "/etc/systemd/system/unrelated-watcher3.service"
	scan := newFakeScanSource()
	scan.setReply(string(FamilySystemdUnit), persistwire.EncodeScanLines([]persistwire.ScanHit{
		{Locator: locator, Marker: ""},
	}), nil)

	opts := discoverTestOpts(path, []byte("engagement-key-material-13"), "host-under-test", scan)
	opts.OpenFile = wrappedFileLedgerOpener(path, func(l Ledger) Ledger {
		return &failingLedger{Ledger: l, failList: true}
	})

	found, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	match := findByLocator(found, locator)
	if match == nil {
		t.Fatalf("Discover did not report %s at all: %+v", locator, found)
	}
	if match.Ownership != OwnUnknownThirdParty {
		t.Errorf("Ownership = %q, want %q", match.Ownership, OwnUnknownThirdParty)
	}
	if !strings.Contains(match.Why, "unreadable") {
		t.Errorf("Why = %q, want it to flag that the ledger could not be fully read, not read as though it were cleanly checked", match.Why)
	}
}
