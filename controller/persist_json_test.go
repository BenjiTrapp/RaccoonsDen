package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/command"
	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
)

// ---------------------------------------------------------------------------
// persist catalogue --json
// ---------------------------------------------------------------------------

// TestCatalogueJSONIsTheOnlyThingOnTheWire is this task's own named
// hazard (task-9-dispatch.md): every other verb in persist_ops.go prints
// through tui.* helpers that emit ANSI colour, several of them BEFORE
// the main body, and webText (graph.go) only strips ANSI — it does not
// rescue a body that has a banner line in front of the JSON. So the
// whole buffer persistCatalogueCmd writes on the --json path must
// unmarshal, in full, as the one persistCatalogueJSON object: no banner,
// no trailing prose, no ANSI escape left for webText to have to clean
// up in the first place.
func TestCatalogueJSONIsTheOnlyThingOnTheWire(t *testing.T) {
	mesh := newFakeMesh()
	mesh.on("peer1", "persist probe --wire", persistwire.EncodeProbeReply("linux", []persistwire.ProbeLine{
		{Name: "systemd-user", Feasible: true, Reason: "writable", Risk: "low"},
	}), nil)

	var buf bytes.Buffer
	persistCatalogueCmd(&buf, mesh, "peer1", []string{"--json"})

	if bytes.ContainsRune(buf.Bytes(), '\x1b') {
		t.Fatalf("--json output contains a raw ANSI escape byte:\n%q", buf.String())
	}
	var got persistCatalogueJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal of the whole --json body failed: %v\nbody: %q", err, buf.String())
	}
	if len(got.Techniques) == 0 {
		t.Fatal("unmarshalled catalogue JSON has no techniques — the body may have parsed as SOME json object that isn't the real one")
	}
}

// catalogueIDs is persist.Catalogue()'s own ID set, sorted, for the
// comparisons below.
func catalogueIDs() []string {
	techs := persist.Catalogue()
	ids := make([]string, len(techs))
	for i, t := range techs {
		ids[i] = t.ID
	}
	sort.Strings(ids)
	return ids
}

// TestCatalogueJSONCarriesEveryCatalogueTechniqueWithItsParams is proof
// item 10's server half: the card never needs its own copy of the
// catalogue because every technique and every one of its params is
// already on the wire.
func TestCatalogueJSONCarriesEveryCatalogueTechniqueWithItsParams(t *testing.T) {
	mesh := newFakeMesh() // unscripted: peer == "" below never dispatches
	var buf bytes.Buffer
	persistCatalogueCmd(&buf, mesh, "", []string{"--json"})

	var got persistCatalogueJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	gotIDs := make([]string, len(got.Techniques))
	byID := map[string]persistTechniqueJSON{}
	for i, tq := range got.Techniques {
		gotIDs[i] = tq.ID
		byID[tq.ID] = tq
	}
	sort.Strings(gotIDs)
	wantIDs := catalogueIDs()
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("catalogue JSON ID set = %v, want %v", gotIDs, wantIDs)
	}

	want, ok := persist.ByID("systemd-user")
	if !ok {
		t.Fatal("test setup: catalogue has no systemd-user")
	}
	gotTQ, ok := byID["systemd-user"]
	if !ok {
		t.Fatal("systemd-user missing from catalogue JSON")
	}
	if len(gotTQ.Params) != len(want.Params) {
		t.Fatalf("systemd-user: got %d params, want %d", len(gotTQ.Params), len(want.Params))
	}
	for i, wp := range want.Params {
		gp := gotTQ.Params[i]
		if gp.Name != wp.Name || gp.Kind != string(wp.Kind) || gp.Default != wp.Default ||
			gp.Required != wp.Required || gp.Randomize != wp.Randomize || gp.Secret != wp.Secret ||
			strings.Join(gp.Enum, ",") != strings.Join(wp.Enum, ",") {
			t.Errorf("systemd-user param %d mismatch: got %+v, want %+v", i, gp, wp)
		}
	}
}

// TestCatalogueJSONRendersWithoutAPeer is Review Focus 2: the verb must
// never refuse the WHOLE catalogue for lack of a peer to probe against.
func TestCatalogueJSONRendersWithoutAPeer(t *testing.T) {
	mesh := newFakeMesh() // unscripted — nothing should be dispatched at all
	var buf bytes.Buffer
	persistCatalogueCmd(&buf, mesh, "", []string{"--json"})

	var got persistCatalogueJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(got.Techniques) != len(persist.Catalogue()) {
		t.Errorf("Techniques has %d entries with no peer selected, want the full catalogue (%d) — a missing peer must never shrink it",
			len(got.Techniques), len(persist.Catalogue()))
	}
	if len(got.Probed) != 0 {
		t.Errorf("Probed = %v, want empty — nothing was probed with no peer selected", got.Probed)
	}
	if got.Probed == nil {
		t.Error("Probed unmarshalled to nil — review finding 5: the wire must carry [] for \"probed\", never the JSON literal null, or a naive data.probed.length throws on exactly this Review-Focus-2 case")
	}
	if strings.Contains(buf.String(), `"probed":null`) {
		t.Errorf("--json body literally contains \"probed\":null: %s", buf.String())
	}
	if got.ProbeError == "" {
		t.Error("ProbeError is empty with no peer selected — the card has no way to say feasibility is unprobed and why")
	}
}

// TestCatalogueJSONLeavesFeasibilityNilWhenTheProbeCannotBeRead is
// Review Focus 3 and Ruling R100's version-skew path: an old rascal
// answers `persist probe --wire` in prose (the pre-wire RenderProbes
// shape), persistwire.ParseProbeReply refuses it outright (its own doc:
// a probe reply is a COMPLETE verdict set, so a partial parse must not
// read as one), and the card must show every technique as *not probed*,
// never guess at a partial answer.
func TestCatalogueJSONLeavesFeasibilityNilWhenTheProbeCannotBeRead(t *testing.T) {
	mesh := newFakeMesh()
	proseReply := "persist probe (linux)\n  \u2713 systemd-user \u2014 writable [risk: low]\n  Recommended: systemd-user"
	mesh.on("peer1", "persist probe --wire", proseReply, nil)

	var buf bytes.Buffer
	persistCatalogueCmd(&buf, mesh, "peer1", []string{"--json"})

	var got persistCatalogueJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(got.Probed) != 0 {
		t.Errorf("Probed = %+v, want empty — an unparseable reply must leave every technique's feasibility nil (vacuously true of an empty slice, never a guessed partial one)", got.Probed)
	}
	if got.Probed == nil {
		t.Error("Probed unmarshalled to nil — review finding 5: the wire must carry [] for \"probed\", never null")
	}
	if got.ProbeError == "" {
		t.Error("ProbeError is empty for an unparseable probe reply — the operator has no reason shown for the not-probed state")
	}
	if len(got.Techniques) != len(persist.Catalogue()) {
		t.Errorf("Techniques shrank to %d on a probe failure, want the full catalogue (%d) — probing is independent of the catalogue listing",
			len(got.Techniques), len(persist.Catalogue()))
	}
}

// TestCatalogueJSONMarksProbedTechniquesTheCatalogueLacks is C2's one
// honest class made visible: persist_probe_linux.go probes eight names,
// the catalogue ships only four of them, and the other four
// (crontab-user, xdg-autostart, rc-local, ssh-authorized) must still
// appear in Probed, labelled InCatalogue=false — reported, not hidden.
func TestCatalogueJSONMarksProbedTechniquesTheCatalogueLacks(t *testing.T) {
	probedNames := []string{"crontab-user", "bashrc", "zshrc", "systemd-user", "systemd-system", "xdg-autostart", "rc-local", "ssh-authorized"}
	var lines []persistwire.ProbeLine
	for _, n := range probedNames {
		lines = append(lines, persistwire.ProbeLine{Name: n, Feasible: true, Reason: "ok", Risk: "low"})
	}
	mesh := newFakeMesh()
	mesh.on("peer1", "persist probe --wire", persistwire.EncodeProbeReply("linux", lines), nil)

	var buf bytes.Buffer
	persistCatalogueCmd(&buf, mesh, "peer1", []string{"--json"})

	var got persistCatalogueJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if len(got.Probed) != len(probedNames) {
		t.Fatalf("Probed has %d entries, want %d (one per probed name, catalogued or not)", len(got.Probed), len(probedNames))
	}
	inCatalogue := map[string]bool{}
	for _, tq := range persist.Catalogue() {
		inCatalogue[tq.ID] = true
	}
	for _, p := range got.Probed {
		want := inCatalogue[p.Name]
		if p.InCatalogue != want {
			t.Errorf("Probed[%q].InCatalogue = %v, want %v", p.Name, p.InCatalogue, want)
		}
		if p.Feasible == nil || !*p.Feasible {
			t.Errorf("Probed[%q].Feasible = %v, want a non-nil true (scripted feasible=true for every name)", p.Name, p.Feasible)
		}
	}
	for _, uncatalogued := range []string{"crontab-user", "xdg-autostart", "rc-local", "ssh-authorized"} {
		if inCatalogue[uncatalogued] {
			t.Fatalf("test setup: %q is unexpectedly in the catalogue — this test's whole premise just broke", uncatalogued)
		}
	}
	if got.PeerPlatform != "linux" {
		t.Errorf("PeerPlatform = %q, want %q (final-review I-2/I-3: echoed straight from the probe reply's own platform= line)", got.PeerPlatform, "linux")
	}
}

// TestCatalogueJSONDoesNotMarkADifferentPlatformsTechniqueInCatalogue is
// the regression final-review I-2/I-3 name: pkg/command/persist_probe_darwin.go
// probes a technique named "zshrc" (that file's own comment: "Shell rc
// (~/.zshrc default on modern macOS)"); persist.Catalogue()'s OWN
// "zshrc" entry is Platform: PlatformLinux (pkg/persist/technique.go).
// Before this fix, buildPersistCatalogueJSON's `known` map was built
// from the WHOLE catalogue with no platform filter, so a darwin peer's
// own "zshrc" probe line matched that Linux-only entry's ID string and
// came back InCatalogue=true — which then vanishes from the card
// entirely: pcRenderCatalogue filters Techniques to the active platform
// tab, where zshrc's own platform never matches "darwin", AND filters
// the uncatalogued list to !in_catalogue, which a (wrong) true excludes
// from that list too. Neither list renders it.
//
// command.ProbeAll() is called FOR REAL here — this test runs on the
// darwin development machine this fix was written on, so the
// darwin-tagged probeAll() in pkg/command/persist_probe_darwin.go is the
// one that actually compiles and executes, not a hand-typed fixture
// this test's own author could get as wrong as the bug it is pinning.
func TestCatalogueJSONDoesNotMarkADifferentPlatformsTechniqueInCatalogue(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("this test drives the REAL darwin probeAll(); it only means something built for darwin")
	}
	probes := command.ProbeAll()
	var lines []persistwire.ProbeLine
	sawZshrc := false
	for _, r := range probes {
		if r.Name == "zshrc" {
			sawZshrc = true
		}
		lines = append(lines, persistwire.ProbeLine{Name: r.Name, Feasible: r.Feasible, Risk: r.RiskLevel, Reason: r.Reason})
	}
	if !sawZshrc {
		t.Fatal(`test setup: command.ProbeAll() on darwin did not probe "zshrc" — this test's whole premise just broke`)
	}

	mesh := newFakeMesh()
	mesh.on("peer1", "persist probe --wire", persistwire.EncodeProbeReply("darwin", lines), nil)

	got := buildPersistCatalogueJSON(mesh, "peer1")
	if got.PeerPlatform != "darwin" {
		t.Errorf("PeerPlatform = %q, want %q", got.PeerPlatform, "darwin")
	}
	found := false
	for _, p := range got.Probed {
		if p.Name != "zshrc" {
			continue
		}
		found = true
		if p.InCatalogue {
			t.Errorf(`Probed["zshrc"].InCatalogue = true on a darwin peer — the catalogue's own "zshrc" ` +
				"entry is Platform: PlatformLinux (pkg/persist/technique.go), so this is a false positive " +
				"that makes the row vanish from the card entirely (final-review I-2)")
		}
	}
	if !found {
		t.Fatal(`"zshrc" is missing from got.Probed entirely — ParseProbeReply dropped a name it should have carried`)
	}
}

// TestCatalogueJSONFallsBackToUnfilteredCatalogueWhenPlatformIsUnknown is
// the re-review's own proof that the THIRD state survives
// knownTechniqueIDsForPlatform, not just the "linux" and "darwin" cases
// the two tests above already pin. platform == "" is
// persistwire.ParseProbeReply's own third answer ("the implant did not
// say" — an implant built before the platform= line existed), not a
// fourth platform string, and knownTechniqueIDsForPlatform's own doc
// comment says the unfiltered-whole-catalogue fallback is deliberate for
// exactly that case: "the alternative — an empty map whenever platform
// is unknown — would be MORE wrong, not less". This drives
// EncodeProbeReply("", lines) — the real wire shape an old implant
// sends — through buildPersistCatalogueJSON and asserts InCatalogue is
// still computed for a catalogued, probed technique, rather than
// silently going all-false the way the empty-map shape would make it.
func TestCatalogueJSONFallsBackToUnfilteredCatalogueWhenPlatformIsUnknown(t *testing.T) {
	if _, ok := persist.ByID("bashrc"); !ok {
		t.Fatal(`test setup: catalogue has no "bashrc" technique — this test's premise just broke`)
	}
	mesh := newFakeMesh()
	mesh.on("peer1", "persist probe --wire", persistwire.EncodeProbeReply("", []persistwire.ProbeLine{
		{Name: "bashrc", Feasible: true, Reason: "writable", Risk: "low"},
	}), nil)

	got := buildPersistCatalogueJSON(mesh, "peer1")
	if got.PeerPlatform != "" {
		t.Fatalf(`test setup: PeerPlatform = %q, want "" (an implant predating the platform= line)`, got.PeerPlatform)
	}
	if len(got.Probed) != 1 {
		t.Fatalf("Probed has %d entries, want 1", len(got.Probed))
	}
	if got.Probed[0].Name != "bashrc" {
		t.Fatalf("Probed[0].Name = %q, want %q", got.Probed[0].Name, "bashrc")
	}
	if !got.Probed[0].InCatalogue {
		t.Error(`Probed["bashrc"].InCatalogue = false with platform == "" — the unfiltered-catalogue ` +
			"fallback did not survive: an older implant that never sends platform= now has every " +
			"catalogued technique reported uncatalogued, which is knownTechniqueIDsForPlatform's own " +
			`doc comment's "MORE wrong, not less" shape`)
	}
}

// ---------------------------------------------------------------------------
// persist ledger --json
// ---------------------------------------------------------------------------

// withPersistJSONLedgerHome points openFilePersistLedger's own
// persist.DefaultFileLedgerPath at a throwaway HOME for the duration of
// the test, and makes sure persistDBArgs sees no engagement store at
// all (engStore == nil, main.go's own documented "none open" meaning —
// Ruling R20), so persist.SelectLedger falls back to the file ledger
// every time. It returns that file ledger's path, so the test can write
// rows into it directly.
func withPersistJSONLedgerHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)

	mu.Lock()
	prevStore := engStore
	engStore = nil
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore = prevStore
		mu.Unlock()
	})

	return filepath.Join(home, ".raccoons-den", "persistence.json")
}

// withPersistJSONActiveEngagement sets the active engagement for the
// duration of the test and restores it after.
func withPersistJSONActiveEngagement(t *testing.T, name string) {
	t.Helper()
	prev := getActiveEngagement()
	setActiveEngagement(name)
	t.Cleanup(func() { setActiveEngagement(prev) })
}

// TestLedgerJSONGroupsRowsByHostAndFlagsForeignRows plants two hosts'
// rows in one engagement, selects the peer whose fingerprint matches
// ONE of them, and checks both that the JSON groups by host
// (persistHostJSON per fingerprint, not one flat list) and that
// ForeignToSelectedPeer is a courtesy flag computed server-side
// (decision 3) — true for the OTHER host's rows, false for the
// selected one's, with every row from every host still present
// (R57: ledger --all never hides a host, only flags it).
func TestLedgerJSONGroupsRowsByHostAndFlagsForeignRows(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	withPersistJSONActiveEngagement(t, "eng-ledger-json")

	fp1, fp2, own, foreign := seedTwoHostLedgerForSelectedPeerTests(t, path, "eng-ledger-json")

	mesh := newFakeMesh()
	mesh.on("peer-aaa", "persist facts", persistwire.EncodeFactsReply("machine-aaa", "", "", ""), nil)

	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "peer-aaa", []string{"--all", "--json"})

	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %q", err, buf.String())
	}
	if got.SelectedFingerprint != fp1 {
		t.Errorf("SelectedFingerprint = %q, want %q (peer-aaa's own resolved fingerprint)", got.SelectedFingerprint, fp1)
	}
	if got.SelectedFingerprintError != "" {
		t.Errorf("SelectedFingerprintError = %q, want empty — the fingerprint resolved cleanly", got.SelectedFingerprintError)
	}
	if got.HostScoped {
		t.Error("HostScoped = true, want false — --all was passed, so the filter must not have narrowed to one host even though the fingerprint resolved")
	}
	if len(got.Hosts) != 2 {
		t.Fatalf("got %d host groups, want 2:\n%+v", len(got.Hosts), got.Hosts)
	}

	byFP := map[string]persistHostJSON{}
	for _, h := range got.Hosts {
		byFP[h.Fingerprint] = h
	}
	ownHost, ok := byFP[fp1]
	if !ok || len(ownHost.Entries) != 1 || ownHost.Entries[0].ID != own.ID {
		t.Fatalf("own host group (fp1) missing or wrong: %+v", ownHost)
	}
	if got := ownHost.Entries[0].ForeignToSelectedPeer; got == nil || *got {
		t.Errorf("own host's entry ForeignToSelectedPeer = %v, want a non-nil false — a peer WAS selected and resolved, and it matches this row's fingerprint", boolPtrString(got))
	}

	foreignHost, ok := byFP[fp2]
	if !ok || len(foreignHost.Entries) != 1 || foreignHost.Entries[0].ID != foreign.ID {
		t.Fatalf("foreign host group (fp2) missing or wrong: %+v", foreignHost)
	}
	if got := foreignHost.Entries[0].ForeignToSelectedPeer; got == nil || !*got {
		t.Errorf("foreign host's entry ForeignToSelectedPeer = %v, want a non-nil true — it does not match the selected peer's fingerprint", boolPtrString(got))
	}
}

// TestEntryJSONProjectsUnrestorableSlotFromProvenanceNotKindAlone is
// Task 14 review Finding 3 / Ruling R118: the card's own R106 caveat
// used to gate on `Kind == "slot"` alone, which `claimedArtefactIsUnrestorableSlot`'s
// own doc names explicitly as the WRONG gate — "Kind alone is true for a
// HEALTHY installed slot row too ... printing R106's sentence for that
// row would be the opposite error the dispatch forbids." This pins
// persistEntryToJSON's UnrestorableSlot field against the SAME provenance
// condition that function already uses (PreviousExisted true, Previous
// empty — the exact shape ClaimFound's fresh-claim path writes, Ruling
// R108), calling it directly rather than re-deriving the condition a
// second time: a fresh claim projects true, a healthy installed slot
// (Previous recorded, reverts normally) projects false, and a
// KindDiscrete row — which the condition does not even apply to —
// projects false too.
func TestEntryJSONProjectsUnrestorableSlotFromProvenanceNotKindAlone(t *testing.T) {
	freshClaim := persist.Entry{
		ID: "e-fresh", TechniqueID: "bashrc", Family: persist.FamilyShellProfile, State: persist.StateInstalled,
		Artefacts: persistwire.Artefacts{
			{Kind: persistwire.KindSlot, Locator: "/home/u/.bashrc", PreviousExisted: true, Previous: ""},
		},
	}
	if got := persistEntryToJSON(freshClaim, ""); !got.UnrestorableSlot {
		t.Errorf("a freshly-claimed slot artefact (PreviousExisted true, Previous empty) did not "+
			"project UnrestorableSlot=true: %+v", got)
	}

	healthyInstall := persist.Entry{
		ID: "e-healthy", TechniqueID: "bashrc", Family: persist.FamilyShellProfile, State: persist.StateInstalled,
		Artefacts: persistwire.Artefacts{
			{Kind: persistwire.KindSlot, Locator: "/home/u/.bashrc", PreviousExisted: true, Previous: "# original content\n"},
		},
	}
	if got := persistEntryToJSON(healthyInstall, ""); got.UnrestorableSlot {
		t.Errorf("a HEALTHY installed slot row (Previous recorded at install time, reverts "+
			"normally) projected UnrestorableSlot=true — gating on Kind alone is the exact "+
			"opposite error Ruling R108 forbids: %+v", got)
	}

	discrete := persist.Entry{
		ID: "e-discrete", TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit, State: persist.StateInstalled,
		Artefacts: persistwire.Artefacts{
			{Kind: persistwire.KindDiscrete, Locator: "/home/u/.config/systemd/user/x.service"},
		},
	}
	if got := persistEntryToJSON(discrete, ""); got.UnrestorableSlot {
		t.Errorf("a KindDiscrete row (the condition does not even apply to this artefact shape) "+
			"projected UnrestorableSlot=true: %+v", got)
	}
}

// TestEntryJSONNamesEveryArtefactNotOnlyTheFirst is design decision B7's
// own deferred follow-up, discharged. persistEntryToJSON used to project
// Locator and Kind from e.Artefacts[0] and NOTHING else, which was a
// complete rendering for every family that existed when it was written:
// each of them emits exactly one artefact. The vscode-extension family
// emits TWO from one apply call — a KindSlot entry in extensions.json at
// [0] and the KindDiscrete planted directory at [1]
// (pkg/command/persist_apply_vscodeext.go's own closing literal, "[0]
// slot, [1] discrete — D1/C3's fixed order") — so the operator's own
// teardown view named the index file and never once mentioned the
// directory `persist remove` has to delete.
//
// What this pins is the CHOSEN shape, which is "render every artefact"
// via a NEW field rather than a redefinition of an old one: Artefacts
// carries all of them, in apply's own order, and Locator/Kind keep their
// exact previous meaning (the governing artefact, which is also
// Artefacts[0]) so that nothing already reading them — the card's
// pcRecordRow, the R106 caveat's own "at <locator>" sentence — silently
// changes what it is being told.
func TestEntryJSONNamesEveryArtefactNotOnlyTheFirst(t *testing.T) {
	const indexPath = "/home/u/.vscode/extensions/extensions.json"
	const dirPath = "/home/u/.vscode/extensions/pub.name-1.0.0"
	composite := persist.Entry{
		ID: "e-composite", TechniqueID: "vscode-extension-linux",
		Family: persist.FamilyVSCodeExtension, State: persist.StateInstalled,
		Artefacts: persistwire.Artefacts{
			{Kind: persistwire.KindSlot, Locator: indexPath, Previous: "1\x00pub.name\x00pub.name-1.0.0", PreviousExisted: true},
			{Kind: persistwire.KindDiscrete, Locator: dirPath},
		},
	}

	got := persistEntryToJSON(composite, "")

	if len(got.Artefacts) != 2 {
		t.Fatalf("a two-artefact composite entry projected %d artefact(s) %+v, want both — the "+
			"operator's teardown view must not imply ONE artefact where apply wrote two",
			len(got.Artefacts), got.Artefacts)
	}
	if got.Artefacts[0].Locator != indexPath || got.Artefacts[0].Kind != string(persistwire.KindSlot) {
		t.Errorf("artefact[0] = %+v, want the KindSlot index entry at %q — apply's own order "+
			"(slot first, D1/C3) must survive the projection", got.Artefacts[0], indexPath)
	}
	if got.Artefacts[1].Locator != dirPath || got.Artefacts[1].Kind != string(persistwire.KindDiscrete) {
		t.Errorf("artefact[1] = %+v, want the KindDiscrete planted directory at %q — this is the "+
			"artefact revert has to DELETE, and the one B7 recorded as missing from this view",
			got.Artefacts[1], dirPath)
	}

	// Locator/Kind keep their old meaning exactly: the governing artefact.
	if got.Locator != indexPath {
		t.Errorf("Locator = %q, want the governing artefact %q unchanged — redefining this field "+
			"would silently change what every existing reader is being told", got.Locator, indexPath)
	}
	if got.Kind != string(persistwire.KindSlot) {
		t.Errorf("Kind = %q, want the governing %q unchanged", got.Kind, persistwire.KindSlot)
	}

	// And the flag computed from Artefacts[0] still means what it meant:
	// this family's revert CAN restore an adopted slot
	// (persist.FamilyRestoresAdoptedSlot, task 5), so even the fresh-claim
	// provenance shape is not stranded here.
	if got.UnrestorableSlot {
		t.Errorf("UnrestorableSlot = true for a vscode-extension row — "+
			"persist.FamilyRestoresAdoptedSlot(%q) says this family's revert restores that shape: %+v",
			composite.Family, got)
	}

	// A single-artefact entry — every other family in the catalogue —
	// projects a one-element list, not a missing one: the view's shape must
	// not depend on how many artefacts a family happens to write.
	single := persist.Entry{
		ID: "e-single", TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit, State: persist.StateInstalled,
		Artefacts: persistwire.Artefacts{
			{Kind: persistwire.KindDiscrete, Locator: "/home/u/.config/systemd/user/x.service"},
		},
	}
	if got := persistEntryToJSON(single, ""); len(got.Artefacts) != 1 ||
		got.Artefacts[0].Locator != "/home/u/.config/systemd/user/x.service" {
		t.Errorf("a single-artefact entry projected %+v, want exactly its one artefact", got.Artefacts)
	}

	// Nothing to project is nothing projected — never a one-element list
	// with empty strings in it, which a consumer would render as an
	// artefact at the empty path.
	if got := persistEntryToJSON(persist.Entry{ID: "e-none"}, ""); len(got.Artefacts) != 0 {
		t.Errorf("an entry with no artefacts projected %+v, want an empty list", got.Artefacts)
	}
}

// TestLedgerJSONReportsDamageRatherThanDroppingIt is the house
// convention for *persist.DamagedError (Finding 2 / Ruling R16) applied
// to this wire shape: a ledger file with one unreadable row must still
// report the readable rows AND name the damage — dropping the damage to
// keep the JSON clean would be the opposite error, the one this
// project's R16/R19/R20 rulings already exist to forbid.
func TestLedgerJSONReportsDamageRatherThanDroppingIt(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	withPersistJSONActiveEngagement(t, "eng-ledger-damage")

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	raw := `[
		{"id":"row-good","engagement":"eng-ledger-damage","fingerprint":"fp-good","technique_id":"systemd-user","family":"systemd-unit","state":"intent"},
		{"id":"row-bad","engagement":"eng-ledger-damage","fingerprint":"fp-bad","technique_id":"systemd-user","family":"systemd-unit","state":"installed","artefacts":"not-a-valid-descriptor!!"}
	]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	mesh := newFakeMesh() // unscripted: peer == "" below never dispatches
	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "", []string{"--all", "--json"})

	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %q", err, buf.String())
	}
	if len(got.Damage) == 0 {
		t.Fatal("Damage is empty for a ledger file with one unreadable row — the damage was dropped instead of reported")
	}
	if !strings.Contains(strings.Join(got.Damage, "\n"), "row-bad") {
		t.Errorf("Damage does not name the bad row: %v", got.Damage)
	}
	if got.DamagePath != path {
		t.Errorf("DamagePath = %q, want %q (review finding 6 — the single-backend file ledger's own path, which its per-row Damage strings do not carry)", got.DamagePath, path)
	}

	var goodSeen bool
	for _, h := range got.Hosts {
		for _, e := range h.Entries {
			if e.ID == "row-good" {
				goodSeen = true
			}
			if e.ID == "row-bad" {
				t.Error("the unreadable row itself appears in Hosts/Entries — it should be excluded, like List already excludes it")
			}
		}
	}
	if !goodSeen {
		t.Error("the readable row (row-good) is missing — one bad row must not take the good ones down with it")
	}
}

// boolPtrString renders a *bool for a failure message: "nil" or the
// pointed-to value — never a panic on a nil dereference in the message
// itself, which a bare %v on *bool already avoids, but spelling it out
// here keeps every failure message in this file legible without the
// reader having to know Go's own %v-on-a-pointer convention.
func boolPtrString(b *bool) string {
	if b == nil {
		return "nil"
	}
	if *b {
		return "true"
	}
	return "false"
}

// ---------------------------------------------------------------------------
// review round 1 — findings 1, 2, 3
// ---------------------------------------------------------------------------

// seedTwoHostLedgerForSelectedPeerTests plants one confirmed entry per
// host (fp1 at "peer-aaa"/"host-aaa", fp2 at "peer-bbb"/"host-bbb"),
// under engagement eng, at path, and returns both fingerprints and the
// two confirmed entries — the ONE seeding every ledger-json test that
// needs "two hosts, one entry each" now goes through. Review round 2,
// minor 3: an earlier version of this fix added this helper ALONGSIDE
// TestLedgerJSONGroupsRowsByHostAndFlagsForeignRows's own inline
// addAndConfirm closure, which seeded the identical two fingerprints
// the identical way, rather than factoring that test onto it — this
// is the correction; that test is now a caller, not a near-duplicate.
func seedTwoHostLedgerForSelectedPeerTests(t *testing.T, path, eng string) (fp1, fp2 string, own, foreign persist.Entry) {
	t.Helper()
	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	fp1 = persist.Fingerprint(persist.HostFacts{MachineID: "machine-aaa"})
	fp2 = persist.Fingerprint(persist.HostFacts{MachineID: "machine-bbb"})
	if fp1 == "" || fp2 == "" || fp1 == fp2 {
		t.Fatalf("test setup: bad fingerprints fp1=%q fp2=%q", fp1, fp2)
	}
	addAndConfirm := func(fp, peer, target string) persist.Entry {
		added, err := ledger.Add(persist.Entry{
			Engagement: eng, Fingerprint: fp, Peer: peer, Target: target,
			TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
		})
		if err != nil {
			t.Fatalf("Add: %v", err)
		}
		art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/" + added.ID + ".service"}}
		if err := ledger.Confirm(added.ID, art); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		got, err := ledger.Get(added.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		return got
	}
	own = addAndConfirm(fp1, "peer-aaa", "host-aaa")
	foreign = addAndConfirm(fp2, "peer-bbb", "host-bbb")
	return fp1, fp2, own, foreign
}

// TestLedgerJSONNamesWhyAnUnreadablePeerLeavesTheFingerprintUnresolved
// is review finding 1's first sub-case: the selected peer simply could
// not be read at all (gatherHostFacts itself fails — here, an
// unscripted mesh refuses the dispatch). The fix must do BOTH things
// the finding named: SelectedFingerprintError says why, and the filter
// must NOT silently narrow (so both hosts still show, HostScoped is
// false) — and NOT render the foreign host's row as "not foreign"
// either, which the old plain-bool field could not help but do.
func TestLedgerJSONNamesWhyAnUnreadablePeerLeavesTheFingerprintUnresolved(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	withPersistJSONActiveEngagement(t, "eng-unresolvable-1")
	fp1, fp2, _, _ := seedTwoHostLedgerForSelectedPeerTests(t, path, "eng-unresolvable-1")

	mesh := newFakeMesh() // unscripted "persist facts" for peer-aaa: gatherHostFacts fails
	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "peer-aaa", []string{"--json"})

	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %q", err, buf.String())
	}
	if got.SelectedFingerprint != "" {
		t.Errorf("SelectedFingerprint = %q, want empty — the peer's facts could not be read at all", got.SelectedFingerprint)
	}
	if got.SelectedFingerprintError == "" {
		t.Error("SelectedFingerprintError is empty — the card has no way to say WHY the selected peer's fingerprint is unresolved")
	}
	if !strings.Contains(got.SelectedFingerprintError, "could not read host facts") {
		t.Errorf("SelectedFingerprintError = %q, want it to name the read failure, not the empty-fact case", got.SelectedFingerprintError)
	}
	if got.HostScoped {
		t.Error("HostScoped = true, want false — there is no resolved fingerprint to scope to")
	}
	if len(got.Hosts) != 2 {
		t.Fatalf("got %d host groups, want 2 — an unresolvable selected peer must widen, never silently drop a host", len(got.Hosts))
	}
	for _, h := range got.Hosts {
		if h.Fingerprint != fp1 && h.Fingerprint != fp2 {
			t.Fatalf("unexpected host group fingerprint %q", h.Fingerprint)
		}
		for _, e := range h.Entries {
			if e.ForeignToSelectedPeer != nil {
				t.Errorf("fingerprint %q entry %s: ForeignToSelectedPeer = %s, want nil — nothing could be compared against", h.Fingerprint, e.ID, boolPtrString(e.ForeignToSelectedPeer))
			}
		}
	}
}

// TestLedgerJSONNamesWhyAnEmptyFingerprintLeavesTheSelectionUnresolved
// is review finding 1's SECOND sub-case, and it is deliberately a
// DIFFERENT code path from the one above: the peer's host facts were
// read successfully, but none of them were fingerprintable at all
// (persist.Fingerprint returns "" for an all-empty HostFacts) — a
// distinct failure persist_ops.go's own human path already tells apart
// from "could not read host facts", and this struct must too.
func TestLedgerJSONNamesWhyAnEmptyFingerprintLeavesTheSelectionUnresolved(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	withPersistJSONActiveEngagement(t, "eng-unresolvable-2")
	_, _, _, _ = seedTwoHostLedgerForSelectedPeerTests(t, path, "eng-unresolvable-2")

	mesh := newFakeMesh()
	// Every fact comes back empty — ParseFactsReply's own ok is still
	// true (an empty field is a first-class answer, not malformed
	// input); persist.Fingerprint of an all-empty HostFacts is "".
	mesh.on("peer-aaa", "persist facts", persistwire.EncodeFactsReply("", "", "", ""), nil)

	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "peer-aaa", []string{"--json"})

	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %q", err, buf.String())
	}
	if got.SelectedFingerprint != "" {
		t.Errorf("SelectedFingerprint = %q, want empty", got.SelectedFingerprint)
	}
	if got.SelectedFingerprintError == "" {
		t.Error("SelectedFingerprintError is empty")
	}
	if !strings.Contains(got.SelectedFingerprintError, "no host fact was available to fingerprint") {
		t.Errorf("SelectedFingerprintError = %q, want it to name the EMPTY-fact case, not a read failure", got.SelectedFingerprintError)
	}
	if got.HostScoped {
		t.Error("HostScoped = true, want false")
	}
	if len(got.Hosts) != 2 {
		t.Fatalf("got %d host groups, want 2", len(got.Hosts))
	}
	for _, h := range got.Hosts {
		for _, e := range h.Entries {
			if e.ForeignToSelectedPeer != nil {
				t.Errorf("entry %s: ForeignToSelectedPeer = %s, want nil", e.ID, boolPtrString(e.ForeignToSelectedPeer))
			}
		}
	}
}

// TestLedgerJSONErrorPathAnswersWithThePinnedShapeNotAnOffContractObject
// is review finding 2: on a ledger that could not be opened at all, the
// --json path must still answer with a persistLedgerJSON — never the
// old off-contract {"error": "..."} object, which a consumer
// unmarshalling THIS struct would silently read as an empty, undamaged,
// clean ledger (hosts:null, damage:null, backend:"") rather than one
// that could not be read. The ledger's own file path is turned into a
// directory so persist.OpenFileLedger's os.ReadFile(path) fails
// outright and persist.SelectLedger has no usable ledger to return.
func TestLedgerJSONErrorPathAnswersWithThePinnedShapeNotAnOffContractObject(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	mesh := newFakeMesh() // unscripted: this never reaches a peer dispatch
	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "", []string{"--json"})

	if bytes.ContainsRune(buf.Bytes(), '\x1b') {
		t.Fatalf("--json output contains a raw ANSI escape byte:\n%q", buf.String())
	}
	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal of the whole --json body failed: %v\nbody: %q", err, buf.String())
	}
	if got.Error == "" {
		t.Fatal("Error is empty for a ledger that could not be opened at all — the failure must be carried in the pinned shape, not dropped or reported off-contract")
	}
	if got.Hosts == nil {
		t.Error("Hosts unmarshalled to nil — review round 2, minor 2: the wire must carry [] for \"hosts\" on this failure path too (the same null-vs-[] hazard finding 5 closed for \"probed\"), or a naive data.hosts.length throws")
	}
	if len(got.Hosts) != 0 {
		t.Errorf("Hosts = %+v, want empty — there is no ledger to read rows from on this path", got.Hosts)
	}
	if strings.Contains(buf.String(), `"hosts":null`) {
		t.Errorf("--json body literally contains \"hosts\":null: %s", buf.String())
	}
	if len(got.Damage) != 0 || got.Backend != "" {
		t.Errorf("Damage/Backend were populated on a path with no ledger to read them from: damage=%v backend=%q", got.Damage, got.Backend)
	}
}

// TestLedgerJSONProjectsEngagementPerEntryForAMixedAdHocList is review
// finding 3: in ad-hoc mode (no active engagement), persist.Filter's
// own empty Engagement matches EVERY engagement's rows, so one host's
// group can legitimately mix rows from two different engagements —
// two separate lab runs reusing the same physical host, say. Without
// Entry.Engagement projected onto each row, such a list is unrenderable
// (the card cannot even tell the rows apart), and without
// persistLedgerJSON.Engagement, the ad-hoc breadth itself ("every
// engagement's rows, not one") is invisible on the wire the way the
// human path's own "no active engagement" notice (persist_ops.go)
// says it in prose.
func TestLedgerJSONProjectsEngagementPerEntryForAMixedAdHocList(t *testing.T) {
	path := withPersistJSONLedgerHome(t)
	withPersistJSONActiveEngagement(t, "") // ad-hoc

	ledger, _, err := persist.OpenFileLedger(path)
	if err != nil {
		t.Fatalf("OpenFileLedger: %v", err)
	}
	fp := persist.Fingerprint(persist.HostFacts{MachineID: "machine-shared"})
	if fp == "" {
		t.Fatal("test setup: bad fingerprint")
	}
	for _, eng := range []string{"eng-A", "eng-B"} {
		added, err := ledger.Add(persist.Entry{
			Engagement: eng, Fingerprint: fp, Peer: "peer-shared", Target: "host-shared",
			TechniqueID: "systemd-user", Family: persist.FamilySystemdUnit,
		})
		if err != nil {
			t.Fatalf("Add: %v", err)
		}
		art := persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: "/etc/systemd/system/" + added.ID + ".service"}}
		if err := ledger.Confirm(added.ID, art); err != nil {
			t.Fatalf("Confirm: %v", err)
		}
	}

	mesh := newFakeMesh() // unscripted: peer == "" below never dispatches
	var buf bytes.Buffer
	persistLedgerCmd(&buf, mesh, "", []string{"--json"})

	var got persistLedgerJSON
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("json.Unmarshal: %v\nbody: %q", err, buf.String())
	}
	if got.Engagement != "" {
		t.Errorf("Engagement = %q, want empty — ad-hoc mode matches every engagement's rows, not one", got.Engagement)
	}
	if len(got.Hosts) != 1 || len(got.Hosts[0].Entries) != 2 {
		t.Fatalf("want one host group with 2 entries, got %+v", got.Hosts)
	}
	gotEngagements := map[string]bool{}
	for _, e := range got.Hosts[0].Entries {
		gotEngagements[e.Engagement] = true
	}
	if !gotEngagements["eng-A"] || !gotEngagements["eng-B"] {
		t.Errorf("entries did not carry both engagements: %v (per-entry Engagement is missing or wrong)", gotEngagements)
	}
}
