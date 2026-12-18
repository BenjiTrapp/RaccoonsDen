package persist

import (
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
)

// TestEveryTechniqueDeclaresAnArtefactKind is B5's regression test: the slot
// badge the card renders must be visible BEFORE an install exists, so the
// catalogue has to carry Kind itself rather than leave it unset until an
// Artefact shows up to supply it.
func TestEveryTechniqueDeclaresAnArtefactKind(t *testing.T) {
	for _, tq := range Catalogue() {
		switch tq.Kind {
		case persistwire.KindDiscrete, persistwire.KindSlot:
		default:
			t.Errorf("%s: Kind is %q — the card shows this BEFORE an install exists, so the "+
				"catalogue must declare it (B5)", tq.ID, tq.Kind)
		}
	}
}

func TestEveryTechniqueHasADetectionDecision(t *testing.T) {
	// Only the shape is checked here. Whether the named rule file exists on
	// disk is the job of the task that writes those files; checking it here
	// would force either placeholder reasons or rule files out of order.
	for _, tq := range Catalogue() {
		d := tq.Detection
		switch {
		case strings.HasPrefix(d, "detection/sigma/"):
			if !strings.HasSuffix(d, ".yml") || strings.ContainsAny(d, " \t\n") {
				t.Errorf("%s: Detection %q is not a clean detection/sigma/*.yml path", tq.ID, d)
			}
		case strings.HasPrefix(d, "no rule: "):
			if strings.TrimSpace(strings.TrimPrefix(d, "no rule: ")) == "" {
				t.Errorf("%s: Detection %q gives no reason", tq.ID, d)
			}
		default:
			t.Errorf("%s: Detection %q is neither a detection/sigma/ path nor a %q sentence", tq.ID, d, "no rule: ")
		}
	}
}

func TestTechniqueIDsMatchProbeNamesWhereAProbeExists(t *testing.T) {
	// The card greys a technique out by looking up its ID among the probe
	// results, so an ID that is one hyphen off silently never greys out.
	// pkg/persist cannot import pkg/command to read the real list, so the
	// names are copied from persist_probe_linux.go.
	probeNames := []string{
		"crontab-user", "bashrc", "zshrc", "systemd-user", "systemd-system",
		"xdg-autostart", "rc-local", "ssh-authorized",
		// The four proxy-library rows (Task 12): added here, not to
		// inPhase1 below, which is phase 1's (Linux) own historical
		// sanity list rather than a running total every later addition
		// must join.
		"dll-proxy-phantom", "dll-proxy-replace", "dylib-proxy-weak", "dylib-proxy-replace",
		// The three vscode-extension rows (plan 2, task 5): same
		// treatment as the proxy rows just above — added here because
		// they ARE real probe names (see pkg/command/persist_probe_{linux,darwin,windows}.go),
		// not to inPhase1, which stays phase-1-Linux-only.
		"vscode-extension-linux", "vscode-extension-windows", "vscode-extension-darwin",
	}
	// The probe names this phase of the catalogue is expected to carry.
	// Techniques for the rest arrive later and must then keep these IDs.
	// zshrc joined this list once persist_probe_linux.go gained a zshrc
	// probe entry (C2/R84) — before that it was a catalogue-only ID with no
	// probe backing it, so its absence here was correct; it is now a probe
	// name the catalogue carries, same as the other three.
	inPhase1 := []string{"systemd-user", "systemd-system", "bashrc", "zshrc"}

	for _, id := range inPhase1 {
		if _, ok := ByID(id); !ok {
			t.Errorf("probe name %q is missing from the catalogue", id)
		}
	}

	squash := func(s string) string {
		return strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(s))
	}
	for _, tq := range Catalogue() {
		for _, name := range probeNames {
			if squash(tq.ID) == squash(name) && tq.ID != name {
				t.Errorf("technique ID %q is a near-miss of probe name %q", tq.ID, name)
			}
		}
	}
}

// TestCatalogueOmitsProfileD is R27's regression test. "profile-d" named the
// shell-profile family as its Executor, but that family's own
// shellProfilePath refuses the name
// (TestShellProfilePathAcceptsBashrcAndZshrcAndRefusesProfileD,
// pkg/command/persist_apply_test.go): /etc/profile.d/x.sh is a new file
// (KindDiscrete), not a slot in a file that already belongs to someone else,
// which is what that family installs. A catalogue entry persist install can
// never carry out is exactly the fault this subsystem exists to fix
// ("persist probe recommends techniques persist install cannot perform"),
// so it must not be in Catalogue() at all.
func TestCatalogueOmitsProfileD(t *testing.T) {
	if _, ok := ByID("profile-d"); ok {
		t.Error(`"profile-d" is in the catalogue, but its Executor (shell-profile) refuses to install it`)
	}
}

func TestNoDuplicateTechniqueIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, tq := range Catalogue() {
		if tq.ID == "" {
			t.Error("technique with an empty ID")
		}
		if seen[tq.ID] {
			t.Errorf("duplicate technique ID %q", tq.ID)
		}
		seen[tq.ID] = true
	}
}

func TestEveryTechniqueNamesAnExecutorKeyAndAFamily(t *testing.T) {
	keyShape := regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	knownFamilies := map[Family]bool{
		FamilySystemdUnit: true, FamilyShellProfile: true,
		FamilyDllProxy: true, FamilyDylibProxy: true,
		FamilyVSCodeExtension: true,
	}
	knownPlatforms := map[Platform]bool{
		PlatformLinux: true, PlatformWindows: true, PlatformDarwin: true,
		PlatformKubernetes: true, PlatformDocker: true,
	}
	knownScopes := map[Scope]bool{ScopeUser: true, ScopeAdmin: true, ScopeRoot: true, ScopeRBAC: true}

	for _, tq := range Catalogue() {
		if !keyShape.MatchString(tq.Executor) {
			t.Errorf("%s: Executor %q is not a lowercase hyphenated key", tq.ID, tq.Executor)
		}
		if !knownFamilies[tq.Family] {
			t.Errorf("%s: Family %q is not a declared family", tq.ID, tq.Family)
		}
		if !knownPlatforms[tq.Platform] {
			t.Errorf("%s: Platform %q is not a declared platform", tq.ID, tq.Platform)
		}
		if !knownScopes[tq.Scope] {
			t.Errorf("%s: Scope %q is not a declared scope", tq.ID, tq.Scope)
		}
		if len(tq.MITRE) == 0 {
			t.Errorf("%s: no MITRE ID", tq.ID)
		}
	}
}

func TestRiskVocabularyIsTheProbeOne(t *testing.T) {
	for _, tq := range Catalogue() {
		switch tq.Risk {
		case "low", "medium", "high":
		default:
			t.Errorf("%s: Risk %q is outside low|medium|high", tq.ID, tq.Risk)
		}
	}
}

// The implant gets one executor key per family and only the resolved values,
// so the technique's identity has to travel in a parameter. Resolve
// (resolve.go) depends on these being well-formed.
func TestTechniqueParamsAreWellFormed(t *testing.T) {
	kinds := map[Kind]bool{
		KindPath: true, KindName: true, KindTrigger: true, KindSchedule: true,
		KindEnum: true, KindBool: true, KindDuration: true, KindWinPath: true, KindText: true,
	}
	// noCatalogueDefaultOK names the one param, by name, where "optional,
	// no Default, not Randomize" is not an oversight: description has
	// nothing to validate against sending NO value at all — the implant
	// (pkg/command/persist_apply.go's systemdUnitDefaultDescription)
	// supplies its OWN plausible sentence when the key is simply absent
	// from Resolved.Values, and the catalogue cannot hold a second copy
	// of that sentence without importing pkg/command, which this file's
	// own package doc forbids (I-7, final review). A future param that
	// is actually forgotten still fails loudly below, because this
	// exemption is keyed on the param's own name, not a blanket skip.
	noCatalogueDefaultOK := map[string]bool{"description": true}
	for _, tq := range Catalogue() {
		seen := map[string]bool{}
		for _, p := range tq.Params {
			if p.Name == "" || seen[p.Name] {
				t.Errorf("%s: param name %q is empty or repeated", tq.ID, p.Name)
			}
			seen[p.Name] = true
			if !kinds[p.Kind] {
				t.Errorf("%s/%s: unknown Kind %q", tq.ID, p.Name, p.Kind)
			}
			if p.Required && p.Default != "" {
				t.Errorf("%s/%s: Required with a Default can never be reported missing", tq.ID, p.Name)
			}
			if !p.Required && p.Default == "" && !p.Randomize && !noCatalogueDefaultOK[p.Name] {
				t.Errorf("%s/%s: optional, no Default and not Randomize leaves no value", tq.ID, p.Name)
			}
			if p.Secret && p.Default != "" {
				t.Errorf("%s/%s: a Secret must not carry a Default in the catalogue", tq.ID, p.Name)
			}
		}
	}
}

// TestKindsListsExactlyTheNineConstants pins Kinds() against the const
// block it is meant to enumerate (ruling R117, mirroring ruling R116's
// Tiers()/TestTiersListsExactlyTheThreeConstants in opsec_test.go). This
// still cannot catch a TENTH Kind constant added to the type without ALSO
// being added here — Go has no reflection over a type's own const
// declarations, so that one hand-enumeration is an inherent limit of the
// language, not a gap this test closes. What it DOES close: Kinds() itself
// drifting from the nine constants that exist today (a typo, a dropped
// entry, a reordering a caller relied on) — and, consumed by
// static/graph.gohtml's PC_KNOWN_KINDS guard instead of that guard keeping
// its own separate hand-written list, it means the card's per-kind renderer
// cannot disagree with THIS enumeration even if the one, necessarily
// manual, enumeration here is ever wrong. The required workflow for a
// tenth Kind is therefore the same two-step Tiers() already established:
// add the constant, then add it HERE — at which point
// TestFormRendersAnInputPerParamKind (static/persistcard_test.go), which
// ranges over Kinds() rather than a copied Go-side list, picks it up
// automatically and fails if the JS side was not updated to match.
func TestKindsListsExactlyTheNineConstants(t *testing.T) {
	want := []Kind{KindPath, KindName, KindTrigger, KindSchedule, KindEnum, KindBool, KindDuration, KindWinPath, KindText}
	got := Kinds()
	if len(got) != len(want) {
		t.Fatalf("Kinds() = %v, want %v", got, want)
	}
	seen := map[Kind]bool{}
	for _, k := range got {
		seen[k] = true
	}
	for _, k := range want {
		if !seen[k] {
			t.Errorf("Kinds() is missing %q", k)
		}
	}
}

func TestTechniqueByIDAgreesWithCatalogue(t *testing.T) {
	for _, want := range Catalogue() {
		got, ok := ByID(want.ID)
		if !ok || got.ID != want.ID {
			t.Errorf("ByID(%q) = %v, %v", want.ID, got.ID, ok)
		}
	}
	if _, ok := ByID("no-such-technique"); ok {
		t.Error("ByID found a technique that does not exist")
	}
}

// Callers (the card, Resolve) must not be able to edit the table by editing
// what they were handed.
func TestTechniqueCatalogueIsNotAliased(t *testing.T) {
	a := Catalogue()
	a[0].ID = "mutated"
	a[0].Params[0].Name = "mutated"
	b := Catalogue()
	if b[0].ID == "mutated" || b[0].Params[0].Name == "mutated" {
		t.Error("mutating a returned Catalogue() leaked into the next call")
	}
}

// TestCatalogueCarriesTheFourProxyTechniques is Task 12's own switch: until
// these four rows exist, nothing built in Tasks 1-11 (the generator, the
// two execFamilies, the two Sigma rules) is reachable from the operator's
// card at all. Pinned against spec §8.2's table verbatim, plus the
// Executor/Family asymmetry the two "-slot" keys introduce (technique.go's
// own comment on the Catalogue() rows explains the cost).
//
// Detection is pinned to the EXACT paired rule per row, not "either of the
// two known rule paths" — review round 2's Minor finding: the earlier
// version's `!= dllProxyRule && != dylibProxyRule` check would have passed
// a windows row whose Detection pointed at the macOS rule (or vice versa),
// in this task's own central pinning test, for the identical class of
// mistake Important 1 is about.
func TestCatalogueCarriesTheFourProxyTechniques(t *testing.T) {
	want := []struct {
		id        string
		platform  Platform
		family    Family
		executor  string
		scope     Scope
		kind      persistwire.ArtefactKind
		mitre     string
		detection string
	}{
		{"dll-proxy-phantom", PlatformWindows, FamilyDllProxy, "dll-proxy", ScopeUser, persistwire.KindDiscrete, "T1574.001", dllProxyRule},
		{"dll-proxy-replace", PlatformWindows, FamilyDllProxy, "dll-proxy-slot", ScopeUser, persistwire.KindSlot, "T1574.001", dllProxyRule},
		{"dylib-proxy-weak", PlatformDarwin, FamilyDylibProxy, "dylib-proxy", ScopeUser, persistwire.KindDiscrete, "T1574.004", dylibProxyRule},
		{"dylib-proxy-replace", PlatformDarwin, FamilyDylibProxy, "dylib-proxy-slot", ScopeUser, persistwire.KindSlot, "T1574.004", dylibProxyRule},
	}
	for _, w := range want {
		tq, ok := ByID(w.id)
		if !ok {
			t.Errorf("%s: missing from the catalogue", w.id)
			continue
		}
		if tq.Platform != w.platform {
			t.Errorf("%s: Platform = %q, want %q", w.id, tq.Platform, w.platform)
		}
		if tq.Family != w.family {
			t.Errorf("%s: Family = %q, want %q", w.id, tq.Family, w.family)
		}
		if tq.Executor != w.executor {
			t.Errorf("%s: Executor = %q, want %q", w.id, tq.Executor, w.executor)
		}
		if tq.Scope != w.scope {
			t.Errorf("%s: Scope = %q, want %q", w.id, tq.Scope, w.scope)
		}
		if tq.Kind != w.kind {
			t.Errorf("%s: Kind = %q, want %q", w.id, tq.Kind, w.kind)
		}
		found := false
		for _, m := range tq.MITRE {
			if m == w.mitre {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: MITRE %v does not contain %q", w.id, tq.MITRE, w.mitre)
		}
		if tq.Detection != w.detection {
			t.Errorf("%s: Detection = %q, want %q", w.id, tq.Detection, w.detection)
		}
	}
}

// TestProxyTechniquesUseWinPathOnWindowsAndPathOnDarwin pins spec §8.7/C12's
// own split: ALL FIVE path-shaped params (position, host-binary, genuine,
// library, payload) use KindWinPath on the windows rows and KindPath on the
// darwin rows.
//
// payload WAS carved out of this check through this task's first round, on
// the mistaken belief that spec §8.2's "payload (KindPath, required)" bullet
// meant payload never varies by platform. Review round 2 named this
// directly: a guard that excludes the one param its own author had just
// flagged as odd is the shape of problem this gate exists to stop. The
// carve-out is removed; see proxyDiscreteParams' own doc comment
// (technique.go) for the fix and why the spec bullet does not survive
// KindWinPath's own existence.
func TestProxyTechniquesUseWinPathOnWindowsAndPathOnDarwin(t *testing.T) {
	pathParamNames := map[string]bool{"position": true, "host-binary": true, "genuine": true, "library": true, "payload": true}
	for _, tq := range Catalogue() {
		if tq.Family != FamilyDllProxy && tq.Family != FamilyDylibProxy {
			continue
		}
		var want Kind
		switch tq.Platform {
		case PlatformWindows:
			want = KindWinPath
		case PlatformDarwin:
			want = KindPath
		default:
			t.Fatalf("%s: unexpected platform %q for a proxy-library technique", tq.ID, tq.Platform)
		}
		for _, p := range tq.Params {
			if !pathParamNames[p.Name] {
				continue
			}
			if p.Kind != want {
				t.Errorf("%s/%s: Kind = %q, want %q for platform %q", tq.ID, p.Name, p.Kind, want, tq.Platform)
			}
		}
	}
}

// vscodeExtTechniqueIDs is the three rows B4 names, in the order
// Catalogue() declares them. Collected once here so every test below
// reads the same three IDs rather than re-typing the literal three times.
var vscodeExtTechniqueIDs = []string{"vscode-extension-linux", "vscode-extension-windows", "vscode-extension-darwin"}

// TestVSCodeExtensionRowsShareOneExecutorKey is the task brief's first
// test, verbatim name: three rows, three platforms, one Executor, and
// Kind == KindSlot on all three — the kind GOVERNING this family's
// lifecycle (reconfigure's own Artefacts[0].Kind branch), not an
// exhaustive list of what apply writes (see the Catalogue() rows' own
// comment for that narrowing stated in full).
func TestVSCodeExtensionRowsShareOneExecutorKey(t *testing.T) {
	wantPlatforms := map[string]Platform{
		"vscode-extension-linux":   PlatformLinux,
		"vscode-extension-windows": PlatformWindows,
		"vscode-extension-darwin":  PlatformDarwin,
	}
	seenPlatforms := map[Platform]bool{}
	for _, id := range vscodeExtTechniqueIDs {
		tq, ok := ByID(id)
		if !ok {
			t.Errorf("%s: missing from the catalogue", id)
			continue
		}
		if tq.Executor != "vscode-extension" {
			t.Errorf("%s: Executor = %q, want %q", id, tq.Executor, "vscode-extension")
		}
		if tq.Family != FamilyVSCodeExtension {
			t.Errorf("%s: Family = %q, want %q", id, tq.Family, FamilyVSCodeExtension)
		}
		if tq.Kind != persistwire.KindSlot {
			t.Errorf("%s: Kind = %q, want %q", id, tq.Kind, persistwire.KindSlot)
		}
		if tq.Platform != wantPlatforms[id] {
			t.Errorf("%s: Platform = %q, want %q", id, tq.Platform, wantPlatforms[id])
		}
		if seenPlatforms[tq.Platform] {
			t.Errorf("%s: Platform %q is already claimed by another vscode-extension row — the three rows must be three DISTINCT platforms", id, tq.Platform)
		}
		seenPlatforms[tq.Platform] = true
	}
	if len(seenPlatforms) != 3 {
		t.Fatalf("saw %d distinct platforms across the three rows, want 3", len(seenPlatforms))
	}
}

// TestVSCodeExtensionFlavourEnumListsOnlyKeys is the task brief's second
// test, verbatim name: B8 puts the root table (keys -> home-relative
// paths) in pkg/command, and this catalogue's own flavour enum must list
// only the KEYS, never a path copied back from that table. A key never
// contains "/" (no catalogue key is a path component ever joined with
// one) and never "." (unlike a path, which routinely has one — ".vscode",
// "code-server" extensions dir, etc.) — checking both characters is what
// would actually catch a path accidentally pasted into this enum.
func TestVSCodeExtensionFlavourEnumListsOnlyKeys(t *testing.T) {
	checked := 0
	for _, id := range vscodeExtTechniqueIDs {
		tq, ok := ByID(id)
		if !ok {
			t.Errorf("%s: missing from the catalogue", id)
			continue
		}
		for _, p := range tq.Params {
			if p.Name != "flavour" {
				continue
			}
			if len(p.Enum) == 0 {
				t.Errorf("%s: flavour declares no Enum", id)
			}
			for _, v := range p.Enum {
				checked++
				if strings.ContainsAny(v, "/.") {
					t.Errorf("%s: flavour Enum value %q looks like a PATH, not a key — the root table's paths live in pkg/command (B8) and must never be copied back here", id, v)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("test setup: no flavour Enum value was checked at all — this test proved nothing")
	}
}

// TestVSCodeExtensionRowsNameTheirRule is the task brief's third test,
// verbatim name: every row's Detection must name the one paired rule
// task 6 writes. Checking well-formedness and existence-on-disk is not
// this test's job — TestEveryTechniqueHasADetectionDecision and
// TestEveryCatalogueFamilyHasARuleOrAStatedReason (detection_pairing_test.go)
// already own those, respectively; this one pins the exact literal path,
// which neither of those checks.
func TestVSCodeExtensionRowsNameTheirRule(t *testing.T) {
	const want = "detection/sigma/vscode_extension_persistence.yml"
	for _, id := range vscodeExtTechniqueIDs {
		tq, ok := ByID(id)
		if !ok {
			t.Errorf("%s: missing from the catalogue", id)
			continue
		}
		if tq.Detection != want {
			t.Errorf("%s: Detection = %q, want %q", id, tq.Detection, want)
		}
	}
}

// TestVSCodeExtensionParamsHaveNoRandomizeOnPublisherNameOrVersion is
// ruling F-P2-2's own regression test: the task brief's first draft
// marked publisher and name Randomize: true, and this is what a reader
// re-deriving that mistake from the brief alone would wrongly reinstate.
// A random publisher/name/version is rendered directly in the Extensions
// sidebar — a worse signature than an operator-chosen, plausible one —
// so none of the three may carry Randomize, and none may carry a Default
// either (a Default would ship a fixed, cross-engagement value, which is
// the same correlation problem from the other direction).
func TestVSCodeExtensionParamsHaveNoRandomizeOnPublisherNameOrVersion(t *testing.T) {
	watched := map[string]bool{"publisher": true, "name": true, "version": true}
	checked := 0
	for _, id := range vscodeExtTechniqueIDs {
		tq, ok := ByID(id)
		if !ok {
			t.Errorf("%s: missing from the catalogue", id)
			continue
		}
		for _, p := range tq.Params {
			if !watched[p.Name] {
				continue
			}
			checked++
			if p.Randomize {
				t.Errorf("%s/%s: Randomize is true — ruling F-P2-2 forbids it: this value is rendered in a UI the victim looks at", id, p.Name)
			}
			if p.Default != "" {
				t.Errorf("%s/%s: Default = %q, want empty — a fixed value here is a cross-engagement correlation IOC", id, p.Name, p.Default)
			}
			if !p.Required {
				t.Errorf("%s/%s: Required = false, want true — with no Default and no Randomize, an optional param here would silently install with an empty value", id, p.Name)
			}
			if p.Kind != KindName {
				t.Errorf("%s/%s: Kind = %q, want %q", id, p.Name, p.Kind, KindName)
			}
		}
	}
	if checked != 3*len(watched) {
		t.Fatalf("checked %d param occurrences, want %d (3 rows x %d watched params) — this test proved less than it claims", checked, 3*len(watched), len(watched))
	}
}
