package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

// The relay half of the transport bake. The overlay half's tests live in
// transport_test.go and this file deliberately mirrors their shape rather than
// generalising them: the two halves share a parser and a stamp loop but not a
// single rule, and a table that covered both would stop saying which rule it
// was checking.

// TestRlyFlagsParse pins the five flags onto the bake fields. --rly-anytime
// takes no value (it is the one boolean among them) and the other four are
// scalars, NOT the repeatable comma-joined lists the --ovl-* flags are: each
// names one setting, so a second occurrence replaces rather than appends.
func TestRlyFlagsParse(t *testing.T) {
	b, err := parseTransportArgs(t,
		"--transport", "rly",
		"--rly-host", "relay.example.test",
		"--rly-lifetime", "persistent",
		"--rly-signal", "poll",
		"--rly-anytime")
	if err != nil {
		t.Fatal(err)
	}
	if b.Transport != "rly" || b.RlyHost != "relay.example.test" ||
		b.RlyLifetime != "persistent" || b.RlySignal != "poll" || !b.RlyAnytime {
		t.Fatalf("bake = %+v", b)
	}
	if b.RlyIdle != "" {
		t.Errorf("--rly-idle not given but baked as %q", b.RlyIdle)
	}

	// Last occurrence wins; nothing is joined with a comma.
	b, err = parseTransportArgs(t, "--rly-signal", "poll", "--rly-signal", "log")
	if err != nil {
		t.Fatal(err)
	}
	if b.RlySignal != "log" {
		t.Errorf("--rly-signal twice gave %q, want the last value", b.RlySignal)
	}

	for _, name := range []string{"--rly-host", "--rly-lifetime", "--rly-idle", "--rly-signal"} {
		if _, err := parseTransportArgs(t, name); err == nil {
			t.Errorf("%s with no value accepted", name)
		}
	}
}

// TestRlyFlagsRejectSingleQuotes: the four string settings are baked via
// -ldflags -X, whose tokenizer a single quote corrupts. Same rule, same
// message, as the --ovl-* values.
func TestRlyFlagsRejectSingleQuotes(t *testing.T) {
	for _, b := range []transportBake{
		{Transport: "rly", RlyHost: "relay.example.test'"},
		{Transport: "rly", RlyLifetime: "burst'"},
		{Transport: "rly", RlyIdle: "2m'"},
		{Transport: "rly", RlySignal: "mesh'"},
	} {
		err := b.validate()
		if err == nil || !strings.Contains(err.Error(), "single quote") {
			t.Errorf("%+v: want a single-quote rejection, got %v", b, err)
		}
	}
}

// TestRlyFlagsOutsideRlyTransportAreAParseError: the rascal refuses the five
// relay flags under a non-relay transport, and a kitgen bake counts as having
// asked for them (rascal/transport_flags.go's rlyGiven says so in its own
// words). Baking them without baking a relay transport would ship a kit that
// never starts.
func TestRlyFlagsOutsideRlyTransportAreAParseError(t *testing.T) {
	for _, b := range []transportBake{
		{RlyLifetime: "burst"},
		{RlyHost: "relay.example.test"},
		{RlyIdle: "2m"},
		{RlySignal: "mesh"},
		{RlyAnytime: true},
		{Transport: "tcp", RlySignal: "mesh"},
		{Transport: "ovl", RlyLifetime: "persistent"},
		{Transport: "ovl+tcp", RlyAnytime: true},
	} {
		err := b.validate()
		if err == nil || !strings.Contains(err.Error(), "--transport rly") {
			t.Errorf("%+v: want a refusal naming --transport rly, got %v", b, err)
		}
	}
	for _, b := range []transportBake{
		{},
		{Transport: "rly"},
		{Transport: "rly", RlyLifetime: "burst", RlyIdle: "90s", RlySignal: "site"},
		{Transport: "rly+tcp", RlyLifetime: "persistent", RlyAnytime: true, RlyHost: "relay.example.test"},
	} {
		if err := b.validate(); err != nil {
			t.Errorf("%+v rejected: %v", b, err)
		}
	}
}

// TestRlyIdleMustBeAPositiveDuration: --rly-idle is baked as a string and
// parsed by the rascal's own -rly-idle, so a typo has to die here. Zero is
// refused separately from unparseable, because zero PARSES and would then read
// as "not baked" — the silent drop this whole task exists to prevent.
//
// THE TWO MESSAGES ARE ASSERTED APART, which is not pedantry: an assertion
// that only looked for "--rly-idle" stayed green with the parse branch deleted,
// because time.ParseDuration answers zero on failure and the zero check then
// caught it — refused, but with "must be positive" as the diagnosis for
// `2 minutes`, which tells the operator to fix the wrong thing.
func TestRlyIdleMustBeAPositiveDuration(t *testing.T) {
	for _, c := range []struct{ val, want string }{
		{"2 minutes", "not a valid duration"},
		{"90", "not a valid duration"},
		{"burst", "not a valid duration"},
		{"", ""}, // empty is "not baked" and not an error at all
		{"0s", "must be positive"},
		{"0", "must be positive"}, // Go's ParseDuration takes a bare 0 with no unit
		{"-30s", "must be positive"},
	} {
		err := transportBake{Transport: "rly", RlyIdle: c.val}.validate()
		if c.want == "" {
			if err != nil {
				t.Errorf("--rly-idle %q rejected: %v", c.val, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("--rly-idle %q accepted", c.val)
			continue
		}
		if !strings.Contains(err.Error(), "--rly-idle") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("--rly-idle %q: error %q should name the flag and say %q", c.val, err.Error(), c.want)
		}
	}
	for _, good := range []string{"90s", "2m", "1h30m", "500ms"} {
		if err := (transportBake{Transport: "rly", RlyIdle: good}).validate(); err != nil {
			t.Errorf("--rly-idle %q rejected: %v", good, err)
		}
	}
}

// TestRelayAltTagIsAddedForRlyTransports: an untagged rascal cannot start a
// relay transport, so the tag follows the transport wherever it comes from —
// the --transport flag or the baked profile's own. The controller's mirror of
// this decision is held to the same table by
// controller.TestEffectiveBuildTagsAddsRelayAltForRlyTransports.
func TestRelayAltTagIsAddedForRlyTransports(t *testing.T) {
	caps := []string{"nocap_recon"}
	cases := []struct {
		bake       transportBake
		profileT   string
		wantRelay  bool
		wantMeshlt bool
	}{
		{transportBake{Transport: "rly"}, "", true, false},
		{transportBake{Transport: "rly+tcp"}, "", true, false},
		{transportBake{}, "rly", true, false},     // --profile gjallarhorn-burst alone
		{transportBake{}, "rly+tcp", true, false}, // --profile gjallarhorn-hub alone
		{transportBake{Transport: "ovl"}, "", false, true},
		{transportBake{Transport: "tcp"}, "", false, false},
		{transportBake{}, "", false, false},
		{transportBake{}, "ws", false, false},
	}
	for _, c := range cases {
		got := meshTags(caps, c.bake, c.profileT)
		if has := slices.Contains(got, relayAltTag); has != c.wantRelay {
			t.Errorf("transport %q / profile %q: tags %v, want %s=%v", c.bake.Transport, c.profileT, got, relayAltTag, c.wantRelay)
		}
		if has := slices.Contains(got, meshAltTag); has != c.wantMeshlt {
			t.Errorf("transport %q / profile %q: tags %v, want %s=%v", c.bake.Transport, c.profileT, got, meshAltTag, c.wantMeshlt)
		}
		if !slices.Contains(got, "nocap_recon") {
			t.Errorf("capability tags dropped: %v", got)
		}
	}
	// Not duplicated when the caller already carries it.
	if got := meshTags([]string{relayAltTag}, transportBake{Transport: "rly"}, "rly"); len(got) != 1 {
		t.Errorf("tag duplicated: %v", got)
	}
	// The caller's slice is shared by every variant's BuildConfig.
	base := make([]string, 1, 4)
	base[0] = "nocap_recon"
	_ = meshTags(base, transportBake{Transport: "rly"}, "")
	if got := base[:cap(base)][1]; got != "" {
		t.Errorf("meshTags wrote into the caller's backing array: %q", got)
	}
	// Both presets this plan ships must bring the tag in by name.
	for _, name := range []string{"gjallarhorn-burst", "gjallarhorn-hub"} {
		prof, err := evasion.Get(name)
		if err != nil {
			t.Fatalf("preset %s: %v", name, err)
		}
		if !slices.Contains(meshTags(nil, transportBake{}, prof.Network.Transport), relayAltTag) {
			t.Errorf("--profile %s must build with %s", name, relayAltTag)
		}
	}
}

// TestRlyBakeIsLintedUnderTheBakedTransport: the bake is merged into the
// profile's network and linted as the rascal will run it, exactly as the
// --ovl-* lists are. That is where the three relay rules that are not
// guessable from the flag names get enforced — without a second copy of them
// in kitgen.
func TestRlyBakeIsLintedUnderTheBakedTransport(t *testing.T) {
	// An idle window is a BURST knob. The rascal refuses it under a persistent
	// posture rather than silently eating it, so kitgen must too.
	eff := (transportBake{Transport: "rly", RlyLifetime: "persistent", RlyIdle: "2m"}).
		effectiveNetwork(evasion.NetworkConfig{})
	if !hasLintError(eff.Lint(), "rly_idle_ms") {
		t.Errorf("--rly-idle under a persistent bake must lint as an error: %+v", eff.Lint())
	}

	// A typo in either enum is a kit that refuses to start.
	for _, c := range []struct {
		bake  transportBake
		field string
	}{
		{transportBake{Transport: "rly", RlyLifetime: "persistant"}, "rly_lifetime"},
		{transportBake{Transport: "rly", RlySignal: "teams"}, "rly_signal"},
	} {
		eff := c.bake.effectiveNetwork(evasion.NetworkConfig{})
		if !hasLintError(eff.Lint(), c.field) {
			t.Errorf("%+v must lint %s as an error: %+v", c.bake, c.field, eff.Lint())
		}
	}

	// A baked host earns a WARNING and not an error: it travels inside the
	// artefact and puts the relay front end's hostname into its string table,
	// which is the one thing the build tag exists to keep out — but an
	// operator pointing a lab run at another partition is allowed to.
	eff = (transportBake{Transport: "rly", RlyHost: "relay.example.test"}).
		effectiveNetwork(evasion.NetworkConfig{})
	if !hasLintSeverity(eff.Lint(), evasion.LintWarn, "rly_host") {
		t.Errorf("a baked --rly-host must lint as a warning: %+v", eff.Lint())
	}
	if hasLintError(eff.Lint(), "rly_host") {
		t.Errorf("a baked --rly-host must not be an error: %+v", eff.Lint())
	}

	// The profile's own value wins at runtime (the bake is only the flag's
	// default, and the rascal fills an unset flag from the profile), so the
	// merge must not overwrite it.
	eff = (transportBake{Transport: "rly", RlySignal: "mesh"}).
		effectiveNetwork(evasion.NetworkConfig{Transport: "rly", RlySignal: "site"})
	if eff.RlySignal != "site" {
		t.Errorf("effectiveNetwork overwrote the profile's rly_signal with the bake: %q", eff.RlySignal)
	}

	// With no relay bake the profile is linted exactly as before.
	plain := (transportBake{Transport: "rly"}).effectiveNetwork(evasion.NetworkConfig{})
	if plain.RlySignal != "" || plain.RlyLifetime != "" || plain.RlyIdleMs != 0 || plain.RlyHost != "" || plain.RlyAnytime {
		t.Errorf("no relay bake changed the linted network: %+v", plain)
	}
	// And a relay bake is NOT merged under a non-relay transport, so a stale
	// field cannot leak into an overlay profile's lint.
	plain = (transportBake{Transport: "ovl", RlySignal: "mesh"}).effectiveNetwork(evasion.NetworkConfig{})
	if plain.RlySignal != "" {
		t.Errorf("a relay setting was merged under transport ovl: %+v", plain)
	}
}

func hasLintSeverity(fs []evasion.LintFinding, sev evasion.LintSeverity, field string) bool {
	for _, f := range fs {
		if f.Severity == sev && f.Field == field {
			return true
		}
	}
	return false
}

// TestRlyBakeConflictWithTheProfileIsAnError mirrors
// TestTransportBake_ConflictWithTheProfileTransportIsAnError: at startup the
// profile fills every relay flag the operator did not give on the command
// line, and a kitgen bake is a flag DEFAULT rather than a given flag — so a
// profile that carries its own value runs instead of the bake, and the two
// disagreeing means the bake is never what runs.
func TestRlyBakeConflictWithTheProfileIsAnError(t *testing.T) {
	bake := transportBake{
		Transport: "rly", RlyHost: "a.example.test", RlyLifetime: "burst",
		RlyIdle: "2m", RlySignal: "mesh", RlyAnytime: true,
	}
	for _, c := range []struct {
		prof  evasion.NetworkConfig
		field string
	}{
		{evasion.NetworkConfig{RlyHost: "b.example.test"}, "rly_host"},
		{evasion.NetworkConfig{RlyLifetime: "persistent"}, "rly_lifetime"},
		{evasion.NetworkConfig{RlyIdleMs: 90_000}, "rly_idle_ms"},
		{evasion.NetworkConfig{RlySignal: "site"}, "rly_signal"},
	} {
		err := bake.reconcileRly(c.prof)
		if err == nil || !strings.Contains(err.Error(), c.field) {
			t.Errorf("profile %+v against the bake: want an error naming %s, got %v", c.prof, c.field, err)
		}
	}
	// Agreement, and silence where the profile carries nothing.
	for _, prof := range []evasion.NetworkConfig{
		{},
		{RlyLifetime: "burst", RlySignal: "mesh", RlyIdleMs: 120_000, RlyHost: "a.example.test", RlyAnytime: true},
		{RlyLifetime: "BURST"},
	} {
		if err := bake.reconcileRly(prof); err != nil {
			t.Errorf("profile %+v rejected against an agreeing bake: %v", prof, err)
		}
	}
	// No bake, no opinion: a profile may carry whatever it likes.
	if err := (transportBake{Transport: "rly"}).reconcileRly(evasion.NetworkConfig{RlyLifetime: "persistent", RlySignal: "log"}); err != nil {
		t.Errorf("an empty relay bake must not reconcile against anything: %v", err)
	}
}

// TestRlyStampsAreDeclaredInTheRascal is TestTransportStampsAreDeclaredInTheRepoRascal
// widened to all nine transport stamps. The linker drops an -X whose target
// does not exist WITHOUT A WORD, so every main.* name buildLdflags emits must
// be a package-level string var in the repository's rascal/, and
// preflightSnapshot must check the same set — otherwise a build that asked for
// a relay posture ships one nobody chose.
func TestRlyStampsAreDeclaredInTheRascal(t *testing.T) {
	ld := buildLdflags(&BuildConfig{
		Mode: modeStageless, PublicKey: "PK", Transport: "rly",
		YggPeers: "p", YggListen: "l", YggAllow: "a",
		RlyHost: "relay.example.test", RlyLifetime: "burst", RlyIdle: "2m",
		RlySignal: "site", RlyAnytime: true,
	}, "")
	var stamped []string
	for _, m := range regexp.MustCompile(`-X 'main\.(\w+)=`).FindAllStringSubmatch(ld, -1) {
		stamped = append(stamped, m[1])
	}

	want := append(slices.Clone(bakedTransportSymbols), bakedRlySymbols...)
	sort.Strings(want)
	sort.Strings(stamped)
	if !slices.Equal(stamped, want) {
		t.Fatalf("buildLdflags stamps %v; preflightSnapshot checks %v", stamped, want)
	}

	// Every one of them is a var in the repo's own rascal/.
	vars := map[string]bool{}
	matches, err := filepath.Glob("../rascal/*.go")
	if err != nil || len(matches) == 0 {
		t.Fatalf("glob rascal: %v", err)
	}
	fset := token.NewFileSet()
	for _, path := range matches {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, s := range g.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					vars[n.Name] = true
				}
			}
		}
	}
	for _, name := range stamped {
		if !vars[name] {
			t.Errorf("buildLdflags stamps main.%s but rascal/ declares no such var — the -X would be a silent no-op", name)
		}
	}
	// And the stricter preflight helper accepts the real file.
	if err := requireSymbol("../rascal/main.go", bakedRlySymbols...); err != nil {
		t.Errorf("preflight would reject the repo's own rascal/main.go: %v", err)
	}

	// --rly-anytime is a kitgen boolean and a rascal string. A false one is
	// NOT stamped: an empty stamp reads as "the flag's own default", and
	// stamping "false" would turn "nobody asked" into "somebody asked for no
	// bypass" — which the rascal then refuses under a non-relay transport.
	off := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", Transport: "rly"}, "")
	if strings.Contains(off, "rlyAnytimeDefault") {
		t.Errorf("an unset --rly-anytime was stamped anyway: %s", off)
	}
	on := buildLdflags(&BuildConfig{Mode: modeStageless, PublicKey: "PK", Transport: "rly", RlyAnytime: true}, "")
	if !strings.Contains(on, "-X 'main.rlyAnytimeDefault=true'") {
		t.Errorf("--rly-anytime must be stamped as the string the rascal's strconv.ParseBool takes: %s", on)
	}

	// Staged mode builds cmd/stub, which carries no rascal flags at all.
	staged := buildLdflags(&BuildConfig{
		Mode: modeStaged, StagePayloadURL: "u", StageKeyURL: "k", StagePSK: "p",
		Transport: "rly", RlySignal: "site", RlyAnytime: true,
	}, "")
	for _, sym := range bakedRlySymbols {
		if strings.Contains(staged, sym) {
			t.Errorf("staged ldflags carry %s, which cmd/stub does not declare: %s", sym, staged)
		}
	}
}

// relaySnapshot lays out an extracted source tree that carries the relay
// transport: the two files -tags relayalt switches on, plus a rascal/main.go
// with the nine baked transport vars. drop names one file to leave out.
func relaySnapshot(t *testing.T, mainSrc, drop string) string {
	t.Helper()
	dir := fakeSnapshot(t, nil, "var Stamp string\n")
	files := map[string]string{
		filepath.Join("pkg", "transport", "rly.go"): "//go:build relayalt\n\npackage transport\n",
		filepath.Join("pkg", "rlymesh", "mesh.go"):  "//go:build relayalt\n\npackage rlymesh\n",
		filepath.Join("rascal", "main.go"):          mainSrc,
	}
	for rel, body := range files {
		if rel == drop {
			continue
		}
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// allBakedRlyVars is a rascal/main.go that declares all nine stamp targets.
var allBakedRlyVars = "package main\n\nvar (\n" + func() string {
	var b strings.Builder
	for _, s := range append(slices.Clone(bakedTransportSymbols), bakedRlySymbols...) {
		b.WriteString("\t" + s + " string\n")
	}
	return b.String()
}() + ")\n"

func relayBuildConfig() *BuildConfig {
	return &BuildConfig{
		BuildTags: []string{relayAltTag}, Transport: "rly",
		RlyLifetime: "burst", RlySignal: "site", RlyIdle: "2m",
	}
}

func TestPreflightSnapshot_AcceptsACompleteRelayTree(t *testing.T) {
	dir := relaySnapshot(t, allBakedRlyVars, "")
	if err := preflightSnapshot(relayBuildConfig(), dir); err != nil {
		t.Fatalf("complete relay snapshot rejected: %v", err)
	}
}

// TestPreflightFailsOnAStaleArchive is the file half of the guard this task
// exists for: a `-tags relayalt` build whose archive does not carry the two
// files the tag switches on is refused rather than attempted.
//
// WHAT IT DOES NOT PROVE, stated because it would be easy to read it as more
// than it is: in the current tree an archive missing pkg/rlymesh/mesh.go also
// fails the cross-compile, because the rest of pkg/rlymesh references it. This
// assertion therefore pins a NAMED refusal ahead of that compile and not a
// rescue from silence. The half that does catch a silently wrong kit is
// TestPreflightSnapshot_RejectsAMissingBakedRlyVar below — a dropped -X ships
// a kit on a posture nobody chose, and that one was reproduced end to end.
func TestPreflightFailsOnAStaleArchive(t *testing.T) {
	for _, drop := range []string{
		filepath.Join("pkg", "transport", "rly.go"),
		filepath.Join("pkg", "rlymesh", "mesh.go"),
	} {
		dir := relaySnapshot(t, allBakedRlyVars, drop)
		err := preflightSnapshot(relayBuildConfig(), dir)
		if err == nil {
			t.Fatalf("snapshot without %s accepted; -tags %s would have compiled the relay out silently", drop, relayAltTag)
		}
		for _, must := range []string{"STALE", filepath.ToSlash(drop), "make kitgen"} {
			if !strings.Contains(err.Error(), must) {
				t.Errorf("error %q is missing %q", err.Error(), must)
			}
		}
	}
}

// TestPreflightSnapshot_RejectsAMissingBakedRlyVar: the half of the hazard
// that is genuinely SILENT. The files are all present, so -tags relayalt
// compiles the relay in — but rascal/main.go does not declare one stamp
// target, the linker drops that -X without a word, and the kit holds its
// allocation on a posture nobody chose.
//
// Reproduced end to end, not reasoned about: an archive whose rascal/ renamed
// rlySignalDefault compiled clean, and `--rly-signal site` shipped a 37 MB kit
// whose own -rly-signal default was `mesh`. With this check the same archive
// refuses the build and names the symbol.
func TestPreflightSnapshot_RejectsAMissingBakedRlyVar(t *testing.T) {
	for _, sym := range bakedRlySymbols {
		src := strings.Replace(allBakedRlyVars, "\t"+sym+" string\n", "", 1)
		if src == allBakedRlyVars {
			t.Fatalf("test premise: %s is not in the generated var block", sym)
		}
		dir := relaySnapshot(t, src, "")
		err := preflightSnapshot(relayBuildConfig(), dir)
		if err == nil {
			t.Fatalf("snapshot without main.%s accepted; the -X stamp would have been dropped silently", sym)
		}
		if !strings.Contains(err.Error(), sym) {
			t.Errorf("error %q should name the missing stamp target %s", err.Error(), sym)
		}
	}
}

// TestPreflightSnapshot_ABakedRlySettingNeedsItsVarWithoutTheTag: a relay
// setting can be baked on a build whose tag came from somewhere else (or, in a
// mistake, nowhere). The -X still needs a target, so the symbol check is NOT
// gated on the tag — which mirrors the baked-classic-transport case.
func TestPreflightSnapshot_ABakedRlySettingNeedsItsVarWithoutTheTag(t *testing.T) {
	for _, cfg := range []*BuildConfig{
		{RlyHost: "relay.example.test"},
		{RlyLifetime: "burst"},
		{RlyIdle: "2m"},
		{RlySignal: "site"},
		{RlyAnytime: true},
	} {
		dir := relaySnapshot(t, "package main\n", "")
		err := preflightSnapshot(cfg, dir)
		if err == nil {
			t.Fatalf("%+v: snapshot without the relay stamp targets accepted", cfg)
		}
		if !strings.Contains(err.Error(), bakedRlySymbols[0]) {
			t.Errorf("%+v: error %q should name the missing stamp targets", cfg, err.Error())
		}
	}
}

// TestPreflightSnapshot_SilentForNonRelayBuilds: the guard asserts what a
// requested FEATURE needs, so a build that asks for no relay must not be
// rejected by an older snapshot that has none.
func TestPreflightSnapshot_SilentForNonRelayBuilds(t *testing.T) {
	dir := fakeSnapshot(t, nil, "var Stamp string\n")
	for _, cfg := range []*BuildConfig{
		{},
		{BuildTags: []string{"netgo", "osusergo"}},
	} {
		if err := preflightSnapshot(cfg, dir); err != nil {
			t.Errorf("%+v rejected by a tree with no relay files: %v", cfg, err)
		}
	}
}

// TestBothBuildConfigLiteralsCarryTheRlyFields extends
// TestBothBuildConfigLiteralsCarryTheYggFields: cmdGenerate builds its
// BuildConfig twice (single build and the --variants loop), and a field set in
// only one is silently dropped from the other path — so `--variants 3
// --rly-lifetime persistent` would produce three kits on the default posture.
func TestBothBuildConfigLiteralsCarryTheRlyFields(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var literals [][]string
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if id, ok := cl.Type.(*ast.Ident); !ok || id.Name != "BuildConfig" {
			return true
		}
		var keys []string
		for _, e := range cl.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				keys = append(keys, kv.Key.(*ast.Ident).Name)
			}
		}
		sort.Strings(keys)
		literals = append(literals, keys)
		return true
	})
	if len(literals) != 2 {
		t.Fatalf("found %d BuildConfig literals in main.go, want 2", len(literals))
	}
	for i, keys := range literals {
		for _, want := range []string{"RlyHost", "RlyLifetime", "RlyIdle", "RlySignal", "RlyAnytime"} {
			if !slices.Contains(keys, want) {
				t.Errorf("BuildConfig literal %d does not set %s", i+1, want)
			}
		}
	}
	if !slices.Equal(literals[0], literals[1]) {
		t.Errorf("the two BuildConfig literals set different fields:\n  single:   %v\n  variants: %v", literals[0], literals[1])
	}
}

// TestTheEmbeddedArchiveCarriesTheRelayPackages runs the guard against the
// REAL assets/source.tar.gz this kitgen would compile, which is the only
// assertion in this file that can catch the actual hazard: every other test
// here builds its own tree, so all of them stay green while the shipped
// archive is stale. It fails until `make kitgen/assets/source.tar.gz` has been
// run on a tree that has the relay packages.
//
// It can only ask that question where there is an archive to ask it of. The
// archive is gitignored, so a fresh checkout has none and the package no longer
// fails to BUILD for it (kitgen/embed.go) — which is what lets the detection-rule
// tests in this package run there. So no archive is a skip, not a failure:
// "absent" is a tree that never ran the Makefile, while "stale" is a real defect
// and still fails.
func TestTheEmbeddedArchiveCarriesTheRelayPackages(t *testing.T) {
	want := map[string]bool{
		"rascal/main.go":                true,
		"pkg/transport/rly.go":          true,
		"pkg/rlymesh/mesh.go":           true,
		"pkg/transport/ygg.go":          true,
		"pkg/yggmesh/mesh.go":           true,
		"pkg/buildtag/tag.go":           true,
		"pkg/command/caps_recon_off.go": true,
	}
	dir := t.TempDir()
	sourceArchive, err := sourceSnapshot()
	if err != nil {
		t.Skipf("no embedded source archive to check in this tree — "+
			"`make kitgen/assets/source.tar.gz` writes it: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(sourceArchive))
	if err != nil {
		t.Fatalf("assets/source.tar.gz is not a gzip archive: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg || !want[filepath.ToSlash(filepath.Clean(hdr.Name))] {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(hdr.Name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The full-fat build: every tag and every stamp this kitgen can ask for.
	cfg := &BuildConfig{
		BuildTags: []string{meshAltTag, relayAltTag, "nocap_recon"},
		Caps:      "core",
		Transport: "rly+tcp", YggListen: "tls://0.0.0.0:443",
		RlyHost: "relay.example.test", RlyLifetime: "persistent",
		RlySignal: "site", RlyAnytime: true,
	}
	if err := preflightSnapshot(cfg, dir); err != nil {
		t.Fatalf("the embedded source archive is stale — regenerate it with "+
			"`make kitgen/assets/source.tar.gz`, or kitgen will build kits that are not what was asked for:\n%v", err)
	}
}
