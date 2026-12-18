package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

// parseTransportArgs runs the generate parser's transport flags over args.
func parseTransportArgs(t *testing.T, args ...string) (transportBake, error) {
	t.Helper()
	var b transportBake
	for i := 0; i < len(args); i++ {
		next, ok, err := takeTransportFlag(args, i, &b)
		if err != nil {
			return b, err
		}
		if !ok {
			t.Fatalf("%s is not a transport flag", args[i])
		}
		i = next
	}
	return b, nil
}

func TestTransportFlag_RejectsAnUnknownValueAtParse(t *testing.T) {
	for _, bad := range []string{"ovI", "ygg", "quic", ""} {
		if _, err := parseTransportArgs(t, "--transport", bad); err == nil {
			t.Errorf("--transport %q accepted at parse time", bad)
		}
	}
	if _, err := parseTransportArgs(t, "--transport"); err == nil {
		t.Error("--transport with no value accepted")
	}
	for _, good := range evasion.KnownTransports() {
		b, err := parseTransportArgs(t, "--transport", " "+strings.ToUpper(good)+" ")
		if err != nil {
			t.Errorf("--transport %q rejected: %v", good, err)
		}
		if b.Transport != good {
			t.Errorf("--transport %q stored as %q, want the rascal's spelling %q", good, b.Transport, good)
		}
	}
}

func TestTransportFlag_OvlListsAreRepeatable(t *testing.T) {
	b, err := parseTransportArgs(t,
		"--ovl-peer", "tls://a:443?key=aa", "--ovl-peer", "quic://b:1?key=bb",
		"--ovl-listen", "quic://0.0.0.0:0", "--ovl-allow", "aa,bb")
	if err != nil {
		t.Fatal(err)
	}
	if b.Peers != "tls://a:443?key=aa,quic://b:1?key=bb" || b.Listen != "quic://0.0.0.0:0" || b.Allow != "aa,bb" {
		t.Errorf("lists = %+v", b)
	}
}

func TestTransportBake_RejectsASingleQuoteInAnOvlValue(t *testing.T) {
	for _, b := range []transportBake{
		{Transport: "ovl", Peers: "tls://a:443?key=aa'"},
		{Transport: "ovl", Listen: "quic://0.0.0.0:0'"},
		{Transport: "ovl", Allow: "aa'"},
	} {
		err := b.validate()
		if err == nil || !strings.Contains(err.Error(), "single quote") {
			t.Errorf("%+v: want a single-quote rejection, got %v", b, err)
		}
	}
}

func TestTransportBake_OvlListsNeedABakedOverlayTransport(t *testing.T) {
	// The rascal refuses -ovl-* under a classic transport at startup, so a
	// kit baked that way would be dead on arrival.
	for _, b := range []transportBake{
		{Listen: "quic://0.0.0.0:0"},
		{Peers: "tls://a:443?key=aa"},
		{Allow: "aa"},
		{Transport: "tcp", Listen: "quic://0.0.0.0:0"},
		{Transport: "both", Allow: "aa"},
	} {
		err := b.validate()
		if err == nil || !strings.Contains(err.Error(), "--transport ovl") {
			t.Errorf("%+v: want a refusal naming --transport ovl, got %v", b, err)
		}
	}
	for _, b := range []transportBake{
		{},
		{Transport: "tcp"},
		{Transport: "ovl"},
		{Transport: "ovl+tcp", Peers: "tls://a:443?key=aa", Listen: "tls://0.0.0.0:443", Allow: "aa"},
	} {
		if err := b.validate(); err != nil {
			t.Errorf("%+v rejected: %v", b, err)
		}
	}
}

func TestYggTransportAlwaysImpliesTheMeshTag(t *testing.T) {
	caps := []string{"nocap_recon"}
	cases := []struct {
		bake     transportBake
		profileT string
		want     bool
	}{
		{transportBake{Transport: "ovl"}, "", true},
		{transportBake{Transport: "ovl+tcp"}, "", true},
		{transportBake{}, "ovl", true}, // --profile ratatoskr alone
		{transportBake{}, "ovl+tcp", true},
		{transportBake{Transport: "tcp"}, "", false},
		{transportBake{}, "", false},
		{transportBake{}, "ws", false},
	}
	for _, c := range cases {
		got := meshTags(caps, c.bake, c.profileT)
		if has := slices.Contains(got, meshAltTag); has != c.want {
			t.Errorf("transport %q / profile %q: tags %v, want %s=%v", c.bake.Transport, c.profileT, got, meshAltTag, c.want)
		}
		if !slices.Contains(got, "nocap_recon") {
			t.Errorf("capability tags dropped: %v", got)
		}
	}
	if got := meshTags([]string{meshAltTag}, transportBake{Transport: "ovl"}, "ovl"); len(got) != 1 {
		t.Errorf("tag duplicated: %v", got)
	}
	// The caller's slice is shared by every variant's BuildConfig; it must
	// not be appended to in place.
	base := make([]string, 1, 4)
	base[0] = "nocap_recon"
	_ = meshTags(base, transportBake{Transport: "ovl"}, "")
	if got := base[:cap(base)][1]; got != "" {
		t.Errorf("meshTags wrote into the caller's backing array: %q", got)
	}
}

func TestRatatoskrFlag_SetsTransportAndProfile(t *testing.T) {
	b, err := parseTransportArgs(t, "--ratatoskr")
	if err != nil {
		t.Fatal(err)
	}
	profile := ""
	if err := b.applyRatatoskr(&profile); err != nil {
		t.Fatal(err)
	}
	if b.Transport != "ovl" || profile != "ratatoskr" {
		t.Fatalf("--ratatoskr gave transport %q profile %q, want ovl / ratatoskr", b.Transport, profile)
	}
	prof, err := evasion.Get(profile)
	if err != nil {
		t.Fatalf("--ratatoskr names a profile that does not exist: %v", err)
	}
	if !slices.Contains(meshTags(nil, b, prof.Network.Transport), meshAltTag) {
		t.Error("--ratatoskr must build with the overlay tag")
	}

	// Restating what it sets is fine; contradicting it is an error.
	same := transportBake{Ratatoskr: true, Transport: "ovl"}
	p := "ratatoskr"
	if err := same.applyRatatoskr(&p); err != nil {
		t.Errorf("--ratatoskr --transport ovl --profile ratatoskr rejected: %v", err)
	}
	for _, c := range []struct {
		transport, profile string
	}{{"tcp", ""}, {"ovl+tcp", ""}, {"", "teams-stealth"}, {"", "ratatoskr-hub"}} {
		bb := transportBake{Ratatoskr: true, Transport: c.transport}
		pp := c.profile
		if err := bb.applyRatatoskr(&pp); err == nil || !strings.Contains(err.Error(), "--ratatoskr") {
			t.Errorf("--ratatoskr with transport %q profile %q: want a conflict, got %v", c.transport, c.profile, err)
		}
	}

	// Without the flag nothing changes.
	none := transportBake{}
	np := ""
	if err := none.applyRatatoskr(&np); err != nil || none.Transport != "" || np != "" {
		t.Errorf("applyRatatoskr without the flag changed state: %+v %q %v", none, np, err)
	}
}

func TestTransportBake_ConflictWithTheProfileTransportIsAnError(t *testing.T) {
	// At runtime a profile's own transport overrides the baked default, so a
	// disagreement would bake a transport the kit never runs.
	if err := (transportBake{Transport: "ovl"}).reconcile("tcp"); err == nil {
		t.Error("--transport ovl with a tcp profile accepted")
	}
	for _, c := range [][2]string{{"ovl", "ovl"}, {"ovl", ""}, {"", "ovl+tcp"}, {"", ""}, {"OVL", "ovl"}} {
		if err := (transportBake{Transport: c[0]}).reconcile(c[1]); err != nil {
			t.Errorf("transport %q profile %q rejected: %v", c[0], c[1], err)
		}
	}
}

func TestTransportBake_LintsTheProfileUnderTheBakedTransport(t *testing.T) {
	// "stealth" sets tls_mimic_sni, which the rascal refuses under an overlay
	// transport. Linted alone the profile is clean; under the bake it is not.
	prof, err := evasion.Get("stealth")
	if err != nil {
		t.Fatal(err)
	}
	if prof.Network.TLSMimicSNI == "" {
		t.Fatal("test premise: stealth no longer sets tls_mimic_sni")
	}
	eff := (transportBake{Transport: "ovl"}).effectiveNetwork(prof.Network)
	if !hasLintError(eff.Lint(), "tls_mimic_sni") {
		t.Errorf("the stealth profile under a baked ovl transport must lint as an error: %+v", eff.Lint())
	}
	if prof.Network.Transport != "" {
		t.Error("effectiveNetwork mutated the profile")
	}

	// The baked lists are linted too: wss:// cannot be listened on.
	eff = (transportBake{Transport: "ovl", Listen: "wss://0.0.0.0:443"}).effectiveNetwork(evasion.NetworkConfig{})
	if !hasLintError(eff.Lint(), "ovl_listen") {
		t.Errorf("a baked wss:// listener must lint as an error: %+v", eff.Lint())
	}

	// With no bake the profile is linted exactly as before.
	plain := (transportBake{}).effectiveNetwork(prof.Network)
	if plain.Transport != "" || len(plain.OvlListen) != 0 {
		t.Errorf("no bake changed the linted network: %+v", plain)
	}
}

func hasLintError(fs []evasion.LintFinding, field string) bool {
	for _, f := range fs {
		if f.Severity == evasion.LintError && f.Field == field {
			return true
		}
	}
	return false
}

// TestTransportStampsAreDeclaredInTheRepoRascal is a tripwire on the
// kitgen↔rascal stamp contract, in the shape of
// TestWrapperKnobDefinesDeclaredInNim: the linker drops an -X whose target does
// not exist without a word, so every main.* name buildLdflags stamps for the
// transport must be a package-level var in the repository's rascal/, and
// preflightSnapshot must check the same names. It reads the repo, not the
// embedded archive; the archive is covered by the TestPreflightSnapshot_* tests.
func TestTransportStampsAreDeclaredInTheRepoRascal(t *testing.T) {
	ld := buildLdflags(&BuildConfig{
		Mode: modeStageless, PublicKey: "PK", Transport: "ovl",
		YggPeers: "p", YggListen: "l", YggAllow: "a",
	}, "")
	var stamped []string
	for _, m := range regexp.MustCompile(`-X 'main\.(\w+)=`).FindAllStringSubmatch(ld, -1) {
		stamped = append(stamped, m[1])
	}
	if len(stamped) != 4 {
		t.Fatalf("want four transport stamps, got %v in %s", stamped, ld)
	}

	vars := map[string]bool{}
	fset := token.NewFileSet()
	matches, err := filepath.Glob("../rascal/*.go")
	if err != nil || len(matches) == 0 {
		t.Fatalf("glob rascal: %v", err)
	}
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

	// The stricter preflight helper must still accept the real files, for
	// both of its callers.
	if err := requireSymbol("../rascal/main.go", bakedTransportSymbols...); err != nil {
		t.Errorf("preflight would reject the repo's own rascal/main.go: %v", err)
	}
	if err := requireSymbol("../pkg/buildtag/tag.go", "Profile", "Caps"); err != nil {
		t.Errorf("preflight would reject the repo's own pkg/buildtag/tag.go: %v", err)
	}

	sort.Strings(stamped)
	want := slices.Clone(bakedTransportSymbols)
	sort.Strings(want)
	if !slices.Equal(stamped, want) {
		t.Errorf("preflightSnapshot checks %v but buildLdflags stamps %v", want, stamped)
	}
}

// TestBothBuildConfigLiteralsCarryTheYggFields guards the two BuildConfig
// literals in cmdGenerate (single build and the --variants loop): a field set
// in only one is silently dropped from the other path.
func TestBothBuildConfigLiteralsCarryTheYggFields(t *testing.T) {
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
		t.Fatalf("found %d BuildConfig literals in main.go, want 2 (single build + --variants loop)", len(literals))
	}
	for i, keys := range literals {
		for _, want := range []string{"Transport", "YggPeers", "YggListen", "YggAllow", "BuildTags"} {
			if !slices.Contains(keys, want) {
				t.Errorf("BuildConfig literal %d does not set %s", i+1, want)
			}
		}
	}
	if !slices.Equal(literals[0], literals[1]) {
		t.Errorf("the two BuildConfig literals set different fields:\n  single:   %v\n  variants: %v", literals[0], literals[1])
	}
}
