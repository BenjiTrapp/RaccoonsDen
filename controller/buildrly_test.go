package main

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
)

// The controller's half of the relay transport bake. It is a MIRROR of
// kitgen/transport.go and kitgen/builder.go and owns no rule of its own: the
// five settings travel to kitgen as flags and the tag decision is repeated
// here only because the raw-host and docker strategies never run kitgen.
//
// Nothing structural ties the two copies together — the controller may not
// import kitgen (package main) and must not import the relay packages at all —
// so these tests pin the strings and the table, which is the only link there
// is.

// TestBuildAPIRejectsAnUnknownTransport: the existing 400 now has to list rly
// and rly+tcp, because the valid set it prints is the message an operator
// reads to find the name they got wrong.
//
// The accept half is asserted through validateTransport (the handler's own
// check, extracted) and NOT by posting a valid body: with goos set, strategy
// defaults to host-kitgen and nothing between the transport check and the job
// launch would stop it, so posting `{"transport":"rly","goos":"linux"}` forks a
// real build pipeline, leaves its rd-evasion-build-* workspace behind and adds
// an entry to the global buildJobs map. A test must not start builds.
func TestBuildAPIRejectsAnUnknownTransport(t *testing.T) {
	code, out := postBuildStart(t, map[string]interface{}{"transport": "relay", "goos": "linux"})
	if code != http.StatusBadRequest {
		t.Fatalf("transport \"relay\": want 400, got %d (body %v)", code, out)
	}
	msg, _ := out["error"].(string)
	for _, must := range []string{"rly", "rly+tcp"} {
		if !strings.Contains(msg, must) {
			t.Errorf("the 400 must name %q among the valid transports; got %q", must, msg)
		}
	}
	// And the two relay names are themselves accepted, so the 400 above is
	// about the typo and not about the family.
	for _, tr := range []string{"rly", "rly+tcp"} {
		if err := validateTransport(tr); err != nil {
			t.Errorf("validateTransport(%q) = %v; a valid transport was rejected", tr, err)
		}
	}
	// The API's list is pkg/evasion's, which is also the rascal's.
	if !slices.Contains(evasion.KnownTransports(), "rly") || !slices.Contains(evasion.KnownTransports(), "rly+tcp") {
		t.Fatalf("test premise: evasion.KnownTransports() = %v", evasion.KnownTransports())
	}
}

// TestBuildAPIThreadsTheRlySettingsIntoTheRequest: the five JSON fields have
// to land on the buildRequest, trimmed, or the builder pane's relay controls
// are decoration.
//
// IT READS THE SOURCE rather than calling the handler, and that is a weakness
// worth naming: handleBuildStart assembles its buildRequest inline and starts
// a real job, so there is nothing to observe the assembled value on. What this
// does catch is the whole failure mode that matters here — a field left out of
// the literal, and a field wired to the wrong posted name — because it
// compares each key against the expression assigned to it. What it does NOT
// catch is a change to what TrimSpace means or a later statement overwriting
// the field.
func TestBuildAPIThreadsTheRlySettingsIntoTheRequest(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "buildapi.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	assigned := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		id, ok := cl.Type.(*ast.Ident)
		if !ok || id.Name != "buildRequest" {
			return true
		}
		for _, e := range cl.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			var b strings.Builder
			if err := printer.Fprint(&b, token.NewFileSet(), kv.Value); err != nil {
				t.Fatal(err)
			}
			assigned[kv.Key.(*ast.Ident).Name] = b.String()
		}
		return true
	})
	if len(assigned) == 0 {
		t.Fatal("no buildRequest literal found in buildapi.go")
	}
	for field, want := range map[string]string{
		"RlyHost":     "strings.TrimSpace(sr.RlyHost)",
		"RlyLifetime": "strings.TrimSpace(sr.RlyLifetime)",
		"RlyIdle":     "strings.TrimSpace(sr.RlyIdle)",
		"RlySignal":   "strings.TrimSpace(sr.RlySignal)",
		"RlyAnytime":  "sr.RlyAnytime",
	} {
		got, ok := assigned[field]
		if !ok {
			t.Errorf("the buildRequest literal does not set %s — the posted value is dropped", field)
			continue
		}
		if got != want {
			t.Errorf("buildRequest.%s = %s, want %s", field, got, want)
		}
	}
}

// TestEffectiveBuildTagsAddsRelayAltForRlyTransports holds the controller's
// tag decision to the same table as kitgen's meshTags
// (kitgen.TestRelayAltTagIsAddedForRlyTransports). The raw-host and docker
// strategies pass these tags to `go build` directly, so a miss here is an
// untagged binary asked to start a transport it does not carry.
func TestEffectiveBuildTagsAddsRelayAltForRlyTransports(t *testing.T) {
	if relayAltTag != "relayalt" {
		t.Fatalf("relayAltTag = %q; the rascal's relay files are //go:build relayalt", relayAltTag)
	}
	for _, c := range []struct {
		transport  string
		wantRelay  bool
		wantMeshlt bool
	}{
		{"rly", true, false},
		{"rly+tcp", true, false},
		{"ovl", false, true},
		{"ovl+tcp", false, true},
		{"tcp", false, false},
		{"ws", false, false},
		{"", false, false},
	} {
		tags := effectiveBuildTags(&buildRequest{Transport: c.transport, CapTags: []string{"nocap_recon"}})
		if has := slices.Contains(tags, relayAltTag); has != c.wantRelay {
			t.Errorf("transport %q: tags %v, want %s=%v", c.transport, tags, relayAltTag, c.wantRelay)
		}
		if has := slices.Contains(tags, meshAltTag); has != c.wantMeshlt {
			t.Errorf("transport %q: tags %v, want %s=%v", c.transport, tags, meshAltTag, c.wantMeshlt)
		}
		if !slices.Contains(tags, "nocap_recon") {
			t.Errorf("transport %q: capability tags dropped: %v", c.transport, tags)
		}
	}
	// Not duplicated when the capset already carries it.
	tags := effectiveBuildTags(&buildRequest{Transport: "rly", CapTags: []string{relayAltTag}})
	if len(tags) != 1 {
		t.Errorf("tag duplicated: %v", tags)
	}
}

// TestKitgenArgsEmitsTheRlyFlags: kitgen owns every relay rule (the enum
// parse, the burst-only idle window, the lint), so the controller's job is to
// hand the operator's choices over unchanged and let kitgen refuse them.
func TestKitgenArgsEmitsTheRlyFlags(t *testing.T) {
	req := &buildRequest{
		GOOS: "linux", GOARCH: "amd64", Mode: modeStagelessName,
		Transport: "rly", RlyHost: "relay.example.test",
		RlyLifetime: "burst", RlyIdle: "90s", RlySignal: "site", RlyAnytime: true,
	}
	outPath := filepath.Join(t.TempDir(), "rascal-linux-amd64")
	args, _ := kitgenArgs(req, "testpub", "", outPath, "")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--transport rly",
		"--rly-host relay.example.test",
		"--rly-lifetime burst",
		"--rly-idle 90s",
		"--rly-signal site",
		"--rly-anytime",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("kitgenArgs did not produce %q; got: %s", want, joined)
		}
	}

	// --rly-anytime is a kitgen boolean: absent means absent, and it must not
	// arrive as `--rly-anytime false`, which kitgen would read as the next
	// flag's value.
	bare := &buildRequest{GOOS: "linux", GOARCH: "amd64", Mode: modeStagelessName, Transport: "rly"}
	bareArgs, _ := kitgenArgs(bare, "testpub", "", outPath, "")
	bareJoined := strings.Join(bareArgs, " ")
	if strings.Contains(bareJoined, "--rly-anytime") {
		t.Errorf("an unset RlyAnytime produced --rly-anytime: %s", bareJoined)
	}
	for _, unwanted := range []string{"--rly-host", "--rly-lifetime", "--rly-idle", "--rly-signal"} {
		if strings.Contains(bareJoined, unwanted) {
			t.Errorf("an unset setting produced %s: %s", unwanted, bareJoined)
		}
	}

	// Staged builds cmd/stub, which carries no rascal flags.
	staged := &buildRequest{
		GOOS: "linux", GOARCH: "amd64", Mode: modeStagedName,
		PayloadURL: "https://e/p", KeyURL: "https://e/k",
		Transport: "rly", RlySignal: "site", RlyAnytime: true,
	}
	stagedArgs, _ := kitgenArgs(staged, "testpub", "", outPath, "psk")
	if j := strings.Join(stagedArgs, " "); strings.Contains(j, "--rly-") {
		t.Errorf("staged kitgen args carry a relay flag: %s", j)
	}
}

// TestRawHostLdflagsBakesTheRlySettings: the raw-host and docker strategies
// never run kitgen, so they assemble the -X stamps themselves. A relay setting
// honoured by one strategy and dropped by another is the same build request
// producing two different kits — which is what
// TestAllFourEmittersAgreeOnTheTransport (buildengine_test.go) exists to stop
// across all four. This test adds what the four-way table cannot: the
// NEGATIVE cases, that an unset RlyIdle and a false RlyAnytime are not stamped
// at all.
func TestRawHostLdflagsBakesTheRlySettings(t *testing.T) {
	req := &buildRequest{
		GOOS: "linux", GOARCH: "amd64", Mode: modeStagelessName,
		Transport: "rly+tcp", RlyHost: "relay.example.test",
		RlyLifetime: "persistent", RlySignal: "mesh", RlyAnytime: true,
	}
	ld := rawHostLdflags(req, "testpub", "")
	for _, want := range []string{
		"main.transportDefault=rly+tcp",
		"main.rlyHostDefault=relay.example.test",
		"main.rlyLifetimeDefault=persistent",
		"main.rlySignalDefault=mesh",
		"main.rlyAnytimeDefault=true",
	} {
		if !strings.Contains(ld, want) {
			t.Errorf("rawHostLdflags missing %q; got: %s", want, ld)
		}
	}
	if strings.Contains(ld, "rlyIdleDefault") {
		t.Errorf("an unset RlyIdle was stamped: %s", ld)
	}
	// A false RlyAnytime is not a stamp: an empty one reads as the flag's own
	// default, and "false" would read as an instruction nobody gave.
	off := rawHostLdflags(&buildRequest{Transport: "rly", Mode: modeStagelessName}, "testpub", "")
	if strings.Contains(off, "rlyAnytimeDefault") {
		t.Errorf("an unset RlyAnytime was stamped anyway: %s", off)
	}

	// The docker inner command carries both the stamps and the tag.
	inner := dockerInnerCmd(req, ld, "rascal-linux-amd64", "./rascal")
	for _, want := range []string{"main.rlyLifetimeDefault=persistent", relayAltTag} {
		if !strings.Contains(inner, want) {
			t.Errorf("dockerInnerCmd missing %q; got: %s", want, inner)
		}
	}
}

// TestRebuildSpecCarriesTheRlyKeysFromJSONToTheArgv covers the morph-rebuild
// emitter end to end through its own input format: an operator writes a
// rebuild spec as JSON, so a mistyped struct tag drops a setting with no error
// anywhere — the spec parses, the rebuild succeeds, and the replacement kit has
// a different posture from the burned one it replaces.
// TestAllFourEmittersAgreeOnTheTransport asserts the mapping; this asserts the
// five JSON keys that feed it.
func TestRebuildSpecCarriesTheRlyKeysFromJSONToTheArgv(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(specPath, []byte(`{
	  "os": "linux", "arch": "amd64", "transport": "rly+tcp",
	  "rly_host": "relay.example.test", "rly_lifetime": "persistent",
	  "rly_idle": "90s", "rly_signal": "poll", "rly_anytime": true,
	  "extra_args": ["--mutate"]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := loadRebuildSpec(specPath)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rebuildSpecToArgs(spec, filepath.Join(dir, "rascal")), " ")
	for _, want := range []string{
		"--transport rly+tcp",
		"--rly-host relay.example.test",
		"--rly-lifetime persistent",
		"--rly-idle 90s",
		"--rly-signal poll",
		"--rly-anytime",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("a spec naming every relay key did not produce %q; got: %s", want, joined)
		}
	}
	// An unset setting is absent, not empty: `--rly-signal ""` would be a
	// kitgen parse error on a spec that simply did not mention the channel.
	bare, err := rebuildSpecFromJSON(t, dir, `{"os":"linux","arch":"amd64","transport":"rly"}`)
	if err != nil {
		t.Fatal(err)
	}
	bareJoined := strings.Join(rebuildSpecToArgs(bare, filepath.Join(dir, "rascal")), " ")
	if strings.Contains(bareJoined, "--rly-") {
		t.Errorf("a spec that mentions no relay setting produced one: %s", bareJoined)
	}

	// --rly-anytime takes no value. A `--rly-anytime true` would have kitgen
	// read "true" as the NEXT flag's value, which is a parse error at best and
	// a wrong setting at worst, so assert on the argv slice and not on the
	// joined string (which cannot tell the two apart). The spec above carries
	// an extra_args entry so there IS a following argument to inspect —
	// without one the flag is last and a stray value would hide.
	args := rebuildSpecToArgs(spec, filepath.Join(dir, "rascal"))
	for i, a := range args {
		if a != "--rly-anytime" {
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			t.Errorf("--rly-anytime was given a value %q: %v", args[i+1], args)
		}
	}
}

// rebuildSpecFromJSON writes body to a temp spec file and loads it.
func rebuildSpecFromJSON(t *testing.T, dir, body string) (rebuildSpec, error) {
	t.Helper()
	p := filepath.Join(dir, "spec-bare.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return loadRebuildSpec(p)
}

// TestControllerDoesNotLinkTheRelayStack is the mirror of the controller's
// existing no-mesh-stack guard for this transport: the controller is
// operator-side and threads the relay settings through as strings, so it must
// not pull in libp2p, pkg/node or any of the relay packages — which would also
// put the relay API strings into a binary that has no build tag to hide them
// behind.
func TestControllerDoesNotLinkTheRelayStack(t *testing.T) {
	for _, f := range []string{"buildapi.go", "buildengine.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{
			"internal/sync-mesh/pkg/rlymesh",
			"internal/sync-mesh/pkg/rlysig",
			"internal/sync-mesh/pkg/rlycreds",
			"internal/sync-mesh/pkg/rlyback",
			"internal/sync-mesh/pkg/node",
			"github.com/libp2p/",
		} {
			if strings.Contains(string(src), "\""+banned) {
				t.Errorf("%s imports %s; the controller must thread the relay settings as strings", f, banned)
			}
		}
	}
}
