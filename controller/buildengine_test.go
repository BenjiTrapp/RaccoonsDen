package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRawHostMutateAppliesTheGoal drives the raw-host --mutate pass against a real
// Go ELF. Two things are under test: that raw-host now runs the pass at all (it
// used to emit a "kitgen-only post-build pass" skip), and that the chosen goal is
// the one applied — because this pass is the last thing to touch the bytes the
// Detection Challenge panel then scores.
func TestRawHostMutateAppliesTheGoal(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "tiny-linux-amd64")
	cmd := exec.Command("go", "build", "-o", out, src)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build tiny ELF: %v\n%s", err, b)
	}
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	var stages []buildEvent
	req := &buildRequest{GOOS: "linux", Mutate: true, MutateGoal: "conform"}
	if err := rawHostMutate(req, out, func(e buildEvent) {
		if e.Type == "stage" && e.Stage == stageMutate {
			stages = append(stages, e)
		}
	}); err != nil {
		t.Fatalf("rawHostMutate: %v", err)
	}
	if len(stages) != 2 || stages[0].State != "running" || stages[1].State != "done" {
		t.Fatalf("stage events = %+v, want running then done", stages)
	}

	after, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if after[0] != 0x7f || after[1] != 'E' {
		t.Fatalf("artifact is no longer an ELF after mutate: %x", after[:4])
	}
	// Conformity strips the symbol table and re-randomises the build-id note, so a
	// real pass must have changed at least one byte.
	if bytes.Equal(before, after) {
		t.Error("mutate reported done but changed no bytes")
	}
}

// TestRawHostMutateHonesty pins the two refusals: an unsupported container is
// SKIPPED (not claimed as done), and an unknown goal is rejected rather than
// silently defaulted to a preset — a goal typo must not quietly pick a direction.
func TestRawHostMutateHonesty(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "plan9.out")
	if err := os.WriteFile(art, []byte("not a container"), 0o644); err != nil {
		t.Fatal(err)
	}

	var got []buildEvent
	if err := rawHostMutate(&buildRequest{GOOS: "plan9", Mutate: true}, art, func(e buildEvent) { got = append(got, e) }); err != nil {
		t.Fatalf("unsupported format must not error: %v", err)
	}
	if len(got) != 1 || got[0].State != "skipped" {
		t.Fatalf("unsupported format events = %+v, want one skipped", got)
	}

	fake := filepath.Join(dir, "x.exe")
	if err := os.WriteFile(fake, append([]byte("MZ"), make([]byte, 64)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rawHostMutate(&buildRequest{GOOS: "windows", Mutate: true, MutateGoal: "bogus"}, fake, func(buildEvent) {}); err == nil {
		t.Fatal("unknown mutate goal was accepted; a typo must not pick a direction")
	}
}

// TestRunKitgen_PassesTheTransportFlag checks that kitgenArgs (the helper
// runKitgen now delegates to) passes --transport and the three --ovl-* flags
// when present in the buildRequest. No kitgen binary required.
func TestRunKitgen_PassesTheTransportFlag(t *testing.T) {
	req := &buildRequest{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Mode:      modeStagelessName,
		Transport: "ovl",
		OvlPeers:  "tls://a:443?key=aa",
		OvlListen: "tls://0.0.0.0:443",
		OvlAllow:  "aa",
	}
	dir := t.TempDir()
	outPath := filepath.Join(dir, "rascal-linux-amd64")
	profPath := filepath.Join(dir, "profile.yaml")
	if err := os.WriteFile(profPath, []byte("name: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	args, _ := kitgenArgs(req, "testpub", profPath, outPath, "")
	joined := strings.Join(args, " ")
	for _, want := range []string{"--transport", "ovl", "--ovl-peer", "tls://a:443?key=aa", "--ovl-listen", "--ovl-allow"} {
		if !strings.Contains(joined, want) {
			t.Errorf("kitgenArgs did not produce %q; got: %s", want, joined)
		}
	}
}

// TestRunRawHost_BakesTheTransport checks that rawHostLdflags stamps the
// transport and overlay addresses into -ldflags when a buildRequest carries them.
// Also checks that effectiveBuildTags adds meshalt for an overlay transport.
func TestRunRawHost_BakesTheTransport(t *testing.T) {
	req := &buildRequest{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Mode:      modeStagelessName,
		Transport: "ovl",
		OvlPeers:  "tls://b:443?key=bb",
		OvlListen: "tls://0.0.0.0:443",
		OvlAllow:  "bb",
	}
	ld := rawHostLdflags(req, "testpub", "")
	for _, want := range []string{
		"main.transportDefault=ovl",
		"main.yggPeersDefault=tls://b:443?key=bb",
		"main.yggListenDefault=tls://0.0.0.0:443",
		"main.yggAllowDefault=bb",
	} {
		if !strings.Contains(ld, want) {
			t.Errorf("rawHostLdflags missing %q; got: %s", want, ld)
		}
	}
	// meshalt tag must appear for an overlay transport.
	tags := effectiveBuildTags(req)
	found := false
	for _, tag := range tags {
		if tag == meshAltTag {
			found = true
		}
	}
	if !found {
		t.Errorf("effectiveBuildTags did not add %q for transport ovl; got: %v", meshAltTag, tags)
	}
}

// TestRunDocker_CarriesTheTransport checks that dockerInnerCmd stamps the
// transport and meshalt tag into the inner go build command.
func TestRunDocker_CarriesTheTransport(t *testing.T) {
	req := &buildRequest{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Mode:      modeStagelessName,
		Transport: "ovl",
		OvlPeers:  "tls://c:443?key=cc",
	}
	ld := rawHostLdflags(req, "testpub", "")
	inner := dockerInnerCmd(req, ld, "rascal-linux-amd64", "./rascal")
	for _, want := range []string{
		"main.transportDefault=ovl",
		"main.yggPeersDefault=tls://c:443?key=cc",
		meshAltTag,
	} {
		if !strings.Contains(inner, want) {
			t.Errorf("dockerInnerCmd missing %q; got: %s", want, inner)
		}
	}
}

// TestAllFourEmittersAgreeOnTheTransport is the table test: one buildRequest
// (plus the equivalent rebuildSpec), four emitters, each must carry the
// transport AND its settings in its invocation. The point is not that each
// emitter works, it is that one build request cannot produce two different
// kits depending on which path serviced it.
//
// The four are: kitgen argv, raw-host ldflags, the docker inner command, and
// bluecheck's morph-rebuild argv (rebuildSpecToArgs). All four are tested via
// their extracted argument-assembly helpers — no process is spawned, no binary
// is required.
//
// The morph-rebuild emitter is the one that drifted: it carried --transport and
// the three overlay settings but none of the five relay ones, so a rebuild of a
// burned relay kit came back relay-capable with the rascal's own defaults for
// posture, signal channel and work-hours gate — a persistent hub replaced by a
// burst one.
func TestAllFourEmittersAgreeOnTheTransport(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "rascal-linux-amd64")

	// emitters assembles all four invocations for one request, expressed once
	// as a buildRequest (the build API's shape) and once as a rebuildSpec
	// (bluecheck's). The two shapes are the reason this cannot be a single
	// loop over one struct.
	emitters := func(req *buildRequest, spec rebuildSpec) map[string]string {
		kArgs, _ := kitgenArgs(req, "testpub", "", outPath, "")
		ld := rawHostLdflags(req, "testpub", "")
		return map[string]string{
			"kitgen":        strings.Join(kArgs, " "),
			"raw-host":      ld,
			"docker":        dockerInnerCmd(req, ld, "rascal-linux-amd64", "./rascal"),
			"morph-rebuild": strings.Join(rebuildSpecToArgs(spec, outPath), " "),
		}
	}

	// The overlay half, as before: every emitter names the transport.
	ovl := emitters(
		&buildRequest{
			GOOS:      "linux",
			GOARCH:    "amd64",
			Mode:      modeStagelessName,
			Transport: "ovl",
			OvlPeers:  "tls://z:443?key=zz",
			OvlListen: "tls://0.0.0.0:443",
			OvlAllow:  "zz",
		},
		rebuildSpec{
			OS:        "linux",
			Arch:      "amd64",
			Transport: "ovl",
			OvlPeers:  "tls://z:443?key=zz",
			OvlListen: "tls://0.0.0.0:443",
			OvlAllow:  "zz",
		},
	)
	for name, detail := range ovl {
		if !strings.Contains(detail, "ovl") {
			t.Errorf("%s: transport 'ovl' not found in invocation: %s", name, detail)
		}
	}

	// The relay half: the transport AND all five settings. The needles differ
	// per emitter because kitgen and the rebuild take flags while raw-host and
	// docker take linker -X stamps — the same setting, two spellings, which is
	// exactly the drift this test is for.
	rly := emitters(
		&buildRequest{
			GOOS:      "linux",
			GOARCH:    "amd64",
			Mode:      modeStagelessName,
			Transport: "rly+tcp",
			RlyHost:   "relay.example.test", RlyLifetime: "burst",
			RlyIdle: "90s", RlySignal: "site", RlyAnytime: true,
		},
		rebuildSpec{
			OS:        "linux",
			Arch:      "amd64",
			Transport: "rly+tcp",
			RlyHost:   "relay.example.test", RlyLifetime: "burst",
			RlyIdle: "90s", RlySignal: "site", RlyAnytime: true,
		},
	)
	for _, s := range []struct {
		setting string
		flag    string // kitgen + morph-rebuild argv
		stamp   string // raw-host + docker ldflags
	}{
		{"transport", "--transport rly+tcp", "main.transportDefault=rly+tcp"},
		{"rly-host", "--rly-host relay.example.test", "main.rlyHostDefault=relay.example.test"},
		{"rly-lifetime", "--rly-lifetime burst", "main.rlyLifetimeDefault=burst"},
		{"rly-idle", "--rly-idle 90s", "main.rlyIdleDefault=90s"},
		{"rly-signal", "--rly-signal site", "main.rlySignalDefault=site"},
		{"rly-anytime", "--rly-anytime", "main.rlyAnytimeDefault=true"},
	} {
		for name, want := range map[string]string{
			"kitgen":        s.flag,
			"morph-rebuild": s.flag,
			"raw-host":      s.stamp,
			"docker":        s.stamp,
		} {
			if !strings.Contains(rly[name], want) {
				t.Errorf("%s: %s not carried (want %q): %s", name, s.setting, want, rly[name])
			}
		}
	}
}

// TestRebuildVariant_PreservesTheTransport checks that rebuildVariant (the live
// path) maps the rebuildSpec.Transport field to a --transport flag, so a morph
// rebuild cannot silently downgrade a Ratatoskr kit to the TCP default.
//
// Because rebuildVariant shells out to kitgen, the test takes two paths:
//   - Without kitgen: rebuildSpecToArgs (the helper rebuildVariant now delegates
//     to) is tested directly against the arg list; this guards the mapping even
//     on a box without kitgen.
//   - With kitgen: rebuildVariant itself is called via the shared helper. Because
//     kitgen refuses without a valid public key the call fails, but it only reaches
//     the error AFTER it has assembled and passed the --transport arg, so any
//     mismatch between the spec and the actual invocation would surface here.
func TestRebuildVariant_PreservesTheTransport(t *testing.T) {
	spec := rebuildSpec{
		OS:        "linux",
		Arch:      "amd64",
		Transport: "ovl",
	}
	outPath := filepath.Join(t.TempDir(), "rascal-linux-amd64")

	// Always assert the helper that rebuildVariant delegates to.
	args := rebuildSpecToArgs(spec, outPath)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--transport ovl") {
		t.Errorf("rebuildSpecToArgs did not produce '--transport ovl'; got: %s", joined)
	}

	// When kitgen is on PATH, exercise the live rebuildVariant path to confirm
	// the delegation is wired (not just that the helper produces the right args).
	kitgenBin, err := exec.LookPath("kitgen")
	if err != nil {
		t.Log("kitgen not on PATH — live rebuildVariant path not exercised")
		return
	}
	ctx := context.Background()
	// kitgen will fail (no signing key, etc.) but must fail AFTER receiving
	// --transport, not before. The call is expected to error; a panic or a
	// "flag not recognised" error would indicate a regression.
	_, _, kerr := rebuildVariant(ctx, spec, kitgenBin)
	if kerr == nil {
		// Unexpected success is fine (kitgen somehow ran to completion) — the
		// args were correct.
		return
	}
	// A "flag provided but not defined: --transport" style message means
	// kitgen did not recognise the flag: that is a real regression.
	if strings.Contains(kerr.Error(), "flag provided but not defined") &&
		strings.Contains(kerr.Error(), "transport") {
		t.Errorf("rebuildVariant passed an unrecognised --transport flag: %v", kerr)
	}
}

// TestControllerDoesNotImportTheMesh verifies the accurate boundary: the
// controller must not import pkg/yggmesh directly, and a controller built
// without the meshalt tag must not link any yggdrasil-network or Arceliar
// package. (The controller DOES link libp2p via pkg/node; that is a known
// existing dependency and is not tested here.)
func TestControllerDoesNotImportTheMesh(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	// List deps without the meshalt tag (the default build).
	out, err := exec.Command("go", "list", "-deps", "internal/sync-mesh/controller").
		CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps ./controller: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		// The external yggdrasil packages (yggdrasil-network/*, Arceliar/*)
		// must not appear. Internal pkg/yggmesh (the project's own stub/shim)
		// is allowed in the untagged build; it only imports pkg/yggmesh/errors.go
		// and the mesh_off.go stub (no external deps).
		if strings.Contains(line, "yggdrasil-network") || strings.Contains(line, "Arceliar") {
			t.Errorf("controller links an external mesh package without meshalt tag: %s", line)
		}
	}
	// Separately verify the controller package itself does not import pkg/yggmesh.
	direct, err := exec.Command("go", "list", "-f", `{{range .Imports}}{{.}}
{{end}}`, "internal/sync-mesh/controller").CombinedOutput()
	if err != nil {
		t.Fatalf("go list imports: %v\n%s", err, direct)
	}
	for _, line := range strings.Split(string(direct), "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "pkg/yggmesh") {
			t.Errorf("controller package directly imports pkg/yggmesh: %s", line)
		}
	}
}
