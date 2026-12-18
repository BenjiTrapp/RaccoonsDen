package main

// THE KITGEN FLAG-COMPATIBILITY GATE, from the controller's side.
//
// THE MEASURED FAILURE. An operator's Evasion build printed
// `[*] using kitgen on PATH: /usr/local/bin/kitgen`, then `unknown flag:
// --transport`, then kitgen's whole generate usage, then `✗ build exited with
// error: exit status 1`. The binary was an install predating 0f6b8c3b; the
// controller has passed --transport since that same commit. Nothing between the
// two asked whether they agreed.
//
// NO REAL KITGEN AND NO TOOLCHAIN IS NEEDED to test this, which is the point of
// the split: a shell stub that answers `generate --help` is a complete stand-in
// for "a kitgen of some vintage". The technique is borrowed from
// buildengine_rust_test.go's stub-on-PATH test.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kitgenStub writes an executable that answers `generate --help` with the flag
// column it is given, and exits 0 for anything else.
func kitgenStub(t *testing.T, name string, flagLines ...string) string {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("if [ \"$1\" = \"generate\" ] && [ \"$2\" = \"--help\" ]; then\n")
	b.WriteString("  echo 'Usage: kitgen generate [flags]'\n")
	b.WriteString("  echo 'Flags:'\n")
	for _, f := range flagLines {
		b.WriteString("  echo '" + f + "'\n")
	}
	b.WriteString("  exit 0\n")
	b.WriteString("fi\n")
	b.WriteString("exit 0\n")
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(b.String()), 0o755); err != nil {
		t.Fatalf("write stub: %v", err)
	}
	return path
}

// The flag column of a kitgen that predates the transport bake — exactly the
// vintage the operator had installed.
var staleKitgenFlags = []string{
	"  --os <os>          Target OS: linux, windows, darwin          (required)",
	"  --arch <arch>      Target architecture: amd64, arm64, 386, arm (required)",
	"  --capset <name>    Capability profile: full|standard|minimal|sleeper",
	"  --profile <v>      Bake a malleable-C2 profile (see pkg/evasion).",
	"  --out <path>       Output path",
}

// A STALE KITGEN IS REFUSED AND THE REFUSAL NAMES THE FLAG. With no `go` on PATH
// the source fallback cannot run, so the gate must come back with an error an
// operator can act on rather than handing the build to a binary that will reject
// the argv anyway.
func TestAStaleKitgenIsRefusedAndTheErrorNamesTheFlag(t *testing.T) {
	bin := kitgenStub(t, "kitgen", staleKitgenFlags...)
	// PATH holds the stub and nothing else, so the fallback's exec.LookPath("go")
	// fails fast instead of building kitgen from source for several minutes.
	t.Setenv("PATH", filepath.Dir(bin))

	args := []string{"generate", "--os", "linux", "--arch", "amd64", "--transport", "rly+tcp"}
	got, err := ensureKitgenUnderstands(context.Background(), bin, args, func(buildEvent) {})
	if err == nil {
		t.Fatalf("a kitgen that declares no --transport was accepted (returned %q); the build "+
			"would die on `unknown flag: --transport`, which is the defect this gate closes", got)
	}
	if !strings.Contains(err.Error(), "--transport") {
		t.Errorf("the error does not name the unsupported flag, so the operator learns nothing "+
			"the old `unknown flag` line did not already say: %v", err)
	}
	if !strings.Contains(err.Error(), bin) {
		t.Errorf("the error does not name WHICH kitgen is stale (%s): on a host with several, "+
			"that is the only actionable part: %v", bin, err)
	}
	if !strings.Contains(err.Error(), "./kitgen/") {
		t.Errorf("the error does not say how to rebuild it: %v", err)
	}
}

// THE OTHER DIRECTION, and the one that would break every build on a healthy
// host if it were wrong: a kitgen that declares the flags is used unchanged.
func TestACurrentKitgenIsUsedUnchanged(t *testing.T) {
	current := append(append([]string{}, staleKitgenFlags...),
		"  --transport <t>    Bake the rascal's -transport default: tcp | ws | both | ovl | ovl+tcp |",
		"  --ovl-listen <uri> Bake overlay link listeners",
		"  --mutate[=<goal>]  Post-build metadata pass.",
	)
	bin := kitgenStub(t, "kitgen", current...)

	args := []string{"generate", "--os", "linux", "--arch", "amd64",
		"--transport", "ovl", "--ovl-listen", "quic://0.0.0.0:0", "--mutate=conform"}
	got, err := ensureKitgenUnderstands(context.Background(), bin, args, func(buildEvent) {})
	if err != nil {
		t.Fatalf("a kitgen declaring every flag in the argv was refused: %v", err)
	}
	if got != bin {
		t.Errorf("the gate swapped a perfectly good kitgen for %q", got)
	}
}

// A FAILED PROBE IS NOT A VERDICT. A binary that cannot answer `generate --help`
// tells us nothing about its flags, and refusing on that would turn one broken
// probe into every build failing. It proceeds, and says it is unverified.
func TestAnUnaskableKitgenStillBuildsAndSaysSo(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "kitgen")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var logs []string
	got, err := ensureKitgenUnderstands(context.Background(), bin,
		[]string{"generate", "--transport", "ovl"},
		func(e buildEvent) {
			if e.Type == "log" {
				logs = append(logs, e.Line)
			}
		})
	if err != nil {
		t.Fatalf("a kitgen that could not be probed was refused: %v — a probe that told us "+
			"nothing must not block a build that used to work", err)
	}
	if got != bin {
		t.Errorf("got %q, want the binary it was given", got)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "unverified") {
		t.Errorf("the build proceeded without saying the compatibility check could not run: %v", logs)
	}
}

// THE GATE SEES THE ARGV THE BUILD ACTUALLY SENDS. kitgenArgs is where a flag is
// added, and the gate reads its output — so a flag added tomorrow is covered
// without anyone adding it to a list. Proven here with the request that failed in
// the field: a relay build, whose argv carries both --transport and the --rly-*
// settings, checked against a kitgen that has none of them.
func TestTheGateChecksTheRealArgvFromKitgenArgs(t *testing.T) {
	req := &buildRequest{
		GOOS: "windows", GOARCH: "amd64", Mode: modeStagelessName,
		Transport: "rly+tcp", RlyLifetime: "burst", RlyIdle: "90s", RlySignal: "mesh",
	}
	dir := t.TempDir()
	profPath := filepath.Join(dir, "profile.yaml")
	if err := os.WriteFile(profPath, []byte("name: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args, _ := kitgenArgs(req, "testpub", profPath, filepath.Join(dir, "rascal.exe"), "")

	bin := kitgenStub(t, "kitgen", staleKitgenFlags...)
	t.Setenv("PATH", filepath.Dir(bin))

	_, err := ensureKitgenUnderstands(context.Background(), bin, args, func(buildEvent) {})
	if err == nil {
		t.Fatal("a relay build's argv was accepted by a kitgen with no relay flags at all")
	}
	for _, want := range []string{"--transport", "--rly-lifetime", "--rly-idle", "--rly-signal"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %s, so an operator fixing one flag at a time "+
				"would hit the next on the following build: %v", want, err)
		}
	}
}
