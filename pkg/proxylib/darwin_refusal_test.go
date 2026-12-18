package proxylib

// This file carries no build tag, deliberately: its whole purpose is to
// run on every platform, darwin included, and confirm that a non-macOS
// console refuses BuildDarwin by name rather than failing generically or
// leaving a half-built artefact behind. darwin.go is "//go:build darwin"
// and darwin_test.go follows it, so a test whose point is proving what
// happens where darwin is ABSENT cannot share either of those files.

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestBuildDarwinRefusesByNameOnANonDarwinConsole runs on every platform.
// On !darwin, BuildDarwin must refuse before touching the filesystem,
// naming both the missing tool class and the consequence — that
// dylib-proxy-weak/dylib-proxy-replace are unavailable from this console —
// never a generic failure and never a partially built artefact. On darwin
// itself there is nothing to refuse (darwin_test.go exercises the real
// pipeline there), so this skips rather than asserting something that is
// not this file's job to prove.
func TestBuildDarwinRefusesByNameOnANonDarwinConsole(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("SKIP (not applicable on darwin): BuildDarwin works on this console — see darwin_test.go")
	}

	outDir := t.TempDir()
	_, err := BuildDarwin(Request{
		Platform:   PlatformDarwin,
		Mode:       ModeForward,
		Genuine:    "whatever.dylib",
		HostBinary: "whatever-host",
		ProxyName:  "proxy.dylib",
		ForwardTo:  "real.dylib",
	}, outDir)

	if err == nil {
		t.Fatal("expected a refusal: BuildDarwin needs a macOS console and this is not one")
	}
	if !errors.Is(err, ErrDarwinConsoleRequired) {
		t.Fatalf("BuildDarwin on a non-darwin console returned %v, want it to wrap "+
			"ErrDarwinConsoleRequired", err)
	}
	for _, want := range []string{"macOS", "dylib-proxy"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q — the refusal must name both the missing tool "+
				"class (macOS) and the consequence (that dylib-proxy-* is unavailable from this "+
				"console), never a generic failure", err.Error(), want)
		}
	}

	entries, rerr := os.ReadDir(outDir)
	if rerr != nil {
		t.Fatalf("reading outDir: %v", rerr)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("outDir contains %v after a refused build, want none — a refusal must never "+
			"leave a partially built artefact", names)
	}
}
