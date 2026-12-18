package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// collectEvents returns an emit func plus a pointer to the slice it fills, so a
// test can assert on the stage events runShellcodeLoader produced.
func collectEvents() (func(buildEvent), *[]buildEvent) {
	var evs []buildEvent
	return func(e buildEvent) { evs = append(evs, e) }, &evs
}

func hasFailedStage(evs []buildEvent, stage string) bool {
	for _, e := range evs {
		if e.Stage == stage && e.State == "failed" {
			return true
		}
	}
	return false
}

// TestShellcodeLoaderFailClosed covers the validation that runs BEFORE any
// toolchain is touched: a missing shellcode, an unknown format, and an unknown
// technique all fail closed (error + a failed scload stage) without shelling out.
// These paths return before findRepoRoot / the nim+mingw preflight, so the test
// runs anywhere.
func TestShellcodeLoaderFailClosed(t *testing.T) {
	cases := []struct {
		name string
		req  *buildRequest
	}{
		{
			name: "no shellcode (BYO required)",
			req:  &buildRequest{Mode: modeShellcodeName, Format: "dll", Technique: "local_mapping"},
		},
		{
			name: "unknown format",
			req:  &buildRequest{Mode: modeShellcodeName, ShellcodePath: "/nonexistent/sc.bin", Format: "exe", Technique: "local_mapping"},
		},
		{
			name: "unknown technique",
			req:  &buildRequest{Mode: modeShellcodeName, ShellcodePath: "/nonexistent/sc.bin", Format: "dll", Technique: "process_hollow"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			emit, evs := collectEvents()
			_, err := runShellcodeLoader(context.Background(), tc.req, t.TempDir(), emit)
			if err == nil {
				t.Fatalf("%s: want fail-closed error, got nil", tc.name)
			}
			if !hasFailedStage(*evs, stageSCLoad) {
				t.Fatalf("%s: want a failed %q stage event, got %+v", tc.name, stageSCLoad, *evs)
			}
		})
	}
}

// TestShellcodeLoaderEmptyShellcode: a present-but-empty shellcode file is also
// rejected. This path runs after the nim+mingw preflight (empty-file check sits
// after the toolchain lookup), so skip when the toolchain is absent.
func TestShellcodeLoaderEmptyShellcode(t *testing.T) {
	requireLoaderToolchain(t)
	workDir := t.TempDir()
	scPath := filepath.Join(workDir, "shellcode.bin")
	if err := os.WriteFile(scPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emit, evs := collectEvents()
	req := &buildRequest{Mode: modeShellcodeName, ShellcodePath: scPath, Format: "dll", Technique: "local_mapping"}
	if _, err := runShellcodeLoader(context.Background(), req, t.TempDir(), emit); err == nil {
		t.Fatal("empty shellcode: want error, got nil")
	}
	if !hasFailedStage(*evs, stageSCLoad) {
		t.Fatalf("empty shellcode: want a failed %q stage event, got %+v", stageSCLoad, *evs)
	}
}

// TestShellcodeLoaderBuild drives the real loader/sc generator for a couple of
// format×technique combos (incl. a keying gate), proving the Go→build.sh wiring
// threads the flags through and produces a non-empty windows/amd64 artifact that
// passes build.sh's own OPSEC strings gate (it deletes the artifact on an
// attribution/zig hit, so a produced file is proof the gate passed). Guarded on
// nim + mingw-w64; skipped on a host without the cross toolchain. The loader is
// compile/export-verified here, NOT detonated.
func TestShellcodeLoaderBuild(t *testing.T) {
	requireLoaderToolchain(t)
	if testing.Short() {
		t.Skip("skipping real loader cross-compile in -short mode")
	}
	// A tiny, inert shellcode (int3; ret) — never executed, only embedded.
	sc := []byte{0xCC, 0xC3}
	combos := []struct {
		format, technique string
		req               *buildRequest
	}{
		{"dll", "local_mapping", &buildRequest{}},
		{"xll", "remote_thread", &buildRequest{GateMinCpus: 2, ProcName: "RuntimeBroker.exe"}},
	}
	for _, c := range combos {
		t.Run(c.format+"_"+c.technique, func(t *testing.T) {
			workDir := t.TempDir()
			scPath := filepath.Join(workDir, "shellcode.bin")
			if err := os.WriteFile(scPath, sc, 0o600); err != nil {
				t.Fatal(err)
			}
			outDir := t.TempDir()
			req := *c.req
			req.Mode = modeShellcodeName
			req.ShellcodePath = scPath
			req.Format = c.format
			req.Technique = c.technique

			emit, evs := collectEvents()
			out, err := runShellcodeLoader(context.Background(), &req, outDir, emit)
			if err != nil {
				t.Fatalf("%s/%s build failed: %v\nevents: %+v", c.format, c.technique, err, *evs)
			}
			fi, err := os.Stat(out)
			if err != nil {
				t.Fatalf("artifact missing (OPSEC gate may have deleted it): %v", err)
			}
			if fi.Size() == 0 {
				t.Fatal("artifact is empty")
			}
			if !strings.HasSuffix(out, "."+c.format) {
				t.Fatalf("artifact name %q lacks .%s suffix", out, c.format)
			}
			// The packed blob is written next to the shellcode and never logged.
			if _, err := os.Stat(filepath.Join(workDir, "loader.blob")); err != nil {
				t.Fatalf("expected packed loader.blob next to shellcode: %v", err)
			}
		})
	}
}

// requireLoaderToolchain skips a test unless nim and the mingw-w64 cross compiler
// are both on PATH — mirrors runShellcodeLoader's honest preflight.
func requireLoaderToolchain(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("nim"); err != nil {
		t.Skip("nim not on PATH — skipping real loader/sc build")
	}
	if _, err := exec.LookPath("x86_64-w64-mingw32-gcc"); err != nil {
		t.Skip("mingw-w64 not on PATH — skipping real loader/sc build")
	}
}
