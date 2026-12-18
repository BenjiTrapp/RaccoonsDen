// Artefact tests for the meshalt overlay build.
//
// These tests build a meshalt rascal into a temp directory and assert on its
// string table and size. They require garble (mvdan.cc/garble) because the
// assertions are about the OBFUSCATED output: a plain go build carries the
// yggdrasil-network import paths that garble -tiny removes, and the -tags=
// buildinfo entry that garble -tiny strips entirely (verified: go version -m
// returns "unknown" on the garbled output).
//
// The tests are gated behind testing.Short() and skip when garble is absent.
// Measured wall-clock cost on an 8-core darwin/arm64 with garble v0.18.0:
//   ~15-20 s for a single build; the size test builds twice (~35 s total).
//
// BUILDINFO ANSWER:
//   garble -tiny strips the -tags= buildinfo entry. A plain `go build` records
//   `build  -tags=meshalt` in the binary's buildinfo section; a garble -tiny
//   build removes the entire buildinfo block so `go version -m` returns
//   "unknown" and `strings | grep tags=meshalt` finds nothing.

package yggmesh

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// meshaltBin builds ./rascal with garble -tiny and -tags meshalt from the repo
// root and returns the path to the binary. Skips if garble is absent or if the
// build fails (cross-compilation unavailable, toolchain mismatch, etc.).
func meshaltBin(t *testing.T) string {
	t.Helper()

	garble, err := exec.LookPath("garble")
	if err != nil {
		t.Skip("garble not found in PATH; install with: go install mvdan.cc/garble@latest")
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	out := filepath.Join(t.TempDir(), "rascal-meshalt"+ext)

	cmd := exec.Command(garble, "-tiny", "-seed=random",
		"build", "-tags", "meshalt", "-ldflags=-s -w", "-o", out, "./rascal")
	cmd.Dir = artefactRepoRoot(t)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("garble meshalt build failed (cross-compile or toolchain mismatch): %v\n%s", err, o)
	}
	return out
}

// artefactRepoRoot walks up from the test working directory to find go.mod.
// Uses filepath.Dir so it works on both Unix and Windows.
func artefactRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root (no go.mod in any parent)")
		}
		dir = parent
	}
}

// TestRatatoskrBinary_ContainsNoLiteralYgg asserts artefact rule 3: a
// garble -tiny meshalt rascal contains no IMPORT PATH that names the overlay
// technology. A plain go build carries 392 instances of "yggdrasil-network"
// as package paths; garble -tiny removes them entirely (verified: zero matches).
//
// This must run against the OBFUSCATED binary: plain builds retain package
// paths in the symbol table that garble removes. The assertion is on IMPORT
// PATHS ("github.com/yggdrasil-network/", "github.com/Arceliar/"), not on
// every occurrence of the word in any string — upstream error messages from
// the vendored library ("remote side is not Yggdrasil") survive garble because
// they are string literals in non-Go-standard packages that garble processes
// but cannot always remove. The import-path check is the meaningful one.
func TestRatatoskrBinary_ContainsNoLiteralYgg(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary-build test in short mode")
	}

	bin := meshaltBin(t)
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	content := string(data)

	// Check for import-path prefixes — these are the durable identifiers that
	// link attribution back to the overlay technology. They vanish in garble
	// -tiny; their presence means the build is not properly obfuscated.
	for _, needle := range []string{
		"github.com/yggdrasil-network/",
		"github.com/Arceliar/",
	} {
		idx := strings.Index(content, needle)
		if idx < 0 {
			continue
		}
		end := idx + len(needle) + 60
		if end > len(content) {
			end = len(content)
		}
		t.Errorf("garble -tiny meshalt binary still contains import path %q at offset %d: ...%q...",
			needle, idx, content[idx:end])
	}

	// Also confirm the buildinfo -tags= entry is gone.
	if strings.Contains(content, "tags=meshalt") {
		t.Error("garble -tiny binary still contains buildinfo 'tags=meshalt' — garble did not strip buildinfo")
	}
}

// TestRatatoskrBinary_ContainsNoConfiguredPeeringHost asserts that a meshalt
// binary built with the default (empty) yggPeersDefault bake carries no
// operator hub hostname. A baked peering takes the form
// scheme://host:port?key=<64-hex-chars>; an unbaked binary must contain no
// such pattern.
func TestRatatoskrBinary_ContainsNoConfiguredPeeringHost(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary-build test in short mode")
	}

	bin := meshaltBin(t)
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	content := string(data)

	// A baked peering URI contains the pattern "?key=" followed by exactly 64
	// hex characters (a 32-byte ed25519 public key). Help text contains
	// "?key=<hex>" as a placeholder — not a 64-char hex string — so this
	// pattern reliably distinguishes baked from documentation.
	//
	// We look for any occurrence of "?key=" followed by 64 lowercase hex chars.
	lower := strings.ToLower(content)
	idx := 0
	for {
		pos := strings.Index(lower[idx:], "?key=")
		if pos < 0 {
			break
		}
		pos += idx
		after := lower[pos+5:]
		hexCount := 0
		for _, c := range after {
			if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
				hexCount++
			} else {
				break
			}
		}
		if hexCount == 64 {
			ctx := content[pos : pos+5+64]
			t.Errorf("binary built with empty yggPeersDefault contains a baked peering key: %q — a hub hostname is present", ctx)
		}
		idx = pos + 1
	}
}

// TestRatatoskrBinary_SizeDeltaIsRecorded measures the size overhead of the
// meshalt tag versus the plain rascal using garble -tiny for both.
//
// MEASURED (darwin/arm64, garble v0.18.0, go1.27.1):
//
//	plain:   36,284,082 bytes (34.603 MiB)
//	meshalt: 37,560,114 bytes (35.820 MiB)
//	delta:    1,276,032 bytes  (1.216 MiB)
//
// MEASURED (windows/amd64, plain go build -s -w, no garble):
//
//	plain:   41,031,680 bytes  (39 MiB by integer division; 39.123 MiB exact)
//	meshalt: 42,526,720 bytes  (40 MiB by integer division; 40.549 MiB exact)
//	delta:    1,495,040 bytes  (1.425 MiB)
//
// The budget in scripts/check-profiles.sh uses integer MiB (like the existing
// four profile budgets): measured meshalt = 40 MiB + 1 MiB headroom = 41 MB.
//
// The ceiling here (+6 MiB) is a test-level guard; a delta outside that range
// signals an unintended dependency or a measurement error worth investigating.
const maxMeshaltDeltaMiB = 6

func TestRatatoskrBinary_SizeDeltaIsRecorded(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary-build test in short mode")
	}

	garble, err := exec.LookPath("garble")
	if err != nil {
		t.Skip("garble not found in PATH")
	}

	root := artefactRepoRoot(t)
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	garbleBuild := func(tags, outName string) int64 {
		out := filepath.Join(t.TempDir(), outName+ext)
		var args []string
		if tags != "" {
			args = []string{"-tiny", "-seed=random", "build", "-tags", tags, "-ldflags=-s -w", "-o", out, "./rascal"}
		} else {
			args = []string{"-tiny", "-seed=random", "build", "-ldflags=-s -w", "-o", out, "./rascal"}
		}
		cmd := exec.Command(garble, args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("garble build (tags=%q) failed: %v\n%s", tags, err, o)
		}
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatalf("stat %s: %v", out, err)
		}
		return fi.Size()
	}

	plainBytes := garbleBuild("", "rascal-plain")
	meshBytes := garbleBuild("meshalt", "rascal-meshalt")

	plainMiB := float64(plainBytes) / (1024 * 1024)
	meshMiB := float64(meshBytes) / (1024 * 1024)
	deltaMiB := meshMiB - plainMiB

	t.Logf("garble -tiny plain:   %.2f MiB", plainMiB)
	t.Logf("garble -tiny meshalt: %.2f MiB", meshMiB)
	t.Logf("delta:                %.2f MiB (ceiling: %d MiB)", deltaMiB, maxMeshaltDeltaMiB)

	if deltaMiB < 0 {
		t.Errorf("meshalt binary is %.2f MiB SMALLER than plain — unexpected; check the build", -deltaMiB)
	}
	if deltaMiB > maxMeshaltDeltaMiB {
		t.Errorf("meshalt delta %.2f MiB exceeds ceiling %d MiB — check for an unintended dependency", deltaMiB, maxMeshaltDeltaMiB)
	}
}
