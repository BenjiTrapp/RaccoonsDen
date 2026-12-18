package bof_test

// Every OTHER Linux ELF BOF in the tree, through the real loader. The loader
// defects fixed in October 2026 (an ELF-vs-Mach-O symbol-prefix confusion and a
// double cleanup that turned the resulting error into a fatal SIGSEGV) were not
// specific to BusyBOF: they affected every ELF object the rascal can load. So
// this measures the others rather than assuming the fix generalised.
//
// Needs Linux + cgo and skips elsewhere. On darwin the package compiles, the
// loader is Mach-O, and these objects are ELF — so there is nothing to measure.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/bof/execbof"
)

func requireELFLoader(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skipf("these are ELF objects; %s needs its own format", runtime.GOOS)
	}
	if !bof.LoaderActive {
		t.Skip("this build has no in-memory loader (needs cgo)")
	}
}

// execbof is the "quieter run": fork()+execvp() with no shell in between. The
// claim is that it produces the target's real output, which is also what the
// BusyBOF defect made impossible for most tools.
func TestExecBofRunsABinaryAndReturnsItsOutput(t *testing.T) {
	requireELFLoader(t)

	out, err := execbof.Run("linux", runtime.GOARCH, []string{"/bin/echo", "execbof-ran"})
	if err != nil {
		t.Fatalf("execbof.Run: %v", err)
	}
	if !strings.Contains(out, "execbof-ran") {
		t.Errorf("the BOF ran but the binary's output did not come back: %q", out)
	}
	if name, elapsed, busy := bof.InFlight(); busy {
		t.Errorf("execbof left the execution slot held by %q after %s", name, elapsed)
	}
}

// httpdrop reads a file on the target and PUTs it. Pointed at a CLOSED loopback
// port on purpose: that exercises load → relocate → call → cleanup and the error
// path, and nothing leaves this machine. A test that actually exfiltrated would
// be a worse test.
func TestHttpDropBofLoadsAndReportsAFailedConnection(t *testing.T) {
	requireELFLoader(t)

	arch := runtime.GOARCH
	if arch == "amd64" {
		arch = "x64"
	}
	path := filepath.Join("..", "..", "bof-src", "httpdrop", "httpdrop.elf."+arch+".o")
	obj, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no prebuilt httpdrop object at %s: %v", path, err)
	}

	res := bof.Run(obj, "go", bof.PackArgs(
		"http://127.0.0.1:1/drop", "no-secret", "probe.bin", "/etc/hostname"))
	if res.Err != nil {
		t.Fatalf("the loader refused the object: %v", res.Err)
	}
	// Its own words about the closed port prove the entry point ran to the end.
	if !strings.Contains(res.Output, "connect 127.0.0.1:1 failed") {
		t.Errorf("httpdrop ran but did not report the failed connection; output was %q", res.Output)
	}
	if name, elapsed, busy := bof.InFlight(); busy {
		t.Errorf("httpdrop left the execution slot held by %q after %s", name, elapsed)
	}
}
