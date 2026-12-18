//go:build ignore

package main

// Regenerates pkg/command/testdata's dll-proxy fixtures with the REAL
// generator, so the files the family's tests feed to apply are exactly
// what the console emits.
//
//	go run pkg/command/testdata/gen-dllproxy-fixtures.go
import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"internal/sync-mesh/pkg/proxylib"
)

// The committed fixtures' fixed values. The tests spell the same strings.
const (
	ForwardTo = "real.dllbk7xq" // basename(genuine) + backup-suffix "bk7xq"
	Payload   = `C:\Windows\Temp\rd-fixture-payload.exe`
	Marker    = "deadbeefcafef00d"
)

func main() {
	out := "pkg/command/testdata"
	for _, arch := range []string{"amd64", "arm64"} {
		req := proxylib.Request{
			Platform:   proxylib.PlatformWindows,
			Mode:       proxylib.ModeForward,
			Genuine:    filepath.Join("pkg/proxylib/testdata", "genuine-"+arch+".dll"),
			HostBinary: filepath.Join("pkg/proxylib/testdata", "importer-"+arch+".exe"),
			ProxyName:  "dllproxy-forward-" + arch + ".dll",
			ForwardTo:  ForwardTo,
			Payload:    Payload,
			Marker:     Marker,
		}
		built, err := proxylib.BuildWindows(req, out)
		if err != nil {
			panic(err)
		}
		fmt.Println("forward", built.Path, built.Machine, built.Forwarded)

		stub := proxylib.Request{
			Platform:   proxylib.PlatformWindows,
			Mode:       proxylib.ModeStub,
			HostBinary: filepath.Join("pkg/proxylib/testdata", "importer-"+arch+".exe"),
			ProxyName:  "missing.dll",
			Payload:    Payload,
			Marker:     Marker,
		}
		sbuilt, err := proxylib.BuildWindows(stub, out)
		if err != nil {
			panic(err)
		}
		// ProxyName has to be "missing.dll" for ModeStub to find the
		// host's phantom import; rename the emitted file afterwards.
		final := filepath.Join(out, "dllproxy-stub-"+arch+".dll")
		if err := os.Rename(sbuilt.Path, final); err != nil {
			panic(err)
		}
		fmt.Println("stub", final, sbuilt.Machine, sbuilt.Exported)

		// A minimal host EXE per architecture, so the family's machine
		// check has something real to compare against (and so the
		// wrong-arch test can pair an amd64 library with an arm64 host).
		src := filepath.Join(os.TempDir(), "rd-fixture-host.c")
		if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
			panic(err)
		}
		triple := map[string]string{"amd64": "x86_64-windows-gnu", "arm64": "aarch64-windows-gnu"}[arch]
		host := filepath.Join(out, "dllproxy-host-"+arch+".exe")
		cmd := exec.Command("zig", "cc", "-target", triple, "-O2", "-g0", "-Wl,--strip-all",
			"-o", host, src)
		if cmdOut, err := cmd.CombinedOutput(); err != nil {
			panic(fmt.Sprintf("zig cc host %s: %v\n%s", arch, err, cmdOut))
		}
		fmt.Println("host", host)
	}
}
