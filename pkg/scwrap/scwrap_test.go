package scwrap

// These tests BUILD and, where the host allows it, RUN the containers.
//
// The build half runs anywhere a compiler is present. The run half is gated on
// RD_SCWRAP_EXEC=1 and on the host matching the target, because it executes
// generated shellcode — and because a test that silently skips the execution
// while the catalogue claims Tier "executed" is exactly the dishonesty this
// tree's rules exist to prevent.

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/scfit"
	"internal/sync-mesh/pkg/scgen"
)

// marker builds a darwin/arm64 exec payload whose command proves itself twice:
// an exit code nothing else produces, and a file on disk.
func markerPayload(t *testing.T, path string, exitCode int) []byte {
	t.Helper()
	res, err := scgen.Generate(scgen.Spec{
		OS: "darwin", Arch: "arm64", Payload: scgen.PayloadExec,
		Command: "printf %s RD-SCWRAP-OK > " + path + "; exit " + itoa(exitCode),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Code
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

func skipUnlessDarwinARM64(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skipf("darwin/arm64 containers need that host; running on %s/%s",
			runtime.GOOS, runtime.GOARCH)
	}
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skip("no clang")
	}
}

// A Mach-O executable carrying the payload must BE a Mach-O and must run it.
func TestMachOExecutableCarriesAndRunsThePayload(t *testing.T) {
	skipUnlessDarwinARM64(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")
	out := filepath.Join(dir, "wrapped")

	res, err := Wrap(Spec{
		Kind: KindMachOExe, Platform: scfit.Platform{OS: "darwin", Arch: "arm64"},
		Shellcode: markerPayload(t, marker, 11), OutPath: out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.FileType, "Mach-O") {
		t.Errorf("the artefact describes itself as %q, not a Mach-O", res.FileType)
	}
	if !strings.Contains(res.FileType, "executable") && !strings.Contains(res.FileType, "Mach-O") {
		t.Errorf("file type %q does not look like an executable", res.FileType)
	}
	if res.Size == 0 {
		t.Error("the artefact is empty")
	}
	// The generated source must be returned so it can be read rather than trusted.
	for _, want := range []string{"MAP_JIT", "pthread_jit_write_protect_np", "int main("} {
		if !strings.Contains(res.Source, want) {
			t.Errorf("the returned source does not contain %q", want)
		}
	}

	if os.Getenv("RD_SCWRAP_EXEC") != "1" {
		t.Skip("built and inspected; set RD_SCWRAP_EXEC=1 to also RUN it")
	}
	cmd := exec.Command(res.Path)
	_ = cmd.Run()
	if code := cmd.ProcessState.ExitCode(); code != 11 {
		t.Fatalf("exit code %d, want 11 — the payload did not reach its command", code)
	}
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("exit code matched but the command's file is missing: %v", err)
	}
	if strings.TrimSpace(string(got)) != "RD-SCWRAP-OK" {
		t.Errorf("marker holds %q", got)
	}
}

// A dylib must detonate from its constructor when something loads it.
func TestDylibDetonatesFromItsConstructor(t *testing.T) {
	skipUnlessDarwinARM64(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker.txt")
	out := filepath.Join(dir, "payload")

	res, err := Wrap(Spec{
		Kind: KindDylib, Platform: scfit.Platform{OS: "darwin", Arch: "arm64"},
		Shellcode: markerPayload(t, marker, 13), OutPath: out,
	})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Ext(res.Path) != ".dylib" {
		t.Errorf("the artefact is %q; a dylib extension is added when none is given", res.Path)
	}
	if !strings.Contains(res.FileType, "Mach-O") {
		t.Errorf("file type %q", res.FileType)
	}
	if !strings.Contains(res.Source, "__attribute__((constructor))") {
		t.Error("the source has no constructor, so loading the library would do nothing")
	}
	if !strings.Contains(res.Entry, "constructor") {
		t.Errorf("Entry says %q, which does not describe a constructor", res.Entry)
	}

	if os.Getenv("RD_SCWRAP_EXEC") != "1" {
		t.Skip("built and inspected; set RD_SCWRAP_EXEC=1 to also LOAD it")
	}
	// DYLD_INSERT_LIBRARIES into a cooperative host. /usr/bin/true is
	// SIP-protected and would ignore the insert, so a local unsigned host is
	// compiled for the purpose — which is also an honest demonstration of the
	// gap this container carries.
	host := filepath.Join(dir, "host")
	hostC := filepath.Join(dir, "host.c")
	if err := os.WriteFile(hostC, []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("clang", "-o", host, hostC).CombinedOutput(); err != nil {
		t.Fatalf("host did not build: %v\n%s", err, out)
	}
	cmd := exec.Command(host)
	cmd.Env = append(os.Environ(), "DYLD_INSERT_LIBRARIES="+res.Path)
	_ = cmd.Run()
	if code := cmd.ProcessState.ExitCode(); code != 13 {
		t.Fatalf("exit code %d, want 13 — the constructor did not reach the payload. Note that "+
			"the host must be unsigned or ad-hoc signed for the insert to be honoured at all", code)
	}
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("exit code matched but the file is missing: %v", err)
	}
	if strings.TrimSpace(string(got)) != "RD-SCWRAP-OK" {
		t.Errorf("marker holds %q", got)
	}
}

// Cross-platform requests must be refused by the matrix, not by the compiler
// failing later with something unreadable.
func TestTheMatrixRefusesBeforeTheCompilerDoes(t *testing.T) {
	sc := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	cases := []struct {
		kind Kind
		p    scfit.Platform
		word string
	}{
		{KindDylib, scfit.Platform{OS: "linux", Arch: "arm64"}, "cannot execute"},
		{KindSO, scfit.Platform{OS: "darwin", Arch: "arm64"}, "cannot execute"},
		{KindDylib, scfit.Platform{OS: "darwin", Arch: "amd64"}, "not interchangeable"},
	}
	for _, c := range cases {
		_, err := Wrap(Spec{Kind: c.kind, Platform: c.p, Shellcode: sc,
			OutPath: filepath.Join(t.TempDir(), "x")})
		if err == nil {
			t.Errorf("%s accepted a %s payload", c.kind, c.p)
			continue
		}
		if !strings.Contains(err.Error(), c.word) {
			t.Errorf("%s/%s refused with %q, want it to mention %q", c.kind, c.p, err, c.word)
		}
	}
}

// A payload this tree RECOGNISES must override a wrong declaration, because the
// operator's mistake is cheap to catch here and expensive to debug on a target.
func TestAMislabelledOwnPayloadIsCaught(t *testing.T) {
	res, err := scgen.Generate(scgen.Spec{OS: "darwin", Arch: "arm64", Command: "id"})
	if err != nil {
		t.Fatal(err)
	}
	// Declared linux/arm64, but it is our own darwin stub.
	_, err = Wrap(Spec{Kind: KindSO, Platform: scfit.Platform{OS: "linux", Arch: "arm64"},
		Shellcode: res.Code, OutPath: filepath.Join(t.TempDir(), "x")})
	if err == nil {
		t.Fatal("a darwin/arm64 stub was accepted as a linux payload")
	}
	if !strings.Contains(err.Error(), "darwin/arm64") {
		t.Errorf("the error does not name what the payload actually is: %v", err)
	}
}

// Handing a FILE where raw bytes are expected is a common mistake and must be
// named rather than compiled into a container that jumps to a Mach-O header.
func TestAFileInsteadOfShellcodeIsRefused(t *testing.T) {
	machO := append([]byte{0xCF, 0xFA, 0xED, 0xFE}, make([]byte, 64)...)
	_, err := Wrap(Spec{Kind: KindMachOExe, Platform: scfit.Platform{OS: "darwin", Arch: "arm64"},
		Shellcode: machO, OutPath: filepath.Join(t.TempDir(), "x")})
	if err == nil {
		t.Fatal("a Mach-O file was accepted as raw shellcode")
	}
	if !strings.Contains(err.Error(), "not raw shellcode") {
		t.Errorf("the error does not explain the mistake: %v", err)
	}
}

// Every container must return its rest-gaps.
func TestEveryKindReturnsItsGaps(t *testing.T) {
	for _, k := range []Kind{KindDylib, KindMachOExe, KindSO, KindELFExe} {
		g := gapsFor(k, scfit.Platform{OS: "darwin", Arch: "arm64"})
		if len(g) < 4 {
			t.Errorf("%s returns only %d gaps", k, len(g))
		}
		joined := strings.Join(g, " ")
		if !strings.Contains(joined, "ANONYMOUS EXECUTABLE MEMORY") {
			t.Errorf("%s does not name the detection surface", k)
		}
	}
	// The library kinds must warn that an exec payload destroys the host process.
	for _, k := range []Kind{KindDylib, KindSO} {
		if !strings.Contains(strings.Join(gapsFor(k, scfit.Platform{OS: "darwin", Arch: "arm64"}), " "),
			"KILLS ITS HOST") {
			t.Errorf("%s does not warn that an exec payload replaces the host process", k)
		}
	}
}

// The Linux containers, executed in an aarch64 container.
//
// Gated twice: RD_SCWRAP_EXEC_LINUX=1 and a working docker. It needs a
// container because this host is macOS — and the artefacts are staged under
// $HOME because the colima VM mounts only that, a detail that costs an hour
// when it is forgotten.
func TestLinuxContainersRunInAnARM64Container(t *testing.T) {
	if os.Getenv("RD_SCWRAP_EXEC_LINUX") != "1" {
		t.Skip("runs generated shellcode inside a container; set RD_SCWRAP_EXEC_LINUX=1")
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no docker to run an aarch64 container with")
	}
	if _, err := exec.LookPath("zig"); err != nil {
		t.Skip("no zig to cross-compile for linux/arm64")
	}

	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// Under $HOME on purpose: /tmp and /private/var/folders are NOT mounted into
	// the colima VM, so a t.TempDir() artefact would be invisible to the
	// container and the failure would look like a broken binary.
	work, err := os.MkdirTemp(home, ".rd-scwrap-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(work)

	cases := []struct {
		kind     Kind
		name     string
		exitCode int
		run      func(path string) []string
	}{
		{KindELFExe, "elf", 31, func(p string) []string {
			return []string{"sh", "-c", "/work/" + filepath.Base(p)}
		}},
		{KindSO, "preload", 33, func(p string) []string {
			return []string{"sh", "-c", "LD_PRELOAD=/work/" + filepath.Base(p) + " /bin/true"}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			markerName := c.name + "-marker.txt"
			sc, err := scgen.Generate(scgen.Spec{
				OS: "linux", Arch: "arm64", Payload: scgen.PayloadExec,
				Command: "printf %s RD-SCWRAP-OK > /work/" + markerName + "; exit " + itoa(c.exitCode),
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := Wrap(Spec{
				Kind: c.kind, Platform: scfit.Platform{OS: "linux", Arch: "arm64"},
				Shellcode: sc.Code, OutPath: filepath.Join(work, c.name),
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(res.FileType, "aarch64") {
				t.Errorf("the artefact describes itself as %q, which is not aarch64", res.FileType)
			}

			args := append([]string{"run", "--rm", "--platform", "linux/arm64",
				"-v", work + ":/work", "debian:bookworm-slim"}, c.run(res.Path)...)
			cmd := exec.Command(docker, args...)
			out, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != c.exitCode {
				t.Fatalf("exit code %d, want %d\n%s", code, c.exitCode, out)
			}
			got, err := os.ReadFile(filepath.Join(work, markerName))
			if err != nil {
				t.Fatalf("exit code matched but the marker is missing: %v", err)
			}
			if strings.TrimSpace(string(got)) != "RD-SCWRAP-OK" {
				t.Errorf("marker holds %q", got)
			}
		})
	}
}
