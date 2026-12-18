package scgen

// THE TEST BEHIND THE WORD "executed".
//
// Verified = VerifiedExecuted is a claim about reality, and a claim like that
// needs a way for someone else to check it. This compiles a small harness,
// hands it a payload built by this package, and asserts on two things that can
// only happen if the bytes really ran: the exit code the embedded command was
// told to return, and the file it was told to write.
//
// GATED, deliberately. It executes generated shellcode, so it runs only when
// asked (RD_SCGEN_EXEC=1), only on darwin/arm64, and only if clang is present.
// Everywhere else it SKIPS and says why, rather than passing quietly and
// letting the "executed" tier look verified on a machine that never ran it.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The harness maps the payload into a MAP_JIT page, flips it executable and
// jumps in. MAP_JIT plus pthread_jit_write_protect_np is what Apple Silicon
// requires for writable-then-executable memory; a plain anonymous mapping with
// mprotect(PROT_EXEC) is refused under hardened runtime.
const harnessC = `
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <pthread.h>
int main(int argc, char **argv){
    if (argc < 2) return 64;
    FILE *f = fopen(argv[1], "rb"); if (!f) return 65;
    static unsigned char buf[65536];
    size_t n = fread(buf, 1, sizeof buf, f); fclose(f);
    size_t sz = (n + 16383) & ~(size_t)16383;
    void *p = mmap(NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON|MAP_JIT, -1, 0);
    if (p == MAP_FAILED) return 66;
    pthread_jit_write_protect_np(0);
    memcpy(p, buf, n);
    pthread_jit_write_protect_np(1);
    if (mprotect(p, sz, PROT_READ|PROT_EXEC) != 0) return 67;
    ((void(*)(void))p)();
    return 68;   /* only reached if execve failed */
}
`

func TestDarwinARM64ExecActuallyRuns(t *testing.T) {
	if os.Getenv("RD_SCGEN_EXEC") != "1" {
		t.Skip("executes generated shellcode; set RD_SCGEN_EXEC=1 to run it")
	}
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skipf("this payload is darwin/arm64; running on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("no clang to build the harness with")
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "harness.c")
	bin := filepath.Join(dir, "harness")
	if err := os.WriteFile(src, []byte(harnessC), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(clang, "-O0", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("harness did not build: %v\n%s", err, out)
	}

	// The command proves itself twice: an exit code nothing else would produce,
	// and a side effect on disk. Either alone could be a coincidence of the
	// harness; both together cannot.
	marker := filepath.Join(dir, "marker.txt")
	const want = "RD-SCGEN-EXECUTED"
	const wantExit = 9
	res, err := Generate(Spec{
		OS: "darwin", Arch: "arm64", Payload: PayloadExec,
		Command: fmt.Sprintf("printf %%s %s > %s; exit %d", want, marker, wantExit),
	})
	if err != nil {
		t.Fatal(err)
	}
	scb := filepath.Join(dir, "payload.bin")
	if err := os.WriteFile(scb, res.Code, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, scb)
	runErr := cmd.Run()
	code := cmd.ProcessState.ExitCode()
	switch code {
	case wantExit:
		// what we want
	case 66, 67:
		t.Fatalf("the harness could not get executable memory (exit %d) — MAP_JIT or mprotect "+
			"was refused, so nothing was executed and nothing is proven", code)
	case 68:
		t.Fatalf("the payload returned instead of exec'ing: execve failed. The bytes ran, but " +
			"the syscall did not do what the listing claims")
	default:
		t.Fatalf("harness exited %d (want %d), err %v", code, wantExit, runErr)
	}

	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("the exit code was right but the command's file is missing: %v — a matching exit "+
			"code alone does not prove the shell ran", err)
	}
	if strings.TrimSpace(string(got)) != want {
		t.Errorf("marker file holds %q, want %q", got, want)
	}
}
