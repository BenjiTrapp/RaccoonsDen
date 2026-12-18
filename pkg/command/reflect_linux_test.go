//go:build linux

package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// payloadSrc is a tiny stdlib-only program built at test time into an arch-correct
// static ELF. When reflectively exec'd it reports where the kernel thinks its image
// lives (/proc/self/exe) and its comm — the two facts that prove the exec was
// fileless (anonymous inode) rather than run from a path on disk.
const payloadSrc = `package main

import (
	"fmt"
	"os"
)

func main() {
	exe, _ := os.Readlink("/proc/self/exe")
	comm, _ := os.ReadFile("/proc/self/comm")
	fmt.Printf("REFLECT-MARKER argv0=%q exe=%q comm=%q args=%v\n",
		os.Args[0], exe, strings.TrimSpace(string(comm)), os.Args[1:])
}
`

// buildPayload compiles a static, cgo-free ELF for the host arch and returns its bytes.
func buildPayload(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	// The payload uses strings.TrimSpace — inject the import so it stays a single file.
	src := strings.Replace(payloadSrc,
		"import (\n\t\"fmt\"\n\t\"os\"\n)",
		"import (\n\t\"fmt\"\n\t\"os\"\n\t\"strings\"\n)", 1)
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatalf("write payload src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module reflectpayload\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatalf("write payload go.mod: %v", err)
	}
	bin := filepath.Join(dir, "payload")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=", "GO111MODULE=on")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("cannot build test payload (no usable go toolchain?): %v\n%s", err, out)
	}
	elf, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read built payload: %v", err)
	}
	return elf
}

// TestReflectiveExecIsFileless is the live proof that reflectiveExec runs a full
// ELF from memory: the child's /proc/self/exe must resolve to an anonymous
// "memfd:<name> (deleted)" inode, never a path on disk.
func TestReflectiveExecIsFileless(t *testing.T) {
	elf := buildPayload(t)

	const memName = "kworker/u8:3" // benign-looking kernel-thread-ish name
	out, err := reflectiveExec(context.Background(), elf,
		[]string{"kworker/u8:3", "alpha", "beta"}, memName, "")
	if err != nil {
		t.Fatalf("reflectiveExec: %v\noutput=%s", err, out)
	}
	t.Logf("reflective payload output:\n%s", out)

	if !strings.Contains(out, "REFLECT-MARKER") {
		t.Fatalf("payload did not run / no marker in output: %q", out)
	}
	// The core fileless assertion.
	if !strings.Contains(out, "memfd:") || !strings.Contains(out, "(deleted)") {
		t.Fatalf("NOT fileless: /proc/self/exe should be a memfd anonymous inode, got: %q", out)
	}
	// argv[0] spoofing survived into the child.
	if !strings.Contains(out, `argv0="kworker/u8:3"`) {
		t.Errorf("argv0 spoof not observed in child: %q", out)
	}
	// Args after argv[0] were passed through.
	if !strings.Contains(out, "alpha") || !strings.Contains(out, "beta") {
		t.Errorf("argv tail not passed through: %q", out)
	}
}

// TestRunReflCommandEndToEnd drives the exact wire path the controller's
// `run --reflect` uses: reflectPayload -> json -> base64 -> RunReflCommand.Execute
// (the rascal-side dispatch) -> reflectiveExec. Proves the decode/validate/spoof
// plumbing, not just the raw syscall.
func TestRunReflCommandEndToEnd(t *testing.T) {
	elf := buildPayload(t)

	// A path-like memfd name with slashes must survive verbatim — memfd_create
	// treats it as a free-form label, not a path (verified live on a real VM).
	const pathLikeName = "/usr/lib/systemd/systemd-journald"
	p := reflectPayload{
		ELF:  elf,
		Argv: []string{"[kworker/1:0-events]", "e2e"},
		Name: pathLikeName,
	}
	blob, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(blob)

	out, err := (&RunReflCommand{}).Execute(context.Background(), b64)
	if err != nil {
		t.Fatalf("RunReflCommand.Execute: %v\noutput=%s", err, out)
	}
	t.Logf("end-to-end dispatch output:\n%s", out)

	if !strings.Contains(out, "REFLECT-MARKER") {
		t.Fatalf("payload did not run through dispatch: %q", out)
	}
	if !strings.Contains(out, "memfd:") || !strings.Contains(out, "(deleted)") {
		t.Fatalf("NOT fileless via dispatch path: %q", out)
	}
	// The full path-like memfd name must survive verbatim into /proc/<pid>/exe
	// (regression lock: no filepath.Base mangling).
	if !strings.Contains(out, "memfd:"+pathLikeName+" (deleted)") {
		t.Errorf("path-like memfd name not preserved in /proc/exe: %q", out)
	}
	// argv[0] spoof independent of the memfd name.
	if !strings.Contains(out, `argv0="[kworker/1:0-events]"`) {
		t.Errorf("argv0 spoof not observed: %q", out)
	}
}

// TestReflectiveExecRejectsNonELF guards the magic-byte check.
func TestReflectiveExecRejectsNonELF(t *testing.T) {
	_, err := reflectiveExec(context.Background(), []byte("#!/bin/sh\necho hi\n"),
		[]string{"x"}, "x", "")
	if err == nil {
		t.Fatal("expected reflectiveExec to reject a non-ELF payload")
	}
	if !strings.Contains(err.Error(), "not an ELF") {
		t.Errorf("unexpected error (want ELF-magic rejection): %v", err)
	}
}
