//go:build linux

package command

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/ioring"
)

// These tests drive the real RingReaperCommand through the same Execute path
// the mesh uses (Executor.Execute → Command.Execute → runRingReaper → io_uring),
// against the live kernel. They skip when io_uring is unavailable — old kernel,
// disabled by sysctl, or blocked by seccomp (Docker's DEFAULT profile blocks
// io_uring_setup; run the container with --security-opt seccomp=unconfined).
func rrProbe(t *testing.T) {
	t.Helper()
	r, err := ioring.New(8)
	if err != nil {
		t.Skipf("io_uring unavailable (expected under default docker seccomp): %v", err)
	}
	r.Close()
}

func rrExec(t *testing.T, args string) string {
	t.Helper()
	out, err := NewRingReaperCommand().Execute(context.Background(), args)
	if err != nil {
		t.Fatalf("ringreaper %q: %v", args, err)
	}
	return out
}

func TestRingReaperGetPut(t *testing.T) {
	rrProbe(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "payload.bin")

	// put via the ring, read back with the classic API.
	content := []byte("io_uring round-trip \x00\x01\x02 binary")
	b64 := base64.StdEncoding.EncodeToString(content)
	out := rrExec(t, "put "+path+" "+b64)
	if !strings.Contains(out, "via io_uring") {
		t.Fatalf("put output = %q", out)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("put content mismatch: %q", got)
	}

	// get a text file → returned as text.
	txt := filepath.Join(dir, "hello.txt")
	os.WriteFile(txt, []byte("plain text line\n"), 0o644)
	out = rrExec(t, "get "+txt)
	if !strings.Contains(out, "plain text line") {
		t.Fatalf("get text = %q", out)
	}

	// get the binary file → returned base64-tagged.
	out = rrExec(t, "get "+path)
	if !strings.Contains(out, "base64") {
		t.Fatalf("get binary should be base64-tagged: %q", out)
	}

	// get with a byte cap.
	out = rrExec(t, "get "+txt+" 5")
	if strings.Contains(out, "plain text line") {
		t.Fatalf("cap not honored: %q", out)
	}
}

func TestRingReaperPs(t *testing.T) {
	rrProbe(t)
	out := rrExec(t, "ps")
	if !strings.Contains(out, "PID") || !strings.Contains(out, "COMM") {
		t.Fatalf("ps header missing: %q", firstLines(out, 2))
	}
	// This very test process must appear.
	if !strings.Contains(out, ".test") && !strings.Contains(out, "ringreaper") {
		// self comm may be truncated to 15 chars; just require several rows.
		if strings.Count(out, "\n") < 3 {
			t.Fatalf("ps returned too few rows: %q", out)
		}
	}
}

func TestRingReaperSS(t *testing.T) {
	rrProbe(t)
	out := rrExec(t, "ss")
	if !strings.Contains(out, "PROTO") && out != "no TCP sockets" {
		t.Fatalf("ss unexpected: %q", firstLines(out, 2))
	}
}

func TestRingReaperUsers(t *testing.T) {
	rrProbe(t)
	// utmp is usually absent in containers → honest "no active login sessions"
	// or a permission error; either way it must not panic and must be a string.
	out, err := NewRingReaperCommand().Execute(context.Background(), "users")
	if err != nil {
		t.Logf("users (utmp likely absent in container): %v", err)
		return
	}
	if out == "" {
		t.Fatalf("users returned empty output")
	}
}

func TestRingReaperPrivesc(t *testing.T) {
	rrProbe(t)
	out := rrExec(t, "privesc")
	// Most base images ship at least one SUID-root binary (su/mount/passwd);
	// but a truly minimal image may have none — accept either honest answer.
	if !strings.Contains(out, "SUID") && !strings.Contains(out, "no root-owned SUID") {
		t.Fatalf("privesc unexpected: %q", firstLines(out, 3))
	}
}

func TestRingReaperKillBPFEnumOnly(t *testing.T) {
	rrProbe(t)
	// Without --force it must NEVER signal — only enumerate. In a clean base
	// image there are no tracers, so we expect the no-match message; the
	// critical assertion is that it never reports having signalled anything.
	out := rrExec(t, "killbpf")
	if strings.Contains(out, "SIGKILL sent") {
		t.Fatalf("killbpf signalled without --force: %q", out)
	}
}

func firstLines(s string, n int) string {
	parts := strings.SplitN(s, "\n", n+1)
	if len(parts) > n {
		parts = parts[:n]
	}
	return strings.Join(parts, "\n")
}
