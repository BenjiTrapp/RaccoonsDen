package ioring

import (
	"bytes"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// newRing skips the whole suite when the kernel has no io_uring (too old, or
// io_uring_setup disabled by sysctl / seccomp in the sandbox).
func newRing(t *testing.T) *Ring {
	t.Helper()
	r, err := New(8)
	if err != nil {
		t.Skipf("io_uring unavailable: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestFileRoundTrip(t *testing.T) {
	r := newRing(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.bin")

	want := make([]byte, 200*1024) // spans several 64K read chunks
	if _, err := rand.Read(want); err != nil {
		t.Fatal(err)
	}

	// Write via the ring, verify with a classic read.
	if err := r.WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("ring WriteFile: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("classic read mismatch: got %d bytes, want %d", len(got), len(want))
	}

	// Read via the ring, verify against the source bytes.
	rr, err := r.ReadFile(path, 0)
	if err != nil {
		t.Fatalf("ring ReadFile: %v", err)
	}
	if !bytes.Equal(rr, want) {
		t.Fatalf("ring read mismatch: got %d bytes, want %d", len(rr), len(want))
	}
}

func TestReadFileCap(t *testing.T) {
	r := newRing(t)
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, bytes.Repeat([]byte("A"), 10000), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadFile(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 100 {
		t.Fatalf("cap not honored: got %d bytes", len(got))
	}
}

func TestStatx(t *testing.T) {
	r := newRing(t)
	path := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	stx, err := r.Statx(AtCwd, path, 0, unix.STATX_SIZE|unix.STATX_MODE)
	if err != nil {
		t.Fatalf("ring Statx: %v", err)
	}
	if stx.Size != 5 {
		t.Fatalf("statx size = %d, want 5", stx.Size)
	}
}

func TestReadProc(t *testing.T) {
	r := newRing(t)
	got, err := r.ReadFile("/proc/self/status", 0)
	if err != nil {
		t.Fatalf("ring read /proc/self/status: %v", err)
	}
	if !strings.Contains(string(got), "Pid:") {
		t.Fatalf("/proc/self/status missing Pid: field")
	}
}

func TestSocketSendRecv(t *testing.T) {
	r := newRing(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- nil
			return
		}
		defer c.Close()
		b := make([]byte, 16)
		n, _ := c.Read(b)
		c.Write([]byte("pong"))
		done <- b[:n]
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	fd, err := r.DialTCP4([4]byte{127, 0, 0, 1}, uint16(port))
	if err != nil {
		t.Fatalf("ring DialTCP4: %v", err)
	}
	defer r.Close_(fd)

	if _, err := r.Send(fd, []byte("ping"), 0); err != nil {
		t.Fatalf("ring Send: %v", err)
	}
	buf := make([]byte, 16)
	n, err := r.Recv(fd, buf, 0)
	if err != nil {
		t.Fatalf("ring Recv: %v", err)
	}
	if string(buf[:n]) != "pong" {
		t.Fatalf("recv = %q, want pong", buf[:n])
	}
	if srv := <-done; string(srv) != "ping" {
		t.Fatalf("server received %q, want ping", srv)
	}
}
