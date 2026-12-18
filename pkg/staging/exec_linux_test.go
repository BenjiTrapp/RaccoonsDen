//go:build linux

package staging

import (
	"bytes"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestWriteAllFd verifies the short-write-tolerant writer used to load the
// payload into the anonymous memfd on the in-memory (P4) exec path. It writes a
// multi-megabyte buffer — large enough that the kernel may satisfy it in several
// writes — into a real memfd and reads it back byte-for-byte.
func TestWriteAllFd(t *testing.T) {
	fd, err := unix.MemfdCreate("jit-test", 0)
	if err != nil {
		t.Skipf("memfd_create unavailable: %v", err)
	}
	f := os.NewFile(uintptr(fd), "memfd")
	defer f.Close()

	buf := bytes.Repeat([]byte("R"), 5<<20) // 5 MiB
	if err := writeAllFd(fd, buf); err != nil {
		t.Fatalf("writeAllFd: %v", err)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek: %v", err)
	}
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("readback: %v", err)
	}
	if !bytes.Equal(got, buf) {
		t.Fatalf("readback mismatch: got %d bytes, want %d", len(got), len(buf))
	}
}
