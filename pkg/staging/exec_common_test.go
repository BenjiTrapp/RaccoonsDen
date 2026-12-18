package staging

import (
	"bytes"
	"os"
	"runtime"
	"testing"
)

// TestWriteTempExec covers the fallback disk-staging helper used by the non-memfd
// paths (Unix fallback + Windows): it must write the exact payload and, on Unix,
// mark the file owner-only executable (0700). The leaked-to-disk artifact itself
// is a documented rest-gap; this test pins the behaviour that IS claimed.
func TestWriteTempExec(t *testing.T) {
	payload := bytes.Repeat([]byte("MZ-payload-"), 512)
	path, err := writeTempExec(payload)
	if err != nil {
		t.Fatalf("writeTempExec: %v", err)
	}
	defer os.Remove(path)

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("readback: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("temp exec content does not match payload")
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Fatalf("temp exec perms = %o, want 0700 (owner-only)", perm)
		}
	}
}
