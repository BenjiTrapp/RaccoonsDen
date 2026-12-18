package command

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestHashFileMatchesStdlib verifies the streamed MD5/SHA-1/SHA-256 of a file
// match the one-shot stdlib digests of the same bytes.
func TestHashFileMatchesStdlib(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.bin")
	data := []byte("raccoon's den — in-memory implant sample \x00\x01\x02")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}

	d, n, err := hashFileAll(p)
	if err != nil {
		t.Fatalf("hashFileAll: %v", err)
	}
	if n != int64(len(data)) {
		t.Errorf("size = %d, want %d", n, len(data))
	}
	m, s1, s256 := md5.Sum(data), sha1.Sum(data), sha256.Sum256(data)
	if d.md5 != hex.EncodeToString(m[:]) {
		t.Errorf("md5 = %s, want %s", d.md5, hex.EncodeToString(m[:]))
	}
	if d.sha1 != hex.EncodeToString(s1[:]) {
		t.Errorf("sha1 = %s, want %s", d.sha1, hex.EncodeToString(s1[:]))
	}
	if d.sha256 != hex.EncodeToString(s256[:]) {
		t.Errorf("sha256 = %s, want %s", d.sha256, hex.EncodeToString(s256[:]))
	}
}

// TestHashCommandFileArg checks the command output for a file argument carries
// all three labelled digests.
func TestHashCommandFileArg(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := NewHashCommand().Execute(context.Background(), "  "+p+"  ")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	for _, re := range []string{
		`(?m)^MD5:    [0-9a-f]{32}$`,
		`(?m)^SHA1:   [0-9a-f]{40}$`,
		`(?m)^SHA256: [0-9a-f]{64}$`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("output missing %q:\n%s", re, out)
		}
	}
}

// TestHashCommandSelf hashes the running test binary and cross-checks the
// SHA-256 against a direct read — the self path must resolve and match.
func TestHashCommandSelf(t *testing.T) {
	out, err := NewHashCommand().Execute(context.Background(), "")
	if err != nil {
		t.Fatalf("Execute(self): %v", err)
	}
	m := regexp.MustCompile(`(?m)^SHA256: ([0-9a-f]{64})$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no SHA256 line in self-hash output:\n%s", out)
	}
	p, err := selfExePath()
	if err != nil {
		t.Skipf("cannot resolve self exe: %v", err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("cannot read self exe: %v", err)
	}
	sum := sha256.Sum256(data)
	if want := hex.EncodeToString(sum[:]); m[1] != want {
		t.Errorf("self SHA256 = %s, want %s", m[1], want)
	}
}
