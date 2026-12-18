package proxyfn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiskStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := NewDiskStore(dir)
	loc, err := s.Put(context.Background(), "loot.bin", strings.NewReader("hello"), 5)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if !strings.HasPrefix(loc, dir) {
		t.Errorf("location %q not under %q", loc, dir)
	}
	// The stored file is timestamp-prefixed and ends with the sanitized name.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("readdir: %v (%d entries)", err, len(entries))
	}
	if !strings.HasSuffix(entries[0].Name(), "_loot.bin") {
		t.Errorf("filename = %q, want *_loot.bin", entries[0].Name())
	}
	got, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "hello" {
		t.Errorf("content = %q", got)
	}
}

func TestStoreFromEnv(t *testing.T) {
	// Unset store → nil, no error (non-drop-sink deploy unaffected).
	os.Unsetenv("EGRESS_DROP_STORE")
	if s, err := StoreFromEnv(); s != nil || err != nil {
		t.Errorf("unset: got (%v, %v), want (nil, nil)", s, err)
	}

	t.Setenv("EGRESS_DROP_STORE", "disk")
	t.Setenv("EGRESS_DROP_DIR", t.TempDir())
	s, err := StoreFromEnv()
	if err != nil {
		t.Fatalf("disk env: %v", err)
	}
	if _, ok := s.(*DiskStore); !ok {
		t.Errorf("disk env: got %T, want *DiskStore", s)
	}

	// s3 without a bucket must fail honestly.
	t.Setenv("EGRESS_DROP_STORE", "s3")
	if _, err := StoreFromEnv(); err == nil {
		t.Errorf("s3 without bucket: expected error")
	}

	t.Setenv("EGRESS_DROP_BUCKET", "loot-bucket")
	t.Setenv("EGRESS_DROP_REGION", "us-east-1")
	t.Setenv("EGRESS_DROP_AK", "AKIA_TEST")
	t.Setenv("EGRESS_DROP_SK", "secret_test")
	s, err = StoreFromEnv()
	if err != nil {
		t.Fatalf("s3 env: %v", err)
	}
	if _, ok := s.(*S3Store); !ok {
		t.Errorf("s3 env: got %T, want *S3Store", s)
	}

	t.Setenv("EGRESS_DROP_STORE", "bogus")
	if _, err := StoreFromEnv(); err == nil {
		t.Errorf("bogus store: expected error")
	}
}
