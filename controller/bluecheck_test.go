package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSelfSHA256(t *testing.T) {
	hash := strings.Repeat("a", 64)
	info := "OS/Arch:   linux/amd64\nHostname:  host1\nElevated:  false\nPID:       42\n" +
		"CWD:       /tmp\nSelfSHA256: " + hash + "\n"
	if got := parseSelfSHA256(info); got != hash {
		t.Errorf("parseSelfSHA256 = %q, want %q", got, hash)
	}
	if got := parseSelfSHA256("no such line here\n"); got != "" {
		t.Errorf("expected empty for missing line, got %q", got)
	}
	// Older rascal (no SelfSHA256 line) must not panic and yields "".
	if got := parseSelfSHA256("OS/Arch: linux/amd64"); got != "" {
		t.Errorf("expected empty, got %q", got)
	}
}

func TestPeerHashInventory(t *testing.T) {
	// Isolate global state for the test.
	peerHashMu.Lock()
	peerBinaryHashes = map[string]string{}
	peerHashMu.Unlock()

	burned := strings.Repeat("b", 64)
	clean := strings.Repeat("c", 64)
	recordPeerHash("peerA", burned)
	recordPeerHash("peerB", burned)
	recordPeerHash("peerC", clean)
	recordPeerHash("peerBad", "not-a-hash") // ignored
	recordPeerHash("", burned)              // ignored

	got := findPeersWithHash(burned)
	want := []string{"peerA", "peerB"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("findPeersWithHash(burned) = %v, want %v (sorted)", got, want)
	}
	if got := findPeersWithHash(clean); len(got) != 1 || got[0] != "peerC" {
		t.Errorf("findPeersWithHash(clean) = %v, want [peerC]", got)
	}
	if got := findPeersWithHash(strings.Repeat("d", 64)); got != nil {
		t.Errorf("expected nil for unknown hash, got %v", got)
	}
}

func TestLoadRebuildSpec(t *testing.T) {
	dir := t.TempDir()

	good := filepath.Join(dir, "spec.json")
	if err := os.WriteFile(good, []byte(`{"os":"linux","arch":"amd64","extra_args":["--mutate"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := loadRebuildSpec(good)
	if err != nil {
		t.Fatalf("loadRebuildSpec: %v", err)
	}
	if spec.OS != "linux" || spec.Arch != "amd64" || len(spec.ExtraArgs) != 1 {
		t.Errorf("unexpected spec: %+v", spec)
	}

	missing := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(missing, []byte(`{"arch":"amd64"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRebuildSpec(missing); err == nil {
		t.Error("expected error for spec missing os")
	}
	if _, err := loadRebuildSpec(filepath.Join(dir, "nope.json")); err == nil {
		t.Error("expected error for missing file")
	}
}
