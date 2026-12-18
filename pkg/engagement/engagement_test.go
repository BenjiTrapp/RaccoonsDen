package engagement

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// withHermeticRoot points the engagements root at a temp dir and pins nowUTC so
// timestamps are deterministic. It restores both on cleanup.
func withHermeticRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv(EnvRoot, root)
	orig := nowUTC
	fixed := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	nowUTC = func() time.Time { return fixed }
	t.Cleanup(func() { nowUTC = orig })
	return root
}

func TestNewCreatesTreeAndConfig(t *testing.T) {
	root := withHermeticRoot(t)

	cfg, err := New("op-alpha", []string{"10.0.0.0/24", "host.example", "10.0.0.0/24", " "})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if cfg.Status != StatusActive {
		t.Errorf("status = %q, want active", cfg.Status)
	}
	if cfg.Created != "2026-03-04T05:06:07Z" {
		t.Errorf("created = %q, want pinned time", cfg.Created)
	}
	// normScope: trims, drops empties/dupes, sorts.
	want := []string{"10.0.0.0/24", "host.example"}
	if strings.Join(cfg.Scope, ",") != strings.Join(want, ",") {
		t.Errorf("scope = %v, want %v", cfg.Scope, want)
	}

	// All subdirs exist with 0700, config.json with 0600.
	for _, sub := range subDirs {
		p := filepath.Join(root, "op-alpha", sub)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", sub, err)
		}
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Errorf("%s perm = %o, want 700", sub, perm)
		}
	}
	cp := filepath.Join(root, "op-alpha", "config.json")
	fi, err := os.Stat(cp)
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("config.json perm = %o, want 600", perm)
	}
}

func TestNewRefusesDuplicate(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("dup", nil); err != nil {
		t.Fatalf("first New: %v", err)
	}
	if _, err := New("dup", nil); err == nil {
		t.Fatal("second New on same name must fail")
	}
}

func TestValidNameRejectsTraversal(t *testing.T) {
	withHermeticRoot(t)
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "../evil", "a b", "up..down"} {
		if _, err := New(bad, nil); err == nil {
			t.Errorf("New(%q) should have been rejected", bad)
		}
	}
}

func TestValidNameAcceptsAllowedPunctuation(t *testing.T) {
	withHermeticRoot(t)
	// '-', '_', '.' and '+' are filesystem-safe (no separators/traversal) and
	// must be accepted so operators can name engagements like "op_alpha-2026+ext".
	for _, ok := range []string{"op_alpha", "op-bravo", "v1.2", "op+ext", "a_b-c.d+e"} {
		if _, err := New(ok, nil); err != nil {
			t.Errorf("New(%q) should have been accepted: %v", ok, err)
		}
	}
}

func TestConfigRoundtrip(t *testing.T) {
	withHermeticRoot(t)
	orig, err := New("rt", []string{"192.168.0.0/16"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := Open("rt")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.Name != orig.Name || got.Created != orig.Created || got.Status != orig.Status {
		t.Errorf("roundtrip mismatch: %+v vs %+v", got, orig)
	}
	if strings.Join(got.Scope, ",") != strings.Join(orig.Scope, ",") {
		t.Errorf("scope roundtrip mismatch: %v vs %v", got.Scope, orig.Scope)
	}
}

func TestUseAndActive(t *testing.T) {
	withHermeticRoot(t)
	if _, err := New("e1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := New("e2", nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := Active(); a != "" {
		t.Errorf("no active engagement expected, got %q", a)
	}
	if err := Use("e2"); err != nil {
		t.Fatalf("Use: %v", err)
	}
	if a, _ := Active(); a != "e2" {
		t.Errorf("active = %q, want e2", a)
	}
	// Use on a nonexistent engagement must fail.
	if err := Use("ghost"); err == nil {
		t.Error("Use(ghost) should fail")
	}
}

func TestListSorted(t *testing.T) {
	withHermeticRoot(t)
	for _, n := range []string{"charlie", "alpha", "bravo"} {
		if _, err := New(n, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var names []string
	for _, c := range got {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "alpha,bravo,charlie" {
		t.Errorf("List order = %v, want sorted", names)
	}
}

func TestCloseArchivesFlipsAndRefusesTwice(t *testing.T) {
	root := withHermeticRoot(t)
	if _, err := New("close-me", []string{"10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	// Drop a regenerable armory artifact to prove it gets cleared.
	armory := filepath.Join(root, "close-me", "armory")
	if err := os.WriteFile(filepath.Join(armory, "cached.o"), []byte("obj"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Use("close-me"); err != nil {
		t.Fatal(err)
	}

	rep, err := Close("close-me")
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	if rep.ArchivePath == "" {
		t.Error("expected an archive path")
	}
	if _, err := os.Stat(rep.ArchivePath); err != nil {
		t.Errorf("archive not written: %v", err)
	}
	if len(rep.Warnings) == 0 {
		t.Error("Close must surface honest rest-gap warnings")
	}
	// armory cleared.
	if entries, _ := os.ReadDir(armory); len(entries) != 0 {
		t.Errorf("armory not cleared: %d entries", len(entries))
	}
	// status flipped and persisted.
	cfg, err := Open("close-me")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Status != StatusClosed || cfg.Closed == "" {
		t.Errorf("status = %q closed=%q, want closed+timestamp", cfg.Status, cfg.Closed)
	}
	// active pointer cleared.
	if a, _ := Active(); a != "" {
		t.Errorf("active pointer should be cleared after closing active engagement, got %q", a)
	}
	// closing twice refused.
	if _, err := Close("close-me"); err == nil {
		t.Error("closing an already-closed engagement must fail")
	}
}

func TestRootHonorsEnv(t *testing.T) {
	custom := t.TempDir()
	t.Setenv(EnvRoot, custom)
	got, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Errorf("Root = %q, want %q", got, custom)
	}
}
