package armory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewIndex(t *testing.T) {
	idx := NewIndex()
	if idx.Count() != 0 {
		t.Fatalf("expected 0 entries, got %d", idx.Count())
	}
	if idx.UniqueNames() != 0 {
		t.Fatalf("expected 0 unique, got %d", idx.UniqueNames())
	}
}

func TestIndexWithEmbedded(t *testing.T) {
	idx := NewIndex()
	idx.AddProvider(NewEmbeddedProvider())
	if err := idx.Refresh(); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	t.Logf("Embedded provider: %d entries, %d unique", idx.Count(), idx.UniqueNames())
}

func TestIndexSearch(t *testing.T) {
	idx := NewIndex()
	idx.AddProvider(NewEmbeddedProvider())
	idx.Refresh()

	results := idx.Search("nonexistent-bof-xyz")
	if len(results) != 0 {
		t.Fatalf("expected 0 results for nonsense query, got %d", len(results))
	}
}

func TestIndexGet(t *testing.T) {
	idx := NewIndex()
	idx.AddProvider(NewEmbeddedProvider())
	idx.Refresh()

	_, ok := idx.Get("nonexistent")
	if ok {
		t.Fatal("should not find nonexistent BOF")
	}
}

func TestLocalProvider(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "test.o"), []byte("fake elf data"), 0o644)

	p := NewLocalProvider(dir)
	entries, err := p.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Name != "test" {
		t.Fatalf("expected name 'test', got %q", entries[0].Name)
	}
	if entries[0].Source != SourceLocal {
		t.Fatalf("expected source local, got %q", entries[0].Source)
	}
}

func TestLocalProviderFetch(t *testing.T) {
	dir := t.TempDir()
	content := []byte("test bof content")
	os.WriteFile(filepath.Join(dir, "mybof.o"), content, 0o644)

	p := NewLocalProvider(dir)
	data, err := p.Fetch("mybof")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if string(data) != string(content) {
		t.Fatal("fetched data doesn't match")
	}
}

func TestLocalProviderMissingDir(t *testing.T) {
	p := NewLocalProvider("/nonexistent/path/xyz")
	entries, err := p.List()
	if err != nil {
		t.Fatalf("should not error on missing dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
}

func TestSliverProviderMissingIndex(t *testing.T) {
	p := NewSliverProvider("/nonexistent/sliver-index.json", t.TempDir())
	entries, err := p.List()
	if err != nil {
		t.Fatalf("should not error on missing index: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
}

func TestTrustedSecProviderMissing(t *testing.T) {
	p := NewTrustedSecProvider("/nonexistent/trustedsec.json")
	entries, err := p.List()
	if err != nil {
		t.Fatalf("should not error on missing manifest: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
}

func TestSHA256(t *testing.T) {
	data := []byte("hello world")
	hash := ComputeSHA256(data)
	if !VerifySHA256(data, hash) {
		t.Fatal("SHA256 verify failed for correct hash")
	}
	if VerifySHA256(data, "0000000000000000000000000000000000000000000000000000000000000000") {
		t.Fatal("SHA256 verify should fail for wrong hash")
	}
}

func TestCache(t *testing.T) {
	dir := t.TempDir()
	c, err := NewCache(dir)
	if err != nil {
		t.Fatalf("create cache: %v", err)
	}

	entry := Entry{
		Name:   "testbof",
		Source: SourceLocal,
		Arch:   ArchX64,
		OS:     OSLinux,
	}

	data := []byte("bof payload data")
	if err := c.Store("testbof", data, entry); err != nil {
		t.Fatalf("store: %v", err)
	}

	if !c.Has("testbof", OSLinux, ArchX64) {
		t.Fatal("should have cached entry")
	}

	got, ok := c.Get("testbof", OSLinux, ArchX64)
	if !ok {
		t.Fatal("get should succeed")
	}
	if string(got) != string(data) {
		t.Fatal("cached data doesn't match")
	}

	entries := c.List()
	if len(entries) != 1 {
		t.Fatalf("expected 1 cached entry, got %d", len(entries))
	}

	if err := c.Remove("testbof", OSLinux, ArchX64); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if c.Has("testbof", OSLinux, ArchX64) {
		t.Fatal("should not have entry after remove")
	}
}

func TestCachePersistence(t *testing.T) {
	dir := t.TempDir()
	c1, _ := NewCache(dir)
	entry := Entry{Source: SourceLocal, Arch: ArchX64, OS: OSLinux}
	c1.Store("persist-test", []byte("data"), entry)

	c2, _ := NewCache(dir)
	if !c2.Has("persist-test", OSLinux, ArchX64) {
		t.Fatal("cache should persist across instances")
	}
}

func TestInferArch(t *testing.T) {
	tests := []struct {
		path string
		want Arch
	}{
		{"x64/test.o", ArchX64},
		{"arm64/test.o", ArchARM64},
		{"amd64/test.o", ArchX64},
		{"i386/test.o", ArchI386},
		{"unknown/test.o", ArchAny},
	}
	for _, tt := range tests {
		got := inferArch(tt.path)
		if got != tt.want {
			t.Errorf("inferArch(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestRuntimeHelpers(t *testing.T) {
	arch := RuntimeArch()
	if arch == "" {
		t.Fatal("RuntimeArch returned empty")
	}

	osVal := RuntimeOS()
	if osVal == "" {
		t.Fatal("RuntimeOS returned empty")
	}
	t.Logf("Runtime: %s/%s", osVal, arch)
}

func TestEntryMatchesRuntime(t *testing.T) {
	anyEntry := Entry{OS: OSAny, Arch: ArchAny}
	if !anyEntry.MatchesRuntime() {
		t.Fatal("OSAny/ArchAny should always match")
	}
}
