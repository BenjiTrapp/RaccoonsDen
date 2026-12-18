package armory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSliverProviderParseIndex(t *testing.T) {
	dir := t.TempDir()
	indexData := `{
  "aliases": [
    {"name": "SharpHound", "command_name": "sharphound", "help": "BloodHound data collector", "version": "1.0"}
  ],
  "extensions": [
    {
      "name": "nanodump",
      "command_name": "nanodump",
      "help": "Dump LSASS using syscalls",
      "version": "1.0",
      "files": [
        {"os": "windows", "arch": "amd64", "path": "nanodump.x64.o"},
        {"os": "windows", "arch": "386", "path": "nanodump.x86.o"}
      ],
      "depends_on": ""
    },
    {
      "name": "sa-bof",
      "command_name": "sa-whoami",
      "help": "Situational awareness whoami",
      "version": "1.0",
      "files": [
        {"os": "windows", "arch": "amd64", "path": "sa-whoami.x64.o"}
      ],
      "depends_on": "sa-core"
    }
  ]
}`

	indexPath := filepath.Join(dir, "sliver-index.json")
	if err := os.WriteFile(indexPath, []byte(indexData), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}

	p := NewSliverProvider(indexPath, filepath.Join(dir, "cache"))
	entries, err := p.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	if len(entries) != 4 { // 2 nanodump variants + 1 sa-whoami + 1 alias
		t.Fatalf("expected 4 entries, got %d", len(entries))
	}

	foundNanodump := false
	foundAlias := false
	foundDepends := false
	for _, e := range entries {
		if e.Name == "nanodump" && e.Arch == ArchX64 {
			foundNanodump = true
			if e.OS != OSWindows {
				t.Errorf("nanodump x64 should be windows, got %s", e.OS)
			}
			if e.Format != FormatCOFF {
				t.Errorf("nanodump should be COFF format, got %s", e.Format)
			}
		}
		if e.Name == "sharphound" {
			foundAlias = true
		}
		if e.Name == "sa-whoami" && len(e.DependsOn) > 0 && e.DependsOn[0] == "sa-core" {
			foundDepends = true
		}
	}

	if !foundNanodump {
		t.Error("nanodump x64 not found")
	}
	if !foundAlias {
		t.Error("sharphound alias not found")
	}
	if !foundDepends {
		t.Error("sa-whoami dependency not found")
	}
}

func TestTrustedSecProviderParseManifest(t *testing.T) {
	dir := t.TempDir()
	bofDir := filepath.Join(dir, "x64")
	os.MkdirAll(bofDir, 0o755)
	os.WriteFile(filepath.Join(bofDir, "arp.o"), []byte("fake"), 0o644)

	manifest := `{
  "bofs": [
    {
      "name": "arp",
      "description": "List ARP table entries",
      "author": "TrustedSec",
      "entry_point": "go",
      "files": {"x64": "x64/arp.o"},
      "tags": ["network", "recon"]
    }
  ]
}`
	manifestPath := filepath.Join(dir, "trustedsec.json")
	os.WriteFile(manifestPath, []byte(manifest), 0o644)

	p := NewTrustedSecProvider(manifestPath)
	entries, err := p.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].Name != "arp" {
		t.Errorf("expected 'arp', got %q", entries[0].Name)
	}
	if !entries[0].Cached {
		t.Error("entry should be cached since file exists")
	}
	if entries[0].Author != "TrustedSec" {
		t.Errorf("expected author TrustedSec, got %q", entries[0].Author)
	}

	data, err := p.Fetch("arp")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if string(data) != "fake" {
		t.Errorf("expected 'fake', got %q", string(data))
	}
}
