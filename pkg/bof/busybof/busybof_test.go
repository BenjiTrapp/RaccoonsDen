package busybof

import (
	"bytes"
	"debug/elf"
	"runtime"
	"testing"
)

func TestToolDescription_Known(t *testing.T) {
	desc := ToolDescription("ls")
	if desc != "list directory contents" {
		t.Errorf("expected 'list directory contents', got '%s'", desc)
	}
}

func TestToolDescription_WithPrefix(t *testing.T) {
	desc := ToolDescription("bf-grep")
	if desc != "search files for pattern matches" {
		t.Errorf("expected 'search files for pattern matches', got '%s'", desc)
	}
}

func TestToolDescription_Unknown(t *testing.T) {
	desc := ToolDescription("nonexistent-tool")
	if desc != "" {
		t.Errorf("expected empty for unknown tool, got '%s'", desc)
	}
}

func TestHasTool_NoEmbeddedFiles(t *testing.T) {
	// Without pre-built BOFs, HasTool should return false
	if HasTool("ls") {
		// This is okay if BOFs are actually embedded
		t.Log("ls BOF is embedded (BOFs were built before test)")
	}
}

func TestListTools_ReturnsSlice(t *testing.T) {
	tools := ListTools()
	// May be empty if no BOFs embedded, that's fine
	t.Logf("Found %d embedded tools", len(tools))
	for _, tool := range tools {
		if tool.Name == "" {
			t.Error("tool with empty name")
		}
		if tool.CommandName == "" || tool.CommandName[:3] != "bf-" {
			t.Errorf("tool command name should start with bf-: %s", tool.CommandName)
		}
	}
}

func TestArchDir(t *testing.T) {
	dir := archDir()
	if dir != "x64" && dir != "arm64" {
		t.Errorf("unexpected arch dir: %s", dir)
	}
}

func TestGetBOF_NonExistent(t *testing.T) {
	_, err := GetBOF("definitely-not-a-real-tool-12345")
	if err == nil {
		t.Error("expected error for non-existent BOF")
	}
}

// TestEmbeddedBOFsAreValidELF verifies, when objects have been built into the
// embed dir (scripts/build/build-busybof.sh), that every registered tool is retrievable
// and is a valid ELF relocatable of the correct machine type for this arch. It
// self-skips when no objects are embedded (build-on-demand: not committed).
func TestEmbeddedBOFsAreValidELF(t *testing.T) {
	tools := ListTools()
	if len(tools) == 0 {
		t.Skip("no BOFs embedded (run scripts/build/build-busybof.sh); build-on-demand")
	}

	wantMachine := elf.EM_X86_64
	if runtime.GOARCH == "arm64" {
		wantMachine = elf.EM_AARCH64
	}

	for _, tool := range tools {
		data, err := GetBOF(tool.Name)
		if err != nil {
			t.Errorf("GetBOF(%s): %v", tool.Name, err)
			continue
		}
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Errorf("%s: not a valid ELF: %v", tool.Name, err)
			continue
		}
		if f.Type != elf.ET_REL {
			t.Errorf("%s: expected relocatable object, got %v", tool.Name, f.Type)
		}
		if f.Machine != wantMachine {
			t.Errorf("%s: machine %v, want %v for %s", tool.Name, f.Machine, wantMachine, runtime.GOARCH)
		}
		f.Close()
	}
	t.Logf("verified %d embedded BOFs as %v ELF relocatables", len(tools), wantMachine)
}

func TestToolRegistryCompleteness(t *testing.T) {
	// Verify registry has the expected 64 tools
	expected := 64
	if len(toolRegistry) != expected {
		t.Errorf("expected %d tools in registry, got %d", expected, len(toolRegistry))
	}

	// Spot check a few
	checks := map[string]bool{
		"cat": false, "ls": false, "grep": false, "ps": false,
		"netstat": false, "wget": false, "base64": false, "whoami": false,
	}
	for name := range checks {
		if _, ok := toolRegistry[name]; !ok {
			t.Errorf("missing tool in registry: %s", name)
		}
	}
}
