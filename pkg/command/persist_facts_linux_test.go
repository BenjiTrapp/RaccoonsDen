//go:build linux

package command

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// machineIDPathForTest lets this test point machineIDFact at a fixture
// file instead of the real /etc/machine-id, which this session does not
// own and must not depend on having any particular content. Production
// never calls the setter; it is a seam for this file alone.
func withMachineIDPath(t *testing.T, path string) {
	t.Helper()
	old := machineIDPath
	machineIDPath = path
	t.Cleanup(func() { machineIDPath = old })
}

func TestMachineIDFactReadsAndTrimsTheRealFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(path, []byte("4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c\n"), 0644); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}
	withMachineIDPath(t, path)

	got := machineIDFact()
	if got != "4f1c0b7a2d9e4c3f8a6b5d7e9c1a2b3c" {
		t.Errorf("got %q, want the trimmed id", got)
	}
}

// TestMachineIDFactIsEmptyNotAnErrorWhenTheFileIsAbsent is the container
// case persist.HostFacts' own doc names explicitly ("a container has no
// machine-id") — persistFactsVerb must still succeed, with this field
// honestly empty, never an error.
func TestMachineIDFactIsEmptyNotAnErrorWhenTheFileIsAbsent(t *testing.T) {
	withMachineIDPath(t, filepath.Join(t.TempDir(), "does-not-exist"))

	if got := machineIDFact(); got != "" {
		t.Errorf("got %q, want empty for a missing file", got)
	}
	out, err := persistFactsVerb("")
	if err != nil {
		t.Fatalf("persist facts: %v", err)
	}
	if strings.Contains(out, "error") {
		t.Errorf("persist facts output %q looks like an error for the container case", out)
	}
}
