//go:build unix

package morph

import (
	"os"
	"path/filepath"
	"testing"
)

// TestInstallVariant_ReplacesInPlace verifies the rename-dance swaps the file
// contents in place, leaves the mode executable, and cleans up the .old/.new
// scratch files.
func TestInstallVariant_ReplacesInPlace(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "rascal")
	if err := os.WriteFile(exe, []byte("OLD-IMAGE"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	newImg := []byte("NEW-IMAGE-BYTES")
	if err := installVariant(exe, newImg); err != nil {
		t.Fatalf("installVariant: %v", err)
	}

	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read swapped exe: %v", err)
	}
	if string(got) != string(newImg) {
		t.Errorf("contents = %q, want %q", got, newImg)
	}

	info, err := os.Stat(exe)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o100 == 0 {
		t.Errorf("mode = %v, want owner-executable", info.Mode())
	}

	// Scratch files must not linger.
	if _, err := os.Stat(exe + ".old"); !os.IsNotExist(err) {
		t.Errorf(".old file was not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, ".rascal.new")); !os.IsNotExist(err) {
		t.Errorf(".new file was not removed")
	}
}

// TestInstallVariant_StageFailurePreservesOriginal verifies that when the new
// image cannot even be staged (parent directory not writable), the original
// executable survives untouched — the implant keeps running the old image.
func TestInstallVariant_StageFailurePreservesOriginal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "ro")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	exe := filepath.Join(sub, "rascal")
	if err := os.WriteFile(exe, []byte("OLD-IMAGE"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}
	// Make the directory read-only so staging the sibling temp file fails.
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(sub, 0o755) // restore so t.TempDir cleanup succeeds

	if err := installVariant(exe, []byte("NEW")); err == nil {
		t.Fatal("expected staging error on read-only directory, got nil")
	}

	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read exe after failed install: %v", err)
	}
	if string(got) != "OLD-IMAGE" {
		t.Errorf("original clobbered: contents = %q, want OLD-IMAGE", got)
	}
}
