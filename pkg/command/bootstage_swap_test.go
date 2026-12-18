package command

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// These exercise the OS-independent swap core (bootstage_swap.go) so the atomic
// swap / backup-never-clobber / rollback / restore invariants are verified on any
// host — no real ESP or Linux/UEFI box required.

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatalf("seed %s: %v", p, err)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return b
}

func TestBackupThenSwap_HappyPath(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grubx64.efi")
	backup := target + ".original"
	orig := []byte("ORIGINAL-BOOTLOADER")
	payload := []byte("MZ\x00\x00PAYLOAD-BOOTKIT")
	writeFile(t, target, orig)

	if _, err := backupThenSwap(target, backup, payload, false, false); err != nil {
		t.Fatalf("swap: %v", err)
	}
	if got := mustRead(t, target); !bytes.Equal(got, payload) {
		t.Fatalf("target not swapped: got %q", got)
	}
	if got := mustRead(t, backup); !bytes.Equal(got, orig) {
		t.Fatalf("backup does not hold the original: got %q", got)
	}
	// No stray staging temp left behind.
	if fileExists(target + stageSuffix) {
		t.Fatalf("staging temp %s not cleaned up", target+stageSuffix)
	}
}

func TestBackupThenSwap_RefusesToClobberBackup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grubx64.efi")
	backup := target + ".original"
	writeFile(t, target, []byte("CURRENT"))
	writeFile(t, backup, []byte("THE-REAL-ORIGINAL"))

	// Without --force a pre-existing backup must NOT be overwritten (that backup
	// is the only copy of the real original from an earlier deploy).
	if _, err := backupThenSwap(target, backup, []byte("NEW"), false, false); err == nil {
		t.Fatalf("expected refusal when backup already exists")
	}
	if got := mustRead(t, backup); !bytes.Equal(got, []byte("THE-REAL-ORIGINAL")) {
		t.Fatalf("pre-existing backup was clobbered: %q", got)
	}
	if got := mustRead(t, target); !bytes.Equal(got, []byte("CURRENT")) {
		t.Fatalf("target changed despite refusal: %q", got)
	}

	// With --force it may overwrite the backup.
	if _, err := backupThenSwap(target, backup, []byte("NEW"), true, false); err != nil {
		t.Fatalf("forced swap: %v", err)
	}
	if got := mustRead(t, backup); !bytes.Equal(got, []byte("CURRENT")) {
		t.Fatalf("forced backup should hold the current bootloader: %q", got)
	}
}

func TestBackupThenSwap_MissingTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nope.efi")
	if _, err := backupThenSwap(target, target+".original", []byte("X"), false, false); err == nil {
		t.Fatalf("expected error when target does not exist")
	}
}

func TestBackupThenSwap_DryRunWritesNothing(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grubx64.efi")
	backup := target + ".original"
	writeFile(t, target, []byte("CURRENT"))

	out, err := backupThenSwap(target, backup, []byte("NEW"), false, true)
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if out == "" {
		t.Fatalf("dry-run should report intent")
	}
	if fileExists(backup) {
		t.Fatalf("dry-run created a backup")
	}
	if got := mustRead(t, target); !bytes.Equal(got, []byte("CURRENT")) {
		t.Fatalf("dry-run modified target: %q", got)
	}
}

func TestRestoreFromBackup_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grubx64.efi")
	backup := target + ".original"
	orig := []byte("ORIGINAL")
	writeFile(t, target, orig)

	if _, err := backupThenSwap(target, backup, []byte("PAYLOAD"), false, false); err != nil {
		t.Fatalf("swap: %v", err)
	}
	if _, err := restoreFromBackup(target, backup, false); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := mustRead(t, target); !bytes.Equal(got, orig) {
		t.Fatalf("restore did not bring back the original: %q", got)
	}
	if fileExists(backup) {
		t.Fatalf("restore should remove the backup")
	}
}

func TestRestoreFromBackup_NoBackup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "grubx64.efi")
	if _, err := restoreFromBackup(target, target+".original", false); err == nil {
		t.Fatalf("expected error when no backup exists")
	}
}

func TestWriteAtomic_OverwritesAndCleansTemp(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "f")
	writeFile(t, dst, []byte("old"))
	if err := writeAtomic(dst, []byte("new-and-longer"), 0o644); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}
	if got := mustRead(t, dst); !bytes.Equal(got, []byte("new-and-longer")) {
		t.Fatalf("not overwritten: %q", got)
	}
	if fileExists(dst + stageSuffix) {
		t.Fatalf("temp not cleaned")
	}
}

func TestParseSecureBootVar(t *testing.T) {
	cases := []struct {
		name        string
		data        []byte
		wantEnabled bool
		wantKnown   bool
	}{
		{"efivarfs-enabled", []byte{0x06, 0x00, 0x00, 0x00, 0x01}, true, true},
		{"efivarfs-disabled", []byte{0x06, 0x00, 0x00, 0x00, 0x00}, false, true},
		{"bare-enabled", []byte{0x01}, true, true},
		{"bare-disabled", []byte{0x00}, false, true},
		{"empty-unknown", []byte{}, false, false},
		{"short-unknown", []byte{0x00, 0x00}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			en, known := parseSecureBootVar(tc.data)
			if en != tc.wantEnabled || known != tc.wantKnown {
				t.Fatalf("got (enabled=%v known=%v) want (enabled=%v known=%v)", en, known, tc.wantEnabled, tc.wantKnown)
			}
		})
	}
}
