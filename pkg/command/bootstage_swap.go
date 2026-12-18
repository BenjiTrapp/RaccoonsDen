package command

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// bootstage_swap.go holds the OS-independent core of the ESP bootloader swap:
// the atomic file replacement, the backup-never-clobbered guard, the rollback,
// and the Secure Boot efivar parse. Keeping it untagged (no //go:build) means
// the swap/rollback/restore invariants are unit-testable on any host, not only
// on a real Linux/UEFI box. The Linux orchestrator (bootstage_linux.go) supplies
// the ESP autodetect, root/UEFI/Secure-Boot preflight, and scope gate, then
// calls these primitives.

const stageSuffix = ".rdstage" // deterministic temp suffix for atomic writes

// fileExists reports whether a regular path is present.
func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// fileSHA256 returns the hex SHA-256 of a file, or "" if it does not exist.
func fileSHA256(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// writeAtomic writes data to a sibling temp file, fsyncs it, then renames it
// over dst — so a reader never sees a half-written bootloader. The parent dir is
// synced too (rename durability on crash). On any error the temp is removed.
func writeAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + stageSuffix
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	// Best-effort dir sync; failure here is non-fatal (data already renamed).
	if d, derr := os.Open(filepath.Dir(dst)); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// backupThenSwap backs up the current bootloader at target to backup (refusing
// to clobber a pre-existing backup unless force), then atomically replaces
// target with payload. The original is ALWAYS recoverable: the backup is written
// and fsynced before target is touched, and target is only ever swapped via an
// atomic rename. On a failure while writing the payload, a freshly-created
// backup is removed so no half-state is left behind. dryRun reports the intent
// without writing anything.
func backupThenSwap(target, backup string, payload []byte, force, dryRun bool) (string, error) {
	if !fileExists(target) {
		return "", fmt.Errorf("no bootloader at %s — wrong --target, or this ESP layout is unrecognised (pass --target explicitly)", target)
	}
	backupPreexisted := fileExists(backup)
	if backupPreexisted && !force {
		return "", fmt.Errorf("backup already exists at %s — target looks ALREADY DEPLOYED. Refusing to overwrite the saved original (a second backup would destroy it). Use `restore` first, or --force to overwrite the backup", backup)
	}

	orig, err := os.ReadFile(target)
	if err != nil {
		return "", fmt.Errorf("read current bootloader %s: %w", target, err)
	}
	newSum := sha256.Sum256(payload)
	oldSum := sha256.Sum256(orig)

	if dryRun {
		return fmt.Sprintf("[dry-run] would back up %s (%d B, sha256 %s) → %s, then write payload (%d B, sha256 %s) into %s%s",
			target, len(orig), hex.EncodeToString(oldSum[:])[:16], backup,
			len(payload), hex.EncodeToString(newSum[:])[:16], target,
			backupNote(backupPreexisted, force)), nil
	}

	// 1) Preserve the original first (fsynced) so it can never be lost.
	if err := writeAtomic(backup, orig, 0o644); err != nil {
		return "", fmt.Errorf("write backup %s: %w", backup, err)
	}
	// 2) Swap the payload in atomically.
	if err := writeAtomic(target, payload, 0o644); err != nil {
		// Roll back to a clean state: if we created the backup this run, drop it.
		if !backupPreexisted {
			os.Remove(backup)
		}
		return "", fmt.Errorf("write payload to %s (original left intact): %w", target, err)
	}
	return fmt.Sprintf("staged payload (%d B, sha256 %s) → %s; original (%d B, sha256 %s) preserved at %s%s",
		len(payload), hex.EncodeToString(newSum[:])[:16], target,
		len(orig), hex.EncodeToString(oldSum[:])[:16], backup,
		backupNote(backupPreexisted, force)), nil
}

func backupNote(preexisted, force bool) string {
	if preexisted && force {
		return " (--force: the previous backup was OVERWRITTEN)"
	}
	return ""
}

// restoreFromBackup reverses a swap: it writes the backed-up original back over
// target (atomically) and removes the backup. dryRun reports the intent.
func restoreFromBackup(target, backup string, dryRun bool) (string, error) {
	if !fileExists(backup) {
		return "", fmt.Errorf("no backup at %s — nothing to restore (was this host ever deployed to, or is the backup path different?)", backup)
	}
	orig, err := os.ReadFile(backup)
	if err != nil {
		return "", fmt.Errorf("read backup %s: %w", backup, err)
	}
	sum := sha256.Sum256(orig)
	if dryRun {
		return fmt.Sprintf("[dry-run] would restore %s (%d B, sha256 %s) → %s and remove the backup",
			backup, len(orig), hex.EncodeToString(sum[:])[:16], target), nil
	}
	if err := writeAtomic(target, orig, 0o644); err != nil {
		return "", fmt.Errorf("restore %s → %s: %w", backup, target, err)
	}
	if err := os.Remove(backup); err != nil {
		return fmt.Sprintf("restored %s → %s (%d B) but could NOT remove the backup: %v", backup, target, len(orig), err), nil
	}
	return fmt.Sprintf("restored original (%d B, sha256 %s) → %s; backup removed", len(orig), hex.EncodeToString(sum[:])[:16], target), nil
}

// parseSecureBootVar decodes the SecureBoot UEFI variable. The efivarfs form is
// a 4-byte attributes prefix followed by the 1-byte value; some readers expose
// just the value byte. Returns (enabled, known); known=false when the layout is
// unrecognised (treated as "unknown", not "off").
func parseSecureBootVar(data []byte) (enabled, known bool) {
	switch {
	case len(data) >= 5:
		return data[4] == 1, true
	case len(data) == 1:
		return data[0] == 1, true
	default:
		return false, false
	}
}
