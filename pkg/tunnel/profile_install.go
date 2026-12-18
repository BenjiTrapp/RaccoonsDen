package tunnel

// Profile-targeting for IWA deployment. Three operator-selectable modes decide
// WHERE the ligolo-iwa Isolated Web App gets installed and how the developer-mode
// warning is handled:
//
//   temp  — throwaway --user-data-dir (current default). Clean, but a fresh empty
//           Chrome window that does not blend into the user's session. We still
//           snooze the dev-mode warning in the temp profile when possible.
//   real  — the user's LIVE Chrome profile, so the tunnel blends into the real
//           browser session. Requires the Secure-Preferences super-MAC dance
//           (see secureprefs.go) and MUST NOT run while Chrome is open (Chrome
//           rewrites Secure Preferences on exit and would clobber our MAC). We
//           back up Preferences + Secure Preferences first and expose a revert.
//   auto  — pick `real` when it is safe (Chrome installed, a real profile exists,
//           Chrome not running); otherwise fall back to `temp`.

import (
	"fmt"
	"os"
	"path/filepath"
)

// ProfileMode selects where the IWA is installed. See file header.
type ProfileMode string

const (
	ProfileModeTemp ProfileMode = "temp"
	ProfileModeReal ProfileMode = "real"
	ProfileModeAuto ProfileMode = "auto"
)

// ParseProfileMode validates an operator-supplied mode string, defaulting to
// auto on empty input.
func ParseProfileMode(s string) (ProfileMode, error) {
	switch ProfileMode(s) {
	case "":
		return ProfileModeAuto, nil
	case ProfileModeTemp, ProfileModeReal, ProfileModeAuto:
		return ProfileMode(s), nil
	default:
		return "", fmt.Errorf("invalid profile mode %q (want temp|real|auto)", s)
	}
}

// InstallOptions parameterizes a real-profile install.
type InstallOptions struct {
	Mode        ProfileMode
	ProfileName string         // "" → "Default"
	Hash        PrefHashConfig // Seed/DeviceID for Secure Preferences MACs
	BackupExt   string         // "" → "raccbak"
	Force       bool           // permit editing even if Chrome is running (destructive; caller warns)
}

const defaultBackupExt = "raccbak"

// resolveRealInstall decides whether a real-profile install is viable. Returns
// the resolved userDataDir + profile paths, or an error explaining why real mode
// is not available (callers translate that into an auto→temp fallback).
func resolveRealInstall(profileName string) (userDataDir, prefs, securePrefs string, err error) {
	userDataDir, err = FindChromeUserDataDir()
	if err != nil {
		return "", "", "", fmt.Errorf("no Chrome user data dir: %w", err)
	}
	prefs, securePrefs = ProfilePaths(userDataDir, profileName)
	if _, e := os.Stat(prefs); e != nil {
		return "", "", "", fmt.Errorf("profile Preferences not found: %s", prefs)
	}
	if IsChromeRunning() {
		return "", "", "", fmt.Errorf("Chrome is running; close it first (or use force) so edits are not overwritten on exit")
	}
	return userDataDir, prefs, securePrefs, nil
}

// backupFile copies src to src+"."+ext (idempotent: never overwrites an existing
// backup, so the FIRST pristine copy is preserved across repeated runs).
func backupFile(src, ext string) (string, error) {
	dst := src + "." + ext
	if _, err := os.Stat(dst); err == nil {
		return dst, nil // pristine backup already exists — keep it
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dst, data, 0600); err != nil {
		return "", err
	}
	return dst, nil
}

// InstallIWAIntoRealProfile enables Isolated-Web-App dev mode in the user's live
// profile and snoozes the developer-mode warning, recomputing the Secure
// Preferences MACs so Chrome accepts the edits. It backs up both pref files
// first. Returns the list of backup paths for later RevertProfile.
//
// NOTE: enabling the IWA dev-mode *flag* itself lives in Local State
// (EnableIWADevMode) which is not super-MAC protected; this function adds the
// per-profile pieces (dev-mode UI + warning snooze) that ARE tracked.
func InstallIWAIntoRealProfile(opts InstallOptions) (backups []string, err error) {
	ext := opts.BackupExt
	if ext == "" {
		ext = defaultBackupExt
	}

	userDataDir, prefsPath, securePrefsPath, err := resolveRealInstall(opts.ProfileName)
	if err != nil {
		if !opts.Force {
			return nil, err
		}
		// Force: re-resolve paths without the running-Chrome guard.
		userDataDir, _ = FindChromeUserDataDir()
		prefsPath, securePrefsPath = ProfilePaths(userDataDir, opts.ProfileName)
	}

	// Enable the global IWA dev-mode flag in Local State (unprotected).
	if e := EnableIWADevMode(userDataDir); e != nil {
		return nil, fmt.Errorf("enable IWA dev mode: %w", e)
	}

	// Back up both pref files before mutating.
	for _, p := range []string{prefsPath, securePrefsPath} {
		if _, statErr := os.Stat(p); statErr == nil {
			b, bErr := backupFile(p, ext)
			if bErr != nil {
				return backups, fmt.Errorf("backup %s: %w", filepath.Base(p), bErr)
			}
			backups = append(backups, b)
		}
	}

	// Snooze the dev-mode warning in plain Preferences.
	if prefsDoc, e := readJSONFile(prefsPath); e == nil {
		SnoozeDevModeWarning(prefsDoc)
		if e := writeJSONFile(prefsPath, prefsDoc); e != nil {
			return backups, fmt.Errorf("write Preferences: %w", e)
		}
	}

	// Set the tracked developer-mode + warning-snooze prefs in Secure Preferences
	// with valid MACs so Chrome does not reset them.
	secDoc, e := readJSONFile(securePrefsPath)
	if e != nil {
		// Some profiles keep these only in Preferences; a missing Secure
		// Preferences file is not fatal for the snooze itself.
		return backups, nil
	}
	if e := opts.Hash.SetTrackedPref(secDoc, "extensions.ui.developer_mode", true); e != nil {
		return backups, fmt.Errorf("mac developer_mode: %w", e)
	}
	if e := opts.Hash.SetTrackedPref(secDoc, "extensions.ui.dev_mode_warning_snooze_end_time", DevModeWarningSnoozeSentinel); e != nil {
		return backups, fmt.Errorf("mac snooze: %w", e)
	}
	if e := writeJSONFile(securePrefsPath, secDoc); e != nil {
		return backups, fmt.Errorf("write Secure Preferences: %w", e)
	}
	return backups, nil
}

// RevertProfile restores the pristine backups produced by InstallIWAIntoRealProfile,
// removing the .<ext> copy after restoring so a subsequent run can snapshot fresh.
func RevertProfile(userDataDir, profileName, backupExt string) error {
	ext := backupExt
	if ext == "" {
		ext = defaultBackupExt
	}
	prefsPath, securePrefsPath := ProfilePaths(userDataDir, profileName)
	var firstErr error
	for _, p := range []string{prefsPath, securePrefsPath} {
		bak := p + "." + ext
		data, err := os.ReadFile(bak)
		if err != nil {
			continue // nothing to restore for this file
		}
		if err := os.WriteFile(p, data, 0600); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		_ = os.Remove(bak)
	}
	return firstErr
}

// canUseRealProfile reports whether real mode is viable right now (used by auto).
func canUseRealProfile(profileName string) bool {
	_, _, _, err := resolveRealInstall(profileName)
	return err == nil
}
