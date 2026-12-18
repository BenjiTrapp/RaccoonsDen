//go:build darwin

package recon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// tccProbe resolves the rascal's TCC posture on macOS.
//
// The only non-intrusive signal is Full Disk Access (FDA): we attempt to open a
// TCC-protected file and read one byte. Without FDA the open fails with EPERM
// (mapped to fs.ErrPermission) — and crucially this denial does NOT surface a
// consent prompt to the user, so the probe stays covert. Screen Recording,
// Accessibility, Camera and Microphone cannot be probed without attempting the
// capability itself, which WOULD prompt, so they are reported "unknown".
func tccProbe() *TCCReport {
	fda, method := probeFullDiskAccess()

	perms := []TCCPermission{
		{Name: "Full Disk Access", Status: fda, Method: method},
		{Name: "Screen Recording", Status: "unknown", Method: "not probed — a real check triggers a consent prompt"},
		{Name: "Accessibility", Status: "unknown", Method: "not probed — a real check triggers a consent prompt"},
		{Name: "Camera", Status: "unknown", Method: "not probed — a real check triggers a consent prompt"},
		{Name: "Microphone", Status: "unknown", Method: "not probed — a real check triggers a consent prompt"},
	}

	gates := buildGates(map[string]string{"Full Disk Access": fda})

	notes := []string{
		"Only Full Disk Access is probed (a denied open is a silent EPERM — no user prompt). All others are statically mapped and reported \"unknown\" because probing them would prompt the user.",
		"\"unknown\" means the gated operation will either fail or trigger a consent prompt if attempted — never read it as \"safe\".",
	}

	return &TCCReport{
		Supported:   true,
		Permissions: perms,
		Gates:       gates,
		Notes:       notes,
	}
}

// probeFullDiskAccess attempts to read a TCC-protected file. The user TCC.db
// (~/Library/Application Support/com.apple.TCC/TCC.db) is only readable with
// FDA, so a successful 1-byte read ⇒ granted, a permission error ⇒ denied. If
// the file is simply absent (rare) we report "unknown" rather than guessing.
func probeFullDiskAccess() (status, method string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "unknown", "cannot resolve home directory"
	}
	target := filepath.Join(home, "Library", "Application Support", "com.apple.TCC", "TCC.db")

	f, err := os.Open(target)
	if err == nil {
		defer f.Close()
		// Opening succeeded; confirm we can actually read (belt-and-braces).
		var buf [1]byte
		_, rerr := f.Read(buf[:])
		if rerr != nil && errors.Is(rerr, fs.ErrPermission) {
			return "denied", "read of protected TCC.db returned EPERM"
		}
		// A successful open (with or without a benign EOF/empty read) is
		// sufficient evidence of Full Disk Access.
		return "granted", "read ~/Library/Application Support/com.apple.TCC/TCC.db"
	}
	if errors.Is(err, fs.ErrPermission) {
		return "denied", "open of protected TCC.db returned EPERM (no FDA)"
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "unknown", "TCC.db not present — cannot infer FDA state"
	}
	return "unknown", "open of TCC.db failed: " + err.Error()
}
