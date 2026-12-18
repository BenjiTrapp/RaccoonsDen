//go:build darwin

package command

import (
	"strings"
	"testing"
)

// mac-6 OPSEC invariants for the macOS LaunchAgent persistence. These assert
// Unix-path shapes (filepath.Join yields "/" only on darwin), so they are
// gated to darwin — the install-dir/plist helpers only ever run on macOS. These lock the
// hardening in place so a future edit can't silently regress to the old
// com.apple.* / /usr/local/.security masquerade.

func TestDarwinLabel_NotAppleReserved(t *testing.T) {
	if strings.HasPrefix(darwinLabel, "com.apple.") {
		t.Errorf("darwinLabel %q is under Apple's reserved namespace — a com.apple.* "+
			"LaunchAgent pointing at a non-Apple-signed binary is an authority IOC", darwinLabel)
	}
}

func TestDarwinInstallDir_UserWritableNonHidden(t *testing.T) {
	t.Setenv("HOME", "/Users/tester")
	dir := darwinInstallDir()

	if !strings.HasPrefix(dir, "/Users/tester/") {
		t.Errorf("install dir %q not under the user's HOME (a user agent must not need root)", dir)
	}
	if strings.HasPrefix(dir, "/usr/local") || strings.HasPrefix(dir, "/Library") {
		t.Errorf("install dir %q is a system path (needs root; inconsistent with a user LaunchAgent)", dir)
	}
	// No hidden (dot-prefixed) path component — a dot-dir is a hiding tell.
	for _, comp := range strings.Split(strings.TrimPrefix(dir, "/Users/tester/"), "/") {
		if strings.HasPrefix(comp, ".") {
			t.Errorf("install dir %q contains a hidden component %q (IOC)", dir, comp)
		}
	}
}

func TestDarwinPlistPath_UserLaunchAgents(t *testing.T) {
	t.Setenv("HOME", "/Users/tester")
	p := darwinPlistPath()
	want := "/Users/tester/Library/LaunchAgents/" + darwinLabel + ".plist"
	if p != want {
		t.Errorf("plist path = %q, want %q", p, want)
	}
}

func TestDarwinPlistContent_ShapeAndArgs(t *testing.T) {
	target := "/Users/tester/Library/Application Support/SoftwareUpdate/SoftwareUpdateAgent"
	args := []string{"--psk-stripped-already", "--poll", "https://cdn.example"}
	got := darwinPlistContent(darwinLabel, target, args)

	for _, must := range []string{
		"<string>" + darwinLabel + "</string>",
		"<string>" + target + "</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
	} {
		if !strings.Contains(got, must) {
			t.Errorf("plist missing %q\n---\n%s", must, got)
		}
	}
	for _, a := range args {
		if !strings.Contains(got, "<string>"+a+"</string>") {
			t.Errorf("plist missing arg element for %q", a)
		}
	}
	// The rendered plist must contain ONLY what we passed — no leaked secret that
	// wasn't in args (sanitizeArgs is responsible for stripping upstream).
	if strings.Contains(got, "supersecret") {
		t.Error("plist contains a value that was never passed in args")
	}
}
