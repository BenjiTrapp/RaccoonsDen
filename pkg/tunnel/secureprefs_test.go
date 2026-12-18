package tunnel

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// prefMAC must match Chromium's PrefHashCalculator exactly:
// HexEncodeUpper(HMAC_SHA256(seed, deviceID + path + jsonwriter(value))).
func TestPrefMACMatchesReference(t *testing.T) {
	cfg := PrefHashConfig{Seed: []byte("test-seed"), DeviceID: "SID-123"}

	// Hand-compute the expected MAC the same way the implementation should.
	path := "extensions.ui.developer_mode"
	valueJSON := "true" // bool true → JSONWriter "true"
	msg := cfg.DeviceID + path + valueJSON
	mac := hmac.New(sha256.New, cfg.Seed)
	mac.Write([]byte(msg))
	want := strings.ToUpper(fmt.Sprintf("%x", mac.Sum(nil)))

	got, err := cfg.prefMAC(path, true)
	if err != nil {
		t.Fatalf("prefMAC: %v", err)
	}
	if got != want {
		t.Errorf("prefMAC = %q, want %q", got, want)
	}
	// MACs are uppercase hex (Chrome uses base::HexEncode).
	if got != strings.ToUpper(got) {
		t.Errorf("MAC must be uppercase hex: %q", got)
	}
}

// A nil value contributes nothing to the message (pref-absent case).
func TestPrefMACNilValue(t *testing.T) {
	cfg := PrefHashConfig{}
	got, err := cfg.prefMAC("some.path", nil)
	if err != nil {
		t.Fatalf("prefMAC nil: %v", err)
	}
	mac := hmac.New(sha256.New, nil)
	mac.Write([]byte("some.path"))
	want := strings.ToUpper(fmt.Sprintf("%x", mac.Sum(nil)))
	if got != want {
		t.Errorf("nil-value MAC = %q, want %q", got, want)
	}
}

// chromeJSON emits compact, sorted-key, non-HTML-escaped JSON with no trailing
// newline (matching base::JSONWriter for the pref shapes we touch).
func TestChromeJSON(t *testing.T) {
	v := map[string]interface{}{
		"b": "x<y>",
		"a": true,
	}
	out, err := chromeJSON(v)
	if err != nil {
		t.Fatalf("chromeJSON: %v", err)
	}
	got := string(out)
	want := `{"a":true,"b":"x<y>"}` // sorted keys, '<' '>' NOT escaped
	if got != want {
		t.Errorf("chromeJSON = %q, want %q", got, want)
	}
	if strings.HasSuffix(got, "\n") {
		t.Errorf("chromeJSON must not have trailing newline")
	}
}

// SetTrackedPref sets the value, its MAC, and refreshes super_mac consistently.
func TestSetTrackedPrefRoundtrip(t *testing.T) {
	cfg := PrefHashConfig{Seed: []byte("seed"), DeviceID: "dev"}
	doc := map[string]interface{}{}

	if err := cfg.SetTrackedPref(doc, "extensions.ui.developer_mode", true); err != nil {
		t.Fatalf("SetTrackedPref: %v", err)
	}

	// The value is set.
	if v, ok := getPath(doc, "extensions.ui.developer_mode"); !ok || v != true {
		t.Errorf("value not set: %v (ok=%v)", v, ok)
	}
	// A MAC is stored at protection.macs.<path>.
	macVal, ok := getPath(doc, "protection.macs.extensions.ui.developer_mode")
	if !ok {
		t.Fatalf("per-pref MAC missing")
	}
	wantMac, _ := cfg.prefMAC("extensions.ui.developer_mode", true)
	if macVal != wantMac {
		t.Errorf("stored MAC = %v, want %v", macVal, wantMac)
	}
	// super_mac equals a fresh super-MAC over the macs dict.
	macsDict, _ := getPath(doc, "protection.macs")
	wantSuper, _ := cfg.superMAC(macsDict)
	superVal, ok := getPath(doc, "protection.super_mac")
	if !ok || superVal != wantSuper {
		t.Errorf("super_mac = %v, want %v", superVal, wantSuper)
	}
}

// SnoozeDevModeWarning writes the far-future sentinel at the expected path.
func TestSnoozeDevModeWarning(t *testing.T) {
	doc := map[string]interface{}{}
	SnoozeDevModeWarning(doc)
	v, ok := getPath(doc, "extensions.ui.dev_mode_warning_snooze_end_time")
	if !ok || v != DevModeWarningSnoozeSentinel {
		t.Errorf("snooze not set: %v (ok=%v)", v, ok)
	}
}

// backupFile preserves the FIRST pristine copy and never clobbers it on re-run.
func TestBackupFilePreservesPristine(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "Preferences")
	if err := os.WriteFile(src, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}

	bak, err := backupFile(src, "raccbak")
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	// Mutate source, back up again → backup must still be the pristine original.
	if err := os.WriteFile(src, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := backupFile(src, "raccbak"); err != nil {
		t.Fatalf("second backup: %v", err)
	}
	data, _ := os.ReadFile(bak)
	if string(data) != "original" {
		t.Errorf("backup clobbered: got %q, want %q", data, "original")
	}
}

// RevertProfile restores backups and removes the backup files afterward.
func TestRevertProfile(t *testing.T) {
	userDataDir := t.TempDir()
	profDir := filepath.Join(userDataDir, DefaultProfileName)
	if err := os.MkdirAll(profDir, 0700); err != nil {
		t.Fatal(err)
	}
	prefsPath, securePrefsPath := ProfilePaths(userDataDir, "")

	for _, p := range []string{prefsPath, securePrefsPath} {
		if err := os.WriteFile(p, []byte("live"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p+".raccbak", []byte("pristine"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	if err := RevertProfile(userDataDir, "", "raccbak"); err != nil {
		t.Fatalf("revert: %v", err)
	}
	for _, p := range []string{prefsPath, securePrefsPath} {
		data, _ := os.ReadFile(p)
		if string(data) != "pristine" {
			t.Errorf("%s not restored: %q", filepath.Base(p), data)
		}
		if _, err := os.Stat(p + ".raccbak"); !os.IsNotExist(err) {
			t.Errorf("backup for %s should be removed after revert", filepath.Base(p))
		}
	}
}

func TestParseProfileMode(t *testing.T) {
	cases := map[string]ProfileMode{
		"":     ProfileModeAuto,
		"auto": ProfileModeAuto,
		"temp": ProfileModeTemp,
		"real": ProfileModeReal,
	}
	for in, want := range cases {
		got, err := ParseProfileMode(in)
		if err != nil || got != want {
			t.Errorf("ParseProfileMode(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseProfileMode("bogus"); err == nil {
		t.Errorf("bogus mode should error")
	}
}
