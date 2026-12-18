package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestThePeerRideProfileCarriesTheWebRTCPolicyBeforeTheBrowserStarts pins the
// order riderLaunch must keep: the fake browser copies Default/Preferences the
// moment it is started, so a policy written after the start (or never) is seen
// as missing. The real-Chrome check that the policy works is
// TestAgainstRealChromeAPeerRideGathersNoICECandidates.
func TestThePeerRideProfileCarriesTheWebRTCPolicyBeforeTheBrowserStarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake browser is a shell script")
	}
	dir := t.TempDir()
	seen := filepath.Join(dir, "prefs-at-start")
	script := filepath.Join(dir, "fakebrowser")
	body := "#!/bin/sh\n" +
		"for a in \"$@\"; do case \"$a\" in --user-data-dir=*) p=\"${a#--user-data-dir=}\";; esac; done\n" +
		"cp \"$p/Default/Preferences\" '" + seen + "' 2>/dev/null\n" +
		"printf '" + strconv.Itoa(9222) + "\\n/devtools/browser/x\\n' > \"$p/DevToolsActivePort\"\n" +
		"exec sleep 60\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	_, proc, exited, err := riderLaunch(script, filepath.Join(dir, "rider", "x"), args)
	if err != nil {
		t.Fatal(err)
	}
	proc.Kill()
	<-exited
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatalf("the browser started with no Default/Preferences, so headless Chrome runs with WebRTC "+
			"unrestricted and a page can learn the operator's address: %v", err)
	}
	if got := riderPrefPolicy(t, b); got != "disable_non_proxied_udp" {
		t.Errorf("webrtc.ip_handling_policy at start = %q, want disable_non_proxied_udp: %s", got, b)
	}
	if _, ok := riderWebRTCPolicy(args); !ok {
		t.Error("the command-line flag was dropped; it is still what non-headless Chrome honours")
	}
}

func TestADirectRideIsNotGivenAWebRTCPolicy(t *testing.T) {
	script, _ := fakeBrowserScript(t, 9222)
	profile := filepath.Join(t.TempDir(), "rider", "d")
	_, proc, exited, err := riderLaunch(script, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	proc.Kill()
	<-exited
	if _, err := os.Stat(filepath.Join(profile, "Default", "Preferences")); err == nil {
		t.Error("a direct ride got a WebRTC policy it did not ask for")
	}
}

func TestTheWebRTCPolicyIsMergedIntoExistingPreferences(t *testing.T) {
	profile := t.TempDir()
	path := filepath.Join(profile, "Default", "Preferences")
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte(`{"profile":{"name":"kept"},"webrtc":{"other":1,"ip_handling_policy":"default"}}`), 0o600)
	if err := riderWriteWebRTCPref(profile, "disable_non_proxied_udp"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if got := riderPrefPolicy(t, b); got != "disable_non_proxied_udp" {
		t.Errorf("policy = %q: %s", got, b)
	}
	if !strings.Contains(string(b), `"kept"`) || !strings.Contains(string(b), `"other":1`) {
		t.Errorf("existing preferences were overwritten rather than merged: %s", b)
	}
}

func TestUnreadablePreferencesStopTheLaunchRatherThanBeingOverwritten(t *testing.T) {
	profile := t.TempDir()
	path := filepath.Join(profile, "Default", "Preferences")
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path, []byte("{not json"), 0o600)
	if err := riderWriteWebRTCPref(profile, "disable_non_proxied_udp"); err == nil {
		t.Error("preferences that are not JSON were accepted")
	}
	if b, _ := os.ReadFile(path); string(b) != "{not json" {
		t.Errorf("the file was rewritten: %q", b)
	}
}

func riderPrefPolicy(t *testing.T, b []byte) string {
	t.Helper()
	var p struct {
		WebRTC struct {
			Policy string `json:"ip_handling_policy"`
		} `json:"webrtc"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("preferences are not JSON: %v: %s", err, b)
	}
	return p.WebRTC.Policy
}
