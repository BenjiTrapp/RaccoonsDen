package recon

import "testing"

func TestNormalizeProcName(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\Windows Defender\MsMpEng.exe`: "msmpeng",
		`/opt/CrowdStrike/falcon-sensor`:                "falcon-sensor",
		`MsMpEng.EXE`:                                   "msmpeng",
		`csfalconservice`:                               "csfalconservice",
		`  /usr/sbin/auditd  `:                          "auditd",
		``:                                              "",
		`   `:                                           "",
	}
	for in, want := range cases {
		if got := normalizeProcName(in); got != want {
			t.Errorf("normalizeProcName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyProcesses(t *testing.T) {
	procs := []string{
		`C:\Windows\System32\svchost.exe`, // noise, no match
		`C:\Program Files\Windows Defender\MsMpEng.exe`,
		`/usr/bin/CSFalconService`, // path + case → csfalconservice
		"bash",
		"coreserviceshell", // long name — must match (no comm truncation)
	}
	got := ClassifyProcesses(procs)
	if len(got) != 3 {
		t.Fatalf("got %d products, want 3: %+v", len(got), got)
	}
	// Sorted by Name: CrowdStrike Falcon, Microsoft Defender, Trend Micro Apex One
	wantNames := []string{"CrowdStrike Falcon", "Microsoft Defender", "Trend Micro Apex One"}
	for i, w := range wantNames {
		if got[i].Name != w {
			t.Errorf("product[%d].Name = %q, want %q", i, got[i].Name, w)
		}
		if !got[i].Running {
			t.Errorf("product[%d] (%s) Running = false, want true", i, got[i].Name)
		}
	}
	if got[0].Type != "edr" || got[0].RiskLevel != "high" {
		t.Errorf("CrowdStrike classified as type=%q risk=%q, want edr/high", got[0].Type, got[0].RiskLevel)
	}
	if got[1].Type != "av" || got[1].RiskLevel != "medium" {
		t.Errorf("Defender classified as type=%q risk=%q, want av/medium", got[1].Type, got[1].RiskLevel)
	}
}

func TestClassifyProcesses_Dedup(t *testing.T) {
	// Two distinct CrowdStrike process signatures → a single product entry.
	got := ClassifyProcesses([]string{"csfalconservice", "csfalconcontainer", "falconsensor"})
	if len(got) != 1 {
		t.Fatalf("got %d products, want 1 (deduped): %+v", len(got), got)
	}
	if got[0].Name != "CrowdStrike Falcon" {
		t.Errorf("Name = %q, want CrowdStrike Falcon", got[0].Name)
	}
}

func TestClassifyProcesses_NoMatch(t *testing.T) {
	got := ClassifyProcesses([]string{"bash", "sshd", "systemd", ""})
	if len(got) != 0 {
		t.Errorf("got %d products, want 0: %+v", len(got), got)
	}
}

// TestClassifyProcesses_MacOS exercises the mac-4 signatures using the full
// `ps -o comm=` executable PATHS the darwin enumerator produces, including a
// space-containing bundle path (Little Snitch) that only matches because the
// darwin path uses `comm` (untruncated, spaces preserved).
func TestClassifyProcesses_MacOS(t *testing.T) {
	procs := []string{
		"/usr/libexec/endpointsecurityd", // Apple built-in ES host — must NOT flag
		"/Applications/JamfProtect.app/Contents/MacOS/JamfProtect",
		"/Library/Little Snitch/Little Snitch Daemon.app/Contents/MacOS/Little Snitch Daemon",
		"/Library/Objective-See/LuLu/LuLu.app/Contents/MacOS/LuLu",
		"/Library/SystemExtensions/…/com.google.santa.daemon.systemextension/Contents/MacOS/santad",
		"/usr/sbin/mDNSResponder", // noise
	}
	got := ClassifyProcesses(procs)
	names := map[string]bool{}
	for _, p := range got {
		names[p.Name] = true
	}
	for _, want := range []string{"Jamf Protect", "Little Snitch (firewall)", "LuLu (Objective-See firewall)", "Santa (binary allowlisting)"} {
		if !names[want] {
			t.Errorf("expected %q to be detected; got %+v", want, got)
		}
	}
	// endpointsecurityd is the OS ES framework host — flagging it would be a
	// guaranteed false positive on every modern macOS.
	for _, p := range got {
		if p.Name == "endpointsecurityd" || p.Type == "" {
			t.Errorf("unexpected/invalid detection: %+v", p)
		}
	}
	if len(got) != 4 {
		t.Errorf("got %d products, want 4: %+v", len(got), got)
	}
}

// TestSignatureKeysNormalized guards the invariant that every signature key is
// already in the canonical (normalized) form ClassifyProcesses compares
// against — otherwise a key could never match a real process.
func TestSignatureKeysNormalized(t *testing.T) {
	for key := range knownProcessSignatures {
		if n := normalizeProcName(key); n != key {
			t.Errorf("signature key %q is not normalized (normalizeProcName → %q)", key, n)
		}
	}
}
