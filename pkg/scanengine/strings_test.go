package scanengine

import "testing"

// Indicator extraction is deliberately noisy but must not be WRONG about the
// easy cases: a URL is a URL, and 999.1.1.1 is not an IP.
func TestExtractIndicators(t *testing.T) {
	text := []byte("connect to https://c2.example.com/gate.php from 203.0.113.7 " +
		"and HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run " +
		"staged at C:\\Users\\Public\\a.exe")
	ascii, wide := extractStrings(text)
	in := extractIndicators(ascii, wide)

	if len(in.URLs) == 0 || in.URLs[0] != "https://c2.example.com/gate.php" {
		t.Errorf("URLs = %v, want the https URL", in.URLs)
	}
	if !contains(in.IPs, "203.0.113.7") {
		t.Errorf("IPs = %v, want 203.0.113.7", in.IPs)
	}
	foundReg := false
	for _, r := range in.RegistryKeys {
		if r == `hklm\software\microsoft\windows\currentversion\run` {
			foundReg = true
		}
	}
	if !foundReg {
		t.Errorf("registry keys = %v, want the HKLM Run key (lowercased)", in.RegistryKeys)
	}
	if len(in.Paths) == 0 {
		t.Errorf("paths = %v, want the C:\\... path", in.Paths)
	}
}

func TestValidIPv4RejectsOutOfRange(t *testing.T) {
	ok := []string{"1.2.3.4", "203.0.113.7", "10.0.0.1"}
	bad := []string{"999.1.1.1", "1.2.3", "1.2.3.4.5", "1.2.3.256", "0.0.0.0", "255.255.255.255", "1.2.3.a"}
	for _, s := range ok {
		if !validIPv4(s) {
			t.Errorf("validIPv4(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if validIPv4(s) {
			t.Errorf("validIPv4(%q) = true, want false", s)
		}
	}
}

// Wide (UTF-16LE) strings must be recovered; a PowerShell -enc payload stores its
// commands that way and an ASCII-only scan would miss them.
func TestExtractStringsReadsWide(t *testing.T) {
	wide := toWide([]byte("Invoke-Mimikatz"))
	ascii, wideStrs := extractStrings(wide)
	_ = ascii
	if !contains(wideStrs, "Invoke-Mimikatz") {
		t.Errorf("wide strings = %v, want Invoke-Mimikatz", wideStrs)
	}
}
