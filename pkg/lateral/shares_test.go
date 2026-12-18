package lateral

import (
	"encoding/hex"
	"testing"
)

func TestParseSMBSecret(t *testing.T) {
	ntHex := "aad3b435b51404eeaad3b435b51404ee" // 32 hex chars
	ntBytes, _ := hex.DecodeString(ntHex)

	cases := []struct {
		name     string
		in       string
		wantPass string
		wantHash []byte
	}{
		{"plaintext", "Sup3rSecret!", "Sup3rSecret!", nil},
		{"nt-hash", ntHex, "", ntBytes},
		{"lm:nt", "aad3b435b51404eeaad3b435b51404ee:" + ntHex, "", ntBytes},
		{"dash-null-session", "-", "", nil},
		{"empty", "", "", nil},
		{"not-a-hash-has-colon", "domain:pass", "domain:pass", nil},
		{"short-hex-is-password", "abcdef", "abcdef", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pass, hash := ParseSMBSecret(c.in)
			if pass != c.wantPass {
				t.Errorf("password = %q, want %q", pass, c.wantPass)
			}
			if string(hash) != string(c.wantHash) {
				t.Errorf("hash = %x, want %x", hash, c.wantHash)
			}
		})
	}
}

func TestMatchName(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"", "anything.txt", true},              // empty matches all
		{"*.kdbx", "secrets.KDBX", true},        // glob, case-insensitive
		{"*.kdbx", "secrets.txt", false},        // glob no match
		{"pass", "unattend-password.xml", true}, // substring
		{"PASS", "my_password", true},           // substring, case-insensitive
		{"id_rsa", "authorized_keys", false},    // substring no match
		{"file?.dat", "file7.dat", true},        // single-char glob
		{"[ab]*.log", "app.log", true},          // char class
		{"[ab]*.log", "web.log", false},
	}
	for _, c := range cases {
		if got := matchName(c.pattern, c.name); got != c.want {
			t.Errorf("matchName(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestCleanDirAndRelJoin(t *testing.T) {
	dirCases := map[string]string{
		"":              ".",
		".":             ".",
		"/":             ".",
		"\\Users":       "Users",
		"Users/Public/": "Users/Public",
		"a\\b\\c":       "a/b/c",
	}
	for in, want := range dirCases {
		if got := cleanDir(in); got != want {
			t.Errorf("cleanDir(%q) = %q, want %q", in, got, want)
		}
	}

	relCases := []struct{ dir, name, want string }{
		{"", "file.txt", "file.txt"},
		{".", "file.txt", "file.txt"},
		{"sub", "file.txt", "sub/file.txt"},
		{"\\a\\b", "c.txt", "a/b/c.txt"},
	}
	for _, c := range relCases {
		if got := relJoin(c.dir, c.name); got != c.want {
			t.Errorf("relJoin(%q, %q) = %q, want %q", c.dir, c.name, got, c.want)
		}
	}
}

func TestIsSkippableShare(t *testing.T) {
	if !isSkippableShare("IPC$") || !isSkippableShare("ipc$") {
		t.Error("IPC$ should be skippable (case-insensitive)")
	}
	for _, s := range []string{"C$", "ADMIN$", "SYSVOL", "Public"} {
		if isSkippableShare(s) {
			t.Errorf("%s should not be skippable", s)
		}
	}
}

// TestScopeAllows verifies the write/destructive SMB gate: a nil guard permits
// (warnings-not-refusals; the command layer warns), while a configured guard is
// default-deny — only listed hosts / CIDRs pass.
func TestScopeAllows(t *testing.T) {
	if err := scopeAllows(nil, "10.9.9.9"); err != nil {
		t.Errorf("nil guard should permit (command layer warns), got %v", err)
	}
	g, err := NewScopeGuard([]string{"10.0.0.0/24", "fileserver.corp"})
	if err != nil {
		t.Fatalf("NewScopeGuard: %v", err)
	}
	if err := scopeAllows(g, "10.0.0.5"); err != nil {
		t.Errorf("in-CIDR host should pass, got %v", err)
	}
	if err := scopeAllows(g, "fileserver.corp"); err != nil {
		t.Errorf("listed host should pass, got %v", err)
	}
	if err := scopeAllows(g, "10.0.1.5"); err == nil {
		t.Error("out-of-scope IP should be denied (default-deny)")
	}
	if err := scopeAllows(g, "evil.example"); err == nil {
		t.Error("unlisted host should be denied (default-deny)")
	}
}

func TestIsNTHash(t *testing.T) {
	if !isNTHash("aad3b435b51404eeaad3b435b51404ee") {
		t.Error("valid 32-hex should be an NT hash")
	}
	if isNTHash("tooshort") || isNTHash("Sup3rSecret!!!!!!!!!!!!!!!!!!!!!!") /*32 non-hex*/ {
		t.Error("non-hex / wrong-length should not be an NT hash")
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
	}{
		{"10.0.0.5", "10.0.0.5", 445},
		{"10.0.0.5:139", "10.0.0.5", 139},
		{"host.corp", "host.corp", 445},
		{"[::1]:139", "::1", 139},
		{"fe80::1", "fe80::1", 445},
		{"host:notaport", "host:notaport", 445},
	}
	for _, c := range cases {
		h, p := SplitHostPort(c.in, 445)
		if h != c.wantHost || p != c.wantPort {
			t.Errorf("SplitHostPort(%q) = %q,%d want %q,%d: spray and smb would dial a different host or port than the operator wrote", c.in, h, p, c.wantHost, c.wantPort)
		}
	}
}
