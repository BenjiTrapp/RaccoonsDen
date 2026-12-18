package lateral

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestNewScopeGuard_DefaultDeny(t *testing.T) {
	if _, err := NewScopeGuard(nil); err == nil {
		t.Error("empty scope must be an error (default-deny)")
	}
	if _, err := NewScopeGuard([]string{"", "  "}); err == nil {
		t.Error("blank-only scope must be an error")
	}
	if _, err := NewScopeGuard([]string{"*.internal"}); err == nil {
		t.Error("wildcard scope entry must be rejected")
	}
	if _, err := NewScopeGuard([]string{"10.0.0.0/999"}); err == nil {
		t.Error("bad CIDR must be an error")
	}
}

func TestScopeGuard_Allows(t *testing.T) {
	g, err := NewScopeGuard([]string{"10.0.0.0/24", "192.168.5.7", "web.internal"})
	if err != nil {
		t.Fatalf("NewScopeGuard: %v", err)
	}
	cases := map[string]bool{
		"10.0.0.5":        true,  // in CIDR
		"10.0.0.5:2222":   true,  // in CIDR, with port
		"10.0.1.5":        false, // outside CIDR
		"192.168.5.7":     true,  // literal host
		"192.168.5.8":     false, // not listed
		"web.internal":    true,  // literal hostname
		"web.internal:22": true,  // literal hostname with port
		"other.internal":  false, // hostname not listed → deny
		"WEB.INTERNAL":    true,  // case-insensitive
	}
	for target, want := range cases {
		if got := g.Allows(target); got != want {
			t.Errorf("Allows(%q) = %v, want %v", target, got, want)
		}
	}
}

func TestDeploy_RefusesOutOfScope(t *testing.T) {
	// A target outside the allowlist must be refused BEFORE any connection.
	_, err := Deploy(context.Background(), DeployOptions{
		Host:   "203.0.113.9",
		User:   "root",
		Secret: "pw",
		Scope:  []string{"10.0.0.0/24"},
	})
	if err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("want out-of-scope refusal, got %v", err)
	}
}

func TestDeploy_RequiresScope(t *testing.T) {
	_, err := Deploy(context.Background(), DeployOptions{
		Host:   "10.0.0.5",
		User:   "root",
		Secret: "pw",
		Scope:  nil,
	})
	if err == nil {
		t.Fatal("deploy without scope must error (default-deny)")
	}
}

func TestPropagateArgs_PreservesPSK_DropsIdentity(t *testing.T) {
	in := []string{
		"-psk", "s3cr3t",
		"-bootstrap", "/ip4/1.2.3.4/tcp/4001/p2p/Qm...",
		"-identity", "/var/lib/id.key",
		"--tls-mimic", "chrome",
		"-identity=/other/id.key",
	}
	got := propagateArgs(in)
	want := []string{
		"-psk", "s3cr3t",
		"-bootstrap", "/ip4/1.2.3.4/tcp/4001/p2p/Qm...",
		"--tls-mimic", "chrome",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("propagateArgs = %v, want %v", got, want)
	}
	// PSK must survive — it is what lets the copy join the same mesh.
	if !contains(got, "-psk") {
		t.Error("propagateArgs dropped -psk")
	}
	// identity must be gone (both the space form and the =form).
	for _, a := range got {
		if strings.Contains(a, "identity") {
			t.Errorf("propagateArgs kept an identity flag: %q", a)
		}
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"/tmp/x":       "'/tmp/x'",
		"a b":          "'a b'",
		"it's":         `'it'\''s'`,
		"/dev/shm/.c1": "'/dev/shm/.c1'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRemoteName_NoFrameworkString(t *testing.T) {
	n := remoteName()
	if strings.Contains(strings.ToLower(n), "rascal") || strings.Contains(strings.ToLower(n), "raccoon") {
		t.Errorf("remoteName leaks a framework-identifying string: %q", n)
	}
	if !strings.HasPrefix(n, ".") {
		t.Errorf("remoteName should be a hidden dotfile: %q", n)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
