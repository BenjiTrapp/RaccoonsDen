package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratedTokenIsUsableAndUnique(t *testing.T) {
	a, err := New(false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(false, "", "")
	if err != nil {
		t.Fatal(err)
	}

	if a.Token() == "" {
		t.Fatal("no token was generated")
	}
	if len(a.Token()) < 40 {
		t.Errorf("token is only %d characters; 32 random bytes should be longer",
			len(a.Token()))
	}
	if a.Token() == b.Token() {
		t.Error("two guards generated the same token")
	}
	// A token that ends up in a URL must survive it unescaped.
	if strings.ContainsAny(a.Token(), "+/=&?#% ") {
		t.Errorf("token %q contains characters that need URL escaping", a.Token())
	}
}

func TestCheck(t *testing.T) {
	g, err := New(false, "correct-horse", "")
	if err != nil {
		t.Fatal(err)
	}

	if !g.Check("correct-horse") {
		t.Error("the correct token was rejected")
	}
	for _, bad := range []string{"", "wrong", "correct-hors", "correct-horsee",
		"CORRECT-HORSE", " correct-horse"} {
		if g.Check(bad) {
			t.Errorf("token %q was accepted", bad)
		}
	}
}

func TestDisabledAcceptsAnything(t *testing.T) {
	g, err := New(true, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !g.Disabled() {
		t.Error("Disabled() is false after New(true, ...)")
	}
	if !g.Check("") || !g.Check("anything") {
		t.Error("a disabled guard rejected something")
	}
	if g.Token() != "" {
		t.Error("a disabled guard reported a token")
	}
}

// Asking for both no authentication and a specific token cannot be what the
// operator meant, so it is an error rather than a silent preference.
func TestDisabledWithTokenIsRejected(t *testing.T) {
	if _, err := New(true, "some-token", ""); err == nil {
		t.Error("-no-auth together with -token was accepted")
	}
	if _, err := New(true, "", "/tmp/x"); err == nil {
		t.Error("-no-auth together with -token-file was accepted")
	}
	if _, err := New(false, "tok", "/tmp/x"); err == nil {
		t.Error("-token together with -token-file was accepted")
	}
}

// The token file is the whole secret, so its mode matters as much as its
// contents.
func TestTokenFileIsCreatedPrivateAndReused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")

	first, err := New(false, "", path)
	if err != nil {
		t.Fatal(err)
	}
	if first.Token() == "" {
		t.Fatal("no token was written")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("token file mode is %04o, want 0600", mode)
	}

	// A restart must reuse it, otherwise every restart invalidates the URL the
	// operator has open and every agent command line they have saved.
	second, err := New(false, "", path)
	if err != nil {
		t.Fatal(err)
	}
	if second.Token() != first.Token() {
		t.Error("the token changed on the second start")
	}
}

func TestTokenFileWithTrailingWhitespaceIsTrimmed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("  padded-token \n\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	g, err := New(false, "", path)
	if err != nil {
		t.Fatal(err)
	}
	if g.Token() != "padded-token" {
		t.Errorf("token = %q, want the trimmed value", g.Token())
	}
	if !g.Check("padded-token") {
		t.Error("the trimmed token does not validate")
	}
}

func TestEmptyTokenFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("\n  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(false, "", path); err == nil {
		t.Error("an empty token file was accepted, which would authenticate nobody")
	}
}
