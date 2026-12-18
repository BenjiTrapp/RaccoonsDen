package harvest

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	cases := map[string]string{
		"":        "",
		"short":   "*****",
		"eightch": "*******", // 7 runes -> fully masked
	}
	for in, want := range cases {
		if got := mask(in); got != want {
			t.Errorf("mask(%q) = %q, want %q", in, got, want)
		}
	}
	// A long secret keeps only head/tail + length, never the middle.
	long := "AKIAIOSFODNN7EXAMPLE"
	got := mask(long)
	if strings.Contains(got, "IOSFODNN7") {
		t.Errorf("mask leaked the middle of the secret: %q", got)
	}
	if !strings.HasPrefix(got, "AKIA") {
		t.Errorf("mask should keep a recognizable prefix: %q", got)
	}
}

func TestLooksSecretName(t *testing.T) {
	yes := []string{"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "db_password", "ClientSecret", "API_KEY"}
	no := []string{"PATH", "HOME", "SSH_AUTH_SOCK", "TERM", "SHELL"}
	for _, n := range yes {
		if !looksSecretName(n) {
			t.Errorf("looksSecretName(%q) = false, want true", n)
		}
	}
	for _, n := range no {
		if looksSecretName(n) {
			t.Errorf("looksSecretName(%q) = true, want false", n)
		}
	}
}

func TestLineHasSecret(t *testing.T) {
	yes := []string{
		"export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI1234567890abcdEXAMPLE",
		"curl -u admin:hunter2 https://x",
		"ghp_0123456789abcdefghijklmnopqrstuvwxyz",
		"mysql -uroot -phunter2 db",
	}
	no := []string{
		"ls -la",
		"cd /tmp",
		"# a comment",
		"git status",
	}
	for _, l := range yes {
		if ok, _ := lineHasSecret(l); !ok {
			t.Errorf("lineHasSecret(%q) = false, want true", l)
		}
	}
	for _, l := range no {
		if ok, _ := lineHasSecret(l); ok {
			t.Errorf("lineHasSecret(%q) = true, want false", l)
		}
	}
}

func TestMaskLineDoesNotLeak(t *testing.T) {
	secret := "wJalrXUtnFEMI1234567890abcdEXAMPLE"
	line := "export AWS_SECRET_ACCESS_KEY=" + secret
	got := maskLine(line)
	if strings.Contains(got, secret) {
		t.Errorf("maskLine leaked the secret: %q", got)
	}
}

// setupHome points $HOME/$USERPROFILE at a temp dir and returns it.
func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
		// The Windows browser/registry collectors key off %APPDATA%, not HOME;
		// redirect it under the temp HOME so the planted stores (which the test
		// writes to home\AppData\Roaming) are the ones found — keeps the test
		// hermetic instead of reading the real roaming profile.
		t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	}
	t.Setenv("HOME", home)
	return home
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCollect_FileCore_RedactedByDefault(t *testing.T) {
	home := setupHome(t)

	secretKeyBody := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
	writeFile(t, filepath.Join(home, ".ssh", "id_ed25519"), secretKeyBody)
	writeFile(t, filepath.Join(home, ".ssh", "id_ed25519.pub"), "ssh-ed25519 AAAA nobody@host\n")
	writeFile(t, filepath.Join(home, ".ssh", "config"), "Host prod\n  HostName 10.0.0.9\n  User root\n")

	histSecret := "wJalrXUtnFEMI1234567890abcdEXAMPLE"
	writeFile(t, filepath.Join(home, ".bash_history"), "ls -la\nexport AWS_SECRET_ACCESS_KEY="+histSecret+"\ncd /tmp\n")

	awsSecret := "abcd1234secretaccesskeyEXAMPLE0987"
	writeFile(t, filepath.Join(home, ".aws", "credentials"),
		"[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key="+awsSecret+"\n")

	t.Setenv("MY_APP_TOKEN", "sup3rSecretTokenValue12345")

	res := Collect(context.Background(), Options{})

	if len(res.Findings) == 0 {
		t.Fatalf("expected findings, got none (errors: %v)", res.Errors)
	}
	if res.Full {
		t.Error("Result.Full should be false without Options.Full")
	}

	// No finding may carry Value in redacted mode, and no raw secret may appear
	// anywhere in the serialized findings.
	joined := ""
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if f.Value != "" {
			t.Errorf("finding %s/%s carries Value in redacted mode: %q", f.Collector, f.Type, f.Value)
		}
		joined += f.Collector + "|" + f.Type + "|" + f.Preview + "|" + f.Detail + "\n"
		seen[f.Collector] = true
	}
	for _, secret := range []string{histSecret, awsSecret, "sup3rSecretTokenValue12345"} {
		if strings.Contains(joined, secret) {
			t.Errorf("redacted findings leaked a raw secret %q", secret)
		}
	}

	for _, c := range []string{CollectorSSH, CollectorHistory, CollectorEnv, CollectorCloud} {
		if !seen[c] {
			t.Errorf("expected a finding from collector %q", c)
		}
	}

	// The .pub key must NOT be reported as a private key.
	for _, f := range res.Findings {
		if f.Collector == CollectorSSH && strings.HasSuffix(f.Path, ".pub") {
			t.Errorf("public key wrongly reported: %s", f.Path)
		}
	}
}

func TestCollect_Full_AttachesMaterialAndWarns(t *testing.T) {
	home := setupHome(t)
	awsSecret := "abcd1234secretaccesskeyEXAMPLE0987"
	writeFile(t, filepath.Join(home, ".aws", "credentials"),
		"[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\naws_secret_access_key="+awsSecret+"\n")

	res := Collect(context.Background(), Options{Full: true})
	if !res.Full {
		t.Error("Result.Full should be true")
	}
	if len(res.Warnings) == 0 {
		t.Error("Full mode must emit an OpSec warning")
	}
	found := false
	for _, f := range res.Findings {
		if f.Type == "aws_credentials" {
			found = true
			if !strings.Contains(f.Value, awsSecret) {
				t.Errorf("Full mode should attach the raw file; Value=%q", f.Value)
			}
			// Preview must still be redacted even in full mode.
			if strings.Contains(f.Preview, awsSecret) {
				t.Errorf("Preview leaked the secret in full mode: %q", f.Preview)
			}
		}
	}
	if !found {
		t.Error("expected aws_credentials finding")
	}
}

func TestCollect_LoudCollectorsAreOptIn(t *testing.T) {
	setupHome(t)

	// Without opt-in, no browser/registry warnings.
	res := Collect(context.Background(), Options{})
	for _, w := range res.Warnings {
		if strings.HasPrefix(w, "browser:") || strings.HasPrefix(w, "registry:") {
			t.Errorf("loud warning present without opt-in: %q", w)
		}
	}

	// With opt-in, both warnings appear.
	res = Collect(context.Background(), Options{Browser: true, Registry: true})
	var browser, registry bool
	for _, w := range res.Warnings {
		if strings.HasPrefix(w, "browser:") {
			browser = true
		}
		if strings.HasPrefix(w, "registry:") {
			registry = true
		}
	}
	if !browser {
		t.Error("expected a browser OpSec warning when Browser is enabled")
	}
	if !registry {
		t.Error("expected a registry OpSec warning when Registry is enabled")
	}

	// On non-Windows the registry collector must report a not-applicable error.
	if runtime.GOOS != "windows" {
		hasErr := false
		for _, e := range res.Errors {
			if strings.HasPrefix(e, "registry:") {
				hasErr = true
			}
		}
		if !hasErr {
			t.Errorf("expected a registry not-applicable error on %s; errors=%v", runtime.GOOS, res.Errors)
		}
	}
}

func TestCollect_EmptyHomeIsClean(t *testing.T) {
	setupHome(t) // empty temp home, nothing planted
	res := Collect(context.Background(), Options{})
	for _, f := range res.Findings {
		// Env may still surface real secrets from the test runner; only assert
		// file-based collectors found nothing under the empty home.
		if f.Collector == CollectorSSH || f.Collector == CollectorHistory || f.Collector == CollectorCloud {
			t.Errorf("unexpected file-based finding under empty home: %+v", f)
		}
	}
}
