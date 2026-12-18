//go:build !nocap_lateral

package command

import (
	"encoding/hex"
	"testing"
)

func TestParseSMBArgs(t *testing.T) {
	ntHex := "aad3b435b51404eeaad3b435b51404ee"
	ntBytes, _ := hex.DecodeString(ntHex)

	t.Run("minimal-shares", func(t *testing.T) {
		a, err := parseSMBArgs("shares 10.0.0.5 alice Sup3r!")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if a.action != "shares" || a.host != "10.0.0.5" || a.port != 445 {
			t.Fatalf("got %+v", a)
		}
		if a.creds.User != "alice" || a.creds.Password != "Sup3r!" || a.creds.Hash != nil {
			t.Fatalf("creds wrong: %+v", a.creds)
		}
	})

	t.Run("inline-port", func(t *testing.T) {
		a, err := parseSMBArgs("ls fileserver:4457 bob - --share loot --path sub/dir")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if a.host != "fileserver" || a.port != 4457 {
			t.Fatalf("host/port = %s:%d, want fileserver:4457", a.host, a.port)
		}
		if a.share != "loot" || a.path != "sub/dir" {
			t.Fatalf("share/path = %q/%q", a.share, a.path)
		}
		// "-" is a null session: no password, no hash.
		if a.creds.Password != "" || a.creds.Hash != nil {
			t.Fatalf("null session should carry no secret: %+v", a.creds)
		}
	})

	t.Run("pass-the-hash-positional", func(t *testing.T) {
		a, err := parseSMBArgs("info dc01 administrator " + ntHex + " --domain CORP")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if string(a.creds.Hash) != string(ntBytes) || a.creds.Password != "" {
			t.Fatalf("PtH not parsed: %+v", a.creds)
		}
		if a.creds.Domain != "CORP" {
			t.Fatalf("domain = %q", a.creds.Domain)
		}
	})

	t.Run("hash-flag-overrides", func(t *testing.T) {
		a, err := parseSMBArgs("info dc01 administrator placeholder --hash " + ntHex)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if string(a.creds.Hash) != string(ntBytes) || a.creds.Password != "" {
			t.Fatalf("--hash should override to PtH: %+v", a.creds)
		}
	})

	t.Run("windows-path-normalised", func(t *testing.T) {
		a, err := parseSMBArgs(`cat host user pw --share C$ --path \Windows\Temp\x.txt`)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if a.path != "Windows/Temp/x.txt" {
			t.Fatalf("path = %q, want Windows/Temp/x.txt", a.path)
		}
	})

	t.Run("recursive-and-scope", func(t *testing.T) {
		a, err := parseSMBArgs("rmdir host user pw --share s --path d --recursive --scope 10.0.0.0/24,fs.corp")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if !a.recursive {
			t.Fatal("--recursive not set")
		}
		if a.scopeCSV != "10.0.0.0/24,fs.corp" {
			t.Fatalf("scope = %q", a.scopeCSV)
		}
	})

	t.Run("too-few-args", func(t *testing.T) {
		if _, err := parseSMBArgs("shares 10.0.0.5 alice"); err == nil {
			t.Fatal("expected usage error for <4 tokens")
		}
	})

	t.Run("unknown-flag", func(t *testing.T) {
		if _, err := parseSMBArgs("shares h u p --bogus x"); err == nil {
			t.Fatal("expected error for unknown flag")
		}
	})
}

func TestSMBScopeGuard(t *testing.T) {
	// Empty scope: nil guard + a warning (warnings-not-refusals).
	g, warn, err := smbScopeGuard("")
	if err != nil {
		t.Fatalf("empty scope should not error: %v", err)
	}
	if g != nil {
		t.Fatal("empty scope should yield a nil guard")
	}
	if warn == "" {
		t.Fatal("empty scope should carry a warning")
	}

	// Configured scope: default-deny guard, no warning.
	g, warn, err = smbScopeGuard("10.0.0.0/24, fs.corp")
	if err != nil {
		t.Fatalf("valid scope: %v", err)
	}
	if g == nil || warn != "" {
		t.Fatalf("configured scope should give a guard and no warning (g=%v warn=%q)", g, warn)
	}
	if !g.Allows("10.0.0.9") || g.Allows("10.9.9.9") {
		t.Fatal("guard allowlist wrong")
	}
}
