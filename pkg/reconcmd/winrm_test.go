package reconcmd

import (
	"context"
	"strings"
	"testing"
)

func TestWinRMCommandMetadata(t *testing.T) {
	c := NewWinRMCommand(nil)
	if c.Name() != "winrm" {
		t.Errorf("name = %q", c.Name())
	}
	if c.Description() == "" {
		t.Error("empty description")
	}
}

func TestWinRMCommandUsage(t *testing.T) {
	c := NewWinRMCommand(nil)
	// Too few args (no command) must error before any dial.
	if _, err := c.Execute(context.Background(), "host user secret"); err == nil {
		t.Error("expected usage error when no command is given")
	}
}

func TestWinRMCommandUnknownFlag(t *testing.T) {
	c := NewWinRMCommand(nil)
	// The unknown flag precedes the command, so it is parsed as a flag and must
	// error — without echoing the secret.
	_, err := c.Execute(context.Background(), "dc.corp.local admin S3cr3tP@ss --bogus whoami")
	if err == nil {
		t.Fatal("expected unknown-flag error")
	}
	if !strings.Contains(err.Error(), "--bogus") {
		t.Errorf("error should name the bad flag: %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: error message contains the password: %v", err)
	}
}

// PtH used to be refused offline as a documented rest-gap. It is now SUPPORTED
// (pkg/ntlmv2 + pkg/recon/winrm_pth.go), so the contract flips: an NT-hash secret
// must be ACCEPTED and carried into the dial — while still never leaking into any
// error. The dial itself fails here because the host does not exist, which is
// exactly the error we want to see instead of a capability refusal.
func TestWinRMCommandPassTheHashAccepted(t *testing.T) {
	c := NewWinRMCommand(nil)
	// The secretsdump "LM:NT" form an operator actually pastes.
	nt := "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
	_, err := c.Execute(context.Background(),
		"winrm-pth-nonexistent.invalid admin "+nt+" --timeout 1 whoami")
	if err != nil && strings.Contains(err.Error(), "pass-the-hash") {
		t.Fatalf("PtH must no longer be refused: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), nt) {
		t.Errorf("SECRET LEAK: error message contains the hash: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Errorf("SECRET LEAK: error message contains the NT half: %v", err)
	}
}

// HTTP Basic transmits the password itself, so a hash cannot satisfy it. That
// combination must fail fast and say why, rather than silently authenticating as
// nobody.
func TestWinRMCommandBasicRejectsPassTheHash(t *testing.T) {
	c := NewWinRMCommand(nil)
	nt := "31d6cfe0d16ae931b73c59d7e0c089c0"
	_, err := c.Execute(context.Background(),
		"dc.corp.local admin "+nt+" --https --basic whoami")
	if err == nil || !strings.Contains(err.Error(), "pass-the-hash") {
		t.Fatalf("--basic with a hash should be refused: %v", err)
	}
	if strings.Contains(err.Error(), nt) {
		t.Errorf("SECRET LEAK: error message contains the hash: %v", err)
	}
}

func TestWinRMCommandBasicRequiresHTTPS(t *testing.T) {
	c := NewWinRMCommand(nil)
	// --basic over plain HTTP must be rejected before any dial (cleartext creds).
	_, err := c.Execute(context.Background(), "dc admin S3cr3tP@ss --basic whoami")
	if err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("--basic without --https should be rejected: %v", err)
	}
	if strings.Contains(err.Error(), "S3cr3tP@ss") {
		t.Errorf("SECRET LEAK: %v", err)
	}
}

func TestWinRMCommandDashDashPassesCommandVerbatim(t *testing.T) {
	c := NewWinRMCommand(nil)
	// After `--`, a token starting with -- is part of the command, not a flag,
	// so it must NOT trigger the unknown-flag path. Pair with --basic (no --https)
	// so the executor errors offline, before any dial — keeping the test hermetic.
	_, err := c.Execute(context.Background(), "dc admin pw --basic -- Get-Item --force")
	if err == nil {
		t.Fatal("expected the offline --basic/HTTPS guard to fire")
	}
	if strings.Contains(err.Error(), "unknown flag") {
		t.Errorf("command token after -- must not be parsed as a flag: %v", err)
	}
}

func TestWinRMCommandNoCommandAfterFlags(t *testing.T) {
	c := NewWinRMCommand(nil)
	_, err := c.Execute(context.Background(), "dc admin pw --https --shell powershell")
	if err == nil || !strings.Contains(err.Error(), "no command") {
		t.Fatalf("expected 'no command' error, got %v", err)
	}
}

// Kerberos flag parsing: --kerberos is explicit, and naming any Kerberos-only
// option (realm/kdc/spn/ccache/keytab) implies it, so an operator who supplies a
// realm does not also have to remember the mode switch.
func TestWinRMCommandKerberosFlags(t *testing.T) {
	c := NewWinRMCommand(nil)
	// A realm without a credential source must fail in krbauth's validation —
	// which proves the Kerberos path was selected and reached.
	_, err := c.Execute(context.Background(),
		"dc01.corp.local svc_admin - --realm CORP.LOCAL --kdc 10.0.0.1 --timeout 1 whoami")
	if err == nil {
		t.Fatal("expected an error: no credential source was given")
	}
	if !strings.Contains(err.Error(), "credential source") && !strings.Contains(err.Error(), "krbauth") {
		t.Errorf("error should come from the Kerberos path, got: %v", err)
	}
}

// --kerberos and --basic are mutually exclusive and must be refused offline.
func TestWinRMCommandKerberosRejectsBasic(t *testing.T) {
	c := NewWinRMCommand(nil)
	_, err := c.Execute(context.Background(),
		"dc01.corp.local u p --https --basic --kerberos whoami")
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("err = %v, want a mutual-exclusion error", err)
	}
}

// The Kerberos flags must not swallow the command, and the secret must not leak.
func TestWinRMCommandKerberosKeepsCommandAndHidesSecret(t *testing.T) {
	c := NewWinRMCommand(nil)
	nt := "31d6cfe0d16ae931b73c59d7e0c089c0"
	_, err := c.Execute(context.Background(),
		"dc01.invalid svc "+nt+" --kerberos --realm CORP.LOCAL --kdc 127.0.0.1:1 --timeout 1 -- whoami /all")
	if err != nil && strings.Contains(err.Error(), nt) {
		t.Errorf("SECRET LEAK: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "no command given") {
		t.Errorf("the Kerberos flags swallowed the command: %v", err)
	}
}
