//go:build !nocap_relay

package command

import (
	"context"
	"strings"
	"testing"
)

func execRelay(t *testing.T, c *RelayCommand, args string) (string, error) {
	t.Helper()
	return c.Execute(context.Background(), args)
}

func TestRelayUsage(t *testing.T) {
	c := NewRelayCommand()
	out, err := execRelay(t, c, "")
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	for _, want := range []string{"capture start", "socks start", "--proto http|smb", "ldap[s]://"} {
		if !strings.Contains(out, want) {
			t.Errorf("usage missing %q\n%s", want, out)
		}
	}
	// An unknown subcommand also falls back to usage (no error).
	if out2, err := execRelay(t, c, "wat"); err != nil || !strings.Contains(out2, "capture") {
		t.Errorf("unknown subcommand: out=%q err=%v", out2, err)
	}
}

func TestRelayCaptureRejectsBadProto(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://x/ --proto ftp")
	if err == nil || !strings.Contains(err.Error(), "--proto") {
		t.Fatalf("expected bad --proto error, got %v", err)
	}
}

func TestRelayCaptureRequiresListenAndTarget(t *testing.T) {
	c := NewRelayCommand()
	if _, err := execRelay(t, c, "capture start --listen 127.0.0.1:0"); err == nil {
		t.Fatal("expected error without --target")
	}
	if _, err := execRelay(t, c, "capture start --target http://x/"); err == nil {
		t.Fatal("expected error without --listen")
	}
}

func TestRelayLDAPFlagsRequireLDAPTarget(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://x/ --ldap-rbcd S-1-5-21-1-2-3-1104 --ldap-object CN=x")
	if err == nil || !strings.Contains(err.Error(), "ldap") {
		t.Fatalf("expected ldap-flag/http-target mismatch error, got %v", err)
	}
}

func TestRelayLDAPRBCDNeedsObject(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target ldap://dc/ --ldap-rbcd S-1-5-21-1-2-3-1104")
	if err == nil || !strings.Contains(err.Error(), "ldap-object") {
		t.Fatalf("expected missing --ldap-object error, got %v", err)
	}
}

func TestRelayLDAPRBCDRejectsBadSID(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target ldap://dc/ --ldap-object CN=DC,DC=x --ldap-rbcd not-a-sid")
	if err == nil || !strings.Contains(err.Error(), "SID") {
		t.Fatalf("expected bad-SID error, got %v", err)
	}
}

func TestRelaySocksBeforeCapture(t *testing.T) {
	c := NewRelayCommand()
	_, err := execRelay(t, c, "socks start --listen 127.0.0.1:0")
	if err == nil || !strings.Contains(err.Error(), "no sessions") {
		t.Fatalf("expected no-sessions error, got %v", err)
	}
}

func TestRelayCaptureLifecycle(t *testing.T) {
	c := NewRelayCommand()

	// status before anything.
	if out := mustStatus(t, c); !strings.Contains(out, "capture: stopped") {
		t.Fatalf("initial status: %s", out)
	}

	out, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://target.local/ --proto smb")
	if err != nil {
		t.Fatalf("capture start: %v", err)
	}
	if !strings.Contains(out, "smb/") || !strings.Contains(out, "target.local") {
		t.Fatalf("capture start output: %s", out)
	}
	// Double-start must be rejected.
	if _, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://x/"); err == nil {
		t.Fatal("expected already-running error")
	}
	if out := mustStatus(t, c); !strings.Contains(out, "capture: RUNNING") {
		t.Fatalf("running status: %s", out)
	}
	// No sessions yet.
	if out, _ := execRelay(t, c, "list"); !strings.Contains(out, "no sessions") {
		t.Fatalf("list: %s", out)
	}
	if out, err := execRelay(t, c, "capture stop"); err != nil || !strings.Contains(out, "stopped") {
		t.Fatalf("capture stop: out=%q err=%v", out, err)
	}
	// Stop again is a no-op, not an error.
	if out, err := execRelay(t, c, "capture stop"); err != nil || !strings.Contains(out, "no capture") {
		t.Fatalf("second stop: out=%q err=%v", out, err)
	}
}

func TestRelayLDAPTargetDescription(t *testing.T) {
	c := NewRelayCommand()
	out, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target ldap://dc.corp.local --ldap-object CN=DC01,DC=corp,DC=local --ldap-rbcd S-1-5-21-1-2-3-1104")
	if err != nil {
		t.Fatalf("ldap capture start: %v", err)
	}
	if !strings.Contains(out, "RBCD") || !strings.Contains(out, "ldap://dc.corp.local") {
		t.Fatalf("ldap capture output: %s", out)
	}
	execRelay(t, c, "capture stop")
}

func TestRelaySocksMITMPrintsCA(t *testing.T) {
	c := NewRelayCommand()
	// A capture start creates the session manager, which socks start requires.
	if _, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://target.local/"); err != nil {
		t.Fatalf("capture start: %v", err)
	}
	defer execRelay(t, c, "capture stop")

	out, err := execRelay(t, c, "socks start --listen 127.0.0.1:0 --mitm")
	if err != nil {
		t.Fatalf("socks start --mitm: %v", err)
	}
	if !strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Fatalf("socks --mitm did not print the CA to import:\n%s", out)
	}
	if !strings.Contains(out, "mitm=true") {
		t.Fatalf("status label missing mitm=true: %s", out)
	}
	// Double socks start rejected; stop works.
	if _, err := execRelay(t, c, "socks start --listen 127.0.0.1:0"); err == nil {
		t.Fatal("expected socks already-running error")
	}
	if out, err := execRelay(t, c, "socks stop"); err != nil || !strings.Contains(out, "stopped") {
		t.Fatalf("socks stop: out=%q err=%v", out, err)
	}
}

func TestRelaySocksPlainNoCA(t *testing.T) {
	c := NewRelayCommand()
	if _, err := execRelay(t, c, "capture start --listen 127.0.0.1:0 --target http://target.local/"); err != nil {
		t.Fatalf("capture start: %v", err)
	}
	defer execRelay(t, c, "capture stop")
	out, err := execRelay(t, c, "socks start --listen 127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks start: %v", err)
	}
	if strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Fatalf("plain socks must not print a CA:\n%s", out)
	}
	if !strings.Contains(out, "mitm=false") {
		t.Fatalf("status label should show mitm=false: %s", out)
	}
	execRelay(t, c, "socks stop")
}

func mustStatus(t *testing.T, c *RelayCommand) string {
	t.Helper()
	out, err := execRelay(t, c, "status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return out
}
