package relayscan

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScanSMBRelayable(t *testing.T) {
	addr := fakeSMB2Server(t, smb2SigningEnabled) // not required

	findings := Scan([]string{addr}, Config{Timeout: 2 * time.Second})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	f := findings[0]
	if !f.Relayable || f.Severity != SevHigh {
		t.Fatalf("expected HIGH relayable, got sev=%s relayable=%t", f.Severity, f.Relayable)
	}
	// smbReachable coercion prober should also fire against the listener.
	foundSMB := false
	for _, c := range f.Coercion {
		if c.Vector == VecSMB && c.Present {
			foundSMB = true
		}
	}
	if !foundSMB {
		t.Fatal("expected SMB-reachable coercion signal")
	}
	// The RPC-bind coercion probers must be recorded honestly as gaps.
	if len(f.Gaps) == 0 {
		t.Fatal("expected documented coercion rest-gaps")
	}
}

func TestScanSMBSigningRequiredNotRelayable(t *testing.T) {
	addr := fakeSMB2Server(t, smb2SigningEnabled|smb2SigningRequired)
	findings := Scan([]string{addr}, Config{Timeout: 2 * time.Second, SkipCoercion: true})
	if findings[0].Relayable {
		t.Fatal("signing-required host must not be relayable")
	}
}

func TestScanHTTPMedium(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "NTLM")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	findings := Scan([]string{srv.URL}, Config{
		Timeout:      2 * time.Second,
		SkipSMB:      true,
		SkipCoercion: true,
		HTTPPaths:    []string{srv.URL}, // full URL passthrough
	})
	f := findings[0]
	if f.Severity != SevMedium || !f.Relayable {
		t.Fatalf("expected MEDIUM relayable, got sev=%s relayable=%t", f.Severity, f.Relayable)
	}
	if len(f.Gaps) == 0 || !strings.Contains(strings.Join(f.Gaps, " "), "EPA") {
		t.Fatalf("expected EPA rest-gap note, got %v", f.Gaps)
	}
}

func TestScanSeverityOrdering(t *testing.T) {
	high := fakeSMB2Server(t, smb2SigningEnabled)
	required := fakeSMB2Server(t, smb2SigningEnabled|smb2SigningRequired)

	findings := Scan([]string{required, high}, Config{Timeout: 2 * time.Second, SkipCoercion: true})
	if findings[0].Host != high {
		t.Fatalf("relayable host must sort first; order = %s then %s",
			findings[0].Host, findings[1].Host)
	}
}
