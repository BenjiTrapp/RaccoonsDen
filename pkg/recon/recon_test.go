package recon

import (
	"context"
	"errors"
	"testing"
)

func TestReconSMB_UnreachableSkipsRest(t *testing.T) {
	var authCalled bool
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) {
			return false, false, errors.New("i/o timeout")
		},
		Auth: func(_ context.Context, _ string) (Outcome, error) {
			authCalled = true
			return OutcomeValid, nil
		},
	}
	rep := ReconSMB(context.Background(), []string{"10.0.0.9"}, "", b)
	if authCalled {
		t.Error("auth must not run against an unreachable host")
	}
	h := rep.Hosts[0]
	if h.Reachable {
		t.Error("host should be marked unreachable")
	}
	if h.Error == "" {
		t.Error("expected an error note for the unreachable host")
	}
	if h.Risk != "low" {
		t.Errorf("unreachable risk = %q, want low", h.Risk)
	}
}

func TestReconSMB_AdminShareIsHighRisk(t *testing.T) {
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) { return true, false, nil }, // signing NOT required
		Auth:    func(_ context.Context, _ string) (Outcome, error) { return OutcomeValid, nil },
		Shares:  func(_ context.Context, _ string) ([]string, error) { return []string{"IPC$", "C$", "NETLOGON"}, nil },
	}
	rep := ReconSMB(context.Background(), []string{"dc01"}, "CORP", b)
	h := rep.Hosts[0]
	if !h.Authenticated || !h.AdminShare {
		t.Fatalf("expected authenticated + admin share, got %+v", h)
	}
	if h.Risk != "high" {
		t.Errorf("risk = %q, want high (admin share reachable)", h.Risk)
	}
	if len(h.RiskNotes) == 0 {
		t.Error("expected risk notes")
	}
}

func TestReconSMB_SigningNotEnforcedIsRelayCandidate(t *testing.T) {
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) { return true, false, nil },
		Auth:    func(_ context.Context, _ string) (Outcome, error) { return OutcomeInvalid, nil },
	}
	rep := ReconSMB(context.Background(), []string{"ws01"}, "", b)
	h := rep.Hosts[0]
	if h.Authenticated {
		t.Error("invalid creds must not mark authenticated")
	}
	if h.Risk != "medium" {
		t.Errorf("risk = %q, want medium (relay candidate)", h.Risk)
	}
	foundRelay := false
	for _, n := range h.RiskNotes {
		if contains(n, "relay") {
			foundRelay = true
		}
	}
	if !foundRelay {
		t.Errorf("expected a relay note, got %v", h.RiskNotes)
	}
}

func TestReconSMB_SigningEnforcedAuthedNonAdmin(t *testing.T) {
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) { return true, true, nil }, // enforced
		Auth:    func(_ context.Context, _ string) (Outcome, error) { return OutcomeValid, nil },
		Shares:  func(_ context.Context, _ string) ([]string, error) { return []string{"IPC$", "Public"}, nil },
	}
	rep := ReconSMB(context.Background(), []string{"fs01"}, "", b)
	h := rep.Hosts[0]
	if h.AdminShare {
		t.Error("no admin share should be detected")
	}
	if h.Risk != "medium" {
		t.Errorf("risk = %q, want medium (authed non-admin, signing enforced)", h.Risk)
	}
}

func TestReconSMB_LockoutNoted(t *testing.T) {
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) { return true, true, nil },
		Auth:    func(_ context.Context, _ string) (Outcome, error) { return OutcomeLocked, nil },
	}
	rep := ReconSMB(context.Background(), []string{"h"}, "", b)
	h := rep.Hosts[0]
	if h.AuthOutcome != "locked" {
		t.Errorf("auth outcome = %q, want locked", h.AuthOutcome)
	}
	found := false
	for _, n := range h.RiskNotes {
		if contains(n, "lockout") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a lockout note, got %v", h.RiskNotes)
	}
}

func TestReconSMB_ReportAlwaysHasRestGaps(t *testing.T) {
	b := ReconBackend{
		Signing: func(_ context.Context, _ string) (bool, bool, error) { return true, true, nil },
	}
	rep := ReconSMB(context.Background(), []string{"a", "b"}, "CORP", b)
	if len(rep.RestGaps) == 0 {
		t.Error("rest-gaps must always be reported (honesty contract)")
	}
	if rep.Note == "" {
		t.Error("report must carry the 'absent != clean' note")
	}
	if len(rep.Hosts) != 2 {
		t.Errorf("hosts = %d, want 2", len(rep.Hosts))
	}
}

func TestReconSMB_ExecutionHostPosture(t *testing.T) {
	b := ReconBackend{
		Signing:       func(_ context.Context, _ string) (bool, bool, error) { return true, true, nil },
		LocalSecurity: func(_ context.Context) (*Report, error) { return &Report{ProcessCount: 42, Method: "test"}, nil },
	}
	rep := ReconSMB(context.Background(), []string{"h"}, "", b)
	if rep.ExecutionHost == nil {
		t.Fatal("expected execution-host posture")
	}
	if rep.ExecutionHost.ProcessCount != 42 {
		t.Errorf("posture ProcessCount = %d, want 42", rep.ExecutionHost.ProcessCount)
	}
}

func TestHasAdminShare(t *testing.T) {
	cases := []struct {
		shares []string
		want   bool
	}{
		{[]string{"IPC$", "C$"}, true},
		{[]string{"ADMIN$"}, true},
		{[]string{"D$"}, true},
		{[]string{"IPC$", "Public", "share$"}, false}, // named$ is not an admin share
		{[]string{"NETLOGON", "SYSVOL"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := hasAdminShare(c.shares); got != c.want {
			t.Errorf("hasAdminShare(%v) = %v, want %v", c.shares, got, c.want)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
