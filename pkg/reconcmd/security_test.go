package reconcmd

import (
	"strings"
	"testing"

	"internal/sync-mesh/pkg/recon"
)

func TestSecurityCommandMetadata(t *testing.T) {
	c := NewSecurityCommand()
	if c.Name() != "security" {
		t.Errorf("Name() = %q, want security", c.Name())
	}
	if c.Description() == "" {
		t.Error("Description() is empty")
	}
}

func TestFormatSecurityReport_None(t *testing.T) {
	out := formatSecurityReport(&recon.Report{ProcessCount: 42})
	if !strings.Contains(out, "No known security products") {
		t.Errorf("missing none-detected message: %q", out)
	}
	if !strings.Contains(out, "42") {
		t.Errorf("process count not reported: %q", out)
	}
}

func TestFormatSecurityReport_WithProducts(t *testing.T) {
	rep := &recon.Report{
		ProcessCount: 120,
		Products: []recon.SecurityProduct{
			{Name: "CrowdStrike Falcon", Type: "edr", RiskLevel: "high", Running: true},
			{Name: "Sysmon", Type: "siem", RiskLevel: "medium", Running: true},
		},
	}
	out := formatSecurityReport(rep)
	for _, want := range []string{"CrowdStrike Falcon", "Sysmon", "EDR", "SIEM", "2 detected of 120"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "high-risk EDR present") {
		t.Errorf("expected high-risk EDR warning:\n%s", out)
	}
}

func TestFormatSecurityReport_NoHighRiskWarning(t *testing.T) {
	rep := &recon.Report{
		ProcessCount: 10,
		Products:     []recon.SecurityProduct{{Name: "ClamAV", Type: "av", RiskLevel: "low", Running: true}},
	}
	out := formatSecurityReport(rep)
	if strings.Contains(out, "high-risk EDR present") {
		t.Errorf("unexpected high-risk warning for low-risk-only report:\n%s", out)
	}
}
