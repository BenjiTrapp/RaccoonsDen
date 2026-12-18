package reconcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/recon"
)

// SecurityCommand enumerates security products (AV/EDR/firewall/DLP/SIEM)
// running on the host the rascal executes on, so the operator can gauge
// execution risk before lateral movement or BOF use. The security-product
// enumeration path of the Recon & Enumeration Blueprint v9 — local
// process-signature detection.
type SecurityCommand struct{}

func NewSecurityCommand() *SecurityCommand { return &SecurityCommand{} }

func (c *SecurityCommand) Name() string { return "security" }
func (c *SecurityCommand) Description() string {
	return "detect local security products (AV/EDR/firewall/DLP/SIEM) by process signature"
}

// Execute accepts optional space-separated flags:
//
//	security          → human-readable report of detected products
//	security json      → machine-readable JSON (products + process count)
//
// The bare/"=true" flag form is honored via flagIs (shared with harvest).
func (c *SecurityCommand) Execute(ctx context.Context, args string) (string, error) {
	var asJSON bool
	for _, p := range strings.Fields(args) {
		if flagIs(p, "json") {
			asJSON = true
		}
	}

	rep, err := recon.DetectLocal(ctx)
	if err != nil {
		return "", fmt.Errorf("process enumeration failed: %w", err)
	}

	if asJSON {
		data, _ := json.Marshal(rep)
		return string(data), nil
	}
	return formatSecurityReport(rep), nil
}

func formatSecurityReport(rep *recon.Report) string {
	if len(rep.Products) == 0 {
		return fmt.Sprintf("No known security products detected among %d running processes.\n"+
			"(process-signature detection only — absence is not proof; kernel-only or renamed agents may evade it)",
			rep.ProcessCount)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Security products (%d detected of %d processes):\n",
		len(rep.Products), rep.ProcessCount)
	for _, p := range rep.Products {
		fmt.Fprintf(&b, "  [%-4s] %-32s risk=%-6s running\n",
			strings.ToUpper(p.Type), p.Name, p.RiskLevel)
	}
	if hasHighRisk(rep.Products) {
		b.WriteString("\n  ⚠  high-risk EDR present — BOF/in-memory execution and lateral movement are detection-heavy here")
	}
	return b.String()
}

func hasHighRisk(products []recon.SecurityProduct) bool {
	for _, p := range products {
		if p.RiskLevel == "high" {
			return true
		}
	}
	return false
}
