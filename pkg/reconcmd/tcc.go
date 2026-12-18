package reconcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/recon"
)

// TCCCommand reports the rascal's macOS TCC (Transparency, Consent & Control)
// posture: which protected-resource permissions its process already holds and
// which gated operations (keychain harvest, screen capture, covert Teams-log
// read, …) would fail or trigger a user consent prompt if attempted. mac-5 of
// the macOS hardening track — read-only, side-effect-free situational awareness
// the operator consults BEFORE running a TCC-gated primitive.
type TCCCommand struct{}

func NewTCCCommand() *TCCCommand { return &TCCCommand{} }

func (c *TCCCommand) Name() string { return "tcc" }
func (c *TCCCommand) Description() string {
	return "report macOS TCC permission posture and which gated operations would prompt/fail (macOS only)"
}

// Execute accepts an optional "json" flag:
//
//	tcc        → human-readable posture report
//	tcc json   → machine-readable JSON (permissions + operation gates)
//
// On non-macOS hosts it returns a clean "not applicable" report rather than an
// error, so the operator can distinguish "not macOS" from "probe failed".
func (c *TCCCommand) Execute(ctx context.Context, args string) (string, error) {
	var asJSON bool
	for _, p := range strings.Fields(args) {
		if flagIs(p, "json") {
			asJSON = true
		}
	}

	rep := recon.TCCStatus()

	if asJSON {
		data, _ := json.Marshal(rep)
		return string(data), nil
	}
	return formatTCCReport(rep), nil
}

func formatTCCReport(rep *recon.TCCReport) string {
	if !rep.Supported {
		return "TCC not applicable — this host is not macOS. (TCC is Apple's per-app permission gate.)"
	}

	var b strings.Builder
	b.WriteString("macOS TCC posture (rascal process):\n")
	for _, p := range rep.Permissions {
		fmt.Fprintf(&b, "  %-18s %-8s (%s)\n", p.Name, strings.ToUpper(p.Status), p.Method)
	}

	b.WriteString("\nGated operations:\n")
	for _, g := range rep.Gates {
		fmt.Fprintf(&b, "  [%-8s] %-38s needs %s\n", strings.ToUpper(g.Status), g.Operation, g.Permission)
		if g.Note != "" {
			fmt.Fprintf(&b, "             ↳ %s\n", g.Note)
		}
	}

	if len(rep.Notes) > 0 {
		b.WriteString("\n")
		for _, n := range rep.Notes {
			fmt.Fprintf(&b, "  ⚠  %s\n", n)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
