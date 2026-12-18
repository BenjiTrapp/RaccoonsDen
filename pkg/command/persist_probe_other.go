//go:build !linux && !darwin && !windows

package command

import "runtime"

// probeAll on platforms without a dedicated probe set returns a single
// not-supported result rather than pretending techniques are feasible.
func probeAll() []ProbeResult {
	return []ProbeResult{{
		Name:      "unsupported",
		Feasible:  false,
		Reason:    "no persistence probes implemented for " + runtime.GOOS,
		RiskLevel: "low",
		Detection: "n/a",
	}}
}
