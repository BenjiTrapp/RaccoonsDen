//go:build !darwin

package recon

// tccProbe on non-darwin returns a Supported=false report: TCC is a macOS-only
// mechanism, so there is nothing to probe. We still emit the gate table (with
// every status "unknown") so callers get a uniform structure and an honest
// "not applicable on this OS" rather than a silent empty result.
func tccProbe() *TCCReport {
	return &TCCReport{
		Supported:   false,
		Permissions: nil,
		Gates:       buildGates(nil),
		Notes:       []string{"TCC is a macOS-only mechanism; this host is not macOS, so no permissions apply."},
	}
}
