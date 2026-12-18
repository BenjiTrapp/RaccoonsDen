//go:build windows

package command

import (
	"os"
	"path/filepath"
)

// probeAll runs the Windows persistence-feasibility probes. Read-only: PATH
// lookups and stat only — no reg add, no schtasks /Create, no sc create.
//
// HONESTY: this probe does NOT open the process token to test for elevation
// (that check is not performed here), so techniques that require Administrator
// are reported as not-feasible with an explicit "admin not probed" reason
// rather than a confident yes. HKCU-scoped techniques that any user can perform
// are reported feasible when their tooling is present.
func probeAll() []ProbeResult {
	results := []ProbeResult{}

	// HKCU Run key — per-user, no admin required.
	results = append(results, ProbeResult{
		Name:      "registry-run-hkcu",
		Feasible:  binaryExists("reg"),
		Reason:    reasonIf(binaryExists("reg"), "HKCU\\...\\Run writable by current user", "reg.exe not found"),
		RiskLevel: "medium",
		Detection: "autoruns HKCU Run value; T1547.001",
	})

	// HKLM Run key — requires admin (not probed).
	results = append(results, ProbeResult{
		Name:      "registry-run-hklm",
		Feasible:  false,
		Reason:    "requires admin (elevation not probed)",
		RiskLevel: "medium",
		Detection: "autoruns HKLM Run value; T1547.001",
	})

	// Scheduled task at logon — per-user tasks don't need admin.
	results = append(results, ProbeResult{
		Name:      "schtasks-onlogon",
		Feasible:  binaryExists("schtasks"),
		Reason:    reasonIf(binaryExists("schtasks"), "schtasks present (ONLOGON, current user)", "schtasks not found"),
		RiskLevel: "medium",
		Detection: "new scheduled task; T1053.005",
	})

	// Windows service — requires admin (not probed).
	results = append(results, ProbeResult{
		Name:      "service",
		Feasible:  false,
		Reason:    "requires admin (elevation not probed)",
		RiskLevel: "high",
		Detection: "new service install; T1543.003",
	})

	// WMI event subscription — requires admin (not probed).
	results = append(results, ProbeResult{
		Name:      "wmi-subscription",
		Feasible:  false,
		Reason:    "requires admin (elevation not probed)",
		RiskLevel: "high",
		Detection: "__EventFilter/CommandLineEventConsumer; T1546.003",
	})

	// BITS job.
	results = append(results, ProbeResult{
		Name:      "bits-job",
		Feasible:  binaryExists("bitsadmin") || binaryExists("powershell"),
		Reason:    reasonIf(binaryExists("bitsadmin") || binaryExists("powershell"), "bitsadmin/powershell present", "no BITS tooling found"),
		RiskLevel: "medium",
		Detection: "long-lived BITS job; T1197",
	})

	// Startup folder .lnk — per-user, no admin required.
	startup := filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	_, err := os.Stat(startup)
	startupOK := os.Getenv("APPDATA") != "" && err == nil
	results = append(results, ProbeResult{
		Name:      "startup-folder",
		Feasible:  startupOK,
		Reason:    reasonIf(startupOK, "user Startup folder exists", "Startup folder not found"),
		RiskLevel: "low",
		Detection: "new .lnk in Startup; T1547.001",
	})

	// dll-proxy-phantom / dll-proxy-replace — see
	// proxyFeasibilityUnprobeableReason's own doc comment (spec §8.6):
	// this parameterless probe cannot answer feasibility for either row,
	// because both need a dllhunt finding (a position and a host-binary)
	// neither exists here. The real gate is dllProxyFamily.locate, reached
	// once the operator supplies that finding; Install refuses on
	// !Feasible from THAT probe, never from this one.
	results = append(results, ProbeResult{
		Name:      "dll-proxy-phantom",
		Feasible:  false,
		Reason:    proxyFeasibilityUnprobeableReason,
		RiskLevel: "medium",
		Detection: "proxy DLL written at a hijack position; T1574.001",
	})
	results = append(results, ProbeResult{
		Name:      "dll-proxy-replace",
		Feasible:  false,
		Reason:    proxyFeasibilityUnprobeableReason,
		RiskLevel: "high",
		Detection: "genuine DLL renamed aside, proxy DLL written in its place; T1574.001",
	})

	// vscode-extension-windows — see vscodeExtFeasibilityUnprobeableReason's
	// own doc comment (persist_probe.go): this parameterless probe cannot
	// answer feasibility, because it needs a publisher/name/version
	// triple neither exists here. The real gate is
	// vscodeExtFamily.locate, reached once the operator supplies that
	// triple; Install refuses on !Feasible from THAT probe, never from
	// this one.
	results = append(results, ProbeResult{
		Name:      "vscode-extension-windows",
		Feasible:  false,
		Reason:    vscodeExtFeasibilityUnprobeableReason,
		RiskLevel: "medium",
		Detection: "package.json + extension dir dropped under a known VS Code extensions root, plus an extensions.json entry; T1176.002",
	})

	return results
}
