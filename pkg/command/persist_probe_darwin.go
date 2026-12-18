//go:build darwin

package command

import (
	"os"
	"path/filepath"
)

// probeAll runs the macOS persistence-feasibility probes. Read-only: access(2),
// stat(2), and PATH lookups only — no launchctl load, no file writes.
func probeAll() []ProbeResult {
	home, _ := os.UserHomeDir()
	root := isRoot()

	results := []ProbeResult{}

	// LaunchAgent in the user's ~/Library/LaunchAgents — no root needed.
	userAgents := filepath.Join(home, "Library", "LaunchAgents")
	userAgentsOK := home != "" && dirCreatable(userAgents)
	results = append(results, ProbeResult{
		Name:      "launchd-user-agent",
		Feasible:  userAgentsOK,
		Reason:    reasonIf(userAgentsOK, "~/Library/LaunchAgents creatable, no root needed", "~/Library/LaunchAgents not writable"),
		RiskLevel: "low",
		Detection: "new user LaunchAgent plist; T1543.001",
	})

	// Global LaunchAgent — requires root.
	globalAgents := "/Library/LaunchAgents"
	globalAgentsOK := root && dirCreatable(globalAgents)
	results = append(results, ProbeResult{
		Name:      "launchd-global-agent",
		Feasible:  globalAgentsOK,
		Reason:    reasonIf(globalAgentsOK, "root + /Library/LaunchAgents writable", "requires root"),
		RiskLevel: "medium",
		Detection: "new /Library/LaunchAgents plist; T1543.001",
	})

	// LaunchDaemon — requires root, runs at boot.
	daemons := "/Library/LaunchDaemons"
	daemonsOK := root && dirCreatable(daemons)
	results = append(results, ProbeResult{
		Name:      "launchd-daemon",
		Feasible:  daemonsOK,
		Reason:    reasonIf(daemonsOK, "root + /Library/LaunchDaemons writable", "requires root"),
		RiskLevel: "high",
		Detection: "new LaunchDaemon plist; T1543.004",
	})

	// Login Items via osascript / AppleScript.
	results = append(results, ProbeResult{
		Name:      "login-items",
		Feasible:  binaryExists("osascript"),
		Reason:    reasonIf(binaryExists("osascript"), "osascript present (System Events login item)", "osascript not found"),
		RiskLevel: "medium",
		Detection: "SMLoginItem / login-item change; T1547.015",
	})

	// Shell rc (~/.zshrc default on modern macOS).
	zshrc := filepath.Join(home, ".zshrc")
	zshrcOK := home != "" && (writable(zshrc) || dirCreatable(zshrc))
	results = append(results, ProbeResult{
		Name:      "zshrc",
		Feasible:  zshrcOK,
		Reason:    reasonIf(zshrcOK, "~/.zshrc writable/creatable", "~/.zshrc not writable"),
		RiskLevel: "medium",
		Detection: "shell rc integrity monitoring; T1546.004",
	})

	// User crontab.
	results = append(results, ProbeResult{
		Name:      "crontab-user",
		Feasible:  binaryExists("crontab"),
		Reason:    reasonIf(binaryExists("crontab"), "crontab binary present", "crontab not found in PATH"),
		RiskLevel: "medium",
		Detection: "cron job creation; T1053.003",
	})

	// dylib-proxy-weak / dylib-proxy-replace — see
	// proxyFeasibilityUnprobeableReason's own doc comment (spec §8.6):
	// this parameterless probe cannot answer feasibility for either row,
	// because both need a dylibscan finding (a position and a
	// host-binary) neither exists here, and macOS feasibility is
	// additionally an entitlement question about that host-binary
	// (dylibProxyFamily.locate, spec §8.4) this probe has no binary to
	// ask about at all. The real gate is that locate, reached once the
	// operator supplies the finding; Install refuses on !Feasible from
	// THAT probe, never from this one.
	results = append(results, ProbeResult{
		Name:      "dylib-proxy-weak",
		Feasible:  false,
		Reason:    proxyFeasibilityUnprobeableReason,
		RiskLevel: "medium",
		Detection: "proxy dylib written at a hijack position; T1574.004",
	})
	results = append(results, ProbeResult{
		Name:      "dylib-proxy-replace",
		Feasible:  false,
		Reason:    proxyFeasibilityUnprobeableReason,
		RiskLevel: "high",
		Detection: "genuine dylib renamed aside, proxy dylib written in its place; T1574.004",
	})

	// vscode-extension-darwin — see vscodeExtFeasibilityUnprobeableReason's
	// own doc comment (persist_probe.go): this parameterless probe cannot
	// answer feasibility, because it needs a publisher/name/version
	// triple neither exists here. The real gate is
	// vscodeExtFamily.locate, reached once the operator supplies that
	// triple; Install refuses on !Feasible from THAT probe, never from
	// this one.
	results = append(results, ProbeResult{
		Name:      "vscode-extension-darwin",
		Feasible:  false,
		Reason:    vscodeExtFeasibilityUnprobeableReason,
		RiskLevel: "medium",
		Detection: "package.json + extension dir dropped under a known VS Code extensions root, plus an extensions.json entry; T1176.002",
	})

	return results
}
