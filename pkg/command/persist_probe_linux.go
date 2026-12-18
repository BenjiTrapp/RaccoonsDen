//go:build linux

package command

import (
	"os"
	"path/filepath"
)

// probeAll runs the Linux persistence-feasibility probes. Every check is
// read-only (access(2), stat(2), PATH lookup) — nothing is written and no
// crontab/systemctl mutation is performed.
func probeAll() []ProbeResult {
	home, _ := os.UserHomeDir()
	root := isRoot()

	results := []ProbeResult{}

	// crontab (user) — needs the crontab binary; cron.allow/deny is only
	// discoverable by attempting, which we avoid, so we report binary presence.
	results = append(results, ProbeResult{
		Name:      "crontab-user",
		Feasible:  binaryExists("crontab"),
		Reason:    reasonIf(binaryExists("crontab"), "crontab binary present", "crontab not found in PATH"),
		RiskLevel: "medium",
		Detection: "auditd watch on /var/spool/cron; T1053.003",
	})

	// ~/.bashrc / shell rc append.
	bashrc := filepath.Join(home, ".bashrc")
	rcOK := home != "" && (writable(bashrc) || dirCreatable(bashrc))
	results = append(results, ProbeResult{
		Name:      "bashrc",
		Feasible:  rcOK,
		Reason:    reasonIf(rcOK, "~/.bashrc writable/creatable", "~/.bashrc not writable"),
		RiskLevel: "medium",
		Detection: "shell rc integrity monitoring; T1546.004",
	})

	// Shell rc (~/.zshrc).
	zshrc := filepath.Join(home, ".zshrc")
	zshrcOK := home != "" && (writable(zshrc) || dirCreatable(zshrc))
	results = append(results, ProbeResult{
		Name:      "zshrc",
		Feasible:  zshrcOK,
		Reason:    reasonIf(zshrcOK, "~/.zshrc writable/creatable", "~/.zshrc not writable"),
		RiskLevel: "medium",
		Detection: "shell rc integrity monitoring; T1546.004",
	})

	// systemd user service — no root required; survives reboot with lingering.
	sysdUser := filepath.Join(home, ".config", "systemd", "user")
	sysdUserOK := home != "" && dirCreatable(sysdUser)
	results = append(results, ProbeResult{
		Name:      "systemd-user",
		Feasible:  sysdUserOK,
		Reason:    reasonIf(sysdUserOK, "~/.config/systemd/user creatable, no root needed", "~/.config not writable"),
		RiskLevel: "low",
		Detection: "new user .service unit; systemctl --user; T1543.002",
	})

	// systemd system service — requires root.
	sysdSysOK := root && binaryExists("systemctl")
	results = append(results, ProbeResult{
		Name:      "systemd-system",
		Feasible:  sysdSysOK,
		Reason:    reasonIf(sysdSysOK, "root + systemctl present", "requires root (euid != 0)"),
		RiskLevel: "medium",
		Detection: "new /etc/systemd/system unit; T1543.002",
	})

	// XDG autostart .desktop.
	autostart := filepath.Join(home, ".config", "autostart")
	autostartOK := home != "" && dirCreatable(autostart)
	results = append(results, ProbeResult{
		Name:      "xdg-autostart",
		Feasible:  autostartOK,
		Reason:    reasonIf(autostartOK, "~/.config/autostart creatable", "~/.config/autostart not writable"),
		RiskLevel: "medium",
		Detection: "new .desktop in autostart; T1547.013",
	})

	// /etc/rc.local — legacy, requires root and the file/service to exist.
	rcLocal := "/etc/rc.local"
	rcLocalOK := root && writable(rcLocal)
	results = append(results, ProbeResult{
		Name:      "rc-local",
		Feasible:  rcLocalOK,
		Reason:    reasonIf(rcLocalOK, "/etc/rc.local writable as root", "requires root + writable /etc/rc.local"),
		RiskLevel: "high",
		Detection: "rc.local modification; T1037",
	})

	// ~/.ssh/authorized_keys.
	sshDir := filepath.Join(home, ".ssh")
	sshOK := home != "" && dirCreatable(sshDir)
	results = append(results, ProbeResult{
		Name:      "ssh-authorized",
		Feasible:  sshOK,
		Reason:    reasonIf(sshOK, "~/.ssh creatable/writable", "~/.ssh not writable"),
		RiskLevel: "medium",
		Detection: "authorized_keys change; T1098.004",
	})

	// vscode-extension-linux — see vscodeExtFeasibilityUnprobeableReason's
	// own doc comment (persist_probe.go): this parameterless probe cannot
	// answer feasibility, because it needs a publisher/name/version
	// triple neither exists here. The real gate is
	// vscodeExtFamily.locate, reached once the operator supplies that
	// triple; Install refuses on !Feasible from THAT probe, never from
	// this one.
	results = append(results, ProbeResult{
		Name:      "vscode-extension-linux",
		Feasible:  false,
		Reason:    vscodeExtFeasibilityUnprobeableReason,
		RiskLevel: "medium",
		Detection: "package.json + extension dir dropped under a known VS Code extensions root, plus an extensions.json entry; T1176.002",
	})

	return results
}
