// Package recon implements orchestrated reconnaissance and enumeration
// primitives for the Rascal (Recon & Enumeration Blueprint v9).
//
// Security-product enumeration lives here: it detects AV, EDR,
// firewall, DLP and SIEM/logging agents so the operator can judge where
// lateral movement and BOF execution are high-risk before acting.
//
// This file implements the LOCAL, process-signature detection path,
// which is fully cross-platform (Linux/darwin/Windows) and needs no special
// privileges — it only reads the process list the host already exposes.
//
// Rest-gaps (honesty contract): the remote SMB/SVCCTL path is driven by
// the orchestrated recon command once a DCE-RPC layer exists; the
// registry path (Windows) is not yet implemented. On Linux the process
// name is read from `ps -o args=` (the full argv[0], NOT the 15-char-truncated
// `comm`), so signature matching is not truncation-limited.
package recon

import (
	"context"
	"encoding/csv"
	"os/exec"
	"runtime"
	"sort"
	"strings"
)

// SecurityProduct describes a detected security product.
type SecurityProduct struct {
	Name      string `json:"name"`    // e.g. "CrowdStrike Falcon"
	Type      string `json:"type"`    // edr | av | firewall | dlp | siem
	Running   bool   `json:"running"` // process observed running?
	Version   string `json:"version,omitempty"`
	RiskLevel string `json:"risk"` // high | medium | low — operator-facing
}

// Report is the result of a local security-product enumeration.
type Report struct {
	Products     []SecurityProduct `json:"products"`
	ProcessCount int               `json:"process_count"`
	Method       string            `json:"method"` // "process-signature"
}

// knownProcessSignatures maps a normalized process name (lower-case, no path,
// no ".exe" suffix) to the product it indicates. Keys must be normalized the
// same way normalizeProcName produces them.
var knownProcessSignatures = map[string]SecurityProduct{
	// CrowdStrike
	"csfalconservice":   {Name: "CrowdStrike Falcon", Type: "edr", RiskLevel: "high"},
	"csfalconcontainer": {Name: "CrowdStrike Falcon", Type: "edr", RiskLevel: "high"},
	"falconsensor":      {Name: "CrowdStrike Falcon", Type: "edr", RiskLevel: "high"},

	// Microsoft Defender
	"msmpeng":       {Name: "Microsoft Defender", Type: "av", RiskLevel: "medium"},
	"mssense":       {Name: "Defender for Endpoint", Type: "edr", RiskLevel: "high"},
	"sensecncproxy": {Name: "Defender for Endpoint", Type: "edr", RiskLevel: "high"},

	// SentinelOne
	"sentinelagent": {Name: "SentinelOne", Type: "edr", RiskLevel: "high"},
	"sentinelctl":   {Name: "SentinelOne", Type: "edr", RiskLevel: "high"},

	// Carbon Black
	"cbdefense": {Name: "Carbon Black Defense", Type: "edr", RiskLevel: "high"},
	"repux":     {Name: "Carbon Black Response", Type: "edr", RiskLevel: "high"},

	// Palo Alto Cortex XDR
	"traps":    {Name: "Palo Alto Cortex XDR", Type: "edr", RiskLevel: "high"},
	"cyserver": {Name: "Palo Alto Cortex XDR", Type: "edr", RiskLevel: "high"},

	// Elastic
	"elastic-agent":    {Name: "Elastic Agent", Type: "edr", RiskLevel: "medium"},
	"elastic-endpoint": {Name: "Elastic Endpoint", Type: "edr", RiskLevel: "medium"},

	// Sophos
	"savservice": {Name: "Sophos AV", Type: "av", RiskLevel: "medium"},
	"sophossps":  {Name: "Sophos Central", Type: "edr", RiskLevel: "high"},

	// Symantec / Broadcom
	"ccsvchst":  {Name: "Symantec Endpoint Protection", Type: "av", RiskLevel: "medium"},
	"sepwsctrl": {Name: "Symantec Endpoint Protection", Type: "av", RiskLevel: "medium"},

	// Trend Micro
	"tmntsrv":          {Name: "Trend Micro Apex One", Type: "edr", RiskLevel: "high"},
	"coreserviceshell": {Name: "Trend Micro Apex One", Type: "edr", RiskLevel: "high"},

	// ESET
	"egui": {Name: "ESET Endpoint Security", Type: "av", RiskLevel: "medium"},
	"ekrn": {Name: "ESET Endpoint Security", Type: "av", RiskLevel: "medium"},

	// Kaspersky
	"avp":   {Name: "Kaspersky Endpoint Security", Type: "av", RiskLevel: "medium"},
	"kavfs": {Name: "Kaspersky Endpoint Security", Type: "av", RiskLevel: "medium"},

	// Microsoft Sysmon (logging/telemetry)
	"sysmon":   {Name: "Sysmon", Type: "siem", RiskLevel: "medium"},
	"sysmon64": {Name: "Sysmon", Type: "siem", RiskLevel: "medium"},

	// DLP
	"edpa":    {Name: "Digital Guardian", Type: "dlp", RiskLevel: "medium"},
	"dgagent": {Name: "Digital Guardian", Type: "dlp", RiskLevel: "medium"},

	// Linux
	"clamd":           {Name: "ClamAV", Type: "av", RiskLevel: "low"},
	"ossec-analysisd": {Name: "OSSEC/Wazuh", Type: "siem", RiskLevel: "medium"},
	"wazuh-agentd":    {Name: "Wazuh Agent", Type: "siem", RiskLevel: "medium"},
	"auditd":          {Name: "Linux Audit", Type: "siem", RiskLevel: "medium"},
	"osqueryd":        {Name: "osquery", Type: "edr", RiskLevel: "medium"},
	"falcon-sensor":   {Name: "CrowdStrike Falcon (Linux)", Type: "edr", RiskLevel: "high"},

	// macOS — third-party EDR / managed-endpoint agents (mac-4). Apple's built-in
	// endpointsecurityd is deliberately NOT listed: it is the OS Endpoint-Security
	// framework host present on every modern macOS, not a third-party control, so
	// flagging it would be a guaranteed false positive.
	"jamfprotect":                  {Name: "Jamf Protect", Type: "edr", RiskLevel: "high"},
	"wdavdaemon":                   {Name: "Microsoft Defender for Endpoint (macOS)", Type: "edr", RiskLevel: "high"},
	"falcond":                      {Name: "CrowdStrike Falcon (macOS)", Type: "edr", RiskLevel: "high"},
	"com.crowdstrike.falcon.agent": {Name: "CrowdStrike Falcon (macOS)", Type: "edr", RiskLevel: "high"},
	"sentineld":                    {Name: "SentinelOne (macOS)", Type: "edr", RiskLevel: "high"},
	"kandji-daemon":                {Name: "Kandji Agent", Type: "edr", RiskLevel: "medium"},
	"santad":                       {Name: "Santa (binary allowlisting)", Type: "hips", RiskLevel: "high"},
	// macOS — host firewalls / persistence monitors. Directly OpSec-relevant:
	// LuLu and Little Snitch alert on outbound C2 connections; BlockBlock alerts
	// on new persistence installs. The darwin enumerator uses `ps -o comm=` (full
	// path, untruncated) so space-containing names like "Little Snitch Daemon"
	// still match — see enumProcessNamesDarwin.
	"lulu":                 {Name: "LuLu (Objective-See firewall)", Type: "firewall", RiskLevel: "medium"},
	"little snitch daemon": {Name: "Little Snitch (firewall)", Type: "firewall", RiskLevel: "medium"},
	"blockblock":           {Name: "BlockBlock (Objective-See)", Type: "hips", RiskLevel: "medium"},
	// Rest-gap: Mosyle/Addigy MDM agents and XProtect (on-demand, rarely a
	// persistent process) are not yet signatured.
}

// DetectLocal enumerates local processes and classifies them against the
// known security-product signatures. It is the entry point for the `security`
// peer command's default (local) mode.
func DetectLocal(ctx context.Context) (*Report, error) {
	names, err := EnumProcessNames(ctx)
	if err != nil {
		return nil, err
	}
	return &Report{
		Products:     ClassifyProcesses(names),
		ProcessCount: len(names),
		Method:       "process-signature",
	}, nil
}

// ClassifyProcesses matches a list of (possibly path-qualified) process names
// against the signature database and returns one entry per distinct detected
// product, sorted by name for deterministic output.
func ClassifyProcesses(procNames []string) []SecurityProduct {
	seen := make(map[string]bool)
	var out []SecurityProduct
	for _, raw := range procNames {
		n := normalizeProcName(raw)
		if n == "" {
			continue
		}
		tmpl, ok := knownProcessSignatures[n]
		if !ok || seen[tmpl.Name] {
			continue
		}
		seen[tmpl.Name] = true
		p := tmpl
		p.Running = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LookupSecurityProduct normalizes a raw (possibly path-qualified) process name
// and returns the security product it signatures, if any. It is the single-name
// counterpart to ClassifyProcesses, exported so callers such as the controller
// REPL can highlight individual process-list rows against the same database.
func LookupSecurityProduct(rawName string) (SecurityProduct, bool) {
	p, ok := knownProcessSignatures[normalizeProcName(rawName)]
	if ok {
		p.Running = true
	}
	return p, ok
}

// normalizeProcName reduces a raw process token to a bare, lower-case
// executable name: strips any directory prefix (both / and \ separators) and a
// trailing ".exe", so "C:\Program Files\...\MsMpEng.exe" and "/usr/bin/msmpeng"
// both normalize to "msmpeng".
func normalizeProcName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Take the basename regardless of separator style.
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".exe")
	return s
}

// EnumProcessNames returns the executable names of running processes.
//
// Windows: `tasklist /fo csv /nh` (CSV, no header) — the first CSV field is
// the image name. Linux: `ps -A -o args=` — the full command line; we take
// argv[0] and basename it. Using `args` rather than `comm` avoids Linux's
// 15-character `comm` truncation, so long signature names (e.g.
// "csfalconcontainer", "coreserviceshell") still match. macOS: see
// enumProcessNamesDarwin — `comm` there is the full path (untruncated), which
// `args` cannot beat because a macOS bundle path frequently contains spaces.
func EnumProcessNames(ctx context.Context) ([]string, error) {
	switch runtime.GOOS {
	case "windows":
		return enumProcessNamesWindows(ctx)
	case "darwin":
		return enumProcessNamesDarwin(ctx)
	default:
		return enumProcessNamesUnix(ctx)
	}
}

// enumProcessNamesDarwin lists processes via `ps -A -o comm=`. On macOS `comm`
// prints the full executable PATH and is NOT length-truncated (unlike Linux's
// 15-char `comm`); crucially it also preserves spaces, whereas argv[0] from
// `args` cannot be delimited when a bundle path contains a space (extremely
// common on macOS — e.g. ".../Little Snitch Daemon"). Each line is a path that
// normalizeProcName basenames + lower-cases, so space-containing executable
// names remain matchable against the signature DB.
func enumProcessNamesDarwin(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "ps", "-A", "-o", "comm=").Output()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

func enumProcessNamesWindows(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "tasklist", "/fo", "csv", "/nh").Output()
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1 // tolerate ragged rows
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		if len(row) > 0 && row[0] != "" {
			names = append(names, row[0])
		}
	}
	return names, nil
}

func enumProcessNamesUnix(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "ps", "-A", "-o", "args=").Output()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// argv[0] is the first whitespace-delimited token.
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
		names = append(names, line)
	}
	return names, nil
}
