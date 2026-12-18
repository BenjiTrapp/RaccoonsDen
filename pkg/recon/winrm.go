package recon

// WinRM remote command execution.
//
// An SMB-blocked-alternative execution path: run a command over WinRM
// (WS-Management, 5985/5986) from the peer's network position. Like the other
// modules the orchestration is a pure engine driven by an injected
// WinRMExecutor so command shaping, defaulting and result classification are
// unit-tested offline; the live masterzen/winrm backend (winrm_conn.go) is the
// lab-only edge.
//
// This is ACTIVE remote code execution — authorized lab/engagement use only.
//
// HONESTY CONTRACT — surfaced in WinRMReport.RestGaps:
//   - Pass-the-hash IS supported (NTLMv2 from an NT hash, pkg/ntlmv2 +
//     winrm_pth.go). What it is NOT: it does not defeat a host that requires
//     Kerberos or CredSSP, and NTLM must be enabled on the listener.
//   - Kerberos (SPNEGO) IS wired (--kerberos, pkg/krbauth + winrm_krb.go) with four
//     ticket sources: ccache, keytab, NT hash (overpass-the-hash) and password.
//     Honest limit: the Kerberos WIRE legs are gokrb5's and are NOT exercised
//     against a real KDC on this bench — KAT/config-verified, not E2E. CredSSP is
//     not wired.
//   - WMI/DCOM execution (port 135 + dynamic RPC) is a separate rest-gap — see
//     wmi.go. There is no maintained pure-Go DCOM/WMI-exec library, so WinRM is
//     the supported native path here.

import (
	"context"
	"strings"
)

// WinRMShell selects the remote interpreter.
type WinRMShell string

const (
	ShellCmd        WinRMShell = "cmd"
	ShellPowerShell WinRMShell = "powershell"
)

// NormalizeShell maps free-form input to a supported shell, defaulting to cmd.
func NormalizeShell(s string) WinRMShell {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "powershell", "ps", "pwsh":
		return ShellPowerShell
	default:
		return ShellCmd
	}
}

// ExecResult is the raw outcome of one remote command.
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// WinRMExecutor runs a command in the chosen shell on the remote host.
type WinRMExecutor interface {
	Run(ctx context.Context, shell WinRMShell, command string) (ExecResult, error)
}

// WinRMConfig configures one execution.
type WinRMConfig struct {
	Host    string
	Port    int
	HTTPS   bool
	Shell   WinRMShell
	Command string
}

// WinRMReport is the operator-facing result. The credential never appears here.
type WinRMReport struct {
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Transport string   `json:"transport"` // http | https
	Shell     string   `json:"shell"`
	Command   string   `json:"command"`
	ExitCode  int      `json:"exit_code"`
	Stdout    string   `json:"stdout,omitempty"`
	Stderr    string   `json:"stderr,omitempty"`
	Succeeded bool     `json:"succeeded"`
	Error     string   `json:"error,omitempty"`
	RestGaps  []string `json:"rest_gaps"`
	Note      string   `json:"note"`
}

var winrmRestGaps = []string{
	"pass-the-hash: supported (NTLMv2 from an NT hash via pkg/ntlmv2; KAT-verified against the MS-NLMP §4.2.4 vectors and against a server-side verifier, but NOT yet exercised against a real Windows WinRM listener — compile/KAT-verified, not E2E)",
	"pass-the-hash cannot help where NTLM is disabled on the listener, or where the policy requires Kerberos/CredSSP; and HTTP Basic is password-only by nature (a hash cannot satisfy it)",
	"NTLM over HTTP authenticates the CONNECTION: a proxy or load balancer that does not pin the connection breaks the handshake (protocol property, reported as an error rather than retried)",
	"Kerberos (SPNEGO): wired via pkg/krbauth (ccache → keytab → NT hash/overpass-the-hash → password). The parts that are OURS are verified offline (the NT hash really is the RC4-HMAC long-term key, and the keytab handed to gokrb5 is byte-identical to its own encoding); the AS-REQ/AP-REQ wire legs are gokrb5's and were NOT exercised against a real KDC — KAT/config-verified, not E2E",
	"Kerberos needs the target addressed by the name its SPN is registered under: an IP literal or CNAME has no SPN, and this path reports an error rather than silently downgrading to NTLM the way Windows would",
	"Overpass-the-hash needs RC4-HMAC accepted for the AS-REQ; on an AES-only account or an estate with RC4 disabled, use a ccache or the password. A password/keytab/hash AS-REQ is observable as 4768 on the DC — only the ccache source is quiet",
	"CredSSP auth: not wired",
	"WMI/DCOM execution (135 + dynamic RPC): documented rest-gap (no maintained pure-Go DCOM/WMI-exec library) — see pkg/recon/wmi.go",
}

// WinRMDefaultPort returns the standard WinRM port for the transport.
func WinRMDefaultPort(https bool) int {
	if https {
		return 5986
	}
	return 5985
}

// RunWinRM shapes a single WinRM execution into a report. It is pure: all
// network I/O happens in the injected executor.
func RunWinRM(ctx context.Context, cfg WinRMConfig, exec WinRMExecutor) WinRMReport {
	if cfg.Shell == "" {
		cfg.Shell = ShellCmd
	}
	if cfg.Port == 0 {
		cfg.Port = WinRMDefaultPort(cfg.HTTPS)
	}
	transport := "http"
	if cfg.HTTPS {
		transport = "https"
	}
	rep := WinRMReport{
		Host:      cfg.Host,
		Port:      cfg.Port,
		Transport: transport,
		Shell:     string(cfg.Shell),
		Command:   cfg.Command,
		RestGaps:  append([]string(nil), winrmRestGaps...),
		Note: "ACTIVE remote code execution — authorized lab/engagement only. " +
			"Paired detection: detection/sigma/winrm_exec.yml.",
	}
	if strings.TrimSpace(cfg.Command) == "" {
		rep.Error = "empty command"
		return rep
	}
	res, err := exec.Run(ctx, cfg.Shell, cfg.Command)
	rep.ExitCode = res.ExitCode
	rep.Stdout = res.Stdout
	rep.Stderr = res.Stderr
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Succeeded = res.ExitCode == 0
	return rep
}
