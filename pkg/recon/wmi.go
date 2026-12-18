package recon

// WMI/DCOM execution: DOCUMENTED REST-GAP.
//
// WMI process creation over DCOM (Win32_Process.Create, reached via the
// IWbemServices interface on port 135 + a dynamically-negotiated RPC port) is
// the classic SMB-less lateral-execution path that impacket's wmiexec.py and
// dcomexec.py implement. We deliberately do NOT ship a live implementation:
//
//   - There is no maintained, pure-Go DCOM/DCE-RPC + WMI stack. Implementing
//     one means hand-rolling MSRPC (MS-RPCE), the OXID resolver / IObjectExporter
//     (MS-DCOM), NTLMSSP over RPC, and the WMI IDL (MS-WMI/MS-WMIO) — a large,
//     error-prone surface that would be shipped unverified against real Windows.
//   - The rascal cross-compiles to many targets; a cgo binding to a native DCOM
//     library is not acceptable (see the pure-Go constraint that drove the WinRM
//     backend choice).
//
// Honest guidance instead of a broken stub:
//   - Native supported path in this tool: WinRM (see winrm.go / the `winrm`
//     command). Same "no SMB needed" property, pure-Go, tested.
//   - When WMI/DCOM specifically is required (e.g. WinRM disabled but DCOM open),
//     drive impacket wmiexec.py / dcomexec.py over the operator's SOCKS5 route.
//
// This gap is surfaced in-band (WMIReport.RestGaps + ErrWMINotImplemented) so a
// caller never mistakes silence for a clean/failed host.

import (
	"context"
	"errors"
)

// ErrWMINotImplemented is returned by RunWMI. WMI/DCOM execution is a
// documented rest-gap, not a runtime failure.
var ErrWMINotImplemented = errors.New(
	"wmi/dcom execution is a documented rest-gap: no maintained pure-Go DCOM stack. " +
		"Use the `winrm` command (native, tested) or drive impacket wmiexec/dcomexec over the operator SOCKS route",
)

// WMIConfig mirrors what a live WMI exec would need, so the command surface and
// docs describe the real shape of the gap rather than a placeholder.
type WMIConfig struct {
	Host    string
	Domain  string
	User    string
	Command string // command line for Win32_Process.Create
}

// WMIReport is the rest-gap report. It carries no credential.
type WMIReport struct {
	Host      string   `json:"host"`
	Supported bool     `json:"supported"` // always false
	Error     string   `json:"error"`
	RestGaps  []string `json:"rest_gaps"`
	Note      string   `json:"note"`
}

var wmiRestGaps = []string{
	"WMI/DCOM (Win32_Process.Create over 135 + dynamic RPC): not implemented — no maintained pure-Go DCOM/DCE-RPC+WMI stack",
	"native supported alternative: WinRM (pkg/recon/winrm.go, `winrm` command) — same no-SMB property, pure-Go, tested",
	"when DCOM specifically is required: drive impacket wmiexec.py / dcomexec.py over the operator SOCKS5 route",
}

// RunWMI always returns ErrWMINotImplemented alongside an honest report. It
// exists so the gap is a first-class, discoverable result.
func RunWMI(_ context.Context, cfg WMIConfig) (WMIReport, error) {
	return WMIReport{
		Host:      cfg.Host,
		Supported: false,
		Error:     ErrWMINotImplemented.Error(),
		RestGaps:  append([]string(nil), wmiRestGaps...),
		Note:      "documented rest-gap — see pkg/recon/wmi.go for rationale",
	}, ErrWMINotImplemented
}
