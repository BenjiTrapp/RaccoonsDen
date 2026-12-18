package recon

// Live WinRM backend, built on masterzen/winrm (pure Go, no cgo —
// cross-compile-safe for every rascal target). This is the lab-only network
// edge; all orchestration/classification lives in the pure engine (winrm.go)
// and is unit-tested there.
//
// Auth: password-based NTLMv2 (default) via the ClientNTLM transport, or HTTP
// Basic (only meaningful over HTTPS, and only if the target enables it). No
// pass-the-hash, no Kerberos/CredSSP — see winrmRestGaps.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/masterzen/winrm"
)

// WinRMDialConfig configures the live connection + credential. The credential
// stays here and in the transport; it never reaches WinRMReport.
type WinRMDialConfig struct {
	Host       string
	Port       int
	HTTPS      bool
	SkipVerify bool   // skip TLS cert verification (lab)
	Domain     string // NTLM auth domain (NetBIOS or FQDN); empty = local account
	User       string // bare username (domain supplied separately)
	Password   string // plaintext (NTLMv2 or Basic)
	// NTHash is the 16-byte NT hash for pass-the-hash (NTLMv2 only, never Basic).
	// When set it takes precedence over Password and the session is authenticated
	// through pkg/ntlmv2 instead of the library's password-only NTLM path
	// (winrm_pth.go). The hash is credential material: it is never logged and
	// never placed on argv (the command layer reads it from $RD_WINRM_CRED or a
	// sanitised flag).
	NTHash []byte

	// ── Kerberos (SPNEGO/Negotiate), pkg/krbauth + winrm_krb.go ──
	// Kerberos selects Kerberos auth instead of NTLM. The ticket source is chosen
	// by precedence from CCache → Keytab → NTHash (overpass-the-hash) → Password,
	// so the SAME NT hash that drives NTLM pass-the-hash also mints a TGT.
	Kerberos bool
	Realm    string // Kerberos realm, conventionally UPPER-CASE (CORP.LOCAL)
	KDC      string // "host" or "host:port" of a DC; needed when DNS SRV is unusable
	SPN      string // override the service principal (default HTTP/<host>)
	CCache   string // credential-cache path ("" honours $KRB5CCNAME)
	Keytab   string // keytab file path

	// KrbSource reports which credential source Kerberos actually used. Set by
	// NewWinRMExecutor so the caller can tell the operator whether an AS-REQ was
	// sent (observable as 4768 on the DC) or an existing ticket was reused.
	KrbSource string
	Basic     bool          // use HTTP Basic instead of NTLM (HTTPS only)
	Timeout   time.Duration // per-operation timeout

	// Dial, when non-nil, supplies the underlying TCP transport (the `--via`
	// mesh tunnel). For HTTPS the http.Transport still performs the TLS
	// handshake over the tunnelled connection. The forward peer makes the real
	// WinRM connection (OPSEC trade-off documented at the command layer).
	Dial func(network, addr string) (net.Conn, error)
}

// winrmClientExecutor adapts a *winrm.Client to the engine's WinRMExecutor.
type winrmClientExecutor struct {
	client *winrm.Client
}

// NewWinRMExecutor dials/authenticates and returns an executor the engine can
// drive. The client is stateless per-command (WS-Management), so there is
// nothing to Close.
func NewWinRMExecutor(cfg WinRMDialConfig) (WinRMExecutor, error) {
	return newWinRMExecutor(&cfg)
}

// newWinRMExecutor is the pointer form so the Kerberos path can report back which
// credential source it used (cfg.KrbSource).
func newWinRMExecutor(cfg *WinRMDialConfig) (WinRMExecutor, error) {
	if cfg.Kerberos && cfg.Basic {
		return nil, fmt.Errorf("winrm: --kerberos and --basic are mutually exclusive")
	}
	if len(cfg.NTHash) != 0 && cfg.Basic {
		// HTTP Basic transmits the password itself; a hash cannot satisfy it.
		return nil, fmt.Errorf("winrm: --basic cannot be combined with pass-the-hash (Basic needs a plaintext password)")
	}
	if cfg.Basic && !cfg.HTTPS {
		// Basic sends the password base64-but-cleartext; refuse over plain HTTP.
		return nil, fmt.Errorf("winrm: --basic requires HTTPS (refusing to send credentials in cleartext over http)")
	}
	if cfg.Port == 0 {
		cfg.Port = WinRMDefaultPort(cfg.HTTPS)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}

	// Insecure disables TLS cert verification; masterzen/winrm builds its own
	// tls.Config from this flag, so there is nothing else to set for the lab.
	endpoint := &winrm.Endpoint{
		Host:     cfg.Host,
		Port:     cfg.Port,
		HTTPS:    cfg.HTTPS,
		Insecure: cfg.SkipVerify,
		Timeout:  cfg.Timeout,
	}

	// ISO-8601 operation timeout mirrors the TCP timeout.
	secs := int(cfg.Timeout / time.Second)
	if secs < 1 {
		secs = 1
	}
	params := winrm.NewParameters(fmt.Sprintf("PT%dS", secs), "en-US", 153600)
	// A --via dialer is honoured on both auth paths: NTLM needs the dial baked
	// into the transporter (the decorator replaces the default client), while
	// the Basic path uses params.Dial on the default client.
	params.Dial = cfg.Dial
	switch {
	case cfg.Kerberos:
		// Kerberos/SPNEGO. Resolving the ticket here (not lazily in the decorator)
		// means a bad realm/KDC/credential fails BEFORE any WinRM traffic.
		dec, src, err := newKerberosTransportDecorator(*cfg)
		if err != nil {
			return nil, err
		}
		params.TransportDecorator = dec
		cfg.KrbSource = string(src)
	case cfg.Basic:
		// Basic uses the library's default client (params.Dial already set above).
	case len(cfg.NTHash) != 0:
		// Pass-the-hash: our own NTLMv2 transporter (pkg/ntlmv2). The library's
		// go-ntlmssp path cannot take a hash — that was the rest-gap.
		params.TransportDecorator = newPTHTransportDecorator(*cfg)
	default:
		// Password NTLMv2. Routed through the SAME transporter as PtH so there is
		// one HTTP/NTLM code path to reason about and test, rather than two.
		// Do NOT mutate winrm.DefaultParameters (shared var).
		params.TransportDecorator = newPTHTransportDecorator(*cfg)
	}

	// NTLM identity is domain\user; a bare user authenticates as a local account.
	user := cfg.User
	if cfg.Domain != "" {
		user = cfg.Domain + "\\" + cfg.User
	}

	client, err := winrm.NewClientWithParameters(endpoint, user, cfg.Password, params)
	if err != nil {
		return nil, fmt.Errorf("winrm: client init: %w", err)
	}
	return &winrmClientExecutor{client: client}, nil
}

// Run executes one command in the requested shell. PowerShell commands are
// wrapped/encoded via winrm.Powershell so quoting survives the WS-Man envelope.
func (e *winrmClientExecutor) Run(ctx context.Context, shell WinRMShell, command string) (ExecResult, error) {
	cmd := command
	if shell == ShellPowerShell {
		cmd = winrm.Powershell(command)
	}
	stdout, stderr, code, err := e.client.RunWithContextWithString(ctx, cmd, "")
	res := ExecResult{
		Stdout:   strings.TrimRight(stdout, "\r\n"),
		Stderr:   strings.TrimRight(stderr, "\r\n"),
		ExitCode: code,
	}
	if err != nil {
		return res, fmt.Errorf("winrm: run: %w", err)
	}
	return res, nil
}
