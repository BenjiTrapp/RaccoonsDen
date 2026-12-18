// Command tdcwinrm is a host-side WinRM shell for a lab Windows host.
//
// A VERIFICATION HARNESS, NOT A PRODUCT SURFACE. It exists because the TDC's
// OpenSSH service wedged mid-session and the measurements still had to be
// finished — and because driving the repo's OWN WinRM client (pkg/recon,
// NTLMv2) exercises code that otherwise only ever runs on an implant.
//
//	RD_TDC_PASS=... go run ./cmd/tdcwinrm 'cmd /c whoami'
//	RD_TDC_PASS=... go run ./cmd/tdcwinrm -ps '(Get-MpComputerStatus).AMProductVersion'
//
// The password comes from the environment, never from argv: this repo's
// secrets-from-env-only rule applies to a lab credential too, because argv
// lands in shell history and in the audit log.
//
// # Why it grew four flags
//
// The TDC it was written for answered WinRM over plain HTTP on 5985 as a local
// account, and those were hardcoded. A second lab — a GOAD range behind a SOCKS
// tunnel — answers only on 5986 with TLS and a self-signed certificate, and its
// accounts are domain accounts. Hardcoding a second set would have made this
// tool lab-specific twice over, so the four facts that differ are flags:
// -port, -https, -insecure and -domain.
//
// -insecure IS A LAB FLAG AND SAYS SO. A range's WinRM listener carries a
// self-signed certificate, so verification cannot succeed and refusing would
// mean no measurement at all. It is off by default, so a caller has to ask for
// it, and pkg/recon carries the same field under the same name.
//
// # -socks, and why it is not a relay
//
// The GOAD range is reachable only through a SOCKS5 proxy on the jump host, and
// that host's sshd refuses port forwarding ("administratively prohibited"), so a
// tunnel from the operator's own machine is not available. The first attempt was
// a Python relay on the jump host bridging a local port into the proxy — two
// processes, one of them holding a port, and a thing to remember to kill.
//
// IT WAS UNNECESSARY. WinRMDialConfig already carries a `Dial` field, there for
// the `--via` mesh tunnel, and x/net/proxy's SOCKS5 dialer has exactly that
// signature. So -socks hands the proxy's own dialer to the same field the mesh
// tunnel uses: one process, no port held, nothing to clean up. The TLS handshake
// still happens end to end over the tunnelled connection, which is what makes
// the certificate and the NTLM exchange the host's own rather than a proxy's.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"internal/sync-mesh/pkg/recon"
)

func main() {
	host := flag.String("host", "192.168.64.4", "host address")
	port := flag.Int("port", 0, "WinRM port (default 5985, or 5986 with -https)")
	https := flag.Bool("https", false, "WinRM over TLS (port 5986)")
	insecure := flag.Bool("insecure", false,
		"skip TLS certificate verification — a LAB listener's certificate is self-signed")
	domain := flag.String("domain", "", "NTLM auth domain; empty means a local account")
	socks := flag.String("socks", "",
		"dial through a SOCKS5 proxy (host:port) instead of connecting directly")
	user := flag.String("user", "tdc", "account")
	ps := flag.Bool("ps", false, "run through powershell instead of cmd")
	timeout := flag.Duration("timeout", 180*time.Second, "per-command timeout")
	flag.Parse()

	pass := os.Getenv("RD_TDC_PASS")
	if pass == "" {
		fmt.Fprintln(os.Stderr, "set RD_TDC_PASS (never pass a credential on argv)")
		os.Exit(2)
	}
	cmd := strings.Join(flag.Args(), " ")
	if cmd == "" {
		fmt.Fprintln(os.Stderr, "usage: tdcwinrm [-ps] <command…>")
		os.Exit(2)
	}

	// THE PORT FOLLOWS THE TRANSPORT unless it is named, which is pkg/recon's
	// own rule (WinRMDefaultPort) rather than a second opinion about it.
	p := *port
	if p == 0 {
		p = recon.WinRMDefaultPort(*https)
	}
	cfg := recon.WinRMDialConfig{
		Host: *host, Port: p, HTTPS: *https, SkipVerify: *insecure,
		Domain: *domain, User: *user, Password: pass, Timeout: *timeout,
	}
	if *socks != "" {
		// THE SAME FIELD THE MESH TUNNEL USES, so the TLS handshake and the
		// NTLM exchange are still end to end with the real host — a proxy that
		// terminated either would make the measurement the proxy's, not the
		// target's.
		d, derr := proxy.SOCKS5("tcp", *socks, nil, proxy.Direct)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "socks5 %s: %v\n", *socks, derr)
			os.Exit(1)
		}
		cfg.Dial = d.Dial
	}
	exec, err := recon.NewWinRMExecutor(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "winrm dial: %v\n", err)
		os.Exit(1)
	}

	shell := recon.WinRMShell("cmd")
	if *ps {
		shell = "powershell"
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	res, err := exec.Run(ctx, shell, cmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "run: %v\n", err)
		os.Exit(1)
	}
	if res.Stdout != "" {
		fmt.Print(res.Stdout)
	}
	if res.Stderr != "" {
		fmt.Fprint(os.Stderr, res.Stderr)
	}
	os.Exit(res.ExitCode)
}
