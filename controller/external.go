package main

// External-tool runner (blueprint: External-Tool-Integration).
//
// Lets the operator launch external offensive tools (nxc/NetExec, gopacket /
// impacket-go, CrackMapExec, or anything via `! <cmd>`) directly from the
// controller REPL, on the OPERATOR HOST, with the mesh SOCKS5 proxy injected
// into their environment — so the whole AD workflow stays in one shell instead
// of a second terminal doing manual `eval $(proxy-env)` / proxychains setup.
//
// The tool's traffic egresses exactly as a manual proxychains/`-proxy` setup
// would (operator host → SOCKS5 → mesh → exit rascal → target); no new artifact
// lands on the target and no new detection vector is introduced. See docs and
// the `note` in cmdhelp.go.
//
// HONEST CAVEATS surfaced verbatim to the operator:
//   - There is NO authoritative "is a proxy live" signal in the controller: the
//     SOCKS proxy runs on the operator's *local rascal*, not here. activeSocksPort
//     tracks the port/route of the last `socks start`/`stop` THIS controller
//     issued (see main.go); it is best-effort bookkeeping, not a liveness probe.
//     A proxy that died on the rascal side surfaces as a connect error from the
//     tool, not a pre-flight warning here.
//   - External tools take credentials on argv by nature (e.g. `user:pass@host`,
//     `-p <pass>`, `-H <hash>`). We best-effort-redact those in OUR audit log
//     (project rule: secrets never in our logs), but the cleartext credential is
//     still passed to the child process and is visible in the host process table
//     for the tool's lifetime — that exposure is inherent to the tool, not this
//     runner. Prefer `-env`-style credential passing where a tool supports it.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/tui"
)

// runExternalString parses a raw command line (the `! <cmd>` path) into a
// binary + args using the same quote-aware tokenizer the REPL uses, then runs
// it. Keeping the token path canonical avoids re-join/re-split mangling of
// quoted arguments.
func runExternalString(fullCmd string) {
	binary, args := ipc.ParseInput(fullCmd)
	if binary == "" {
		fmt.Println(tui.Warn("usage: ! <command> [args...]"))
		return
	}
	runExternal(binary, args)
}

// runExternal launches one external tool routed through the mesh SOCKS5 proxy.
// The routing mechanism depends on the tool (see the switch below): a native
// -proxy flag for gopacket/impacket-go, a proxychains wrapper for raw-socket
// tools like nxc/CrackMapExec (which ignore proxy env vars — verified in
// scripts/test/nxc_test.sh), or ALL_PROXY/HTTP(S)_PROXY env vars as a fallback for
// env-aware tools. Proxy env vars are always set too; local-only tools
// (hashcat, strings, …) simply ignore them and run locally as expected.
func runExternal(binary string, args []string) {
	mu.RLock()
	peer := selectedPeer
	port := socksActivePort
	route := socksActiveRoute
	mu.RUnlock()

	if port == "" {
		fmt.Println(tui.Warn("No SOCKS5 proxy active — run " + tui.Cmd("socks start") + tui.Yellow + " first"))
		fmt.Println(tui.Gray + "  The external tool needs a route into the target network." + tui.Reset)
		fmt.Println(tui.Gray + "  (This tracks the last socks start/stop THIS controller issued — not a liveness probe.)" + tui.Reset)
		return
	}

	proxyURL := fmt.Sprintf("socks5h://127.0.0.1:%s", port)

	// Fail fast with a helpful message if the tool isn't installed, rather than
	// letting a proxychains wrapper emit a confusing "command not found".
	if _, err := exec.LookPath(binary); err != nil {
		fmt.Printf("%s%s not found in PATH%s\n", tui.Red, binary, tui.Reset)
		printInstallHint(binary)
		return
	}

	// Decide HOW the tool actually reaches the SOCKS proxy. Verified empirically
	// (scripts/test/nxc_test.sh) — the three cases are NOT interchangeable:
	//
	//   1. gopacket/impacket-go: a native -proxy flag. These are static Go
	//      binaries, so neither proxychains (LD_PRELOAD) nor proxy env vars can
	//      hook them — the flag is the only mechanism that works.
	//   2. Everything else, proxychains(-ng) available: wrap the tool so ALL its
	//      TCP egresses via the SOCKS5 proxy. REQUIRED for nxc/CrackMapExec and
	//      any raw-socket tool, which ignore ALL_PROXY entirely (a proxy env var
	//      pointed at a dead port still lets nxc connect straight to the target —
	//      i.e. env injection alone would leak traffic directly off this host).
	//   3. No proxychains: fall back to env vars only. Env-aware tools (curl,
	//      most HTTP clients) are proxied; raw-socket tools are NOT — we WARN so
	//      the operator knows their traffic will bypass the mesh.
	runBinary := binary
	runArgs := append([]string(nil), args...)
	mechanism := ""
	var cleanup func()

	switch {
	case isGopacketTool(binary):
		if !hasFlag(runArgs, "-proxy") {
			runArgs = append([]string{"-proxy", proxyURL}, runArgs...)
		}
		mechanism = "native -proxy"
	default:
		if pc := findProxychains(); pc != "" {
			conf, cl, err := writeProxychainsConf(port)
			if err != nil {
				fmt.Printf("%scould not write proxychains config: %v%s\n", tui.Red, err, tui.Reset)
				return
			}
			cleanup = cl
			// proxychains4 -f <conf> <binary> <args...>
			runArgs = append([]string{"-f", conf, binary}, runArgs...)
			runBinary = pc
			mechanism = filepath.Base(pc)
		} else {
			mechanism = "env-only"
			if needsProxychains(binary) {
				warnRawSocketTool(binary)
			}
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	proc := exec.Command(runBinary, runArgs...)
	proc.Env = buildProxyEnv(proxyURL)
	proc.Stdout = os.Stdout
	proc.Stderr = os.Stderr
	proc.Stdin = os.Stdin  // interactive tools (smbclient shells, etc.)
	setChildProcAttr(proc) // own process group so Ctrl+C can target the child (unix)

	// Audit: log the LOGICAL command (not the proxychains wrapper) with common
	// credential patterns redacted — the cleartext still reaches the child's
	// argv (see the caveat at the top of this file).
	if auditLog != nil {
		redacted := redactExternalArgs(args)
		auditLog.Log(audit.EventExternalTool, peer, binary+" "+strings.Join(redacted, " "), "socks="+port+" via="+mechanism)
	}

	// Header shows where the traffic goes and by what mechanism.
	via := port
	if route != "" {
		via = port + " → " + route
	} else if peer != "" {
		via = port + " → " + peer
	}
	fmt.Printf("%s┌─ %s (via SOCKS5 :%s · %s)%s\n", tui.Gray, binary, via, mechanism, tui.Reset)

	// While the child runs, forward SIGINT to it (its own process group) and keep
	// the controller alive, so Ctrl+C aborts the tool, not the REPL.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-sigCh:
				if proc.Process != nil {
					interruptChild(proc.Process)
				}
			case <-done:
				return
			}
		}
	}()

	err := proc.Run()
	close(done)
	signal.Stop(sigCh)

	switch {
	case err == nil:
		fmt.Printf("%s└─ done%s\n", tui.Gray, tui.Reset)
	case errors.Is(err, exec.ErrNotFound):
		fmt.Printf("%s└─ %s not found in PATH%s\n", tui.Red, binary, tui.Reset)
		printInstallHint(binary)
	default:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			fmt.Printf("%s└─ exit %d%s\n", tui.Yellow, exitErr.ExitCode(), tui.Reset)
		} else {
			fmt.Printf("%s└─ error: %v%s\n", tui.Red, err, tui.Reset)
		}
	}
}

// isGopacketTool recognises gopacket / impacket-go binaries (which accept a
// native -proxy flag), regardless of any directory prefix in the path.
func isGopacketTool(binary string) bool {
	base := filepath.Base(binary)
	return strings.HasPrefix(base, "gopacket-") || strings.HasPrefix(base, "impacket-")
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == flag {
			return true
		}
	}
	return false
}

// buildProxyEnv returns the parent environment with the SOCKS5 proxy variables
// overriding any pre-existing ones.
func buildProxyEnv(proxyURL string) []string {
	env := os.Environ()
	filtered := make([]string, 0, len(env)+4)
	for _, e := range env {
		key := strings.ToUpper(strings.SplitN(e, "=", 2)[0])
		switch key {
		case "ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY":
			continue // overwrite below
		}
		filtered = append(filtered, e)
	}
	return append(filtered,
		"ALL_PROXY="+proxyURL,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"NO_PROXY=127.0.0.1,localhost",
	)
}

func printInstallHint(binary string) {
	base := filepath.Base(binary)
	switch {
	case isGopacketTool(base):
		fmt.Printf("  %sInstall: go install github.com/mandiant/gopacket/cmd/%s@latest%s\n", tui.Gray, base, tui.Reset)
	case base == "nxc" || base == "netexec":
		fmt.Printf("  %sInstall: pipx install netexec%s\n", tui.Gray, tui.Reset)
	case base == "crackmapexec" || base == "cme":
		fmt.Printf("  %sInstall: pipx install crackmapexec (or use nxc, its maintained successor)%s\n", tui.Gray, tui.Reset)
	}
}

// --- proxychains wrapping (for tools that ignore ALL_PROXY) ------------------

// needsProxychains reports whether a tool speaks raw sockets that ignore the
// ALL_PROXY/HTTP(S)_PROXY environment variables (verified for NetExec via
// scripts/test/nxc_test.sh) and therefore MUST be wrapped with proxychains to route
// through the mesh SOCKS5 proxy. Used only to decide whether to warn when
// proxychains is absent — the aliases we ship all fall in this set.
func needsProxychains(binary string) bool {
	switch filepath.Base(binary) {
	case "nxc", "netexec", "crackmapexec", "cme":
		return true
	}
	return false
}

// findProxychains returns the path to proxychains-ng (proxychains4) or the
// classic proxychains, or "" if neither is installed.
func findProxychains() string {
	for _, n := range []string{"proxychains4", "proxychains"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// writeProxychainsConf writes a throwaway proxychains config pointing at the
// local SOCKS5 port and returns its path plus a cleanup func. `proxy_dns`
// resolves target names through the proxy (socks5h semantics) so DNS doesn't
// leak off-host; `strict_chain` with a single proxy simply means "use it".
func writeProxychainsConf(port string) (string, func(), error) {
	f, err := os.CreateTemp("", "rd-proxychains-*.conf")
	if err != nil {
		return "", nil, err
	}
	conf := "strict_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n[ProxyList]\nsocks5 127.0.0.1 " + port + "\n"
	if _, err := f.WriteString(conf); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", nil, err
	}
	f.Close()
	cleanup := func() { os.Remove(f.Name()) }
	return f.Name(), cleanup, nil
}

// warnRawSocketTool tells the operator that a raw-socket tool cannot be proxied
// by env vars alone and that, absent proxychains, its traffic will egress
// directly from THIS host — bypassing the mesh. Better a loud warning than a
// silent leak.
func warnRawSocketTool(binary string) {
	base := filepath.Base(binary)
	fmt.Println(tui.Warn(base + " ignores proxy env vars — without proxychains its traffic egresses DIRECTLY from this host, bypassing the mesh"))
	fmt.Println(tui.Gray + "  Install proxychains(-ng) so raw-socket tools route through the SOCKS5 proxy:" + tui.Reset)
	fmt.Println(tui.Gray + "    Debian/Kali: apt install proxychains4    ·    macOS: brew install proxychains-ng" + tui.Reset)
	fmt.Println(tui.Gray + "  (gopacket/impacket-go tools are unaffected — they take a native -proxy flag.)" + tui.Reset)
}

// --- SOCKS state bookkeeping (best-effort; see main.go) ----------------------

var reSocksPort = regexp.MustCompile(`started on [^\s:]+:(\d+)`)

// noteSocksStarted records the port + route of a just-started proxy so the
// external-tool runner knows where to point tools. Called by the `socks` REPL
// case after a successful `socks start`. Port comes from the rascal's response
// (authoritative Addr); the route is derived from the command args for display.
func noteSocksStarted(resp string, socksArgs []string) {
	port := "1080"
	if m := reSocksPort.FindStringSubmatch(resp); m != nil {
		port = m[1]
	} else {
		for i := 0; i+1 < len(socksArgs); i++ {
			if socksArgs[i] == "--port" {
				port = socksArgs[i+1]
				break
			}
		}
	}
	route := ""
	for i := 0; i+1 < len(socksArgs); i++ {
		if socksArgs[i] == "--chain" {
			hops := strings.Split(socksArgs[i+1], ",")
			for j := range hops {
				hops[j] = shortID(strings.TrimSpace(hops[j]))
			}
			route = strings.Join(hops, " → ")
			break
		}
	}
	if route == "" && len(socksArgs) >= 2 && socksArgs[0] == "start" && !strings.HasPrefix(socksArgs[1], "--") {
		route = shortID(socksArgs[1])
	}
	mu.Lock()
	socksActivePort = port
	socksActiveRoute = route
	mu.Unlock()
}

// noteSocksStopped clears the tracked proxy (called on `socks stop`).
func noteSocksStopped() {
	mu.Lock()
	socksActivePort = ""
	socksActiveRoute = ""
	mu.Unlock()
}

// --- credential redaction for the audit log (best-effort) --------------------

var (
	// user[:pass]@host — mask the password segment only.
	reUserPassHost = regexp.MustCompile(`^([^:@\s/]+(?:/[^:@\s]+)?):([^@\s]+)@(.+)$`)
	// flags whose following token is a secret.
	//
	// THESE ARE OTHER TOOLS' FLAGS, which is why this list looks nothing like
	// the other two in the tree. netexec, impacket and friends take -p, -H,
	// --hashes, --password-hash; a rascal takes none of them. The sibling
	// lists are pkg/command/persist.go's sensitiveFlags (the argv written into
	// a persistence artefact on the target, redacted) and
	// controller/cmdqueue.go's rlySecretFlagNames (a flag pushed through `rly
	// deliver --arg`, refused). Three surfaces, three lists; a name here that
	// is absent there is correct rather than overlooked.
	secretFlags = map[string]bool{
		"-p": true, "--password": true,
		"-H": true, "--hash": true, "--hashes": true,
		"-w": true, "--password-hash": true,
	}
)

// redactExternalArgs returns a copy of args with credential-looking values
// masked, so plaintext secrets don't land in the controller's audit log. The
// child process still receives the originals — this only sanitises OUR record.
func redactExternalArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		if secretFlags[out[i]] && i+1 < len(out) {
			out[i+1] = "***"
			i++
			continue
		}
		if m := reUserPassHost.FindStringSubmatch(out[i]); m != nil {
			out[i] = m[1] + ":***@" + m[3]
		}
	}
	return out
}
