package command

// ForwardCommand is a local TCP port-forward through the mesh — ssh -L, with a
// mesh circuit instead of an SSH connection.
//
// WHY IT EXISTS: so RDP actually works, with a real RDP client.
//
// The console used to offer an "RDP Viewer" that spoke no RDP at all: it
// streamed screenshots and injected synthetic input, and the credentials
// the operator typed were accepted as URL parameters and discarded (see
// pkg/rdpview's package comment). Implementing RDP — X.224, MCS, CredSSP/NLA,
// the bitmap codecs — is a project measured in months, and a half-finished
// stack would be a worse promise than none.
//
// The operator already has a complete, maintained RDP client: mstsc.exe or
// xfreerdp. What was missing is reach. `socks` provided that for anything that
// speaks SOCKS5 — which FreeRDP does (/proxy:socks5://…) and mstsc does not, at
// all. A plain local forward serves both, and gives up nothing: full NLA,
// clipboard, drive and printer redirection, multi-monitor, RemoteFX. It is real
// RDP because it IS real RDP.
//
//	forward start 10.0.0.5:3389 --port 33389
//	mstsc /v:127.0.0.1:33389
//	xfreerdp /v:127.0.0.1:33389 /u:CORP\\admin /dynamic-resolution
//
// It is not RDP-specific. WinRM (5985), SMB (445), SQL (1433) and anything else
// TCP work the same way; RDP is only the case that was promised and missing.
//
// HONEST SCOPE. The listener is on the OPERATOR's machine and the circuit is the
// same one `socks` uses, so chaining, failover, padding and rotation all apply
// unchanged — and so do their costs. Byte accounting is live (it was not: the
// counter only tallied when both relay directions ended, which an interactive
// session never does, so `status` read 0 and --rotate-bytes never fired). The exit peer makes the final TCP
// connection, so the target sees a connection from the exit peer, not from the
// operator. A hostname target is resolved BY THE EXIT, never locally: that is
// deliberate (no DNS leak, and the name may resolve differently on the target
// network).

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/socks"
)

// forwardEntry is one running forward. The target is kept for `status` and for
// the hint text, so the operator can see what a local port actually points at.
type forwardEntry struct {
	proxy  *socks.Proxy
	target string
	lport  int
}

type ForwardCommand struct {
	node *node.Node
	mu   sync.Mutex

	// MORE THAN ONE FORWARD AT A TIME, keyed by local port.
	//
	// This used to be a single forward, refused a second, and said why: "so
	// there is never a doubt about which local port reaches which target".
	// That reasoning holds for a human typing commands and breaks as soon as
	// something else wants one — the in-console RDP viewer opens a forward of
	// its own to reach a host only a peer can see, and with one slot it would
	// either fail or evict the operator's.
	//
	// The clarity the limit bought is kept by other means: `status` lists every
	// forward with its target, `stop` without an argument refuses while more
	// than one is running, and a local port already in use is still refused.
	fwds map[int]*forwardEntry
}

func NewForwardCommand(n *node.Node) *ForwardCommand {
	return &ForwardCommand{node: n, fwds: map[int]*forwardEntry{}}
}

func (c *ForwardCommand) Name() string { return "forward" }
func (c *ForwardCommand) Description() string {
	return "local TCP port-forward through the mesh (RDP/WinRM/SMB with your own client)"
}

func (c *ForwardCommand) usage() string {
	return strings.Join([]string{
		"forward start <host:port> [<exitPeer>] [options]   open a local listener",
		"  --port <n>|any             local port (default 1080 — the same default socks",
		"                             uses, so pass this if a proxy is running; `any`",
		"                             takes a free one and reports it)",
		"  --bind <addr>              listen address (default 127.0.0.1 — loopback only).",
		"                             Use 0.0.0.0 when the client is NOT on this host:",
		"                             a rascal in a container, an operator on the host.",
		"  --allow <cidr,...>         who may connect. REQUIRED once --bind is not",
		"                             loopback: a forward on a reachable address is an",
		"                             unauthenticated tunnel into the mesh, and there is",
		"                             no password to put in front of it — mstsc has",
		"                             nowhere to type one. Pass 0.0.0.0/0 to accept",
		"                             anyone on purpose; refusals are counted and shown",
		"                             by `forward status`. Behind `docker run -p` the",
		"                             source is the BRIDGE GATEWAY (172.17.0.1), not",
		"                             your host — allow the bridge network, not your IP.",
		"  --chain <p1,p2,...>        multi-hop chain before the exit",
		"  --backup <p1,p2>           failover exit peers",
		"  --padding                  traffic padding + jitter",
		"  --rotate <dur>             rotate the circuit every <dur> (default 10m)",
		"  --rotate-bytes <n>         rotate after n bytes (default 50 MiB)",
		"                             both need --backup; without it nothing rotates",
		"forward stop [<port>|all]                          close one, or all of them",
		"forward status                                     what is forwarded where",
		"",
		"Several forwards may run at once, keyed by local port. A bare `stop` with",
		"more than one running is refused rather than guessing which you meant.",
		"",
		"Then point a REAL client at the local port:",
		"  mstsc /v:127.0.0.1:33389",
		"  xfreerdp /v:127.0.0.1:33389 /u:CORP\\\\admin /dynamic-resolution",
		"",
		"The exit peer makes the final connection, so the target sees it coming",
		"from there. A hostname is resolved BY THE EXIT, never here.",
	}, "\n")
}

func (c *ForwardCommand) Execute(ctx context.Context, args string) (string, error) {
	parts := strings.Fields(args)
	if len(parts) == 0 {
		return c.usage(), nil
	}
	switch parts[0] {
	case "start":
		return c.start(parts[1:])
	case "stop":
		return c.stop(parts[1:])
	case "status":
		return c.status()
	case "-h", "--help", "help":
		// The REPL intercepts `-h` from cmdhelp.go, but the web console's
		// /api/exec dispatch does not: it sends the line to the rascal, where this
		// is the only place that can answer. Without this case the console replied
		// `unknown subcommand "-h" (want start, stop or status)` to the most
		// obvious question an operator asks about a new command.
		return c.usage(), nil
	default:
		return "", fmt.Errorf("unknown subcommand %q (want start, stop or status)", parts[0])
	}
}

func (c *ForwardCommand) start(args []string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ARGUMENTS ARE VALIDATED BEFORE STATE. A test caught the other order: with no
	// mesh node, `forward start 10.0.0.5` (no port) answered "no mesh node"
	// instead of saying what a target looks like, so the same mistake produced
	// different messages depending on something the operator did not ask about.
	if len(args) == 0 {
		return "", fmt.Errorf("forward start needs a target, e.g. `forward start 10.0.0.5:3389`")
	}

	host, portStr, found := strings.Cut(args[0], ":")
	if !found {
		return "", fmt.Errorf("target %q has no port — write host:port, e.g. 10.0.0.5:3389", args[0])
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil {
		return "", fmt.Errorf("target port %q is not a number — write host:port, e.g. 10.0.0.5:3389", portStr)
	}

	cfg := socks.ProxyConfig{ForwardHost: host, ForwardPort: port}
	rest := args[1:]
	// An optional exit peer may precede the options.
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
		cfg.ExitPeer = rest[0]
		rest = rest[1:]
	}
	if cfg.ExitPeer == "" {
		return "", fmt.Errorf("forward needs an exit peer: the local listener has to be " +
			"spliced to somewhere, and guessing which peer can reach the target would be " +
			"a coin flip")
	}

	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--port":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--port requires a number")
			}
			i++
			// "any" asks the kernel for a free port and the answer is reported.
			// It exists because a machine opening a forward cannot pick a number
			// without racing: the in-console RDP viewer needs one and has no way
			// to know what is free.
			if rest[i] == "any" {
				cfg.Port = -1
			} else {
				n, err := strconv.Atoi(rest[i])
				if err != nil || n < 1 || n > 65535 {
					return "", fmt.Errorf("invalid local port: %s (a number, or `any` for a free one)", rest[i])
				}
				cfg.Port = n
			}
		case "--bind":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--bind requires an address (e.g. 127.0.0.1 or 0.0.0.0)")
			}
			i++
			// A bare IP, because this goes straight into net.Listen with the
			// port appended: a host:port here would produce "too many colons"
			// from the standard library and the operator would have to guess
			// which argument it meant.
			if strings.Contains(rest[i], ":") && net.ParseIP(rest[i]) == nil {
				return "", fmt.Errorf("--bind takes a bare address, not host:port (got %q); "+
					"the port is --port", rest[i])
			}
			if net.ParseIP(rest[i]) == nil {
				return "", fmt.Errorf("--bind %q is not an IP address; a hostname here would "+
					"be resolved locally and silently pick one of its addresses", rest[i])
			}
			cfg.BindAddr = rest[i]
		case "--allow":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--allow requires a CIDR list (e.g. 10.0.0.0/8 " +
					"or 192.168.1.5/32; 0.0.0.0/0 for anyone)")
			}
			i++
			nets, aerr := parseAllowList(rest[i])
			if aerr != nil {
				return "", aerr
			}
			cfg.AllowFrom = nets
		case "--chain":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--chain requires a peer list")
			}
			i++
			cfg.Chain = strings.Split(rest[i], ",")
		case "--backup":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--backup requires a peer list")
			}
			i++
			cfg.BackupExits = strings.Split(rest[i], ",")
		case "--padding":
			cfg.Padding = true
		case "--rotate":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--rotate requires a duration")
			}
			i++
			d, err := time.ParseDuration(rest[i])
			if err != nil {
				return "", fmt.Errorf("invalid rotation duration: %s", rest[i])
			}
			cfg.RotateInterval = d
		case "--rotate-bytes":
			if i+1 >= len(rest) {
				return "", fmt.Errorf("--rotate-bytes requires a number")
			}
			i++
			n, err := strconv.ParseInt(rest[i], 10, 64)
			if err != nil {
				return "", fmt.Errorf("invalid byte count: %s", rest[i])
			}
			cfg.RotateBytes = n
		default:
			return "", fmt.Errorf("unknown option: %s", rest[i])
		}
	}

	// A local port already carrying a forward is refused by name: binding would
	// fail anyway, and "address already in use" does not say which target is
	// using it.
	if cfg.Port > 0 {
		if e, taken := c.fwds[cfg.Port]; taken {
			return "", fmt.Errorf("127.0.0.1:%d already forwards to %s; pick another --port, "+
				"or `forward stop %d`", cfg.Port, e.target, cfg.Port)
		}
	}

	// A DOOR WITHOUT A DOORMAN IS REFUSED. Binding beyond loopback puts an
	// unauthenticated entrance to the mesh on a reachable address; this command
	// cannot add a password, because the clients it exists for (mstsc) have
	// nowhere to type one. So the operator has to say who may walk through, and
	// `--allow 0.0.0.0/0` is how they say "anyone", on purpose and in writing.
	if ip := net.ParseIP(cfg.BindAddr); cfg.BindAddr != "" && ip != nil &&
		!ip.IsLoopback() && len(cfg.AllowFrom) == 0 {
		return "", fmt.Errorf("--bind %s needs --allow <cidr,...>: a forward on a "+
			"reachable address is an unauthenticated tunnel into the mesh for anyone "+
			"who finds the port, and there is no password to put in front of it. "+
			"Use --allow 0.0.0.0/0 if that is what you want", cfg.BindAddr)
	}

	// THE NODE CHECK COMES LAST, after every argument has been judged. It used
	// to sit before the flag parsing, which meant a typo in `--port` answered
	// "no mesh node" — the same class of mistake the target-before-state fix
	// addressed, reintroduced one layer up and caught by a test.
	if c.node == nil {
		return "", fmt.Errorf("forward: no mesh node (this command runs on the operator's own rascal)")
	}

	fwd, err := socks.Start(c.node, cfg)
	if err != nil {
		return "", err
	}
	entry := &forwardEntry{proxy: fwd, target: fmt.Sprintf("%s:%d", host, port)}

	addr := fwd.Addr()
	// net.SplitHostPort, not a cut at the first colon. A listener bound to
	// 0.0.0.0 reports "[::]:64847" — Go listens dual-stack and says so — and
	// cutting at the first colon yields "" for the port, so the refusal below
	// fired and `--bind 0.0.0.0` was unusable. Found by the test that dials the
	// host's own address rather than by reading this line.
	if _, p, perr := net.SplitHostPort(addr); perr == nil {
		if n, aerr := strconv.Atoi(p); aerr == nil {
			entry.lport = n
		}
	}
	if entry.lport == 0 {
		fwd.Stop()
		return "", fmt.Errorf("forward started but reported no local port (%q), so there is "+
			"nothing to tell you to connect to", addr)
	}
	c.fwds[entry.lport] = entry

	exitShort := cfg.ExitPeer
	if len(exitShort) > 16 {
		exitShort = exitShort[:16]
	}
	out := fmt.Sprintf("forward: %s → %s via exit %s…", addr, entry.target, exitShort)
	if len(cfg.Chain) > 0 {
		out += fmt.Sprintf(" (%d-hop chain)", len(cfg.Chain))
	}
	if cfg.Padding {
		out += " [padding ON]"
	}
	// WHAT TO ACTUALLY DIAL. `0.0.0.0:33389` is what the listener reports and is
	// not an address a client can be pointed at, so the hint uses something that
	// can: loopback when it is loopback-only, and otherwise a placeholder the
	// operator has to fill in, because this rascal cannot know which of its
	// host's addresses the operator can reach.
	dial := addr
	bound := cfg.BindAddr
	if bound == "" {
		bound = "127.0.0.1"
	}
	if ip := net.ParseIP(bound); ip != nil && ip.IsUnspecified() {
		dial = fmt.Sprintf("<this-host>:%d", entry.lport)
		out += fmt.Sprintf("\n  LISTENING ON EVERY INTERFACE (%s). Anyone who can reach "+
			"port %d on this host now has a tunnel to %s — through this rascal's "+
			"circuit, with no authentication in front of it.", bound, entry.lport,
			entry.target)
	}

	// The whole point is that a real client can now be pointed at it, so say how.
	if port == 3389 {
		out += fmt.Sprintf("\n  mstsc /v:%s", dial)
		out += fmt.Sprintf("\n  xfreerdp /v:%s /u:DOMAIN\\\\user /dynamic-resolution", dial)
		out += "\n  (full NLA, clipboard and drive redirection — it is a real RDP client)"
	}
	out += "\n  The exit peer makes the final connection: the target sees it from there."
	return out, nil
}

// stop closes one forward, or all of them when asked explicitly.
//
// A BARE `forward stop` WITH SEVERAL RUNNING IS REFUSED. Guessing which one the
// operator meant is exactly the doubt the old one-at-a-time limit existed to
// prevent, and tearing down the viewer's tunnel while the operator meant their
// own would be a confusing way to lose a session.
func (c *ForwardCommand) stop(args []string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.fwds) == 0 {
		return "no forward running", nil
	}

	switch {
	case len(args) > 0 && args[0] == "all":
		var lines []string
		for p, e := range c.fwds {
			e.proxy.Stop()
			lines = append(lines, fmt.Sprintf("  127.0.0.1:%d → %s", p, e.target))
		}
		sort.Strings(lines)
		c.fwds = map[int]*forwardEntry{}
		return fmt.Sprintf("%d forwards stopped, state scrubbed:\n%s",
			len(lines), strings.Join(lines, "\n")), nil

	case len(args) > 0:
		n, err := strconv.Atoi(args[0])
		if err != nil {
			return "", fmt.Errorf("`forward stop` takes a local port or `all`, not %q", args[0])
		}
		e, ok := c.fwds[n]
		if !ok {
			return "", fmt.Errorf("nothing forwards from 127.0.0.1:%d (`forward status` lists them)", n)
		}
		e.proxy.Stop()
		delete(c.fwds, n)
		return fmt.Sprintf("forward stopped (127.0.0.1:%d → %s), state scrubbed", n, e.target), nil

	case len(c.fwds) == 1:
		for p, e := range c.fwds {
			e.proxy.Stop()
			delete(c.fwds, p)
			return fmt.Sprintf("forward stopped (127.0.0.1:%d → %s), state scrubbed", p, e.target), nil
		}
	}

	ports := make([]int, 0, len(c.fwds))
	for p := range c.fwds {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	var which []string
	for _, p := range ports {
		which = append(which, fmt.Sprintf("%d (→ %s)", p, c.fwds[p].target))
	}
	return "", fmt.Errorf("%d forwards are running — say which: `forward stop <port>` or "+
		"`forward stop all`. Running: %s", len(c.fwds), strings.Join(which, ", "))
}

func (c *ForwardCommand) status() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.fwds) == 0 {
		return "no forward running", nil
	}
	ports := make([]int, 0, len(c.fwds))
	for p := range c.fwds {
		ports = append(ports, p)
	}
	sort.Ints(ports)

	var lines []string
	for _, p := range ports {
		e := c.fwds[p]
		st := e.proxy.Stats()
		// The ADDRESS, not a hardcoded 127.0.0.1: once --bind exists, printing
		// loopback for a forward that is listening on every interface is the
		// status display telling the operator the opposite of the truth.
		lines = append(lines, fmt.Sprintf("forward %s → %s · %d conns (%d active) · %d bytes",
			e.proxy.Addr(), e.target, st.TotalConns, st.ActiveConns, st.TotalBytes))
		// REFUSALS ARE SHOWN. A listener quietly turning away the operator's own
		// client looks exactly like a broken tunnel, and a listener being probed
		// by somebody else is something they should be able to see.
		if st.RefusedConns > 0 {
			line := fmt.Sprintf("  %d connection(s) refused by --allow", st.RefusedConns)
			if st.LastRefused != "" {
				line += fmt.Sprintf(", last from %s", st.LastRefused)
			}
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n"), nil
}

// parseAllowList turns "10.0.0.0/8,192.168.1.5" into networks.
//
// A BARE ADDRESS IS ACCEPTED and means that host alone (/32 or /128), because
// an operator who writes `--allow 192.168.0.123` means that machine and a
// refusal on a technicality would just be answered with the same thing plus
// four characters. Everything else is refused by name: a typo here opens the
// door wider than intended, which is the one mistake this flag exists to
// prevent.
func parseAllowList(spec string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(part); err == nil {
			out = append(out, n)
			continue
		}
		ip := net.ParseIP(part)
		if ip == nil {
			return nil, fmt.Errorf("--allow %q is neither a CIDR nor an IP address; "+
				"a hostname here would be resolved locally and silently admit "+
				"whatever it points at", part)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--allow was given nothing usable")
	}
	return out, nil
}
