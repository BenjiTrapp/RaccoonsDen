package command

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/socks"
)

// SocksCommand manages a hardened SOCKS5 proxy through the mesh.
//
// Usage:
//
//	socks start <exitPeer> [options]
//	  --port <port>              Local listen port (default: 1080)
//	  --chain <peer1,peer2,...>  Multi-hop chain (peers before exit)
//	  --backup <peer1,peer2>    Failover exit peers
//	  --padding                  Enable traffic padding + jitter
//	  --rotate <duration>        Circuit rotation interval (e.g. 10m, 1h)
//	  --rotate-bytes <bytes>     Rotate after N bytes (e.g. 50000000)
//
//	socks stop                   Stop the proxy and scrub state
//	socks status                 Show proxy metrics
type SocksCommand struct {
	node  *node.Node
	mu    sync.Mutex
	proxy *socks.Proxy
}

func NewSocksCommand(n *node.Node) *SocksCommand {
	return &SocksCommand{node: n}
}

func (c *SocksCommand) Name() string        { return "socks" }
func (c *SocksCommand) Description() string { return "SOCKS5 proxy through mesh peer" }

func (c *SocksCommand) Execute(ctx context.Context, args string) (string, error) {
	parts := strings.Fields(args)
	if len(parts) == 0 {
		return c.usage(), nil
	}

	switch parts[0] {
	case "start":
		return c.start(parts[1:])
	case "stop":
		return c.stop()
	case "status":
		return c.status()
	default:
		return c.usage(), nil
	}
}

func (c *SocksCommand) usage() string {
	return `usage: socks start <exitPeer> [options] | socks stop | socks status
  --port <port>            Local port (default 1080)
  --allow <cidr,...>       Who may connect. Required once --bind is not loopback.
                           0.0.0.0/0 accepts anyone, on purpose.
  --bind <addr>            Listen address (default 127.0.0.1, loopback only).
                           0.0.0.0 when the client is not on this host — a
                           rascal in a container, an operator on the host.
                           Anyone who reaches that port gets the tunnel.
  --chain <p1,p2,...>      Multi-hop chain peers
  --backup <p1,p2,...>     Failover exit peers
  --padding                Traffic padding + jitter
  --rotate <duration>      Circuit rotation interval (e.g. 10m)
  --rotate-bytes <n>       Rotate after N bytes`
}

func (c *SocksCommand) start(args []string) (string, error) {
	if len(args) < 1 {
		return "", fmt.Errorf("usage: socks start <exitPeerID> [options]")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.proxy != nil {
		return "", fmt.Errorf("proxy already running on %s — stop first", c.proxy.Addr())
	}

	cfg := socks.ProxyConfig{
		ExitPeer: args[0],
	}

	// Parse flags
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--allow":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--allow requires a CIDR list (0.0.0.0/0 for anyone)")
			}
			i++
			nets, aerr := parseAllowList(args[i])
			if aerr != nil {
				return "", aerr
			}
			cfg.AllowFrom = nets
		case "--bind":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--bind requires an address (e.g. 127.0.0.1 or 0.0.0.0)")
			}
			i++
			if net.ParseIP(args[i]) == nil {
				return "", fmt.Errorf("--bind %q is not an IP address; a hostname here would "+
					"be resolved locally and silently pick one of its addresses", args[i])
			}
			cfg.BindAddr = args[i]
		case "--port":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--port requires a value")
			}
			i++
			p, err := strconv.Atoi(args[i])
			if err != nil {
				return "", fmt.Errorf("invalid port: %s", args[i])
			}
			cfg.Port = p

		case "--chain":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--chain requires comma-separated peer IDs")
			}
			i++
			cfg.Chain = strings.Split(args[i], ",")

		case "--backup":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--backup requires comma-separated peer IDs")
			}
			i++
			cfg.BackupExits = strings.Split(args[i], ",")

		case "--padding":
			cfg.Padding = true

		case "--rotate":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--rotate requires a duration (e.g. 10m)")
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil {
				return "", fmt.Errorf("invalid rotation duration: %s", args[i])
			}
			cfg.RotateInterval = d

		case "--rotate-bytes":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--rotate-bytes requires a number")
			}
			i++
			n, err := strconv.ParseInt(args[i], 10, 64)
			if err != nil {
				return "", fmt.Errorf("invalid byte count: %s", args[i])
			}
			cfg.RotateBytes = n

		default:
			return "", fmt.Errorf("unknown option: %s", args[i])
		}
	}

	if ip := net.ParseIP(cfg.BindAddr); cfg.BindAddr != "" && ip != nil &&
		!ip.IsLoopback() && len(cfg.AllowFrom) == 0 {
		return "", fmt.Errorf("--bind %s needs --allow <cidr,...>: a proxy on a "+
			"reachable address is an unauthenticated entrance to the mesh. Use "+
			"--allow 0.0.0.0/0 if that is what you want", cfg.BindAddr)
	}

	proxy, err := socks.Start(c.node, cfg)
	if err != nil {
		return "", err
	}
	c.proxy = proxy

	// Build response
	exitShort := cfg.ExitPeer
	if len(exitShort) > 16 {
		exitShort = exitShort[:16]
	}
	result := fmt.Sprintf("SOCKS5 proxy started on %s", proxy.Addr())
	if len(cfg.Chain) > 0 {
		result += fmt.Sprintf(" (%d-hop chain)", len(cfg.Chain))
	}
	result += fmt.Sprintf(" → exit %s…", exitShort)
	if cfg.Padding {
		result += " [padding ON]"
	}
	if len(cfg.BackupExits) > 0 {
		result += fmt.Sprintf(" [%d backup exits]", len(cfg.BackupExits))
	}

	return result, nil
}

func (c *SocksCommand) stop() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.proxy == nil {
		return "no proxy running", nil
	}

	addr := c.proxy.Addr()
	c.proxy.Stop() // also scrubs state
	c.proxy = nil
	return fmt.Sprintf("SOCKS5 proxy stopped — state scrubbed (%s)", addr), nil
}

func (c *SocksCommand) status() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.proxy == nil {
		return "no proxy running", nil
	}

	s := c.proxy.Stats()
	exitShort := s.ExitPeer
	if len(exitShort) > 16 {
		exitShort = exitShort[:16]
	}

	lines := []string{
		fmt.Sprintf("SOCKS5 proxy: %s", c.proxy.Addr()),
		fmt.Sprintf("  exit:        %s…", exitShort),
		fmt.Sprintf("  chain hops:  %d", s.ChainLength),
		fmt.Sprintf("  padding:     %v", s.Padding),
		fmt.Sprintf("  active:      %d connections", s.ActiveConns),
		fmt.Sprintf("  total:       %d connections", s.TotalConns),
		fmt.Sprintf("  relayed:     %s", formatBytes(s.TotalBytes)),
		fmt.Sprintf("  circuit age: %s", s.CircuitAge.Truncate(time.Second)),
	}
	return strings.Join(lines, "\n"), nil
}

func formatBytes(b int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case b >= GB:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(KB))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
