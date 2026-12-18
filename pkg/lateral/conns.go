package lateral

import (
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

// parseProcNetTCP parses Linux /proc/net/tcp and returns the remote endpoints
// of ESTABLISHED (state 01) connections. Addresses are hex, little-endian.
// Only IPv4 (/proc/net/tcp) is handled; IPv6 is intentionally out of scope for
// the pragmatic core.
func parseProcNetTCP(out string) []Target {
	var ts []Target
	for i, line := range strings.Split(out, "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		if f[3] != "01" { // ESTABLISHED only
			continue
		}
		ip, port, ok := parseHexV4(f[2])
		if !ok || !isRoutableIP(ip) {
			continue
		}
		ts = append(ts, Target{IP: ip, Ports: []int{port}, Sources: []string{SourceConns}})
	}
	return ts
}

// parseHexV4 parses a /proc/net/tcp address token like "0100007F:1F90"
// (little-endian IPv4 + hex port).
func parseHexV4(s string) (string, int, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) != 8 {
		return "", 0, false
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || len(b) != 4 {
		return "", 0, false
	}
	ip := net.IPv4(b[3], b[2], b[1], b[0])
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, false
	}
	return ip.String(), int(port), true
}

// parseNetstat parses `netstat -n` output (macOS/BSD and Windows) and returns
// the foreign endpoints of ESTABLISHED connections. macOS separates the port
// with a dot (1.2.3.4.443); Windows uses a colon (1.2.3.4:443) — both handled.
func parseNetstat(out string) []Target {
	var ts []Target
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "ESTABLISHED") {
			continue
		}
		f := strings.Fields(line)
		idx := -1
		for i, tok := range f {
			if tok == "ESTABLISHED" {
				idx = i
				break
			}
		}
		if idx < 1 {
			continue
		}
		ip, port, ok := splitAddrPort(f[idx-1]) // foreign addr precedes the state
		if !ok || !isRoutableIP(ip) {
			continue
		}
		ts = append(ts, Target{IP: ip, Ports: []int{port}, Sources: []string{SourceConns}})
	}
	return ts
}

// splitAddrPort splits "ip:port" or "ip.port" into (ip, port). It splits on the
// last separator so the IPv4 dotted quad stays intact when the separator is '.'.
func splitAddrPort(s string) (string, int, bool) {
	sep := ":"
	if !strings.Contains(s, ":") {
		sep = "."
	}
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", 0, false
	}
	host, portStr := s[:i], s[i+1:]
	if net.ParseIP(host) == nil {
		return "", 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, false
	}
	return host, p, true
}
