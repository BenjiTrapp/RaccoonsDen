package lateral

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// collectKnownHosts reads the operator/host user's SSH known_hosts files. Each
// previously-connected host is a strong lateral-movement lead. Hashed entries
// (|1|...) cannot be reversed and are skipped.
func collectKnownHosts() []Target {
	var ts []Target
	for _, p := range knownHostsPaths() {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ts = append(ts, parseKnownHosts(string(data))...)
	}
	return ts
}

func knownHostsPaths() []string {
	paths := []string{"/etc/ssh/ssh_known_hosts"}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".ssh", "known_hosts"))
	}
	return paths
}

// parseKnownHosts extracts host entries from known_hosts content.
func parseKnownHosts(data string) []Target {
	var ts []Target
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hostField := fields[0]
		// Marker lines: @cert-authority / @revoked <hosts> <key...>
		if strings.HasPrefix(hostField, "@") {
			if len(fields) < 3 {
				continue
			}
			hostField = fields[1]
		}
		// Hashed host names cannot be recovered.
		if strings.HasPrefix(hostField, "|") {
			continue
		}
		for _, h := range strings.Split(hostField, ",") {
			host, port := splitKnownHostToken(h)
			if host == "" {
				continue
			}
			t := Target{Sources: []string{SourceKnownHosts}}
			if port != 0 {
				t.Ports = []int{port}
			}
			if net.ParseIP(host) != nil {
				t.IP = host
			} else {
				t.Hostname = host
			}
			ts = append(ts, t)
		}
	}
	return ts
}

// splitKnownHostToken parses a single known_hosts host token. Non-default ports
// are bracketed: "[host]:port". Wildcard/negated patterns are skipped. Default
// port is 22.
func splitKnownHostToken(h string) (string, int) {
	h = strings.TrimSpace(h)
	if h == "" || strings.ContainsAny(h, "*?!") {
		return "", 0
	}
	if strings.HasPrefix(h, "[") {
		end := strings.Index(h, "]")
		if end < 0 {
			return "", 0
		}
		host := h[1:end]
		port := 22
		if rest := h[end+1:]; strings.HasPrefix(rest, ":") {
			if p, err := strconv.Atoi(rest[1:]); err == nil {
				port = p
			}
		}
		return host, port
	}
	// A bare token is a host on the default port (bare host:port is ambiguous
	// with IPv6 and is never emitted by ssh for non-default ports).
	return h, 22
}
