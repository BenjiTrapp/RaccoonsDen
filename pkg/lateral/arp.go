package lateral

import (
	"net"
	"regexp"
	"strings"
)

var (
	ipv4Re = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	macRe  = regexp.MustCompile(`\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b`)
)

// parseARPProc parses the Linux /proc/net/arp table. Format (whitespace
// separated, first line is a header):
//
//	IP address       HW type   Flags  HW address         Mask   Device
//	192.168.1.1      0x1       0x2    3c:37:86:xx:xx:xx  *      eth0
func parseARPProc(out string) []Target {
	var ts []Target
	for i, line := range strings.Split(out, "\n") {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		ip, flags, mac := f[0], f[2], f[3]
		if !isRoutableIP(ip) {
			continue
		}
		if flags == "0x0" || isZeroMAC(mac) { // incomplete entry
			continue
		}
		ts = append(ts, Target{IP: ip, MAC: normalizeMAC(mac), Sources: []string{SourceARP}})
	}
	return ts
}

// parseARPCmd parses the output of `arp -a` (BSD/macOS and Windows). It is
// tolerant of the differing layouts: it pulls the first IPv4 and the first MAC
// out of each line.
//
//	BSD/macOS: ? (192.168.1.1) at 3c:37:86:xx:xx:xx on en0 ifscope [ethernet]
//	Windows:     192.168.1.1           3c-37-86-xx-xx-xx     dynamic
func parseARPCmd(out string) []Target {
	var ts []Target
	for _, line := range strings.Split(out, "\n") {
		ip := ipv4Re.FindString(line)
		if ip == "" || !isRoutableIP(ip) {
			continue
		}
		mac := macRe.FindString(line)
		if isZeroMAC(mac) {
			mac = ""
		}
		ts = append(ts, Target{IP: ip, MAC: normalizeMAC(mac), Sources: []string{SourceARP}})
	}
	return ts
}

func normalizeMAC(mac string) string {
	if mac == "" {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(mac, "-", ":"))
}

func isZeroMAC(mac string) bool {
	switch strings.ToLower(mac) {
	case "", "00:00:00:00:00:00", "00-00-00-00-00-00", "(incomplete)":
		return true
	}
	return false
}

// isRoutableIP reports whether s is an IP worth reporting as a target — i.e.
// not loopback, unspecified, or multicast. Link-local neighbours are kept.
func isRoutableIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast()
}
