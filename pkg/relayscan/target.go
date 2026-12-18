// Package relayscan is a native Go NTLM-relay reconnaissance scanner — the
// target-selection sibling of pkg/relay. It answers "WHERE can we relay?" by
// probing hosts for the conditions that make a relay viable (SMB signing not
// required, NTLM HTTP endpoints, coercion prerequisites) and emitting a
// prioritized, ntlmrelayx-ready target list. Adapted from the reconnaissance
// approach of RelayKing-Depth (depthsecurity), reimplemented stdlib-only.
//
// SCOPE (verifiable pure-Go core, exercised by tests):
//   - SMB2 signing detection: send an SMB2 NEGOTIATE, parse SecurityMode — the
//     single highest-value relay signal ("signing not required" == relay target).
//   - HTTP(S) NTLM-endpoint detection (WWW-Authenticate: NTLM/Negotiate on 401).
//   - Reachability-based coercion candidacy (SMB reachable).
//   - Target expansion (host / CIDR / range / @file), prioritization, and output
//     in JSON / CSV / Markdown / ntlmrelayx target-list formats.
//
// DOCUMENTED REST-GAPS (honesty contract — NOT built, NOT claimed):
//   - EPA / channel-binding ENFORCEMENT cannot be confirmed remotely without
//     actually attempting a relay; an NTLM HTTP endpoint is flagged as
//     "relayable pending EPA", never as "confirmed relayable".
//   - RPC-interface confirmation of coercion vectors (MS-RPRN/spoolss,
//     MS-EFSR/efsrpc, MS-DFSNM/netdfs) needs a DCE/RPC-over-SMB named-pipe client
//     — provided as a prober interface with documented stubs (ErrNotImplemented).
//   - LDAP/LDAPS signing+CB, MSSQL, WinRM, SMTP/IMAP probing.
//   - NTLMv1 discovery via remote registry (LmCompatibilityLevel).
//   - CVE-specific checks (CVE-2019-1040 Drop-the-MIC, CVE-2025-54918), NTLM
//     reflection, ghost-SPN detection.
//   - Real-world verification against Windows hosts requires the detonation lab.
//
// AUTHORIZED USE ONLY. Scanning for relay targets is active reconnaissance and,
// as RelayKing itself warns, is NOT OPSEC-quiet — it is detectable.
package relayscan

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ExpandTargets turns a list of target specs into a de-duplicated, sorted list
// of host strings. Each spec may be:
//
//	single host/FQDN     "dc01.corp.local" or "10.0.0.5"
//	CIDR                 "10.0.0.0/24"
//	dashed IPv4 range    "10.0.0.10-20"  or  "10.0.0.10-10.0.0.20"
//	@file                "@targets.txt"  (one spec per line, # comments allowed)
//
// Hostnames are passed through verbatim; only IP specs are enumerated.
func ExpandTargets(specs []string) ([]string, error) {
	set := map[string]struct{}{}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" || strings.HasPrefix(spec, "#") {
			continue
		}
		hosts, err := expandOne(spec)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			set[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return lessHost(out[i], out[j]) })
	return out, nil
}

func expandOne(spec string) ([]string, error) {
	switch {
	case strings.HasPrefix(spec, "@"):
		return expandFile(spec[1:])
	case strings.Contains(spec, "/"):
		return expandCIDR(spec)
	case isDashedRange(spec):
		return expandRange(spec)
	default:
		return []string{spec}, nil
	}
}

func expandFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("relayscan: open target file: %w", err)
	}
	defer f.Close()
	var specs []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		specs = append(specs, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("relayscan: read target file: %w", err)
	}
	// A file may itself contain CIDRs/ranges — expand recursively (one level of
	// nesting; @file inside @file is intentionally not followed).
	var out []string
	for _, s := range specs {
		if strings.HasPrefix(s, "@") {
			out = append(out, s) // keep literal; nested includes not supported
			continue
		}
		hosts, err := expandOne(s)
		if err != nil {
			return nil, err
		}
		out = append(out, hosts...)
	}
	return out, nil
}

func expandCIDR(spec string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(spec)
	if err != nil {
		return nil, fmt.Errorf("relayscan: bad CIDR %q: %w", spec, err)
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("relayscan: only IPv4 CIDR is supported (%q)", spec)
	}
	var out []string
	for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); incIP(cur) {
		out = append(out, cur.String())
	}
	// Drop network + broadcast for prefixes shorter than /31.
	ones, bits := ipnet.Mask.Size()
	if bits-ones >= 2 && len(out) >= 2 {
		out = out[1 : len(out)-1]
	}
	return out, nil
}

// isDashedRange reports whether spec looks like an IPv4 dashed range.
func isDashedRange(spec string) bool {
	i := strings.IndexByte(spec, '-')
	if i <= 0 || i == len(spec)-1 {
		return false
	}
	return net.ParseIP(spec[:i]) != nil
}

func expandRange(spec string) ([]string, error) {
	i := strings.IndexByte(spec, '-')
	startStr, endStr := spec[:i], spec[i+1:]
	start := net.ParseIP(startStr).To4()
	if start == nil {
		return nil, fmt.Errorf("relayscan: bad range start %q", startStr)
	}
	var end net.IP
	if strings.Contains(endStr, ".") {
		end = net.ParseIP(endStr).To4()
	} else {
		// "10.0.0.10-20": replace the last octet.
		n, err := strconv.Atoi(endStr)
		if err != nil || n < 0 || n > 255 {
			return nil, fmt.Errorf("relayscan: bad range end %q", endStr)
		}
		end = net.IP{start[0], start[1], start[2], byte(n)}
	}
	if end == nil {
		return nil, fmt.Errorf("relayscan: bad range end %q", endStr)
	}
	if ipToU32(end) < ipToU32(start) {
		return nil, fmt.Errorf("relayscan: range end before start (%q)", spec)
	}
	var out []string
	for v := ipToU32(start); v <= ipToU32(end); v++ {
		out = append(out, u32ToIP(v).String())
		if v == ^uint32(0) {
			break // guard against overflow wrap
		}
	}
	return out, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func ipToU32(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

// lessHost sorts IPs numerically and hostnames lexically, IPs first.
func lessHost(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	switch {
	case ia != nil && ib != nil:
		return ipToU32(ia) < ipToU32(ib)
	case ia != nil:
		return true
	case ib != nil:
		return false
	default:
		return a < b
	}
}
