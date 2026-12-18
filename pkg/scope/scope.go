// Package scope is the P5 blast-radius primitive: an explicit, DEFAULT-DENY
// target allowlist shared by every capability that can reach out and touch
// something (SMB write ops, SSH deploy, the forward MITM proxy, ESP bootloader
// staging, the web-container placement path, …).
//
// It used to live in pkg/lateral, which meant that merely CHECKING a scope pulled
// the whole SMB client — and with it go-smb2 — into any build that wanted a scope
// guard. Keeping the primitive dependency-free is what lets pkg/lateral be a
// gateable capability (see docs/BUILD_PROFILES_BLUEPRINT.md): a profile without
// the `lateral` capability still enforces scope everywhere else.
//
// pkg/lateral keeps `ScopeGuard`/`NewScopeGuard` as a type alias + wrapper, so no
// existing call site had to change.
package scope

import (
	"fmt"
	"net"
	"strings"
)

// Guard enforces an explicit, operator-supplied target allowlist. It is DEFAULT-DENY: construction fails if no scope is
// given, and Allows returns false for anything not explicitly listed. This is
// the guardrail that keeps deployment operator-controlled and in-scope — there
// is deliberately no autonomous / wildcard mode.
type Guard struct {
	nets  []*net.IPNet
	hosts map[string]bool
}

// NewGuard builds a guard from allowlist entries. Each entry is either a
// CIDR ("10.0.0.0/24") or a literal host/IP ("10.0.0.5", "web.internal").
// Wildcards are not accepted — every target must be named or fall inside an
// explicit CIDR. An empty scope is an error (default-deny).
func NewGuard(entries []string) (*Guard, error) {
	g := &Guard{hosts: map[string]bool{}}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.ContainsAny(e, "*?") {
			return nil, fmt.Errorf("wildcard scope entry %q not allowed (name explicit hosts or CIDRs)", e)
		}
		if strings.Contains(e, "/") {
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				return nil, fmt.Errorf("bad scope CIDR %q: %w", e, err)
			}
			g.nets = append(g.nets, n)
			continue
		}
		g.hosts[strings.ToLower(e)] = true
	}
	if len(g.nets) == 0 && len(g.hosts) == 0 {
		return nil, fmt.Errorf("empty scope: deployment requires an explicit target allowlist (default-deny)")
	}
	return g, nil
}

// Allows reports whether target (host or host:port) is within the allowlist.
// A hostname not listed literally is denied — hostnames cannot be range-matched.
func (g *Guard) Allows(target string) bool {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))

	if g.hosts[host] {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range g.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
