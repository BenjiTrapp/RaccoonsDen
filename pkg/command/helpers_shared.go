package command

// Small parsing helpers shared across command implementations that live in
// DIFFERENT capability groups. They are deliberately kept in an UNGATED file: a
// helper defined inside `caps_<group>`-tagged code vanishes from a scoped build
// and breaks core commands that use it — the classic build-tag mistake the
// per-profile matrix build in CI exists to catch.

import (
	"net"
	"os"
	"strings"
)

// localScopeIdentities returns this host's own names and addresses, for a
// pkg/scope check on an operation whose TARGET is the host the implant is
// already on (ESP bootloader staging, relay-sibling delivery).
//
// LOOPBACK IS DELIBERATELY EXCLUDED. Every host answers to 127.0.0.1, so a
// scope entry of 127.0.0.1 would match everywhere and be a wildcard wearing an
// address — which is the one thing pkg/scope refuses to accept in literal form.
// An operator scoping a host names it by hostname or by its routable address.
func localScopeIdentities() []string {
	var out []string
	if h, err := os.Hostname(); err == nil && h != "" {
		out = append(out, h)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out
}

// flagIs matches a bare flag ("browser") or its "browser=true"/"browser=1" form.
func flagIs(tok, name string) bool {
	tok = strings.ToLower(strings.TrimSpace(tok))
	switch tok {
	case name, name + "=true", name + "=1", name + "=yes", name + "=on":
		return true
	}
	return false
}
