package socks

// The allowlist decision itself, as a unit.
//
// WHY SEPARATELY. The live tests dial a real listener, so they can only reach
// the cases a TCP connection can produce — and a TCP RemoteAddr always parses.
// The branch for an address that does NOT parse was therefore untested, which a
// falsification showed by inverting it to "allow" and watching every test stay
// green. An unreachable-looking branch that makes the wrong decision is exactly
// the kind of thing that becomes reachable later, when a listener is a Unix
// socket or something wraps the connection.

import (
	"net"
	"testing"
)

// oddAddr is a net.Addr whose String() is not host:port and not an IP. A
// listener on a Unix socket produces something of this shape.
type oddAddr string

func (o oddAddr) Network() string { return "unix" }
func (o oddAddr) String() string  { return string(o) }

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	return n
}

func TestAllowedDecidesPerSourceAddress(t *testing.T) {
	cases := []struct {
		name  string
		allow []*net.IPNet
		addr  net.Addr
		want  bool
	}{{
		name: "no list admits anything, which is what makes the loopback default safe",
		addr: oddAddr("whatever"),
		want: true,
	}, {
		name:  "inside the range",
		allow: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
		addr:  &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 1234},
		want:  true,
	}, {
		name:  "outside the range",
		allow: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
		addr:  &net.TCPAddr{IP: net.ParseIP("192.168.0.5"), Port: 1234},
		want:  false,
	}, {
		name:  "one of several ranges is enough",
		allow: []*net.IPNet{mustCIDR(t, "10.0.0.0/8"), mustCIDR(t, "192.168.0.0/24")},
		addr:  &net.TCPAddr{IP: net.ParseIP("192.168.0.5"), Port: 1234},
		want:  true,
	}, {
		name:  "0.0.0.0/0 means anyone, said on purpose",
		allow: []*net.IPNet{mustCIDR(t, "0.0.0.0/0")},
		addr:  &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1234},
		want:  true,
	}, {
		// THE POINT OF THIS FILE. With a list in force, an address this code
		// cannot read must be REFUSED: that is the only direction in which a
		// surprise is survivable.
		name:  "an address that does not parse is refused, not admitted",
		allow: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
		addr:  oddAddr("/var/run/something.sock"),
		want:  false,
	}, {
		name:  "an IPv4 range does not admit an IPv6 source",
		allow: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
		addr:  &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234},
		want:  false,
	}, {
		name:  "an IPv6 range admits its own",
		allow: []*net.IPNet{mustCIDR(t, "2001:db8::/32")},
		addr:  &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234},
		want:  true,
	}}

	for _, c := range cases {
		p := &Proxy{cfg: ProxyConfig{AllowFrom: c.allow}}
		if got := p.allowed(c.addr); got != c.want {
			t.Errorf("%s: allowed(%s) = %v, want %v", c.name, c.addr, got, c.want)
		}
	}
}
