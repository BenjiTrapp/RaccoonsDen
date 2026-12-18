package raccroute

// LIVE route facts — read from the hop itself instead of inferred by the mesh.
//
// WHY THIS EXISTS. Until now the planner's whole picture of a peer's networks came from one
// place: the connection the mesh itself used, exposed as `/api/topology`'s `ip` +
// `cidr_range`. That is a derivation, and in the demo lab it is demonstrably WRONG — the mesh
// reports 172.23.0.0/24 for a host whose own kernel says 172.23.0.0/16. A /24 belief hides
// three quarters of a reachable network behind the word "assumed".
//
// The host knows the answer. `/proc/net/route` on Linux and `route print` on Windows are the
// kernel's own routing table: which networks this host believes it can reach directly, and
// where its default route goes. Reading them is a FILE READ — no packets, nothing on the
// wire, nothing a firewall or an IDS can see.
//
// WHAT IT STILL IS NOT. A routing table is the host's INTENT, not a reachability proof: a
// route can exist through a link that drops everything, and a /16 route says nothing about
// the host filter at the far end. So a probed network raises a hop from "assumed" to
// "reported" and no further. Only `route test` produces `verified`, and only for one port.
//
// PROVENANCE IS KEPT, not flattened. "The mesh derived this", "the host's own kernel says
// this" and "the operator told me this" are three different claims with three different
// failure modes, and a planner that merges them into one list of CIDRs cannot tell an
// operator which of its answers to doubt.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
)

// FactSource says where a route fact came from. The order is the order of trust.
type FactSource string

const (
	// SourceMesh is derived from the connection the mesh itself used. Always present,
	// sometimes wrong about the PREFIX, because it is an inference and not a reading.
	SourceMesh FactSource = "mesh"
	// SourceHostRoute is the hop's own kernel routing table. The strongest thing available
	// without sending a packet.
	SourceHostRoute FactSource = "host-route"
	// SourceOperator is `route learn`: an assertion, kept because the operator often knows
	// something the host cannot say.
	SourceOperator FactSource = "operator"
)

// RouteFact is one network a peer believes it can reach, and why we believe that.
type RouteFact struct {
	CIDR   string     `json:"cidr"`
	Iface  string     `json:"iface,omitempty"`
	Via    string     `json:"via,omitempty"` // gateway, empty for on-link
	Source FactSource `json:"source"`
	// Default marks the default route. Its presence or absence is the single most useful
	// fact about a segment: a host with no default route has no way out on its own.
	Default bool `json:"default,omitempty"`
}

// ProbeCommands are the read-only commands a probe runs on the hop, in order, stopping at
// the first that answers. They are FILE READS and a routing-table print: no packets.
//
// `ip` and `ifconfig` are deliberately not first: in the demo lab the rascal's container has
// neither (exit 127), and /proc is always there on Linux. Preferring the fragile tool would
// have made the probe fail where the simplest source works.
func ProbeCommands() []string {
	return []string{
		"cat /proc/net/route", // Linux: always present, no tooling needed
		"route print -4",      // Windows
		"netstat -rn",         // BSD/macOS, and a Windows fallback
	}
}

// ParseRouteFacts parses whichever routing-table format it is handed. The format is detected
// from the content rather than from which command was asked for, because a shell that does
// not have the command answers with its own error text and that must not parse as a route.
func ParseRouteFacts(out string) ([]RouteFact, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil, fmt.Errorf("empty output")
	}
	low := strings.ToLower(out)
	switch {
	case strings.Contains(low, "iface") && strings.Contains(low, "destination") &&
		strings.Contains(low, "refcnt"):
		return parseProcNetRoute(out)
	case strings.Contains(low, "network destination") || strings.Contains(low, "netmask"):
		return parseWindowsRoutePrint(out)
	case strings.Contains(low, "destination") && strings.Contains(low, "gateway"):
		return parseNetstatRn(out)
	}
	// An error from the shell ("exit status 127", "command not found") lands here, which is
	// the honest outcome: no facts, and the caller says which command was tried.
	return nil, fmt.Errorf("output is not a routing table")
}

// parseProcNetRoute reads Linux's /proc/net/route: hex, LITTLE-ENDIAN, which is the detail
// that makes hand-rolling this wrong on the first attempt.
//
//	Iface Destination Gateway Flags RefCnt Use Metric Mask …
//	eth0  00000000    010017AC 0003 0      0   0      00000000
//	eth0  000017AC    00000000 0001 0      0   0      0000FFFF
//
// 000017AC little-endian is 172.23.0.0, and mask 0000FFFF is 255.255.0.0 — a /16, where the
// mesh's own derivation said /24.
func parseProcNetRoute(out string) ([]RouteFact, error) {
	var facts []RouteFact
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 {
			continue
		}
		dst, err1 := hexLEToIP(f[1])
		gw, err2 := hexLEToIP(f[2])
		mask, err3 := hexLEToIP(f[7])
		if err1 != nil || err3 != nil {
			continue
		}
		ones, _ := net.IPMask(mask.To4()).Size()
		fact := RouteFact{
			Iface:  f[0],
			CIDR:   fmt.Sprintf("%s/%d", dst.String(), ones),
			Source: SourceHostRoute,
		}
		if err2 == nil && !gw.Equal(net.IPv4zero) {
			fact.Via = gw.String()
		}
		if dst.Equal(net.IPv4zero) && ones == 0 {
			fact.Default = true
			fact.CIDR = "0.0.0.0/0"
		}
		facts = append(facts, fact)
	}
	if len(facts) == 0 {
		return nil, fmt.Errorf("no routes in /proc/net/route output")
	}
	return facts, nil
}

func hexLEToIP(s string) (net.IP, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 4 {
		return nil, fmt.Errorf("not a 32-bit hex value: %q", s)
	}
	v := binary.LittleEndian.Uint32(b)
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip, nil
}

// parseWindowsRoutePrint reads `route print -4`'s IPv4 Route Table section.
//
//	Network Destination        Netmask          Gateway       Interface  Metric
//	          0.0.0.0          0.0.0.0      10.10.0.1       10.10.0.57     25
func parseWindowsRoutePrint(out string) ([]RouteFact, error) {
	var facts []RouteFact
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		dst, mask := net.ParseIP(f[0]), net.ParseIP(f[1])
		if dst == nil || dst.To4() == nil || mask == nil || mask.To4() == nil {
			continue
		}
		ones, bits := net.IPMask(mask.To4()).Size()
		if bits != 32 {
			continue
		}
		fact := RouteFact{
			CIDR:   fmt.Sprintf("%s/%d", dst.String(), ones),
			Source: SourceHostRoute,
		}
		if gw := net.ParseIP(f[2]); gw != nil && !gw.Equal(net.IPv4zero) {
			fact.Via = gw.String()
		} else if strings.EqualFold(f[2], "on-link") {
			fact.Via = ""
		}
		if len(f) >= 4 {
			fact.Iface = f[3]
		}
		if dst.Equal(net.IPv4zero) && ones == 0 {
			fact.Default = true
		}
		facts = append(facts, fact)
	}
	if len(facts) == 0 {
		return nil, fmt.Errorf("no IPv4 routes in route print output")
	}
	return facts, nil
}

// parseNetstatRn reads BSD/macOS `netstat -rn`, where a destination may be a name, a CIDR or
// a bare address — the bare ones are host routes and are kept as /32, because "the host can
// reach exactly this address" is also a fact.
func parseNetstatRn(out string) ([]RouteFact, error) {
	var facts []RouteFact
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		dst := f[0]
		if strings.EqualFold(dst, "default") {
			fact := RouteFact{CIDR: "0.0.0.0/0", Default: true, Source: SourceHostRoute, Via: f[1]}
			if len(f) >= 4 {
				fact.Iface = f[len(f)-1]
			}
			facts = append(facts, fact)
			continue
		}
		cidr := dst
		if !strings.Contains(cidr, "/") {
			if ip := net.ParseIP(cidr); ip == nil || ip.To4() == nil {
				continue
			}
			cidr += "/32"
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			continue
		}
		fact := RouteFact{CIDR: cidr, Source: SourceHostRoute}
		if gw := net.ParseIP(f[1]); gw != nil {
			fact.Via = gw.String()
		}
		if len(f) >= 4 {
			fact.Iface = f[len(f)-1]
		}
		facts = append(facts, fact)
	}
	if len(facts) == 0 {
		return nil, fmt.Errorf("no routes in netstat output")
	}
	return facts, nil
}

// UsefulFacts drops the routes that tell a pivot planner nothing: loopback, link-local,
// multicast and host routes to the peer itself. What is left is what the hop can reach for
// somebody else.
func UsefulFacts(in []RouteFact) []RouteFact {
	var out []RouteFact
	for _, f := range in {
		if f.Default {
			out = append(out, f)
			continue
		}
		ip, _, err := net.ParseCIDR(f.CIDR)
		if err != nil || ip.To4() == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		if strings.HasPrefix(f.Iface, "lo") {
			continue
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Default != out[j].Default {
			return !out[i].Default // real networks first, the default route last
		}
		return out[i].CIDR < out[j].CIDR
	})
	return out
}

// FactConflicts compares what the host says against what the mesh derived. A mismatch is a
// FINDING, not noise: the mesh's /24 guess against the host's /16 is the difference between
// a plan that calls a target unreachable and one that routes to it.
type FactConflict struct {
	MeshCIDR string `json:"mesh_cidr"`
	HostCIDR string `json:"host_cidr"`
	Note     string `json:"note"`
}

func FactConflicts(mesh []string, host []RouteFact) []FactConflict {
	var out []FactConflict
	for _, m := range mesh {
		mip, mnet, err := net.ParseCIDR(strings.TrimSpace(m))
		if err != nil {
			continue
		}
		mOnes, _ := mnet.Mask.Size()
		for _, h := range host {
			if h.Default {
				continue
			}
			hip, hnet, err := net.ParseCIDR(h.CIDR)
			if err != nil {
				continue
			}
			hOnes, _ := hnet.Mask.Size()
			// Same network, different prefix: that is the interesting case.
			if !hnet.Contains(mip) && !mnet.Contains(hip) {
				continue
			}
			if hOnes == mOnes {
				continue
			}
			note := "the host's own routing table is WIDER than the mesh's derivation — " +
				"targets the plan would have called a guess are on-link for this hop"
			if hOnes > mOnes {
				note = "the host's routing table is NARROWER than the mesh's derivation — " +
					"the mesh's range includes addresses this hop does not route to"
			}
			out = append(out, FactConflict{MeshCIDR: m, HostCIDR: h.CIDR, Note: note})
		}
	}
	return out
}

// EgressVerdict is what the routing table alone can say about a segment's way out. It is a
// reading of the host's configuration, so it answers "is there a path configured" and never
// "will a packet survive it".
type EgressVerdict struct {
	HasDefault bool   `json:"has_default"`
	Gateway    string `json:"gateway,omitempty"`
	Verdict    string `json:"verdict"`
	// RuledOut names the egress shapes this reading makes impossible, and Still names what
	// it cannot tell you. The second list is the longer one, on purpose.
	RuledOut []string `json:"ruled_out,omitempty"`
	Still    []string `json:"still_unknown"`
}

func EgressFromFacts(facts []RouteFact) EgressVerdict {
	v := EgressVerdict{
		Still: []string{
			"Whether anything actually passes: a configured route can lead to a link that " +
				"drops everything. Only an attempt answers this (route test --confirm).",
			"The egress SHAPE — port filter, mandatory proxy, TLS inspection, DNS-only. A " +
				"routing table cannot see a firewall.",
			"Host-based filtering at the far end, which is decided at the destination and is " +
				"invisible from here.",
		},
	}
	for _, f := range facts {
		if f.Default {
			v.HasDefault, v.Gateway = true, f.Via
			break
		}
	}
	if v.HasDefault {
		v.Verdict = "This hop has a default route via " + v.Gateway + ", so it has a configured " +
			"way out of its segment. That is what makes it usable as a forward peer at all."
		v.RuledOut = []string{
			"\"nothing leaves this segment\" — as a ROUTING fact. A filter can still drop it.",
		}
		return v
	}
	v.Verdict = "This hop has NO default route: it can only reach the networks listed above, " +
		"directly. For anything else it is a dead end, and no tunnelling tool changes that — " +
		"the packets have nowhere to go."
	v.RuledOut = []string{
		"Any plan that treats this peer as a general-purpose exit.",
		"Reverse-tunnel tools (chisel client, ligolo agent) that need to dial OUT from here.",
	}
	return v
}

// PreferHostRoutes drops mesh-derived CIDRs that the host's own routing table already covers
// with a different prefix. Keeping both would make the planner describe one target as
// `reported` and `assumed` at the same time, depending on which entry it matched first.
func PreferHostRoutes(nets []string, host []RouteFact) []string {
	var out []string
	for _, n := range nets {
		ip, nn, err := net.ParseCIDR(strings.TrimSpace(n))
		if err != nil {
			out = append(out, n)
			continue
		}
		nOnes, _ := nn.Mask.Size()
		superseded := false
		for _, f := range host {
			if f.Default {
				continue
			}
			_, hn, err := net.ParseCIDR(f.CIDR)
			if err != nil {
				continue
			}
			hOnes, _ := hn.Mask.Size()
			// The host's answer wins where it covers the same space with a different mask.
			if hn.Contains(ip) && hOnes != nOnes {
				superseded = true
				break
			}
		}
		if !superseded {
			out = append(out, n)
		}
	}
	return out
}
