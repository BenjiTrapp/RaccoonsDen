// Package adgraph turns directory facts into things an operator can act on:
// the flags hidden inside userAccountControl, and the map of declared network
// segments against the mesh's actual vantage points.
//
// WHY A PACKAGE AND NOT A HANDLER. Both halves are pure functions over data
// that arrived from somewhere else, which is the only way they can be tested at
// all — the alternative is a browser, a domain and a mesh, and then nobody
// tests the CIDR arithmetic. The same split pkg/k8sgraph uses.
package adgraph

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------- UAC

// userAccountControl bits that matter to an operator. Not the whole list: the
// ones that change what can be done to or with the account.
const (
	uacAccountDisabled          = 0x0002
	uacPasswordNotRequired      = 0x0020
	uacWorkstationTrustAccount  = 0x1000
	uacServerTrustAccount       = 0x2000 // a domain controller's computer account
	uacDontExpirePassword       = 0x10000
	uacTrustedForDelegation     = 0x80000  // UNCONSTRAINED delegation
	uacNotDelegated             = 0x100000 // "sensitive and cannot be delegated"
	uacDontRequirePreauth       = 0x400000 // AS-REP roastable
	uacTrustedToAuthForDelegate = 0x1000000
)

// Fact is one readable statement about an object, with the reason it is
// interesting. Severity is deliberately coarse — "high" means an attacker can
// do something with it today.
type Fact struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Why      string `json:"why,omitempty"`
	Severity string `json:"severity,omitempty"` // high | note
}

// Facts reads the attributes of one directory object and says what they mean.
//
// IT DOES NOT GUESS. Every fact comes from an attribute that is present; an
// absent attribute produces no fact, because "not returned" and "not set" are
// different things and this bind may simply not be allowed to read it.
func Facts(attrs map[string][]string) []Fact {
	get := func(name string) []string {
		for k, v := range attrs {
			if strings.EqualFold(k, name) {
				return v
			}
		}
		return nil
	}
	first := func(name string) string {
		if v := get(name); len(v) > 0 {
			return v[0]
		}
		return ""
	}

	var out []Fact
	add := func(key, label, why, sev string) {
		out = append(out, Fact{Key: key, Label: label, Why: why, Severity: sev})
	}

	if raw := first("userAccountControl"); raw != "" {
		if uac, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
			if uac&uacAccountDisabled != 0 {
				add("disabled", "account disabled", "", "note")
			}
			if uac&uacServerTrustAccount != 0 {
				add("dc", "domain controller account", "server trust account — this is a DC", "note")
			}
			if uac&uacWorkstationTrustAccount != 0 && uac&uacServerTrustAccount == 0 {
				add("computer", "computer account", "", "note")
			}
			if uac&uacTrustedForDelegation != 0 {
				add("unconstrained", "UNCONSTRAINED DELEGATION",
					"any ticket sent here can be reused anywhere: coerce authentication "+
						"from a DC and the TGT lands in this host's memory", "high")
			}
			if uac&uacTrustedToAuthForDelegate != 0 {
				add("protocol-transition", "constrained delegation with protocol transition",
					"can obtain tickets for other users to its allowed services without "+
						"their involvement", "high")
			}
			if uac&uacDontRequirePreauth != 0 {
				add("asrep", "no Kerberos pre-authentication",
					"an encrypted blob can be requested without any credential and cracked "+
						"offline (AS-REP roasting)", "high")
			}
			if uac&uacPasswordNotRequired != 0 {
				add("no-password-required", "password not required", "", "high")
			}
			if uac&uacDontExpirePassword != 0 {
				add("password-never-expires", "password never expires", "", "note")
			}
			if uac&uacNotDelegated != 0 {
				add("not-delegated", "sensitive — cannot be delegated",
					"a hardening flag, not a weakness: this account's tickets cannot be "+
						"forwarded", "note")
			}
		}
	}

	// Delegation targets are attributes in their own right, and they are the
	// evidence a report should quote rather than paraphrase.
	if v := get("msDS-AllowedToDelegateTo"); len(v) > 0 {
		add("constrained", "constrained delegation to "+strconv.Itoa(len(v))+" service(s)",
			strings.Join(v, ", "), "high")
	}
	if v := get("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(v) > 0 {
		add("rbcd", "resource-based constrained delegation configured",
			"something is allowed to impersonate users TO this object; the allowed "+
				"identity is in the security descriptor", "high")
	}
	if v := get("servicePrincipalName"); len(v) > 0 {
		add("spn", strconv.Itoa(len(v))+" service principal name(s)",
			strings.Join(v, ", "), "note")
	}
	if v := first("ms-Mcs-AdmPwd"); v != "" {
		add("laps-readable", "LAPS password is READABLE by this bind",
			"the local administrator password of this host came back in the query", "high")
	}
	if v := first("operatingSystem"); v != "" {
		osv := v
		if b := first("operatingSystemVersion"); b != "" {
			osv += " (" + b + ")"
		}
		add("os", osv, "", "note")
	}
	if v := first("dNSHostName"); v != "" {
		add("dns", v, "", "note")
	}

	sort.SliceStable(out, func(i, j int) bool {
		// High first; otherwise keep the order they were derived in, which is
		// the order they matter in.
		return out[i].Severity == "high" && out[j].Severity != "high"
	})
	return out
}

// ---------------------------------------------------------------- segments

// Subnet is one Active Directory Sites-and-Services subnet declaration.
type Subnet struct {
	CIDR     string `json:"cidr"`
	Site     string `json:"site,omitempty"`
	Location string `json:"location,omitempty"`
	Desc     string `json:"desc,omitempty"`
}

// Peer is a mesh vantage point: a rascal and the address it reports.
type Peer struct {
	ID string `json:"id"`
	IP string `json:"ip"`
}

// SegmentNode is a subnet with what the mesh can say about it.
type SegmentNode struct {
	Subnet
	// Peers are the mesh peers whose reported address falls inside this subnet.
	Peers []string `json:"peers,omitempty"`
	// Reachable is simply "a peer is inside it". It is NOT a claim that
	// nothing else can be reached: a peer may route into a subnet it is not
	// in, and this says nothing about that.
	Reachable bool `json:"reachable"`
	// Invalid carries the parse error for a declaration that is not a CIDR at
	// all, because a subnet object that cannot be read is worth seeing rather
	// than dropping.
	Invalid string `json:"invalid,omitempty"`
}

// SegmentMap is the answer: the declared segments, the dark ones, and the peers
// that sit in no declared segment at all.
type SegmentMap struct {
	Segments []SegmentNode `json:"segments"`
	// OffMap are peers whose address is in none of the declared subnets. That
	// is a finding in both directions: the mesh is somewhere the directory does
	// not describe, or the directory's Sites and Services is incomplete.
	OffMap []Peer `json:"off_map,omitempty"`

	Total    int      `json:"total"`
	ReachedN int      `json:"reached"`
	DarkN    int      `json:"dark"`
	InvalidN int      `json:"invalid"`
	Honesty  []string `json:"honesty,omitempty"`
}

// MapSegments matches mesh peers against declared subnets.
//
// WHAT "DARK" MEANS, precisely: no peer's reported address falls inside it.
// Not "unreachable" — a peer one hop away may route there perfectly well, and a
// subnet declared in AD may not exist any more. Both caveats are returned in
// Honesty rather than left for the reader to remember.
func MapSegments(subnets []Subnet, peers []Peer) SegmentMap {
	out := SegmentMap{}
	type parsed struct {
		n   *net.IPNet
		idx int
	}
	var nets []parsed

	for i, s := range subnets {
		node := SegmentNode{Subnet: s}
		_, n, err := net.ParseCIDR(strings.TrimSpace(s.CIDR))
		if err != nil {
			node.Invalid = err.Error()
			out.InvalidN++
		} else {
			nets = append(nets, parsed{n: n, idx: i})
		}
		out.Segments = append(out.Segments, node)
	}

	matched := map[string]bool{}
	for _, p := range peers {
		ip := net.ParseIP(strings.TrimSpace(p.IP))
		if ip == nil {
			continue
		}
		for _, pn := range nets {
			if pn.n.Contains(ip) {
				// A peer can legitimately match several declarations when they
				// overlap; all of them are recorded, because picking one would
				// be inventing a precedence AD does not define here.
				out.Segments[pn.idx].Peers = append(out.Segments[pn.idx].Peers, p.ID)
				out.Segments[pn.idx].Reachable = true
				matched[p.ID] = true
			}
		}
	}
	for _, p := range peers {
		if p.IP != "" && !matched[p.ID] {
			out.OffMap = append(out.OffMap, p)
		}
	}

	out.Total = len(out.Segments)
	for _, s := range out.Segments {
		if s.Reachable {
			out.ReachedN++
		} else if s.Invalid == "" {
			out.DarkN++
		}
	}

	out.Honesty = append(out.Honesty,
		"\"dark\" means no peer's reported address falls inside that subnet. It is not a "+
			"claim that the subnet cannot be reached — a peer may route into a segment it "+
			"is not in.")
	out.Honesty = append(out.Honesty,
		"These subnets are DECLARED in Active Directory Sites and Services. A segment "+
			"nobody declared is invisible here, and a declared one may no longer exist.")
	if len(out.OffMap) > 0 {
		out.Honesty = append(out.Honesty, fmt.Sprintf(
			"%d peer(s) sit in no declared subnet: either the mesh is somewhere the "+
				"directory does not describe, or Sites and Services is incomplete.",
			len(out.OffMap)))
	}
	if out.InvalidN > 0 {
		out.Honesty = append(out.Honesty, fmt.Sprintf(
			"%d subnet object(s) did not parse as a CIDR and are shown unmatched rather "+
				"than dropped.", out.InvalidN))
	}
	return out
}

// ---------------------------------------------------------------- graph

// GraphNode and GraphEdge are what the card renders: sites hold subnets, and
// subnets hold the peers inside them.
type GraphNode struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Kind    string `json:"kind"` // site | subnet | peer
	Dark    bool   `json:"dark,omitempty"`
	Invalid bool   `json:"invalid,omitempty"`
	Sub     string `json:"sub,omitempty"` // a second line for the renderer
}

type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// BuildGraph lays the map out as sites → subnets → peers.
func BuildGraph(m SegmentMap) Graph {
	g := Graph{}
	seen := map[string]bool{}
	addNode := func(n GraphNode) {
		if seen[n.ID] {
			return
		}
		seen[n.ID] = true
		g.Nodes = append(g.Nodes, n)
	}

	for _, s := range m.Segments {
		site := s.Site
		if site == "" {
			// A subnet with no site is not an error and must not be hidden: AD
			// allows it, and an operator should see the gap.
			site = "(no site)"
		}
		siteID := "site:" + site
		addNode(GraphNode{ID: siteID, Label: site, Kind: "site"})

		subID := "net:" + s.CIDR
		addNode(GraphNode{
			ID: subID, Label: s.CIDR, Kind: "subnet",
			Dark: !s.Reachable && s.Invalid == "", Invalid: s.Invalid != "",
			Sub: s.Location,
		})
		g.Edges = append(g.Edges, GraphEdge{From: siteID, To: subID})

		for _, p := range s.Peers {
			pid := "peer:" + p
			short := p
			if len(short) > 12 {
				short = short[:12] + "…"
			}
			addNode(GraphNode{ID: pid, Label: short, Kind: "peer"})
			g.Edges = append(g.Edges, GraphEdge{From: subID, To: pid})
		}
	}

	if len(m.OffMap) > 0 {
		addNode(GraphNode{ID: "site:(off map)", Label: "not in any declared subnet", Kind: "site"})
		for _, p := range m.OffMap {
			pid := "peer:" + p.ID
			short := p.ID
			if len(short) > 12 {
				short = short[:12] + "…"
			}
			addNode(GraphNode{ID: pid, Label: short, Kind: "peer", Sub: p.IP})
			g.Edges = append(g.Edges, GraphEdge{From: "site:(off map)", To: pid})
		}
	}
	return g
}

// ---------------------------------------------------------------- probe

// ProbePlan is a bounded reachability test: can a chosen peer see anything
// inside a segment the map calls dark?
//
// WHY A PLAN AND NOT JUST A COMMAND. Turning "dark" into "reachable" has to be
// MEASURED — the map only knows where peers' own addresses are, and a peer one
// hop away may route into a segment perfectly well. The measurement is a scan,
// and a scan is the loud opposite of the quiet LDAP read that produced the map.
// So the plan carries its own cost in hosts and ports, for the UI to state
// before an operator clicks, and it REFUSES a range too large to sweep from an
// implant instead of starting one.
type ProbePlan struct {
	CIDR    string `json:"cidr"`
	Ports   string `json:"ports"`
	Hosts   int    `json:"hosts"`
	Command string `json:"command"`
	// Loud is always true and is here to be rendered: a plan that does not say
	// what it costs invites a /16 sweep from a host someone is watching.
	Loud  string `json:"loud"`
	Error string `json:"error,omitempty"`
}

// probeMaxHosts bounds a sweep from an implant. A /22 is 1024 addresses, which
// is already minutes of traffic from one host; beyond that the operator should
// narrow the range rather than have the tool decide for them.
const probeMaxHosts = 1024

// probeDefaultPorts are the four that answer the question "is anything there,
// and is it Windows" with the fewest packets.
const probeDefaultPorts = "445,3389,22,80"

// probeMaxPorts keeps a one-click button from becoming a full sweep.
const probeMaxPorts = 8

// PlanProbe validates a segment probe and returns the command to run on the peer.
func PlanProbe(cidr, ports string) ProbePlan {
	p := ProbePlan{
		CIDR: strings.TrimSpace(cidr),
		Loud: "a scan is LOUD: it touches every address in the range from the peer's " +
			"own host, where the quiet LDAP read that produced this map touched only a " +
			"domain controller",
	}
	_, n, err := net.ParseCIDR(p.CIDR)
	if err != nil {
		p.Error = fmt.Sprintf("%q is not a CIDR: %v", p.CIDR, err)
		return p
	}
	ones, bits := n.Mask.Size()
	// The host count is computed ONLY when it is small enough to compute. An
	// IPv6 /0 is 2^128 addresses and `1 << 128` is not a number this machine
	// has — the first version of this had identical if/else branches and would
	// have overflowed to something that passed the limit check.
	width := bits - ones
	if width > 20 {
		p.Hosts = -1
		p.Error = fmt.Sprintf("%s is a /%d — far too large to sweep from an implant. "+
			"Narrow the range (a /22, 1024 addresses, is the limit) or probe a single "+
			"address", p.CIDR, ones)
		return p
	}
	p.Hosts = 1 << uint(width)
	if p.Hosts > probeMaxHosts {
		p.Error = fmt.Sprintf("%s is %d addresses; sweeping that from an implant is "+
			"minutes of traffic from one host. Narrow the range (a /22 is the limit) "+
			"or probe a single address", p.CIDR, p.Hosts)
		return p
	}

	p.Ports = strings.TrimSpace(ports)
	if p.Ports == "" {
		p.Ports = probeDefaultPorts
	}
	var clean []string
	for _, tok := range strings.Split(p.Ports, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		v, perr := strconv.Atoi(tok)
		if perr != nil || v < 1 || v > 65535 {
			p.Error = fmt.Sprintf("%q is not a port", tok)
			return p
		}
		clean = append(clean, strconv.Itoa(v))
	}
	if len(clean) == 0 {
		p.Error = "no ports to probe"
		return p
	}
	if len(clean) > probeMaxPorts {
		p.Error = fmt.Sprintf("%d ports is a sweep, not a probe; %d is the limit for "+
			"one click", len(clean), probeMaxPorts)
		return p
	}
	p.Ports = strings.Join(clean, ",")
	p.Command = "scan " + p.CIDR + " " + p.Ports
	return p
}

// PivotCommand is what to run once a probe proves a peer can see into a
// segment. It is the EXISTING local-only command — `socks` runs on the
// operator's own rascal with the chosen peer as the exit — rather than a new
// mechanism, so the circuit, the rotation and the audit trail are the ones
// already tested.
func PivotCommand(peer string) string {
	return "socks start " + peer
}
