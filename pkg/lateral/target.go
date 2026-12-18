// Package lateral implements Modul K of the stealth blueprint:
// passive, local-only target discovery plus credential validation for
// lateral movement.
//
// Discovery is deliberately QUIET. It performs no active network scanning and
// no reverse-DNS lookups — every candidate comes from state that already
// exists on the compromised host (the ARP neighbour cache, SSH known_hosts,
// and the host's own established TCP connections). This mirrors the "quiet by
// default, cap the blast radius" ethos of pkg/command/scan.go.
//
// Validation (pkg/lateral/validate.go) takes the discovered targets and a
// single operator-supplied credential and checks whether it authenticates over
// SSH. It does not brute-force: one credential, one attempt per host.
package lateral

import "sort"

// Discovery source labels (recorded per target so the operator can see *why* a
// host surfaced).
const (
	SourceARP        = "arp"
	SourceKnownHosts = "known_hosts"
	SourceConns      = "conns"
)

// Target is a single lateral-movement candidate discovered on the host.
type Target struct {
	IP       string   `json:"ip,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	MAC      string   `json:"mac,omitempty"`
	Ports    []int    `json:"ports,omitempty"`   // ports observed active/known
	Sources  []string `json:"sources,omitempty"` // one or more of the Source* labels
}

// Discover performs passive, local-only target discovery: it reads the ARP
// cache, SSH known_hosts, and the host's active TCP connections, then merges
// the results (deduplicated by IP, or hostname when no IP is known).
func Discover() []Target {
	agg := newAggregator()
	agg.add(collectARP())
	agg.add(collectKnownHosts())
	agg.add(collectConns())
	return agg.results()
}

// aggregator merges Targets from several sources, keyed by IP (or hostname when
// the IP is unknown, e.g. hostname-only known_hosts entries).
type aggregator struct {
	byKey map[string]*Target
	order []string
}

func newAggregator() *aggregator { return &aggregator{byKey: map[string]*Target{}} }

func (a *aggregator) add(ts []Target) {
	for _, t := range ts {
		key := t.IP
		if key == "" {
			key = t.Hostname
		}
		if key == "" {
			continue
		}
		ex, ok := a.byKey[key]
		if !ok {
			cp := t
			a.byKey[key] = &cp
			a.order = append(a.order, key)
			continue
		}
		ex.Sources = mergeStrings(ex.Sources, t.Sources)
		ex.Ports = mergeInts(ex.Ports, t.Ports)
		if ex.Hostname == "" {
			ex.Hostname = t.Hostname
		}
		if ex.MAC == "" {
			ex.MAC = t.MAC
		}
	}
}

func (a *aggregator) results() []Target {
	out := make([]Target, 0, len(a.order))
	for _, k := range a.order {
		t := a.byKey[k]
		sort.Ints(t.Ports)
		out = append(out, *t)
	}
	return out
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func mergeInts(a, b []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range append(append([]int{}, a...), b...) {
		if v == 0 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
