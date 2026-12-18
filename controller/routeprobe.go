package main

// `route probe <peer>` — pull the hop's OWN routing table and fold it into the planner.
//
// WHY. The planner's picture of a peer's networks came from one derivation: the connection
// the mesh itself used (/api/topology's ip + cidr_range). In the demo lab that derivation is
// WRONG — it reports 172.23.0.0/24 for a host whose kernel says /16 — and the cost of being
// wrong in that direction is that three quarters of a reachable network gets labelled a
// guess. The host knows. Asking it is a file read.
//
// WHAT IT COSTS. One peer command, which runs ON the rascal and reads a file. No packets, so
// nothing a firewall, an IDS or the target can see; the only artefact is the command itself
// in whatever process telemetry watches that host — the same artefact every other peer
// command leaves.
//
// WHAT IT DOES NOT BUY. A routing table is the host's intent. A probed network raises a hop
// from `assumed` to `reported`, never to `verified`: a route can exist through a link that
// drops everything, and only `route test --confirm` makes an actual connection. The
// provenance is kept per fact (mesh / host-route / operator) because those are three
// different claims, and a planner that merges them cannot say which answer to doubt.

import (
	"fmt"
	"strings"
	"time"

	"internal/sync-mesh/pkg/raccroute"
	"internal/sync-mesh/pkg/tui"
)

// probedFacts holds what each peer's own kernel said, session-local like routeLearned. It is
// never persisted: a routing table read an hour ago is not evidence now.
var probedFacts = map[string][]raccroute.RouteFact{}

// probeSource records which command actually answered, so the output can say where the facts
// came from instead of implying a single universal source.
var probedVia = map[string]string{}

func routeProbedFor(id string) []raccroute.RouteFact {
	routeMu.Lock()
	defer routeMu.Unlock()
	return append([]raccroute.RouteFact(nil), probedFacts[id]...)
}

// routeProbe runs the read-only probe on a peer and integrates the result.
func routeProbe(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: route probe <peer> — reads the hop's OWN routing table " +
			"(/proc/net/route, `route print`, `netstat -rn`). A file read: no packets. It " +
			"raises hops from `assumed` to `reported`, never to `verified`")
	}
	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	target := strings.TrimSpace(args[0])
	var peer *raccroute.Peer
	for i := range peers {
		if peers[i].ID == target || strings.HasPrefix(peers[i].ID, target) {
			peer = &peers[i]
			break
		}
	}
	if peer == nil {
		return "", fmt.Errorf("no peer matching %q — `route` lists the exits", target)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 probing %s%s %s— reading its routing table, not touching the network%s\n",
		tui.Bold+tui.BrightWhite, peer.Label, tui.Reset, tui.Gray, tui.Reset)

	var facts []raccroute.RouteFact
	var usedCmd string
	var tried []string
	for _, cmd := range raccroute.ProbeCommands() {
		out, err := probePeerCommand(peer.ID, cmd)
		if err != nil {
			tried = append(tried, cmd+" → "+err.Error())
			continue
		}
		f, perr := raccroute.ParseRouteFacts(out)
		if perr != nil {
			// A shell without the command answers with its own error text. Saying which
			// command was tried and what came back is the difference between "the probe
			// failed" and "this host has no `ip`".
			tried = append(tried, cmd+" → "+firstLine(out))
			continue
		}
		facts, usedCmd = f, cmd
		break
	}
	if len(facts) == 0 {
		fmt.Fprintf(&b, "\n    %sNo routing table came back. What was tried:%s\n", tui.Yellow, tui.Reset)
		for _, tr := range tried {
			fmt.Fprintf(&b, "      %s• %s%s\n", tui.Gray, tr, tui.Reset)
		}
		fmt.Fprintf(&b, "\n    %sThe planner keeps the mesh's derivation, so plans through this peer\n", tui.Gray)
		fmt.Fprintf(&b, "    stay as they were — no silent degradation.%s\n", tui.Reset)
		return b.String(), nil
	}

	useful := raccroute.UsefulFacts(facts)
	routeMu.Lock()
	probedFacts[peer.ID] = useful
	probedVia[peer.ID] = usedCmd
	routeMu.Unlock()

	fmt.Fprintf(&b, "    %sanswered by: %s%s\n\n", tui.Gray, usedCmd, tui.Reset)
	fmt.Fprintf(&b, "    %sROUTES THE HOST ITSELF REPORTS%s\n", tui.Bold+tui.BrightCyan, tui.Reset)
	for _, f := range useful {
		via := "on-link"
		if f.Via != "" {
			via = "via " + f.Via
		}
		tag := ""
		if f.Default {
			tag = tui.Yellow + "  ← default route: this hop's way out" + tui.Reset
		}
		fmt.Fprintf(&b, "      %s%-20s%s %s%-18s %-6s%s%s\n", tui.BrightWhite, f.CIDR, tui.Reset,
			tui.Gray, via, f.Iface, tui.Reset, tag)
	}

	// The disagreement is the finding.
	conflicts := raccroute.FactConflicts(peer.Nets, useful)
	if len(conflicts) > 0 {
		fmt.Fprintf(&b, "\n    %sDISAGREEMENT WITH THE MESH%s\n", tui.Bold+tui.Yellow, tui.Reset)
		for _, c := range conflicts {
			fmt.Fprintf(&b, "      %smesh said %s · host says %s%s\n", tui.BrightWhite,
				c.MeshCIDR, c.HostCIDR, tui.Reset)
			fmt.Fprintf(&b, "        %s%s%s\n", tui.Gray, c.Note, tui.Reset)
		}
	}

	v := raccroute.EgressFromFacts(useful)
	fmt.Fprintf(&b, "\n    %sWAY OUT%s\n      %s%s%s\n", tui.Bold+tui.BrightCyan, tui.Reset,
		tui.White, v.Verdict, tui.Reset)
	for _, r := range v.RuledOut {
		fmt.Fprintf(&b, "      %sruled out: %s%s\n", tui.BrightGreen, r, tui.Reset)
	}
	for _, s := range v.Still {
		fmt.Fprintf(&b, "      %sstill unknown: %s%s\n", tui.Gray, s, tui.Reset)
	}
	fmt.Fprintf(&b, "\n    %sIntegrated: plans through this peer now use its own routing table.\n", tui.Gray)
	fmt.Fprintf(&b, "    A probed network makes a hop `reported`, never `verified` — a route can\n")
	fmt.Fprintf(&b, "    exist through a link that drops everything. `route test --confirm` is the\n")
	fmt.Fprintf(&b, "    only thing that answers that, and only for one port.%s\n", tui.Reset)
	return b.String(), nil
}

// probePeerCommand runs one read-only command on a peer and returns its output.
func probePeerCommand(peerID, cmd string) (string, error) {
	cmdID, err := client.Send("send", peerID, cmd)
	if err != nil {
		return "", err
	}
	if cmdID == "" {
		return "", fmt.Errorf("the local rascal accepted nothing back")
	}
	out, err := client.WaitAsync(cmdID, 20*time.Second)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("empty answer")
	}
	return out, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 90 {
		s = s[:90] + "…"
	}
	return s
}

// routeFactsFor assembles the provenance list a peer carries: what the mesh derived, what the
// host's own kernel said, and what the operator asserted — kept apart on purpose.
func routeFactsFor(id, meshCIDR string) []raccroute.RouteFact {
	var out []raccroute.RouteFact
	if meshCIDR != "" {
		out = append(out, raccroute.RouteFact{CIDR: meshCIDR, Source: raccroute.SourceMesh})
	}
	out = append(out, routeProbedFor(id)...)
	for _, c := range routeLearnedFor(id) {
		out = append(out, raccroute.RouteFact{CIDR: c, Source: raccroute.SourceOperator})
	}
	return out
}
