package main

// RaccoonRoute — the operator surface of the pivot planner (pkg/raccroute).
//
// WHERE THE REACHABILITY BELIEF COMES FROM, because this is the part that decides how much
// the output is worth: the mesh already knows the address each peer is reachable AT
// (/api/topology's `ip` + `cidr_range`, derived from the connection the mesh itself uses).
// That is ONE network the peer is in — the one it talked to us over. A peer with a second
// NIC into a segment the mesh never traversed does not show it here, and no amount of
// planning will reveal it; `recon` on that peer will, and `route learn` is how its answer
// gets back into the plan.
//
// So the planner distinguishes three things and never blurs them: what the mesh OBSERVED,
// what the operator TOLD it, and what was actually VERIFIED by making a connection.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/raccroute"
	"internal/sync-mesh/pkg/tui"
)

// routeLearned holds networks the OPERATOR told us about, per peer. Session-local on
// purpose: it is a belief the operator formed from a `recon` output, not a mesh fact, and
// persisting it would quietly turn one into the other.
var (
	routeMu      sync.Mutex
	routeLearned = map[string][]string{}
	// routeVerified records hop→target pairs that an actual connection confirmed, with
	// what the exit peer's TCP stack reported.
	routeVerified = map[string]string{}
)

// routePeers assembles the planner's view: every live peer with the network the mesh
// observed it on, plus anything the operator taught us.
func routePeers() ([]raccroute.Peer, error) {
	raw, err := client.Send("topology")
	if err != nil || strings.TrimSpace(raw) == "" {
		// Fall back to the plain peer list: no networks, so every plan through it will be
		// labelled a guess — which is the honest outcome rather than a silent degradation.
		pl, perr := client.Send("peerlist")
		if perr != nil {
			return nil, fmt.Errorf("cannot reach the local rascal for peer data: %v", perr)
		}
		var ids []string
		json.Unmarshal([]byte(pl), &ids)
		out := make([]raccroute.Peer, 0, len(ids))
		for _, id := range ids {
			out = append(out, raccroute.Peer{ID: id, Label: shortPeer(id), Alive: true,
				Nets: routeLearnedFor(id)})
		}
		return out, nil
	}
	var topo struct {
		Nodes []struct {
			ID     string `json:"id"`
			IP     string `json:"ip"`
			CIDR   string `json:"cidr_range"`
			IsSelf bool   `json:"is_self"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(raw), &topo); err != nil {
		return nil, fmt.Errorf("topology is not JSON: %v", err)
	}
	var out []raccroute.Peer
	for _, n := range topo.Nodes {
		if n.IsSelf {
			continue // the operator's own node is the origin, not a hop
		}
		nets := []string{}
		if n.CIDR != "" {
			nets = append(nets, n.CIDR)
		}
		// A probed routing table is the HOST's own answer and outranks the mesh's derivation
		// for the same network: in the demo lab the mesh derives /24 where the kernel says
		// /16, and keeping both would make the planner call the same target reported and
		// assumed at once. The mesh entry is dropped only where the host covers it.
		probed := routeProbedFor(n.ID)
		for _, f := range probed {
			if f.Default {
				continue // "0.0.0.0/0" is a way out, not a network to plan into
			}
			nets = append(nets, f.CIDR)
		}
		if len(probed) > 0 {
			nets = raccroute.PreferHostRoutes(nets, probed)
		}
		nets = append(nets, routeLearnedFor(n.ID)...)
		out = append(out, raccroute.Peer{
			ID: n.ID, Label: shortPeer(n.ID), Alive: true, Nets: dedupStrings(nets),
			Facts: routeFactsFor(n.ID, n.CIDR),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func routeLearnedFor(id string) []string {
	routeMu.Lock()
	defer routeMu.Unlock()
	return append([]string(nil), routeLearned[id]...)
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func shortPeer(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// runRouteOp is the single entry point both the REPL and the web card use, so the two
// cannot diverge — the same rule the hook toolkit follows.
func runRouteOp(args []string) (string, error) {
	if len(args) == 0 {
		return routeOverview()
	}
	switch strings.ToLower(args[0]) {
	case "plan":
		return routePlan(args[1:])
	case "learn":
		return routeLearn(args[1:])
	case "relay":
		return routeRelayTables(), nil
	case "test":
		return routeTest(args[1:])
	case "design":
		return routeDesign(args[1:])
	case "script":
		return routeScript(args[1:])
	case "doctrine", "order":
		return routeDoctrine(args[1:])
	case "transfer":
		return routeTransfer(), nil
	case "egress":
		return routeEgressTable(), nil
	case "probe":
		return routeProbe(args[1:])
	case "tool", "tools":
		return routeTool(args[1:])
	case "chains", "chain":
		return routeRelayChains(args[1:])
	case "gaps":
		var b strings.Builder
		fmt.Fprintf(&b, "\n  %sRaccoonRoute — what this planner cannot do%s\n\n",
			tui.Bold+tui.BrightWhite, tui.Reset)
		for _, g := range raccroute.RestGaps() {
			fmt.Fprintf(&b, "    %s• %s%s\n", tui.Gray, g, tui.Reset)
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("unknown subcommand %q — have: plan, probe, learn, doctrine, egress, transfer, relay, chains, test, design, tool, script, gaps", args[0])
	}
}

func routeOverview() (string, error) {
	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 RaccoonRoute%s — pivot planner\n\n", tui.Bold+tui.BrightWhite, tui.Reset)
	if len(peers) == 0 {
		fmt.Fprintf(&b, "    %sNo peers. A pivot planner with nothing to pivot through has nothing to say.%s\n",
			tui.Yellow, tui.Reset)
		return b.String(), nil
	}
	fmt.Fprintf(&b, "    %sPossible exits%s\n", tui.Bold, tui.Reset)
	for _, p := range peers {
		nets := strings.Join(p.Nets, ", ")
		if nets == "" {
			nets = tui.Gray + "no network known — plans through it will be labelled a guess" + tui.Reset
		}
		fmt.Fprintf(&b, "      %s%-13s%s %s\n", tui.BrightCyan, p.Label, tui.Reset, nets)
	}
	fmt.Fprintf(&b, "\n    %sThose networks are where the MESH saw each peer. A second NIC the mesh never\n", tui.Gray)
	fmt.Fprintf(&b, "    traversed is invisible here — run `recon` on the peer and feed it back with\n")
	fmt.Fprintf(&b, "    `route learn <peer> <cidr>`.%s\n", tui.Reset)
	fmt.Fprintf(&b, "\n    %sModes:%s tunnel (socks for your own tools) · on-peer (quietest) · forward (--via) · relay\n",
		tui.Bold, tui.Reset)
	fmt.Fprintf(&b, "    %sroute plan <host:port> [--mode …] [--chain p1,p2] [--cmd \"recon\"]%s\n", tui.Gray, tui.Reset)
	fmt.Fprintf(&b, "    %sroute relay   the relay matrix · route test   verify a hop for real%s\n", tui.Gray, tui.Reset)
	fmt.Fprintf(&b, "    %sroute tool [key]   tunnelling playbooks for a hop that is NOT a rascal\n", tui.Gray)
	fmt.Fprintf(&b, "    route chains [key]   named relay chains with their detections\n")
	fmt.Fprintf(&b, "    route design <file.json>   plan a DRAWN chain (hop-designer export) — hops bound\n")
	fmt.Fprintf(&b, "    to a rascal need no tunnelling tool, unbound ones get a named external one%s\n", tui.Reset)
	return b.String(), nil
}

func routePlan(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: route plan <host:port|cidr> [--mode tunnel|on-peer|forward|relay] " +
			"[--chain p1,p2] [--cmd \"<command to forward or run>\"]")
	}
	target := args[0]
	mode := raccroute.ModeTunnel
	var chain []string
	onPeer := ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--mode":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--mode needs a value")
			}
			i++
			mode = raccroute.Mode(args[i])
		case "--chain":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--chain needs peer ids")
			}
			i++
			for _, p := range strings.Split(args[i], ",") {
				if p = strings.TrimSpace(p); p != "" {
					chain = append(chain, p)
				}
			}
		case "--cmd":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--cmd needs a command")
			}
			i++
			onPeer = args[i]
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}

	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	// Resolve short ids the way `use` does, so an operator can type the prefix they see.
	for i, c := range chain {
		for _, p := range peers {
			if strings.HasPrefix(p.ID, c) {
				chain[i] = p.ID
				break
			}
		}
	}
	r, err := raccroute.Plan(target, peers, mode, chain, onPeer)
	if err != nil {
		return "", err
	}
	return routeFormat(r), nil
}

// routeDesign plans a route for a DRAWN design — the same file the hop designer card and
// benjitrapp.github.io/raccoon-route export. The hops come from the drawing, so this does not
// choose an exit; what it adds is the split between hops that are rascals (mesh forwarding,
// no tunnelling tool) and hops that are ordinary hosts (a named external tool each).
func routeDesign(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: route design <design.json> [--mode tunnel|on-peer|forward] " +
			"[--cmd \"<command>\"]  (the file is a hop-designer export; bind a node to a rascal " +
			"with \"rd_peer\" to make that hop need no tunnel)")
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return "", fmt.Errorf("cannot read the design: %w", err)
	}
	var d raccroute.Design
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", fmt.Errorf("that file is not a hop-designer export: %w", err)
	}
	mode := raccroute.ModeTunnel
	onPeer := ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--mode":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--mode needs a value")
			}
			i++
			mode = raccroute.Mode(args[i])
		case "--cmd":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--cmd needs a command")
			}
			i++
			onPeer = args[i]
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}
	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	r, err := raccroute.PlanDesign(d, peers, mode, onPeer)
	if err != nil {
		return "", err
	}
	// The drawing's own manifest, appended: rebuilding a pivot from a chat log a week later
	// is a real workflow, and a numbered list with the reasons intact is what makes it
	// possible. Steps the REPL cannot run say so instead of looking like the others.
	return routeFormat(r) + routeManifestBlock(r), nil
}

func routeFormat(r raccroute.Route) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 Route to %s%s  %s[%s]%s\n\n",
		tui.Bold+tui.BrightWhite, r.Target, tui.Reset, tui.Gray, r.Mode, tui.Reset)

	// The trail: a raccoon walks from the operator to the target, one paw per hop.
	fmt.Fprintf(&b, "    %soperator%s", tui.BrightCyan, tui.Reset)
	for _, h := range r.Hops {
		col := tui.Green
		mark := "🦝"
		switch h.Evidence {
		case raccroute.Assumed:
			col, mark = tui.Yellow, "❓"
		case raccroute.Verified:
			col, mark = tui.BrightGreen, "✓"
		}
		fmt.Fprintf(&b, " %s─%s %s%s %s%s", tui.Gray, tui.Reset, col, mark, h.Label, tui.Reset)
	}
	fmt.Fprintf(&b, " %s─▶%s %s%s%s\n\n", tui.Gray, tui.Reset, tui.Bold, r.Target, tui.Reset)

	for i, h := range r.Hops {
		fmt.Fprintf(&b, "    %s%d.%s %s%s%s  %s%s%s\n", tui.Bold, i+1, tui.Reset,
			tui.BrightCyan, h.Label, tui.Reset, evidenceColour(h.Evidence), h.Evidence, tui.Reset)
		if h.Note != "" {
			fmt.Fprintf(&b, "       %s%s%s\n", tui.Gray, h.Note, tui.Reset)
		}
		if len(h.Nets) > 0 {
			fmt.Fprintf(&b, "       %snets: %s%s\n", tui.Gray, strings.Join(h.Nets, ", "), tui.Reset)
		}
	}

	fmt.Fprintf(&b, "\n    %sRun:%s\n", tui.Bold, tui.Reset)
	for _, s := range r.Steps {
		where := s.Where
		if where != "operator" {
			where = "on " + shortPeer(where)
		}
		tag := ""
		if s.External {
			tag = tui.Yellow + " [not in this repo]" + tui.Reset
		}
		fmt.Fprintf(&b, "      %s%-11s%s %s%s%s%s\n", tui.Gray, where, tui.Reset,
			tui.BrightWhite, s.Cmd, tui.Reset, tag)
		fmt.Fprintf(&b, "        %s%s%s\n", tui.Gray, s.Why, tui.Reset)
	}

	fmt.Fprintf(&b, "\n    %sWhat this plan does not establish:%s\n", tui.Bold, tui.Reset)
	for _, g := range r.Gaps {
		fmt.Fprintf(&b, "      %s• %s%s\n", tui.Gray, g, tui.Reset)
	}
	return b.String()
}

func evidenceColour(e raccroute.Evidence) string {
	switch e {
	case raccroute.Reported:
		return tui.Green
	case raccroute.Verified:
		return tui.BrightGreen
	default:
		return tui.Yellow
	}
}

func routeLearn(args []string) (string, error) {
	if len(args) < 2 {
		return "", fmt.Errorf("usage: route learn <peer> <cidr[,cidr…]>   (or `route learn <peer> --clear`)")
	}
	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	id := ""
	for _, p := range peers {
		if strings.HasPrefix(p.ID, args[0]) {
			id = p.ID
			break
		}
	}
	if id == "" {
		return "", fmt.Errorf("no peer matches %q", args[0])
	}
	if args[1] == "--clear" {
		routeMu.Lock()
		delete(routeLearned, id)
		routeMu.Unlock()
		return fmt.Sprintf("  %s✓ cleared the operator-supplied networks for %s%s\n",
			tui.Green, shortPeer(id), tui.Reset), nil
	}
	var nets []string
	for _, c := range strings.Split(args[1], ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		// Refuse nonsense rather than storing a CIDR that silently matches nothing.
		if _, _, err := net.ParseCIDR(c); err != nil {
			if net.ParseIP(c) == nil {
				return "", fmt.Errorf("%q is neither a CIDR nor an address", c)
			}
		}
		nets = append(nets, c)
	}
	routeMu.Lock()
	routeLearned[id] = dedupStrings(append(routeLearned[id], nets...))
	stored := strings.Join(routeLearned[id], ", ")
	routeMu.Unlock()
	return fmt.Sprintf("  %s✓ %s now also credited with: %s%s\n  %sOperator-supplied and SESSION-LOCAL: "+
		"this is your belief from a recon output, not something the mesh observed, so it is not "+
		"persisted.%s\n", tui.Green, shortPeer(id), stored, tui.Reset, tui.Gray, tui.Reset), nil
}

func routeRelayTables() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 Relay matrix%s — what may relay to what, and why not\n",
		tui.Bold+tui.BrightWhite, tui.Reset)
	fmt.Fprintf(&b, "  %s(sourced from rootsecdev/relay_bible, reduced to what a planner needs)%s\n\n",
		tui.Gray, tui.Reset)

	cur := ""
	for _, p := range raccroute.RelayMatrix() {
		if p.From != cur {
			cur = p.From
			fmt.Fprintf(&b, "    %sfrom %s%s\n", tui.Bold, p.From, tui.Reset)
		}
		mark, col := "✓", tui.Green
		if !p.OK {
			mark, col = "✗", tui.Red
		}
		repo := ""
		if p.InRepo {
			repo = tui.BrightCyan + "  [this repo can drive this]" + tui.Reset
		}
		fmt.Fprintf(&b, "      %s%s%s → %-6s %s%s%s%s\n", col, mark, tui.Reset, p.To,
			tui.Gray, p.Condition, tui.Reset, repo)
	}

	fmt.Fprintf(&b, "\n    %sKerberos relay (DNS CNAME abuse, CVE-2026-20929)%s — gated by the TARGET, not the source\n",
		tui.Bold, tui.Reset)
	for _, k := range raccroute.KerberosMatrix() {
		repo := ""
		if k.InRepo {
			repo = tui.BrightCyan + "  [relay krb]" + tui.Reset
		}
		patch := ""
		if k.Patch != "" {
			patch = "  (" + k.Patch + ")"
		}
		fmt.Fprintf(&b, "      %-22s %srelayable unless %s%s%s%s\n", k.Target,
			tui.Gray, k.RelayableUnti, patch, tui.Reset, repo)
	}

	fmt.Fprintf(&b, "\n    %sCoercion — EVERY ONE IS AN EXTERNAL TOOL%s\n", tui.Bold+tui.Yellow, tui.Reset)
	for _, c := range raccroute.Coercions() {
		fmt.Fprintf(&b, "      %s%-18s%s %s%-22s%s %s\n", tui.BrightCyan, c.Name, tui.Reset,
			tui.Gray, c.Protocol, tui.Reset, c.Tool)
		fmt.Fprintf(&b, "        %s%s%s\n", tui.Gray, c.Note, tui.Reset)
	}

	fmt.Fprintf(&b, "\n    %sRead these before using the matrix:%s\n", tui.Bold, tui.Reset)
	for _, n := range raccroute.RelayNotes() {
		fmt.Fprintf(&b, "      %s• %s%s\n", tui.Gray, n, tui.Reset)
	}
	return b.String()
}

// routeTest verifies ONE hop by actually connecting — the only way to turn a reported route
// into a known one.
//
// HOW, AND WHY THIS WAY: it starts a SOCKS circuit through the chain on the operator's own
// rascal, performs ONE SOCKS5 CONNECT to the target, and reads the reply code. That code is
// the exit peer's own TCP result — success, connection refused, host unreachable, network
// unreachable — which is strictly more informative than a timeout against a tunnel. Then it
// tears the circuit down.
//
// It sends a real packet into the target network from the exit peer, so it requires
// --confirm and says what it will do first.
func routeTest(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: route test <host:port> [--chain p1,p2] --confirm")
	}
	target := args[0]
	if _, _, err := net.SplitHostPort(target); err != nil {
		return "", fmt.Errorf("route test needs host:port (a reachability test is per PORT)")
	}
	var chain []string
	confirm := false
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--chain":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--chain needs peer ids")
			}
			i++
			for _, p := range strings.Split(args[i], ",") {
				if p = strings.TrimSpace(p); p != "" {
					chain = append(chain, p)
				}
			}
		case "--confirm":
			confirm = true
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}

	peers, err := routePeers()
	if err != nil {
		return "", err
	}
	if len(chain) == 0 {
		r, perr := raccroute.Plan(target, peers, raccroute.ModeTunnel, nil, "")
		if perr != nil {
			return "", perr
		}
		for _, h := range r.Hops {
			chain = append(chain, h.PeerID)
		}
	} else {
		for i, c := range chain {
			for _, p := range peers {
				if strings.HasPrefix(p.ID, c) {
					chain[i] = p.ID
					break
				}
			}
		}
	}
	exit := chain[len(chain)-1]

	if !confirm {
		var b strings.Builder
		fmt.Fprintf(&b, "\n  %sThis sends a REAL packet.%s\n", tui.Bold+tui.Yellow, tui.Reset)
		fmt.Fprintf(&b, "    It opens a SOCKS circuit through %s, makes ONE TCP connect to %s\n",
			shortPeer(exit), target)
		fmt.Fprintf(&b, "    from that host, and closes the circuit again. The connection comes from\n")
		fmt.Fprintf(&b, "    the EXIT PEER's address and is logged by whatever it touches.\n\n")
		fmt.Fprintf(&b, "    %sRe-run with --confirm to do it.%s\n", tui.Gray, tui.Reset)
		return b.String(), nil
	}

	// A high, unlikely-to-collide local port, so an existing `socks` session is left alone.
	port := 10800 + int(time.Now().UnixNano()%400)
	localID, _ := client.Send("id")
	if localID == "" {
		return "", fmt.Errorf("cannot reach the local rascal")
	}
	start := "socks start " + exit + " --port " + strconv.Itoa(port)
	if len(chain) > 1 {
		start += " --chain " + strings.Join(chain, ",")
	}
	if _, err := client.Send("send", localID, start); err != nil {
		return "", fmt.Errorf("could not start the test circuit: %v", err)
	}
	defer func() { client.Send("send", localID, "socks stop") }()

	// The local rascal takes the socks command ASYNCHRONOUSLY, so a fixed sleep was a
	// guess. Poll for the listener, and when it never appears say that the CIRCUIT failed
	// rather than letting it read as a verdict about the target. Measured in the live demo:
	// the listener did not come up there at all, and this distinction is the only reason
	// that run produced a usable answer instead of a false "closed".
	proxy := "127.0.0.1:" + strconv.Itoa(port)
	up := false
	for i := 0; i < 32; i++ { // ~8s
		time.Sleep(250 * time.Millisecond)
		if c, derr := net.DialTimeout("tcp", proxy, 400*time.Millisecond); derr == nil {
			c.Close()
			up = true
			break
		}
	}
	if !up {
		return fmt.Sprintf("\n  %s\U0001F99D %s \u2192 %s%s  %sno circuit%s\n"+
			"    %sThe SOCKS listener never came up on %s within 8s, so NOTHING was learned about\n"+
			"    the target \u2014 this is a problem between the controller and its local rascal, not a\n"+
			"    verdict about %s. Check `socks status`; `socks` is also a capability a minimal\n"+
			"    rascal profile may simply not carry.%s\n",
			tui.Bold, shortPeer(exit), target, tui.Reset, tui.Yellow, tui.Reset,
			tui.Gray, proxy, target, tui.Reset), nil
	}

	state, detail := socksProbe(proxy, target)
	routeMu.Lock()
	routeVerified[exit+"->"+target] = state
	routeMu.Unlock()

	var b strings.Builder
	col := tui.Green
	if state != "open" {
		col = tui.Yellow
	}
	fmt.Fprintf(&b, "\n  %s🦝 %s → %s%s  %s%s%s\n", tui.Bold, shortPeer(exit), target, tui.Reset,
		col, state, tui.Reset)
	fmt.Fprintf(&b, "    %s%s%s\n", tui.Gray, detail, tui.Reset)
	fmt.Fprintf(&b, "\n    %sThis verdict is the EXIT PEER's TCP result for this one port at this one\n", tui.Gray)
	fmt.Fprintf(&b, "    moment. It says nothing about any other port, and a firewall that allows the\n")
	fmt.Fprintf(&b, "    handshake can still drop what comes after it.%s\n", tui.Reset)
	return b.String(), nil
}

// socksProbe performs one SOCKS5 CONNECT and translates the reply code. The code is the
// point: it carries the remote stack's verdict, which a plain timeout does not.
func socksProbe(proxy, target string) (string, string) {
	c, err := net.DialTimeout("tcp", proxy, 4*time.Second)
	if err != nil {
		return "no circuit", "the SOCKS listener never came up (" + err.Error() + "): the circuit " +
			"itself failed, which says nothing about the target"
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))

	// greeting: version 5, one method, no auth
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return "no circuit", "could not greet the SOCKS listener: " + err.Error()
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[0] != 0x05 {
		return "no circuit", "the listener did not answer as SOCKS5"
	}

	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else if ip != nil {
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return "no circuit", "could not send the CONNECT: " + err.Error()
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return "no answer", "the circuit went quiet before replying — the forward chain dropped it, " +
			"or the exit peer is gone"
	}
	switch head[1] {
	case 0x00:
		return "open", "the exit peer completed a TCP handshake with the target"
	case 0x01:
		return "failed", "general SOCKS failure at the exit peer — usually its own policy or a " +
			"resolver problem, not the target"
	case 0x02:
		return "refused by policy", "the exit peer's SOCKS layer refused the connection (scope or " +
			"ruleset), so the target was never contacted"
	case 0x03:
		return "network unreachable", "the exit peer has NO ROUTE to that network — the reported " +
			"route was wrong, or an interface is down"
	case 0x04:
		return "host unreachable", "the network is routable from the exit peer but that host is " +
			"not answering ARP/ICMP — powered off, or filtered silently"
	case 0x05:
		return "closed", "the target actively REFUSED the connection: the host is up and reachable, " +
			"and nothing is listening on that port"
	case 0x06:
		return "timeout", "the exit peer's connect timed out — filtered, dropped, or simply slow. " +
			"Not the same as closed"
	default:
		return "unknown", fmt.Sprintf("SOCKS reply code 0x%02x, which this build does not map", head[1])
	}
}

// routeTool prints one tunnelling tool's whole playbook — setup, verify, the command that
// makes the hop, and the variants. Transcribed from the upstream designer page; the plan
// itself only carries the hop and the verify, because a plan with 19 setup lines per hop is
// not a plan.
func routeTool(args []string) (string, error) {
	var b strings.Builder
	if len(args) == 0 {
		fmt.Fprintf(&b, "\n  %sTunnelling tools%s %s— for a hop that is NOT a rascal. A hop with an\n",
			tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray)
		fmt.Fprintf(&b, "  implant on it needs NONE of these: it already dialled out.%s\n\n", tui.Reset)
		for _, tl := range raccroute.PivotTools() {
			fmt.Fprintf(&b, "    %s%-11s%s %s%s%s\n", tui.BrightCyan, tl.Key, tui.Reset,
				tui.Gray, strings.Join(tl.OS, "/"), tui.Reset)
			fmt.Fprintf(&b, "      %s%s%s\n", tui.White, tl.Why, tui.Reset)
			fmt.Fprintf(&b, "      %sleaves: %s%s\n", tui.Yellow, tl.Artefact, tui.Reset)
		}
		fmt.Fprintf(&b, "\n    %sroute tool <key> [--pivot ip] [--user u] [--target host:port]%s\n",
			tui.Gray, tui.Reset)
		return b.String(), nil
	}
	tl, ok := raccroute.ToolByKey(args[0])
	if !ok {
		return "", fmt.Errorf("no tool %q — have: %s", args[0], strings.Join(raccroute.ToolKeys(), ", "))
	}
	var sub raccroute.ToolSubst
	for i := 1; i < len(args)-1; i += 2 {
		switch args[i] {
		case "--pivot":
			sub.PivotIP = args[i+1]
		case "--user":
			sub.PivotUser = args[i+1]
		case "--iface":
			sub.PivotIface = args[i+1]
		case "--target":
			sub.TargetIP = args[i+1]
			if j := strings.LastIndex(args[i+1], ":"); j > 0 {
				sub.TargetIP, sub.TargetPort = args[i+1][:j], args[i+1][j+1:]
			}
		case "--subnet":
			sub.TargetSubnet = args[i+1]
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}
	fmt.Fprintf(&b, "\n  %s%s%s %s(%s)%s\n", tui.Bold+tui.BrightWhite, tl.Name, tui.Reset,
		tui.Gray, strings.Join(tl.OS, "/"), tui.Reset)
	fmt.Fprintf(&b, "    %s%s%s\n", tui.White, tl.Why, tui.Reset)
	fmt.Fprintf(&b, "    %sleaves on the hop: %s%s\n", tui.Yellow, tl.Artefact, tui.Reset)
	fmt.Fprintf(&b, "    %sTranscribed from benjitrapp.github.io/raccoon-route — NOT run or\n", tui.Gray)
	fmt.Fprintf(&b, "    version-checked here, and release tags in download URLs go stale.%s\n", tui.Reset)
	for _, ph := range []raccroute.ToolPhase{raccroute.PhaseSetup, raccroute.PhaseVerify,
		raccroute.PhaseNextHop, raccroute.PhaseReference} {
		lines := tl.Render(ph, sub)
		if len(lines) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n    %s%s%s\n", tui.Bold+tui.BrightCyan, strings.ToUpper(string(ph)), tui.Reset)
		for _, l := range lines {
			if l.Comment {
				fmt.Fprintf(&b, "      %s%s%s\n", tui.Gray, l.Text, tui.Reset)
			} else {
				fmt.Fprintf(&b, "      %s%s%s\n", tui.BrightWhite, l.Text, tui.Reset)
			}
		}
	}
	return b.String(), nil
}

// routeRelayChains prints the named relay chains from rootsecdev/relay_bible: what each one
// needs, its ordered steps, the log artefacts it produces, and the control that ends it. The
// defender column is not optional — a chain without it reads as a capability.
func routeRelayChains(args []string) (string, error) {
	var b strings.Builder
	if len(args) == 0 {
		fmt.Fprintf(&b, "\n  %sRelay chains%s %s— from rootsecdev/relay_bible. EVERY coercion step is an\n",
			tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray)
		fmt.Fprintf(&b, "  EXTERNAL tool; this repo can take the relay POSITION inside the segment.%s\n\n", tui.Reset)
		for _, c := range raccroute.RelayChains() {
			fmt.Fprintf(&b, "    %s%-18s%s %s\n", tui.BrightCyan, c.Key, tui.Reset, c.Name)
			fmt.Fprintf(&b, "      %s%s%s\n", tui.Gray, c.Objective, tui.Reset)
			fmt.Fprintf(&b, "      %sbreaks on: %s%s\n", tui.Yellow, c.Breaks, tui.Reset)
		}
		fmt.Fprintf(&b, "\n    %sroute chains <key>   the steps, the prerequisites and the detections%s\n",
			tui.Gray, tui.Reset)
		return b.String(), nil
	}
	c, ok := raccroute.RelayChainByKey(args[0])
	if !ok {
		return "", fmt.Errorf("no chain %q — have: %s", args[0],
			strings.Join(raccroute.RelayChainKeys(), ", "))
	}
	fmt.Fprintf(&b, "\n  %s%s%s\n    %s%s%s\n", tui.Bold+tui.BrightWhite, c.Name, tui.Reset,
		tui.White, c.Objective, tui.Reset)
	fmt.Fprintf(&b, "\n    %sNEEDS%s\n", tui.Bold+tui.BrightCyan, tui.Reset)
	for _, n := range c.Needs {
		fmt.Fprintf(&b, "      %s• %s%s\n", tui.Gray, n, tui.Reset)
	}
	fmt.Fprintf(&b, "\n    %sSTEPS%s\n", tui.Bold+tui.BrightCyan, tui.Reset)
	for i, s := range c.Steps {
		tag := tui.Yellow + "external" + tui.Reset
		if s.InRepo {
			tag = tui.BrightGreen + "this repo" + tui.Reset
		}
		fmt.Fprintf(&b, "      %s%d.%s [%s] %s%s%s\n", tui.Bold, i+1, tui.Reset, tag,
			tui.BrightWhite, s.Cmd, tui.Reset)
		fmt.Fprintf(&b, "         %s%s%s\n", tui.Gray, s.Why, tui.Reset)
	}
	fmt.Fprintf(&b, "\n    %sWHAT THE DEFENDER SEES%s\n", tui.Bold+tui.BrightCyan, tui.Reset)
	for _, d := range c.Detects {
		fmt.Fprintf(&b, "      %s• %s%s\n", tui.Gray, d, tui.Reset)
	}
	fmt.Fprintf(&b, "\n      %sloudest step: %s%s\n", tui.Yellow, c.Loudest, tui.Reset)
	fmt.Fprintf(&b, "      %sbreaks on:    %s%s\n", tui.BrightGreen, c.Breaks, tui.Reset)
	return b.String(), nil
}

// routeManifestBlock renders the clickable checklist's terminal twin. Same manifest the web
// card gets (buildManifest), so the two cannot disagree about which steps this REPL can run.
func routeManifestBlock(r raccroute.Route) string {
	m := buildManifest(r)
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %sManifest%s %s— one step at a time; nothing below has been run%s\n\n",
		tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray, tui.Reset)
	for _, s := range m {
		where := "operator"
		if s.Peer != "" {
			where = "on " + shortPeer(s.Peer)
		}
		mark := tui.BrightGreen + "▶" + tui.Reset
		if !s.Runnable {
			mark = tui.Yellow + "·" + tui.Reset
		}
		fmt.Fprintf(&b, "    %s %s%d.%s %s[%s]%s %s%s%s\n", mark, tui.Bold, s.N, tui.Reset,
			tui.Gray, where, tui.Reset, tui.BrightWhite,
			strings.ReplaceAll(s.Cmd, "\n", "\n          "), tui.Reset)
		if s.Blocked != "" {
			fmt.Fprintf(&b, "        %s%s%s\n", tui.Yellow, s.Blocked, tui.Reset)
		}
		if len(s.Settings) > 0 {
			flags := make([]string, 0, len(s.Settings))
			for _, f := range s.Settings {
				flags = append(flags, f.Flag)
			}
			fmt.Fprintf(&b, "        %ssettings this REPL accepts here: %s%s\n",
				tui.Gray, strings.Join(flags, " "), tui.Reset)
		}
	}
	return b.String()
}

// routeScript generates the per-hop scripts for a drawn design. It prints them; --out writes
// them, and only then, because a planner that drops files into the working directory by
// default is a planner that surprises somebody.
func routeScript(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: route script <design.json> [--hop <label>] [--out <dir>]  " +
			"— generates ONE script per non-rascal hop: setup, verify, the hop, and a teardown " +
			"section that is commented out. Rascal hops get no script, because there is nothing " +
			"to set up on them")
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return "", fmt.Errorf("cannot read the design: %w", err)
	}
	var d raccroute.Design
	if err := json.Unmarshal(raw, &d); err != nil {
		return "", fmt.Errorf("that file is not a hop-designer export: %w", err)
	}
	hopFilter, outDir := "", ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--hop":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--hop needs a label")
			}
			i++
			hopFilter = args[i]
		case "--out":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--out needs a directory")
			}
			i++
			outDir = args[i]
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}
	// The peer list is only needed to recognise hops BOUND to a rascal (those get no
	// script). A drawing with no binding needs no mesh at all — which means scripts can be
	// generated offline, before there is anything to connect to.
	var peers []raccroute.Peer
	if designHasBinding(d) {
		p, err := routePeers()
		if err != nil {
			return "", fmt.Errorf("this design binds a hop to a rascal, so the peer list is "+
				"needed to tell which hops need no script: %w", err)
		}
		peers = p
	}
	scripts, err := raccroute.DesignScripts(d, peers, "")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, s := range scripts {
		if hopFilter != "" && !strings.EqualFold(s.Label, hopFilter) {
			continue
		}
		if s.Script == "" {
			fmt.Fprintf(&b, "\n  %s%s%s %s— no script: %s%s\n", tui.Bold+tui.BrightWhite, s.Label,
				tui.Reset, tui.BrightGreen, s.Skipped, tui.Reset)
			continue
		}
		fmt.Fprintf(&b, "\n  %s%s%s %s(%s, %s)%s\n", tui.Bold+tui.BrightWhite, s.Label, tui.Reset,
			tui.Gray, s.Tool, s.Kind, tui.Reset)
		if outDir != "" {
			name := filepath.Join(outDir, "hop-"+sanitizeLabel(s.Label)+scriptExt(s.Kind))
			if err := os.WriteFile(name, []byte(s.Script), 0o700); err != nil {
				return "", fmt.Errorf("writing %s: %w", name, err)
			}
			fmt.Fprintf(&b, "    %swrote %s%s\n", tui.BrightGreen, name, tui.Reset)
			continue
		}
		for _, line := range strings.Split(s.Script, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				fmt.Fprintf(&b, "    %s%s%s\n", tui.Gray, line, tui.Reset)
			} else {
				fmt.Fprintf(&b, "    %s%s%s\n", tui.BrightWhite, line, tui.Reset)
			}
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("no hop matching %q in that design", hopFilter)
	}
	return b.String(), nil
}

func scriptExt(k raccroute.ScriptKind) string {
	if k == raccroute.ScriptPwsh {
		return ".ps1"
	}
	return ".sh"
}

func sanitizeLabel(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

// routeDoctrine prints the ORDER: the sequence, what each phase costs to skip, and the OpSec
// rules that follow from it. Ordering mistakes are the expensive ones in pivoting, and they
// are not knowledge gaps — which is why the sequence is data rather than a README.
func routeDoctrine(args []string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 pivot doctrine%s %s— the order, and what skipping each step costs%s\n",
		tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray, tui.Reset)
	for _, p := range raccroute.Doctrine() {
		fmt.Fprintf(&b, "\n    %s%d. %s%s\n", tui.Bold+tui.BrightCyan, p.N, p.Name, tui.Reset)
		for _, d := range p.Do {
			fmt.Fprintf(&b, "       %s%s%s\n", tui.BrightWhite, d, tui.Reset)
		}
		fmt.Fprintf(&b, "       %swhy here:  %s%s\n", tui.Gray, p.Why, tui.Reset)
		fmt.Fprintf(&b, "       %sskip cost: %s%s\n", tui.Yellow, p.SkipCost, tui.Reset)
		fmt.Fprintf(&b, "       %sdefender:  %s%s\n", tui.Gray, p.Defender, tui.Reset)
	}
	if len(args) > 0 && args[0] == "--opsec" || len(args) == 0 {
		fmt.Fprintf(&b, "\n    %sOPSEC RULES — each with what obeying it costs, because a rule\n",
			tui.Bold+tui.BrightCyan)
		fmt.Fprintf(&b, "    with no cost attached is a rule nobody believes%s\n", tui.Reset)
		for _, r := range raccroute.OpsecRules() {
			fmt.Fprintf(&b, "\n      %s• %s%s\n", tui.BrightWhite, r.Rule, tui.Reset)
			fmt.Fprintf(&b, "        %s%s%s\n", tui.Gray, r.Why, tui.Reset)
			fmt.Fprintf(&b, "        %scosts you: %s%s\n", tui.Yellow, r.Cost, tui.Reset)
		}
	}
	return b.String(), nil
}

// routeEgressTable prints the egress/segmentation shapes: symptom → what it implies → the
// mechanism → and what that mechanism does NOT bypass. The last column is mandatory; without
// it the table reads as a promise that the next segment will fall too.
func routeEgressTable() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 egress shapes%s %s— a SYMPTOM table, not a detection. The planner\n",
		tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray)
	fmt.Fprintf(&b, "  cannot see a firewall; `route probe <peer>` reads the hop's real routing\n")
	fmt.Fprintf(&b, "  table and narrows this down with measured facts.%s\n", tui.Reset)
	for _, e := range raccroute.EgressShapes() {
		fmt.Fprintf(&b, "\n    %s%s%s\n", tui.Bold+tui.BrightCyan, e.Symptom, tui.Reset)
		fmt.Fprintf(&b, "      %simplies:      %s%s\n", tui.Gray, e.Implies, tui.Reset)
		fmt.Fprintf(&b, "      %smechanism:    %s%s\n", tui.BrightWhite, e.Mechanism, tui.Reset)
		if e.InRepo != "" {
			fmt.Fprintf(&b, "      %sthis repo:    %s%s\n", tui.BrightGreen, e.InRepo, tui.Reset)
		}
		fmt.Fprintf(&b, "      %sdoes NOT bypass: %s%s\n", tui.Yellow, e.NotBypassed, tui.Reset)
	}
	return b.String()
}

// routeTransfer prints the file-transfer options, this repo's own first — they add the least.
func routeTransfer() string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s🦝 moving a file across a hop%s %s— ours first, because they add the\n",
		tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray)
	fmt.Fprintf(&b, "  least. A file that crosses the hop is the artefact that persists after\n")
	fmt.Fprintf(&b, "  you leave.%s\n", tui.Reset)
	for _, o := range raccroute.TransferOptions() {
		tag := tui.Yellow + "external" + tui.Reset
		if o.InRepo {
			tag = tui.BrightGreen + "this repo" + tui.Reset
		}
		fmt.Fprintf(&b, "\n    %s%s%s [%s]\n", tui.Bold+tui.BrightCyan, o.Name, tui.Reset, tag)
		fmt.Fprintf(&b, "      %s%s%s\n", tui.BrightWhite, o.Cmd, tui.Reset)
		fmt.Fprintf(&b, "      %s%s%s\n", tui.Gray, o.Why, tui.Reset)
		fmt.Fprintf(&b, "      %sleaves:   %s%s\n", tui.Yellow, o.Artefact, tui.Reset)
		fmt.Fprintf(&b, "      %sdefender: %s%s\n", tui.Gray, o.Defender, tui.Reset)
	}
	return b.String()
}

// designHasBinding reports whether any hop is bound to a rascal. Only then does the script
// generator need to know which peers are live.
func designHasBinding(d raccroute.Design) bool {
	for _, n := range d.Nodes {
		if strings.TrimSpace(n.Peer) != "" {
			return true
		}
	}
	return false
}
