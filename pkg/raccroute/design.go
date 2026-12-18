package raccroute

// The hop designer's data model — and the one thing a mesh planner can say that a generic
// pivot diagram cannot.
//
// INTEROP IS THE POINT OF THE SCHEMA. These types mirror the export format of
// benjitrapp.github.io/raccoon-route exactly (`{version, nodes[], subnets[], infraNodes[],
// meta{}}`, nodes typed `starting`/`pivot`/`ending`), so a diagram drawn there imports here
// and back. `infraNodes` is carried through untouched even though this card does not render
// the component catalogue: round-tripping a design must not silently delete the parts of it
// we do not use.
//
// THE INSIGHT A GENERIC DESIGNER CANNOT HAVE. In a classic pivot diagram every hop needs a
// tunnel: ssh -D, chisel, ligolo-ng, sshuttle, socat. In THIS mesh a hop that happens to be
// a rascal needs none of them — the implant already dialled out, and `socks --chain` /
// `--via` forward through it. So the designer's real job is to mark which hops are rascals
// and which are ordinary hosts, and the planner then emits two completely different kinds
// of command for the two. A mixed chain is where it gets honest: the mesh chain STOPS at the
// last rascal, because `socks --chain` chains peers and nothing else.

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// DesignNode is one node of the diagram, in the upstream shape.
type DesignNode struct {
	ID    string  `json:"id"`
	Type  string  `json:"type"` // starting | pivot | ending | subnet
	Label string  `json:"label"`
	IP    string  `json:"ip"`
	Ports string  `json:"ports"`
	OS    string  `json:"os"`
	User  string  `json:"user"`
	Iface string  `json:"iface"`
	Notes string  `json:"notes"`
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	W     float64 `json:"w,omitempty"`
	H     float64 `json:"h,omitempty"`

	// ── fields this port adds, namespaced so an export stays loadable upstream ──
	// Peer binds this node to a live rascal. When set, the hop needs no tunnelling tool
	// at all, which is the whole difference between this planner and a generic one.
	Peer string `json:"rd_peer,omitempty"`
	// Protocol is the tunnelling tool for a node that is NOT a rascal.
	Protocol string `json:"rd_protocol,omitempty"`
}

// DesignMeta mirrors the upstream meta block.
type DesignMeta struct {
	Mode string  `json:"mode,omitempty"`
	Tool string  `json:"tool,omitempty"`
	Zoom float64 `json:"zoom,omitempty"`
	PanX float64 `json:"panX,omitempty"`
	PanY float64 `json:"panY,omitempty"`
}

// Design is a whole diagram.
type Design struct {
	Version    int          `json:"version"`
	ExportedAt string       `json:"exportedAt,omitempty"`
	Nodes      []DesignNode `json:"nodes"`
	Subnets    []DesignNode `json:"subnets,omitempty"`
	// InfraNodes is the upstream component catalogue. Kept as RAW JSON and written back
	// unchanged: this card does not render it, and quietly dropping somebody's annotations
	// on a round trip would be worse than not supporting them.
	InfraNodes json.RawMessage `json:"infraNodes,omitempty"`
	Meta       DesignMeta      `json:"meta,omitempty"`
}

// Tunnelling tools a non-rascal hop can use. The list is upstream's, because the point is
// that a diagram drawn there produces usable commands here.
const (
	ProtoSSH      = "ssh"
	ProtoChisel   = "chisel"
	ProtoLigolo   = "ligolo-ng"
	ProtoSSHuttle = "sshuttle"
	ProtoSocat    = "socat"
)

// Protocols is the tunnelling tools a non-rascal hop can use. Derived from the tool
// catalogue, so the designer cannot offer a tool that has no playbook behind it — the five
// upstream names are the first five entries there.
func Protocols() []string { return ToolKeys() }

// DesignHops extracts the ORDERED pivot chain and the target from a design.
//
// Order is the node order in the document, not geometry: a diagram's x/y is a layout, and
// inferring a sequence from pixel positions would make the plan depend on where somebody
// dragged a box.
func DesignHops(d Design) (hops []DesignNode, target DesignNode, err error) {
	for _, n := range d.Nodes {
		switch strings.ToLower(n.Type) {
		case "pivot":
			hops = append(hops, n)
		case "ending":
			if target.ID != "" {
				return nil, DesignNode{}, fmt.Errorf("raccroute: the design has more than one " +
					"TARGET node. A plan is a chain to ONE target; draw the second one as its own design")
			}
			target = n
		case "starting", "subnet":
			// The origin is the operator and needs no hop; a subnet is an annotation.
		default:
			return nil, DesignNode{}, fmt.Errorf("raccroute: node %q has unknown type %q",
				n.Label, n.Type)
		}
	}
	if target.ID == "" {
		return nil, DesignNode{}, fmt.Errorf("raccroute: the design has no TARGET node, so there " +
			"is nothing to plan a route to")
	}
	return hops, target, nil
}

// DesignTarget renders the target node as the host:port string the planner takes.
func DesignTarget(t DesignNode) string {
	host := strings.TrimSpace(t.IP)
	if host == "" {
		host = strings.TrimSpace(t.Label)
	}
	ports := strings.TrimSpace(t.Ports)
	if ports == "" {
		return host
	}
	// A node may list several ports; a route is planned to ONE, and the first is the
	// least surprising choice — stated in the plan's gaps rather than silently.
	first := strings.TrimSpace(strings.Split(ports, ",")[0])
	if first == "" {
		return host
	}
	return host + ":" + first
}

// PlanDesign plans a route for a drawn design.
//
// The hops come from the diagram, so this does NOT pick an exit: the operator already did
// that by drawing it. What it adds is the split between rascal hops (mesh forwarding, no
// tool needed) and host hops (a tunnelling tool, named per node) — plus the refusal that
// matters: the mesh chain cannot pass THROUGH a non-rascal.
func PlanDesign(d Design, peers []Peer, mode Mode, onPeerCmd string) (Route, error) {
	hops, tnode, err := DesignHops(d)
	if err != nil {
		return Route{}, err
	}
	target := DesignTarget(tnode)
	if target == "" {
		return Route{}, fmt.Errorf("raccroute: the TARGET node has neither an address nor a label")
	}

	r := Route{Target: target, Mode: mode}
	if len(hops) == 0 {
		r.Gaps = append(r.Gaps, "The design has no PIVOT node, so this is a direct route from the "+
			"operator — which needs no planner. Draw the hop you intend to go through.")
	}

	// Classify every drawn hop.
	type leg struct {
		node   DesignNode
		peer   *Peer
		isMesh bool
	}
	var legs []leg
	for _, n := range hops {
		l := leg{node: n}
		if n.Peer != "" {
			for i := range peers {
				if peers[i].ID == n.Peer || strings.HasPrefix(peers[i].ID, n.Peer) {
					l.peer, l.isMesh = &peers[i], true
					break
				}
			}
			if l.peer == nil {
				r.Gaps = append(r.Gaps, "Node "+n.Label+" is bound to peer "+shortID(n.Peer)+
					", which is not in the mesh right now. It is planned as an ORDINARY HOST, "+
					"so it needs a tunnelling tool — rebind it once the rascal is back.")
			}
		}
		legs = append(legs, l)
	}

	// The honest structural refusal: mesh forwarding chains PEERS. A non-rascal in the
	// middle breaks the chain, and the two halves need different tooling.
	lastMesh := -1
	for i, l := range legs {
		if l.isMesh {
			lastMesh = i
		}
	}
	for i, l := range legs {
		if !l.isMesh && i < lastMesh {
			r.Gaps = append(r.Gaps, "The chain goes rascal → HOST → rascal at "+l.node.Label+
				". `socks --chain` and `--via` forward through PEERS only, so the mesh cannot "+
				"pass through that host: either get a rascal onto it, or treat everything after "+
				"it as a separate, tool-built pivot.")
			break
		}
	}

	// Hops, with evidence. A bound rascal inherits what the mesh knows; a drawn host is
	// the operator's claim and is labelled as such — a diagram is not evidence.
	for _, l := range legs {
		h := Hop{Label: l.node.Label, OS: l.node.OS}
		if l.isMesh {
			h.PeerID, h.Nets, h.Evidence = l.peer.ID, l.peer.Nets, Assumed
			h.Note = "bound to a live rascal — no tunnelling tool needed on this hop"
			if ip := firstIP(l.node.IP); ip != nil && peerCovers(*l.peer, ip) {
				h.Evidence = Reported
			}
			if tIP := firstIP(strings.Split(target, ":")[0]); tIP != nil && peerCovers(*l.peer, tIP) {
				h.Evidence = Reported
				h.Note = "bound to a live rascal that reports a route to the target — no " +
					"tunnelling tool needed on this hop"
			}
		} else {
			h.PeerID = ""
			h.Nets = []string{l.node.IP}
			h.Evidence = Assumed
			proto := l.node.Protocol
			if proto == "" {
				proto = ProtoSSH
			}
			h.Note = "an ordinary host as DRAWN by the operator — the mesh knows nothing about " +
				"it, and the hop is built with " + proto
		}
		r.Hops = append(r.Hops, h)
	}

	// Steps. Mesh legs collapse into ONE command (that is the whole advantage); host legs
	// each need their own tool invocation.
	var meshIDs []string
	for _, l := range legs {
		if l.isMesh {
			meshIDs = append(meshIDs, l.peer.ID)
		}
	}
	if len(meshIDs) > 0 {
		switch mode {
		case ModeOnPeer:
			cmd := strings.TrimSpace(onPeerCmd)
			if cmd == "" {
				cmd = "recon"
			}
			r.Steps = append(r.Steps,
				Step{Where: meshIDs[len(meshIDs)-1], Cmd: "use " + shortID(meshIDs[len(meshIDs)-1]),
					Why: "The last rascal in the drawing already sits where you want to be, so the " +
						"command runs THERE and nothing is tunnelled at all. A generic pivot diagram " +
						"cannot express this step, which is why it always draws a tunnel."},
				Step{Where: meshIDs[len(meshIDs)-1], Cmd: cmd,
					Why: "Runs on that host, from its own address."})
		case ModeForward:
			cmd := strings.TrimSpace(onPeerCmd)
			if cmd == "" || !ViaCapable(cmd) {
				return Route{}, fmt.Errorf("raccroute: forward mode needs one of the commands that "+
					"accept --via (%s); %q does not, so use on-peer mode instead",
					strings.Join(ViaCapableCommands(), ", "), strings.Fields(cmd + " ")[0])
			}
			r.Steps = append(r.Steps, Step{Where: "operator",
				Cmd: cmd + " --via " + strings.Join(meshIDs, ","),
				Why: "One command for the whole MESH part of the drawing: the last peer makes the " +
					"real connection, the earlier ones only forward bytes."})
		default: // tunnel
			cmd := "socks start " + meshIDs[len(meshIDs)-1]
			if len(meshIDs) > 1 {
				cmd += " --chain " + strings.Join(meshIDs, ",")
			}
			r.Steps = append(r.Steps, Step{Where: "operator", Cmd: cmd,
				Why: "One command for every rascal in the drawing — no ssh, no chisel, no ligolo " +
					"for these hops, because the implants already dialled out. That is the " +
					"difference this designer exists to make visible."})
		}
	}
	for i, l := range legs {
		if l.isMesh {
			continue
		}
		// A host leg that sits AFTER a rascal is not reachable from the operator's desk: it
		// is behind the circuit. Saying "on YOUR host" there would hand the operator a
		// command that cannot connect — so the step says which end it has to run from.
		r.Steps = append(r.Steps, hostLegSteps(l.node, target, i > lastMesh && lastMesh >= 0)...)
	}
	if len(meshIDs) > 0 && mode == ModeTunnel {
		lastWhy := "Point your own tooling at the local listener. The target sees the LAST " +
			"rascal's address."
		if lastMesh >= 0 && lastMesh < len(legs)-1 {
			// The drawing continues past the last rascal, so the circuit does NOT reach the
			// target: it reaches the next host, and that host's own tunnel carries the rest.
			lastWhy = "The SOCKS circuit ends at the last RASCAL, not at the target — the " +
				"drawing continues through hosts after it. Chain the two: reach the host leg " +
				"through this listener, and the target through the tunnel that host provides."
		}
		r.Steps = append(r.Steps,
			Step{Where: "operator", Cmd: "<your tool> --proxy socks5://127.0.0.1:1080 " + target,
				External: true, Why: lastWhy},
			Step{Where: "operator", Cmd: "socks stop",
				Why: "Close the circuit when done."})
	}

	if lastMesh >= 0 && lastMesh < len(legs)-1 {
		r.Gaps = append(r.Gaps, "This chain is TWO pivots stitched together: the mesh carries you to "+
			legs[lastMesh].node.Label+", and everything after it is built with external tooling "+
			"from there. Nothing in this repo establishes or monitors that second half.")
	}
	r.Gaps = append(r.Gaps,
		"A drawn host is the OPERATOR's claim, not a mesh observation: only hops bound to a live "+
			"rascal carry evidence, and even then it is layer 3.",
		"The plan follows the node ORDER in the document, not the geometry — dragging a box "+
			"changes the picture, not the route.")
	if ports := strings.TrimSpace(tnode.Ports); strings.Contains(ports, ",") {
		r.Gaps = append(r.Gaps, "The target node lists several ports ("+ports+"); a route is planned "+
			"to the FIRST one. Reachability is per port.")
	}
	return r, nil
}

// hostLegSteps are the commands for one non-rascal hop, from the tool catalogue
// (pkg/raccroute/tools.go, transcribed from the upstream designer page). TWO steps, because
// the second one is the half an invented one-liner always forgot: how to tell whether the
// tunnel is actually up. Both are EXTERNAL — nothing in this repo runs or validates them.
func hostLegSteps(n DesignNode, target string, behindMesh bool) []Step {
	proto := n.Protocol
	if proto == "" {
		proto = ProtoSSH
	}
	tool, ok := ToolByKey(proto)
	if !ok {
		return []Step{{Where: "operator", Cmd: "# no playbook for tool " + proto, External: true,
			Why: "This node names a tunnelling tool the catalogue does not have, so there is " +
				"nothing honest to print. Pick one of: " + strings.Join(ToolKeys(), ", ")}}
	}
	sub := ToolSubst{
		PivotIP:      nonEmpty(strings.TrimSpace(n.IP), ""),
		PivotUser:    strings.TrimSpace(n.User),
		PivotIface:   strings.TrimSpace(n.Iface),
		TargetIP:     firstHostOf(target),
		TargetPort:   portOf(target),
		TargetSubnet: cidrOf(n),
	}
	why := tool.Why + "  Artefact: " + tool.Artefact
	if behindMesh {
		why += "  This hop sits BEHIND the mesh circuit, so it is not reachable from your desk: " +
			"run the client half through the SOCKS listener (proxychains, or the tool's own " +
			"proxy flag) and expect the rascal's address in its logs, not yours."
	}
	why += "  [" + n.Label + " is NOT a rascal: a hop with an implant on it would need none of " +
		"this. Commands transcribed from the upstream designer page — not run or version-checked here.]"

	steps := []Step{{Where: "operator", Cmd: ToolPhaseText(tool, PhaseNextHop, sub),
		External: true, Why: why}}
	if v := ToolPhaseText(tool, PhaseVerify, sub); strings.TrimSpace(v) != "" {
		steps = append(steps, Step{Where: "operator", Cmd: v, External: true,
			Why: "Verify THIS hop before planning past it. An unverified tunnel turns every " +
				"later failure into a question with two answers: the route, or the tool."})
	}
	return steps
}

func cidrOf(n DesignNode) string {
	if strings.Contains(n.IP, "/") {
		return n.IP
	}
	return ""
}

// portOf returns the port of a host:port target, or "" — which keeps <RPORT> a placeholder
// rather than inventing a service.
func portOf(target string) string {
	if i := strings.LastIndex(target, ":"); i >= 0 && i+1 < len(target) {
		return target[i+1:]
	}
	return ""
}

func firstHostOf(target string) string {
	return strings.Split(target, ":")[0]
}

// firstIP parses an address or the address part of a CIDR — a design node carries whichever
// the operator typed, and both are legitimate.
func firstIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip
	}
	return nil
}
