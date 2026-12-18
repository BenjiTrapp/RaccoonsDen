package raccroute

import (
	"encoding/json"
	"strings"
	"testing"
)

// The designer's value is not the picture — it is that a drawn hop which happens to be a
// RASCAL needs no tunnelling tool, and a drawn hop which does not needs a named one. These
// tests pin that split, the refusal when the mesh cannot pass through a host, and the
// interop that makes a diagram portable.

// A design in the UPSTREAM shape, verbatim down to the field names, because interop with
// benjitrapp.github.io/raccoon-route is the point of adopting its schema.
const upstreamJSON = `{
  "version": 1,
  "exportedAt": "2026-10-08T09:00:00.000Z",
  "nodes": [
    {"id":"start","type":"starting","label":"ORIGIN","ip":"192.168.1.100","ports":"","os":"linux","user":"kali","iface":"eth0","notes":"","x":0,"y":0},
    {"id":"pivot1","type":"pivot","label":"DMZ-WEB","ip":"172.16.0.1","ports":"22","os":"linux","user":"www","iface":"eth0","notes":"","x":220,"y":0},
    {"id":"end","type":"ending","label":"TARGET","ip":"10.0.0.10","ports":"445,3389","os":"windows","user":"","iface":"","notes":"","x":440,"y":0}
  ],
  "subnets": [
    {"id":"sub1","type":"subnet","label":"DMZ","ip":"10.10.10.0/24","ports":"","os":"unknown","user":"","iface":"","notes":"","w":140,"h":80}
  ],
  "infraNodes": [{"id":"c1","kind":"firewall","label":"PERIMETER"}],
  "meta": {"mode":"Tunneling","tool":"chisel","zoom":1,"panX":0,"panY":0}
}`

func TestUpstreamDesignLoadsAndRoundTripsWithoutLosingAnything(t *testing.T) {
	var d Design
	if err := json.Unmarshal([]byte(upstreamJSON), &d); err != nil {
		t.Fatalf("a design exported by the upstream page does not load: %v", err)
	}
	if len(d.Nodes) != 3 || len(d.Subnets) != 1 {
		t.Fatalf("loaded %d nodes / %d subnets", len(d.Nodes), len(d.Subnets))
	}
	if d.Meta.Tool != "chisel" || d.Meta.Mode != "Tunneling" {
		t.Errorf("meta lost: %+v", d.Meta)
	}

	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	// infraNodes is the component catalogue this card does not render. Dropping it on a
	// round trip would silently delete the operator's annotations.
	if !strings.Contains(string(out), `"kind":"firewall"`) {
		t.Errorf("infraNodes was lost on round trip, so a design edited here would come back to "+
			"the upstream page with its components deleted:\n%s", out)
	}
	for _, want := range []string{`"type":"pivot"`, `"label":"DMZ-WEB"`, `"iface":"eth0"`, `"w":140`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("round trip lost %s", want)
		}
	}
}

func TestDesignHopsUsesDocumentOrderAndRefusesAmbiguity(t *testing.T) {
	var d Design
	json.Unmarshal([]byte(upstreamJSON), &d)
	hops, target, err := DesignHops(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 1 || hops[0].Label != "DMZ-WEB" {
		t.Errorf("hops = %+v", hops)
	}
	if got := DesignTarget(target); got != "10.0.0.10:445" {
		t.Errorf("target = %q; a route is planned to the FIRST listed port", got)
	}

	// Two targets is not a chain.
	two := d
	two.Nodes = append(append([]DesignNode{}, d.Nodes...),
		DesignNode{ID: "end2", Type: "ending", Label: "OTHER", IP: "10.0.0.11"})
	if _, _, err := DesignHops(two); err == nil {
		t.Error("a design with two TARGET nodes was accepted; a plan is a chain to one target")
	}
	// No target is nothing to plan.
	none := d
	none.Nodes = d.Nodes[:2]
	if _, _, err := DesignHops(none); err == nil {
		t.Error("a design with no TARGET node was accepted")
	}
	// An unknown node type must be refused rather than ignored: silently dropping it would
	// plan a route the operator did not draw.
	bad := d
	bad.Nodes = append(append([]DesignNode{}, d.Nodes...), DesignNode{ID: "x", Type: "gateway", Label: "G"})
	if _, _, err := DesignHops(bad); err == nil {
		t.Error("an unknown node type was silently ignored")
	}
}

func designWith(nodes ...DesignNode) Design {
	n := []DesignNode{{ID: "s", Type: "starting", Label: "ORIGIN"}}
	n = append(n, nodes...)
	n = append(n, DesignNode{ID: "e", Type: "ending", Label: "TARGET", IP: "10.20.0.5", Ports: "445"})
	return Design{Version: 1, Nodes: n}
}

func TestARascalHopNeedsNoTunnelAndAHostHopNamesItsTool(t *testing.T) {
	peers := []Peer{{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "rascal-core", Alive: true,
		Nets: []string{"10.20.0.0/16"}}}

	// Bound to a rascal → ONE socks command, no external tool for that hop.
	d := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "CORE", Peer: peers[0].ID})
	r, err := PlanDesign(d, peers, ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Hops[0].Evidence != Reported {
		t.Errorf("a rascal that reports the target's network should be %q, got %q", Reported, r.Hops[0].Evidence)
	}
	if !strings.Contains(r.Hops[0].Note, "no tunnelling tool needed") {
		t.Errorf("the rascal hop does not say that it needs no tool: %q", r.Hops[0].Note)
	}
	// Exactly ONE command establishes the pivot (plus a teardown, which is not a second
	// pivot) and not one of the external tunnelling tools appears anywhere.
	var starts int
	var teardown bool
	for _, s := range r.Steps {
		if strings.HasPrefix(s.Cmd, "socks start") {
			starts++
		}
		if s.Cmd == "socks stop" {
			teardown = true
		}
		for _, bad := range []string{"chisel", "ligolo", "sshuttle", "ssh -D"} {
			if strings.Contains(s.Cmd, bad) {
				t.Errorf("a rascal hop produced %q — the implant already dialled out", bad)
			}
		}
	}
	if starts != 1 {
		t.Errorf("%d `socks start` commands for one rascal hop, want exactly 1", starts)
	}
	if !teardown {
		t.Error("the plan opens a circuit and never closes it; a left-open listener is an artefact")
	}

	// Not bound → the chosen tool's OWN playbook from the catalogue, marked external, plus
	// the verify step that an invented one-liner always forgot.
	for _, proto := range Protocols() {
		d := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "JUMP", IP: "172.16.0.9",
			User: "svc", Iface: "eth0", Protocol: proto})
		r, err := PlanDesign(d, peers, ModeTunnel, "")
		if err != nil {
			t.Fatalf("%s: %v", proto, err)
		}
		tool, ok := ToolByKey(proto)
		if !ok {
			t.Fatalf("Protocols() offers %q, which the catalogue does not have", proto)
		}
		sub := ToolSubst{PivotIP: "172.16.0.9", PivotUser: "svc", PivotIface: "eth0",
			TargetIP: "10.20.0.5", TargetPort: "445"}
		wantHop := ToolPhaseText(tool, PhaseNextHop, sub)
		wantVerify := ToolPhaseText(tool, PhaseVerify, sub)
		var sawHop, sawVerify bool
		for _, s := range r.Steps {
			if !s.External {
				continue
			}
			if s.Cmd == wantHop {
				sawHop = true
				// The contrast with a rascal hop is the whole point of the designer, and the
				// artefact is what makes it concrete.
				if !strings.Contains(s.Why, "NOT a rascal") {
					t.Errorf("%s: the hop step does not point out that an implant would avoid "+
						"it: %q", proto, s.Why)
				}
				if !strings.Contains(s.Why, tool.Artefact) {
					t.Errorf("%s: the step does not say what the tool leaves behind", proto)
				}
				if !strings.Contains(s.Why, "not run or version-checked here") {
					t.Errorf("%s: the step does not disclaim the transcription", proto)
				}
			}
			if wantVerify != "" && s.Cmd == wantVerify {
				sawVerify = true
			}
		}
		if !sawHop {
			t.Errorf("%s: no step carries the catalogue's nexthop commands", proto)
		}
		if wantVerify != "" && !sawVerify {
			t.Errorf("%s: no VERIFY step — an unverified tunnel turns every later failure into "+
				"a question with two answers", proto)
		}
		if r.Hops[0].Evidence != Assumed {
			t.Errorf("%s: a DRAWN host must be %q — a diagram is not evidence", proto, Assumed)
		}
	}
}

// The structural refusal only a mesh-aware planner can make.
func TestMeshCannotPassThroughANonRascalHop(t *testing.T) {
	peers := []Peer{
		{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "edge", Alive: true, Nets: []string{"172.16.0.0/16"}},
		{ID: "12D3KooWBBBBBBBBBBBBBBBBB", Label: "core", Alive: true, Nets: []string{"10.20.0.0/16"}},
	}
	d := designWith(
		DesignNode{ID: "p1", Type: "pivot", Label: "EDGE", Peer: peers[0].ID},
		DesignNode{ID: "p2", Type: "pivot", Label: "JUMPBOX", IP: "172.16.9.9", Protocol: ProtoSSH},
		DesignNode{ID: "p3", Type: "pivot", Label: "CORE", Peer: peers[1].ID},
	)
	r, err := PlanDesign(d, peers, ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(r.Gaps, " ")
	if !strings.Contains(joined, "PEERS only") {
		t.Errorf("a rascal→host→rascal chain was planned without saying the mesh cannot pass "+
			"through the host:\n%v", r.Gaps)
	}
	// And the mesh part still collapses into one command for the two peers.
	var socks string
	for _, s := range r.Steps {
		if strings.HasPrefix(s.Cmd, "socks start") {
			socks = s.Cmd
		}
	}
	if !strings.Contains(socks, "--chain") {
		t.Errorf("the two rascal hops did not collapse into one chained socks command: %q", socks)
	}
}

func TestBindingToADeadPeerIsReportedNotIgnored(t *testing.T) {
	d := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "GONE", Peer: "12D3KooWZZZZ"})
	r, err := PlanDesign(d, nil, ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Gaps, " "), "not in the mesh right now") {
		t.Errorf("a node bound to an absent peer was silently planned as a host:\n%v", r.Gaps)
	}
}

func TestDesignForwardModeStillRefusesCommandsWithoutVia(t *testing.T) {
	peers := []Peer{{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "core", Alive: true, Nets: []string{"10.20.0.0/16"}}}
	d := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "CORE", Peer: peers[0].ID})
	if _, err := PlanDesign(d, peers, ModeForward, "harvest"); err == nil {
		t.Error("the designer path accepted --via on a command that does not take it")
	}
	if _, err := PlanDesign(d, peers, ModeForward, "recon"); err != nil {
		t.Errorf("the designer path refused a via-capable command: %v", err)
	}
}

func TestEveryDesignPlanSaysWhatTheDrawingIsNot(t *testing.T) {
	peers := []Peer{{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "core", Alive: true, Nets: []string{"10.20.0.0/16"}}}
	d := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "CORE", Peer: peers[0].ID})
	r, _ := PlanDesign(d, peers, ModeTunnel, "")
	joined := strings.Join(r.Gaps, " ")
	for _, want := range []string{"OPERATOR's claim", "node ORDER"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the plan does not state %q:\n%v", want, r.Gaps)
		}
	}
	// A design with no pivot at all is a direct route — say so rather than planning nothing.
	empty := designWith()
	r2, err := PlanDesign(empty, peers, ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r2.Gaps, " "), "no PIVOT node") {
		t.Errorf("a pivot-less design did not say so:\n%v", r2.Gaps)
	}
}

// A host hop drawn AFTER a rascal is not reachable from the operator's desk — it is behind
// the circuit. A plan that says "on YOUR host" there hands over a command that cannot
// connect, which is worse than no plan.
func TestAHostHopBehindTheMeshSaysWhichEndItRunsFrom(t *testing.T) {
	peers := []Peer{{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "edge", Alive: true,
		Nets: []string{"172.16.0.0/16"}}}
	d := designWith(
		DesignNode{ID: "p1", Type: "pivot", Label: "EDGE", Peer: peers[0].ID},
		DesignNode{ID: "p2", Type: "pivot", Label: "JUMPBOX", IP: "172.16.9.9", Protocol: ProtoChisel},
	)
	r, err := PlanDesign(d, peers, ModeTunnel, "")
	if err != nil {
		t.Fatal(err)
	}
	var hostWhy, lastWhy string
	for _, s := range r.Steps {
		// The hop step, not the verify step that follows it: `chisel --version` is also a
		// chisel command, and matching it would test the wrong half.
		if strings.Contains(s.Cmd, "R:socks") {
			hostWhy = s.Why
		}
		if strings.Contains(s.Cmd, "--proxy socks5") {
			lastWhy = s.Why
		}
	}
	if !strings.Contains(hostWhy, "BEHIND the mesh circuit") {
		t.Errorf("the host leg behind the circuit does not say it cannot be reached from the "+
			"operator's desk: %q", hostWhy)
	}
	if !strings.Contains(lastWhy, "ends at the last RASCAL") {
		t.Errorf("the closing step still claims the circuit reaches the target: %q", lastWhy)
	}
	if !strings.Contains(strings.Join(r.Gaps, " "), "TWO pivots stitched together") {
		t.Errorf("a mesh+host chain is not declared as two stitched pivots:\n%v", r.Gaps)
	}

	// With no host after the last rascal, the plain wording must come back — the warning
	// has to be conditional or it becomes noise.
	plain := designWith(DesignNode{ID: "p1", Type: "pivot", Label: "EDGE", Peer: peers[0].ID})
	r2, _ := PlanDesign(plain, peers, ModeTunnel, "")
	for _, s := range r2.Steps {
		if strings.Contains(s.Cmd, "--proxy socks5") && strings.Contains(s.Why, "ends at the last RASCAL") {
			t.Error("the two-part warning fires on a pure mesh chain, where it is false")
		}
	}
}
