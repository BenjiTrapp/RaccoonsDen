package raccroute

import (
	"strings"
	"testing"
)

// The exact output the demo lab's rascal produced, byte for byte including the padding — the
// parser has to survive what the real host sends, not a tidied version of it.
const procNetRouteReal = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT                                                       \n" +
	"eth0\t00000000\t010017AC\t0003\t0\t0\t0\t00000000\t0\t0\t0                                                                               \n" +
	"eth0\t000017AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0"

func TestProcNetRouteIsParsedLittleEndianAndContradictsTheMesh(t *testing.T) {
	facts, err := ParseRouteFacts(procNetRouteReal)
	if err != nil {
		t.Fatalf("the real output from the demo rascal does not parse: %v", err)
	}
	var onlink, def *RouteFact
	for i := range facts {
		if facts[i].Default {
			def = &facts[i]
		} else {
			onlink = &facts[i]
		}
	}
	if def == nil {
		t.Fatal("the default route was not recognised")
	}
	// 010017AC little-endian is 172.23.0.1. Reading it big-endian gives 1.0.23.172, which is
	// the mistake this test exists to catch.
	if def.Via != "172.23.0.1" {
		t.Errorf("default gateway = %q, want 172.23.0.1 (little-endian). Big-endian would "+
			"give 1.0.23.172", def.Via)
	}
	if onlink == nil {
		t.Fatal("the on-link network was not parsed")
	}
	// THE FINDING: mask 0000FFFF is 255.255.0.0, a /16 — while /api/topology derives /24 for
	// the same host. Three quarters of a reachable network hinges on this.
	if onlink.CIDR != "172.23.0.0/16" {
		t.Errorf("on-link network = %q, want 172.23.0.0/16 — the host's own kernel says /16 "+
			"where the mesh's derivation says /24", onlink.CIDR)
	}
	if onlink.Source != SourceHostRoute {
		t.Errorf("provenance = %q, want %q: merging a reading with a derivation loses the one "+
			"thing that says which answer to doubt", onlink.Source, SourceHostRoute)
	}

	conf := FactConflicts([]string{"172.23.0.0/24"}, facts)
	if len(conf) != 1 {
		t.Fatalf("the /24-vs-/16 disagreement produced %d conflicts, want 1", len(conf))
	}
	if !strings.Contains(conf[0].Note, "WIDER") {
		t.Errorf("the conflict does not say the host's view is wider: %q", conf[0].Note)
	}
}

// A shell that does not have the command answers with its own error text. That must not
// parse as a routing table — a plan built on "exit status 127" would be fiction.
func TestShellErrorsDoNotParseAsRoutes(t *testing.T) {
	for _, bad := range []string{
		"error: exit status 127",
		"sh: ip: not found",
		"'route' is not recognized as an internal or external command",
		"",
		"Permission denied",
	} {
		if facts, err := ParseRouteFacts(bad); err == nil {
			t.Errorf("%q parsed as %d routes", bad, len(facts))
		}
	}
}

func TestWindowsAndBsdRoutingTablesParse(t *testing.T) {
	win := `===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.10.0.1       10.10.0.57     25
       10.10.0.0    255.255.255.0         On-link        10.10.0.57    281
      10.200.0.0      255.255.0.0       10.10.0.9        10.10.0.57     26
       127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
===========================================================================`
	facts, err := ParseRouteFacts(win)
	if err != nil {
		t.Fatalf("route print does not parse: %v", err)
	}
	useful := UsefulFacts(facts)
	var saw1016, sawLoop, sawDefaultLast bool
	for i, f := range useful {
		if f.CIDR == "10.200.0.0/16" && f.Via == "10.10.0.9" {
			saw1016 = true
		}
		if strings.HasPrefix(f.CIDR, "127.") {
			sawLoop = true
		}
		if f.Default && i == len(useful)-1 {
			sawDefaultLast = true
		}
	}
	if !saw1016 {
		t.Error("the second-segment route via a gateway was lost — that row is the whole " +
			"reason to read a routing table")
	}
	if sawLoop {
		t.Error("loopback survived UsefulFacts; it tells a pivot planner nothing")
	}
	if !sawDefaultLast {
		t.Error("the default route is not last; the specific networks are what an operator " +
			"reads first")
	}

	bsd := `Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            192.168.64.1       UGScg          en0
192.168.64.0/24    link#12            UCS            en0
10.77.0.5          192.168.64.9       UGHS           en0`
	bf, err := ParseRouteFacts(bsd)
	if err != nil {
		t.Fatalf("netstat -rn does not parse: %v", err)
	}
	var sawHostRoute, sawDefault bool
	for _, f := range bf {
		if f.CIDR == "10.77.0.5/32" {
			sawHostRoute = true // a host route is a fact too: exactly this address, nothing else
		}
		if f.Default && f.Via == "192.168.64.1" {
			sawDefault = true
		}
	}
	if !sawHostRoute || !sawDefault {
		t.Errorf("netstat parse lost facts: hostRoute=%v default=%v", sawHostRoute, sawDefault)
	}
}

// What a routing table can and cannot say. The second list has to be longer than the first,
// because a reading of configuration is not a reachability proof.
func TestEgressVerdictClaimsOnlyWhatARoutingTableKnows(t *testing.T) {
	facts, _ := ParseRouteFacts(procNetRouteReal)
	v := EgressFromFacts(facts)
	if !v.HasDefault || v.Gateway != "172.23.0.1" {
		t.Errorf("default route not recognised: %+v", v)
	}
	if len(v.Still) <= len(v.RuledOut) {
		t.Errorf("the verdict rules out %d things and admits %d unknowns — a reading of "+
			"configuration must not claim more than it can see", len(v.RuledOut), len(v.Still))
	}
	joined := strings.Join(v.Still, " ")
	for _, want := range []string{"cannot see a firewall", "route test --confirm"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the unknowns do not mention %q", want)
		}
	}

	// No default route is the most useful negative result in the whole planner.
	deadEnd := []RouteFact{{CIDR: "10.50.0.0/24", Iface: "eth0", Source: SourceHostRoute}}
	dv := EgressFromFacts(deadEnd)
	if dv.HasDefault {
		t.Fatal("a table with no default route was read as having one")
	}
	for _, want := range []string{"NO default route", "dead end", "no tunnelling tool changes that"} {
		if !strings.Contains(dv.Verdict, want) {
			t.Errorf("the dead-end verdict does not state %q: %q", want, dv.Verdict)
		}
	}
	if len(dv.RuledOut) < 2 {
		t.Error("a hop with no way out does not rule out the reverse-tunnel tools that need to " +
			"dial out from it")
	}
}

// The probe must prefer the source that is always there. In the demo lab `ip` and `ifconfig`
// are absent (exit status 127) and /proc/net/route answers — preferring the fragile tool
// would have made the probe fail where the simplest source works.
func TestProbePrefersTheSourceThatIsAlwaysPresent(t *testing.T) {
	cmds := ProbeCommands()
	if len(cmds) == 0 {
		t.Fatal("no probe commands")
	}
	if !strings.Contains(cmds[0], "/proc/net/route") {
		t.Errorf("the first probe command is %q, not the /proc read that needs no tooling", cmds[0])
	}
	for _, c := range cmds {
		for _, bad := range []string{"ping", "nmap", "curl", "nc ", "telnet"} {
			if strings.Contains(c, bad) {
				t.Errorf("probe command %q sends packets — a probe is a FILE READ, and the "+
					"whole claim is that it puts nothing on the wire", c)
			}
		}
	}
}

// The integration rule: a probed /16 must REPLACE the mesh's /24 for the same space, not sit
// beside it. Keeping both makes the planner call one target reported and assumed at once,
// depending on which entry it happens to match first.
func TestAProbedRouteSupersedesTheMeshsDerivation(t *testing.T) {
	facts, _ := ParseRouteFacts(procNetRouteReal)
	host := UsefulFacts(facts)

	kept := PreferHostRoutes([]string{"172.23.0.0/24"}, host)
	if len(kept) != 0 {
		t.Errorf("the mesh's /24 survived next to the host's /16: %v", kept)
	}
	// An unrelated mesh network must NOT be dropped: the host's table says nothing about it.
	kept = PreferHostRoutes([]string{"10.9.0.0/24", "172.23.0.0/24"}, host)
	if len(kept) != 1 || kept[0] != "10.9.0.0/24" {
		t.Errorf("PreferHostRoutes dropped a network the host says nothing about: %v", kept)
	}
	// Same prefix on both sides is agreement, not a conflict — keep it.
	same, _ := ParseRouteFacts(procNetRouteReal)
	if k := PreferHostRoutes([]string{"172.23.0.0/16"}, UsefulFacts(same)); len(k) != 1 {
		t.Errorf("an agreeing CIDR was dropped: %v", k)
	}

	// And the planner must now treat a /16 address as reported rather than a guess — the
	// whole point of probing.
	peer := Peer{ID: "12D3KooWAAAAAAAAAAAAAAAAA", Label: "edge", Alive: true,
		Nets: []string{"172.23.0.0/16"}}
	r, err := Plan("172.23.200.9:445", []Peer{peer}, ModeOnPeer, nil, "recon")
	if err != nil {
		t.Fatal(err)
	}
	if r.Hops[0].Evidence != Reported {
		t.Errorf("a target inside the host's own /16 is %q, want %q — before probing, the "+
			"mesh's /24 made this a guess", r.Hops[0].Evidence, Reported)
	}
	// But never `verified`: a route is intent, not a delivered packet.
	if r.Hops[0].Evidence == Verified {
		t.Error("a probed route produced `verified`, which only a completed connection may")
	}
}
