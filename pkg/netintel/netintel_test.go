package netintel

import (
	"strings"
	"testing"
	"time"
)

func TestAggregator_HostDedupAndFilter(t *testing.T) {
	a := newAggregator()
	a.addHost("10.0.0.5", "aa:bb:cc:dd:ee:ff", 0)
	a.addHost("10.0.0.5", "aa:bb:cc:dd:ee:ff", 0) // dup
	a.addHost("0.0.0.0", "aa:bb:cc:dd:ee:ff", 0)  // filtered (unspecified)
	a.addHost("10.0.0.6", "", 0)                  // filtered (no mac)

	rep := a.report(Options{}, time.Second)
	if len(rep.Hosts) != 1 {
		t.Fatalf("want 1 host after dedup/filter, got %d (%v)", len(rep.Hosts), rep.Hosts)
	}
	if rep.Hosts[0].IP != "10.0.0.5" {
		t.Fatalf("unexpected host: %+v", rep.Hosts[0])
	}
}

func TestAggregator_NeighborEnriches(t *testing.T) {
	a := newAggregator()
	// First sighting: only sys name + port.
	a.addNeighbor(LLDPNeighbor{SysName: "sw1", PortID: "Gi0/1", SourceMAC: "00:11:22:33:44:55"})
	// Second sighting of the SAME neighbour adds mgmt IP + VLAN; must not lose it.
	a.addNeighbor(LLDPNeighbor{SysName: "sw1", PortID: "Gi0/1", SourceMAC: "00:11:22:33:44:55", MgmtIP: "10.0.0.1", VLAN: 20})

	rep := a.report(Options{}, time.Second)
	if len(rep.Neighbors) != 1 {
		t.Fatalf("want 1 neighbour, got %d", len(rep.Neighbors))
	}
	n := rep.Neighbors[0]
	if n.MgmtIP != "10.0.0.1" || n.VLAN != 20 {
		t.Fatalf("neighbour not enriched: %+v", n)
	}
}

func TestAggregator_DNSDedup(t *testing.T) {
	a := newAggregator()
	a.addDNS(DNSObservation{Name: "dc01.corp.local", Type: "A"})
	a.addDNS(DNSObservation{Name: "dc01.corp.local", Type: "A"}) // dup
	a.addDNS(DNSObservation{Name: "_ldap._tcp.corp.local", Type: "SRV", SRVTarget: "dc01.corp.local:389"})
	a.addDNS(DNSObservation{Name: "", Type: "A"}) // filtered

	rep := a.report(Options{}, time.Second)
	if len(rep.DNS) != 2 {
		t.Fatalf("want 2 DNS observations, got %d (%v)", len(rep.DNS), rep.DNS)
	}
}

func TestReport_StringMentionsSignals(t *testing.T) {
	a := newAggregator()
	a.frames = 42
	a.addNeighbor(LLDPNeighbor{SysName: "core-sw", PortID: "Gi1/0/24", VLAN: 100, MgmtIP: "10.1.1.1"})
	a.addHost("10.1.1.50", "de:ad:be:ef:00:01", 0)
	a.addDNS(DNSObservation{Name: "_kerberos._tcp.corp.local", Type: "SRV", SRVTarget: "dc01.corp.local:88"})
	out := a.report(Options{Interface: "eth0"}, 35*time.Second).String()

	for _, want := range []string{"core-sw", "vlan=100", "mgmt=10.1.1.1", "10.1.1.50", "SRV", "dc01.corp.local:88", "eth0"} {
		if !strings.Contains(out, want) {
			t.Errorf("report string missing %q\n---\n%s", want, out)
		}
	}
}

func TestReport_EmptyIsHonest(t *testing.T) {
	out := newAggregator().report(Options{}, time.Second).String()
	if !strings.Contains(out, "no passive signals") {
		t.Fatalf("empty report should say so, got:\n%s", out)
	}
}
