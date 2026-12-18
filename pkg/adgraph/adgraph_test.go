package adgraph

// THE TWO THINGS THAT LOOK RIGHT WHEN THEY ARE WRONG.
//
// A userAccountControl bit read one position off still produces a readable
// flag — just the wrong one, and "UNCONSTRAINED DELEGATION" on an account that
// does not have it sends an operator somewhere there is nothing. And a CIDR
// match that is subtly wrong still produces a map: a subnet shown as reachable
// when no peer is in it, or dark when one is.
//
// Both are pure functions, so both can be pinned exactly. That is the whole
// reason they are not in a handler.

import (
	"strconv"
	"strings"
	"testing"
)

func keysOf(fs []Fact) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Key)
	}
	return out
}

func has(fs []Fact, key string) bool {
	for _, f := range fs {
		if f.Key == key {
			return true
		}
	}
	return false
}

// Each bit must produce its own flag and no other. The values are the real
// ones from the protocol, written in hex here and decimal in the attribute,
// because that is how they arrive.
func TestUserAccountControlBitsDecodeToTheRightFlags(t *testing.T) {
	cases := []struct {
		name string
		uac  int64
		want string
		not  []string
	}{
		{"a workstation", 0x1000, "computer", []string{"dc", "unconstrained"}},
		{"a domain controller", 0x2000 | 0x80000, "dc", nil},
		{"unconstrained delegation", 0x80000, "unconstrained", []string{"protocol-transition"}},
		{"protocol transition", 0x1000000, "protocol-transition", []string{"unconstrained"}},
		{"AS-REP roastable", 0x400000, "asrep", []string{"unconstrained"}},
		{"disabled", 0x0002, "disabled", []string{"unconstrained"}},
		{"password not required", 0x0020, "no-password-required", nil},
		{"password never expires", 0x10000, "password-never-expires", nil},
		{"sensitive, cannot be delegated", 0x100000, "not-delegated", []string{"unconstrained"}},
	}
	for _, c := range cases {
		fs := Facts(map[string][]string{
			"userAccountControl": {strconv.FormatInt(c.uac, 10)},
		})
		if !has(fs, c.want) {
			t.Errorf("%s (uac %#x): no %q flag, got %v", c.name, c.uac, c.want, keysOf(fs))
		}
		for _, n := range c.not {
			if has(fs, n) {
				t.Errorf("%s (uac %#x): claimed %q as well, which it is not — a flag read "+
					"one bit off still looks plausible", c.name, c.uac, n)
			}
		}
	}

	// A DC carries BOTH the server-trust bit and unconstrained delegation, by
	// design. Both must show, because "DC" explains why the delegation is there
	// and the delegation is still the thing an attacker uses.
	dc := Facts(map[string][]string{"userAccountControl": {strconv.FormatInt(0x2000|0x80000, 10)}})
	if !has(dc, "dc") || !has(dc, "unconstrained") {
		t.Errorf("a domain controller account decoded to %v; it is both a DC and "+
			"unconstrained", keysOf(dc))
	}
}

// The high-severity facts must sort to the front: a list that buries
// "UNCONSTRAINED DELEGATION" under "password never expires" is a list nobody
// reads to the bottom of.
func TestTheDangerousFactsComeFirst(t *testing.T) {
	fs := Facts(map[string][]string{
		"userAccountControl": {strconv.FormatInt(0x10000|0x80000, 10)}, // never expires + unconstrained
		"operatingSystem":    {"Windows Server 2019 Standard"},
	})
	if len(fs) == 0 {
		t.Fatal("nothing decoded")
	}
	if fs[0].Severity != "high" {
		t.Errorf("the first fact is %q (%s); the high-severity ones must lead: %v",
			fs[0].Key, fs[0].Severity, keysOf(fs))
	}
}

// AN ABSENT ATTRIBUTE PRODUCES NO FACT. "Not returned" and "not set" are
// different, and this bind may simply not be allowed to read it — inventing a
// negative finding would be worse than silence.
func TestAbsentAttributesProduceNoFacts(t *testing.T) {
	if fs := Facts(nil); len(fs) != 0 {
		t.Errorf("an object with no attributes produced %v", keysOf(fs))
	}
	if fs := Facts(map[string][]string{"cn": {"DC01"}}); len(fs) != 0 {
		t.Errorf("an object with only a cn produced %v", keysOf(fs))
	}
	// Garbage in the attribute is not a flag either.
	if fs := Facts(map[string][]string{"userAccountControl": {"not-a-number"}}); len(fs) != 0 {
		t.Errorf("an unparsable userAccountControl produced %v", keysOf(fs))
	}
}

// The delegation attributes are quoted as evidence rather than paraphrased: an
// operator has to be able to see WHICH services, not just that there are some.
func TestDelegationTargetsAreQuotedAsEvidence(t *testing.T) {
	fs := Facts(map[string][]string{
		"msDS-AllowedToDelegateTo": {"cifs/fileserver.corp.local", "host/sql01.corp.local"},
	})
	if !has(fs, "constrained") {
		t.Fatalf("constrained delegation was not reported: %v", keysOf(fs))
	}
	for _, f := range fs {
		if f.Key != "constrained" {
			continue
		}
		for _, want := range []string{"cifs/fileserver.corp.local", "host/sql01.corp.local"} {
			if !strings.Contains(f.Why, want) {
				t.Errorf("the fact does not name the target %q: %q", want, f.Why)
			}
		}
	}
	// A readable LAPS password is the highest-value single row in a directory
	// dump and must be called out as such.
	l := Facts(map[string][]string{"ms-Mcs-AdmPwd": {"Vn3-rand0m"}})
	if !has(l, "laps-readable") {
		t.Errorf("a readable LAPS password was not flagged: %v", keysOf(l))
	}
	for _, f := range l {
		if f.Key == "laps-readable" && f.Severity != "high" {
			t.Errorf("a readable LAPS password is severity %q", f.Severity)
		}
	}
}

// ---------------------------------------------------------------- segments

func TestPeersAreMatchedToTheSubnetsTheyAreIn(t *testing.T) {
	subnets := []Subnet{
		{CIDR: "10.1.10.0/24", Site: "Kingslanding"},
		{CIDR: "10.1.20.0/24", Site: "Winterfell"},
		{CIDR: "192.168.56.0/24", Site: "Lab"},
	}
	peers := []Peer{
		{ID: "peerA", IP: "10.1.10.22"},
		{ID: "peerB", IP: "10.1.10.10"},
		{ID: "peerC", IP: "172.23.0.9"}, // in none of them
	}
	m := MapSegments(subnets, peers)

	if m.Total != 3 {
		t.Fatalf("%d segments, want 3", m.Total)
	}
	if m.ReachedN != 1 || m.DarkN != 2 {
		t.Errorf("reached=%d dark=%d, want 1 and 2", m.ReachedN, m.DarkN)
	}
	if got := len(m.Segments[0].Peers); got != 2 {
		t.Errorf("10.1.10.0/24 holds %d peer(s), want 2", got)
	}
	if m.Segments[1].Reachable || m.Segments[2].Reachable {
		t.Error("a subnet with no peer inside it is reported as reachable")
	}
	if len(m.OffMap) != 1 || m.OffMap[0].ID != "peerC" {
		t.Errorf("the peer in no declared subnet was not reported: %+v", m.OffMap)
	}
	// The caveat has to travel WITH the answer, not live in a comment.
	var saidDark bool
	for _, h := range m.Honesty {
		if strings.Contains(h, "dark") && strings.Contains(h, "not a claim") {
			saidDark = true
		}
	}
	if !saidDark {
		t.Error(`the map does not explain what "dark" means; a reader would take it as ` +
			`"unreachable", which it is not`)
	}
}

// An overlapping declaration matches both, because choosing one would invent a
// precedence Active Directory does not define here.
func TestOverlappingSubnetsBothMatch(t *testing.T) {
	m := MapSegments([]Subnet{
		{CIDR: "10.0.0.0/8", Site: "Corp"},
		{CIDR: "10.1.10.0/24", Site: "Kingslanding"},
	}, []Peer{{ID: "p", IP: "10.1.10.5"}})
	if !m.Segments[0].Reachable || !m.Segments[1].Reachable {
		t.Errorf("an overlapping pair did not both match: %+v", m.Segments)
	}
	if len(m.OffMap) != 0 {
		t.Errorf("a matched peer was also reported as off-map: %+v", m.OffMap)
	}
}

// A subnet object that is not a CIDR is SHOWN, not dropped — and it counts as
// neither reachable nor dark, because nothing is known about it.
func TestAnUnparsableSubnetIsShownRatherThanDropped(t *testing.T) {
	m := MapSegments([]Subnet{
		{CIDR: "10.1.10.0/24", Site: "A"},
		{CIDR: "not-a-subnet", Site: "B"},
	}, nil)
	if m.Total != 2 {
		t.Fatalf("%d segments, want both", m.Total)
	}
	if m.InvalidN != 1 {
		t.Errorf("invalid=%d, want 1", m.InvalidN)
	}
	if m.Segments[1].Invalid == "" {
		t.Error("the unparsable declaration carries no reason")
	}
	if m.DarkN != 1 {
		t.Errorf("dark=%d — an unreadable subnet must not be counted as dark, because "+
			"nothing is known about it", m.DarkN)
	}
}

// IPv6 peers and subnets work, and an IPv4 subnet does not swallow an IPv6
// peer.
func TestAddressFamiliesDoNotCrossMatch(t *testing.T) {
	m := MapSegments([]Subnet{
		{CIDR: "10.1.10.0/24", Site: "v4"},
		{CIDR: "2001:db8::/32", Site: "v6"},
	}, []Peer{
		{ID: "v4peer", IP: "10.1.10.7"},
		{ID: "v6peer", IP: "2001:db8::1"},
	})
	if len(m.Segments[0].Peers) != 1 || m.Segments[0].Peers[0] != "v4peer" {
		t.Errorf("the IPv4 subnet holds %v", m.Segments[0].Peers)
	}
	if len(m.Segments[1].Peers) != 1 || m.Segments[1].Peers[0] != "v6peer" {
		t.Errorf("the IPv6 subnet holds %v", m.Segments[1].Peers)
	}
}

// The graph must keep a subnet with no site visible under a named placeholder,
// and must not drop the off-map peers.
func TestTheGraphKeepsSitelessSubnetsAndOffMapPeers(t *testing.T) {
	m := MapSegments([]Subnet{{CIDR: "10.1.10.0/24"}}, []Peer{{ID: "stray", IP: "172.16.5.5"}})
	g := BuildGraph(m)

	var sawNoSite, sawOffMap, sawDark bool
	for _, n := range g.Nodes {
		if n.Kind == "site" && strings.Contains(n.Label, "no site") {
			sawNoSite = true
		}
		if n.Kind == "site" && strings.Contains(n.Label, "not in any declared subnet") {
			sawOffMap = true
		}
		if n.Kind == "subnet" && n.Dark {
			sawDark = true
		}
	}
	if !sawNoSite {
		t.Error("a subnet with no site vanished from the graph; AD allows it and the " +
			"operator should see the gap")
	}
	if !sawOffMap {
		t.Error("the off-map peer vanished from the graph")
	}
	if !sawDark {
		t.Error("a subnet with no peer in it is not marked dark in the graph")
	}
	if len(g.Edges) == 0 {
		t.Error("the graph has no edges")
	}
}

// ---------------------------------------------------------------- probe

// A probe is the measurement that turns "dark" into "reachable from peer X".
// It is also a SCAN — the loud opposite of the quiet LDAP read that produced
// the map — so the plan must carry its cost and refuse a range too big to
// sweep from one host.
func TestAProbePlanIsBoundedAndSaysWhatItCosts(t *testing.T) {
	p := PlanProbe("10.1.10.0/24", "")
	if p.Error != "" {
		t.Fatalf("a /24 was refused: %s", p.Error)
	}
	if p.Hosts != 256 {
		t.Errorf("a /24 counted as %d addresses", p.Hosts)
	}
	if p.Ports != "445,3389,22,80" {
		t.Errorf("the default ports are %q", p.Ports)
	}
	if p.Command != "scan 10.1.10.0/24 445,3389,22,80" {
		t.Errorf("the command is %q", p.Command)
	}
	if !strings.Contains(p.Loud, "LOUD") {
		t.Error("the plan does not state that a scan is loud; a one-click button that " +
			"does not say what it costs invites a sweep from a watched host")
	}
}

func TestATooLargeRangeIsRefusedRatherThanSwept(t *testing.T) {
	for _, cidr := range []string{"10.0.0.0/8", "10.0.0.0/16", "192.168.0.0/21"} {
		p := PlanProbe(cidr, "")
		if p.Error == "" {
			t.Errorf("%s (%d addresses) was accepted for a one-click probe", cidr, p.Hosts)
			continue
		}
		if !strings.Contains(p.Error, "/22") {
			t.Errorf("the refusal of %s does not say what the limit is: %s", cidr, p.Error)
		}
	}
	// A /22 is exactly the limit and must still work.
	if p := PlanProbe("10.1.0.0/22", ""); p.Error != "" {
		t.Errorf("a /22 was refused: %s", p.Error)
	}
}

// THE CASE THAT WOULD HAVE OVERFLOWED. An IPv6 /0 is 2^128 addresses; the first
// version computed 1<<width unconditionally, with identical if/else branches,
// and would have produced a number that slipped past the limit check.
func TestAHugeIPv6RangeIsRefusedWithoutOverflowing(t *testing.T) {
	for _, cidr := range []string{"::/0", "2001:db8::/32", "2001:db8::/64"} {
		p := PlanProbe(cidr, "")
		if p.Error == "" {
			t.Errorf("%s was accepted for a probe (hosts=%d)", cidr, p.Hosts)
		}
		if p.Hosts > probeMaxHosts {
			t.Errorf("%s reported %d addresses; the count must not be computed when it "+
				"cannot be", cidr, p.Hosts)
		}
	}
	// A small IPv6 range is fine.
	if p := PlanProbe("2001:db8::/118", ""); p.Error != "" {
		t.Errorf("a /118 (1024 addresses) was refused: %s", p.Error)
	}
}

func TestProbePortsAreValidatedAndCapped(t *testing.T) {
	if p := PlanProbe("10.1.10.0/24", "445,3389"); p.Error != "" || p.Ports != "445,3389" {
		t.Errorf("explicit ports came back as %q (%s)", p.Ports, p.Error)
	}
	for _, bad := range []string{"445,banana", "0", "70000", "445,-1"} {
		if p := PlanProbe("10.1.10.0/24", bad); p.Error == "" {
			t.Errorf("ports %q were accepted", bad)
		}
	}
	if p := PlanProbe("10.1.10.0/24", "1,2,3,4,5,6,7,8,9"); p.Error == "" {
		t.Error("nine ports were accepted for a one-click probe")
	}
	if p := PlanProbe("not-a-cidr", ""); p.Error == "" {
		t.Error("a non-CIDR was accepted")
	}
}

// The pivot reuses the EXISTING local-only command rather than inventing a
// mechanism: the circuit, its rotation and its audit trail are the tested ones.
func TestThePivotUsesTheExistingSocksCommand(t *testing.T) {
	got := PivotCommand("12D3KooWabc")
	if got != "socks start 12D3KooWabc" {
		t.Errorf("the pivot command is %q", got)
	}
}
