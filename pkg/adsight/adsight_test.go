package adsight

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/netintel"
)

var t0 = time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)

func TestCredibleDomainRejectsWhatWouldInventADomain(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		proof bool
		want  string
		ok    bool
	}{
		{"a .local from an SRV record or a join is a real AD domain", "sevenkingdoms.local", true, "sevenkingdoms.local", true},
		{"a .local from an inference is mDNS-ambiguous", "sevenkingdoms.local", false, "", false},
		{"a Bonjour host name is not a domain", "Hackepeter-2.local", false, "", false},
		{"even a proven Bonjour-looking name passes: proof is the caller's claim", "Hackepeter-2.local", true, "hackepeter-2.local", true},
		{"case is folded", "CORP.LOCAL", true, "corp.local", true},
		{"a trailing dot is trimmed", "corp.local.", true, "corp.local", true},
		{"surrounding space is trimmed", "  corp.local\n", true, "corp.local", true},
		{"a public name needs no proof", "corp.example.com", false, "corp.example.com", true},
		{"a single label is a NetBIOS or workgroup answer", "WORKGROUP", true, "", false},
		{"an IPv4 literal is not a domain", "10.1.10.10", true, "", false},
		{"an IPv6 literal is not a domain", "fe80::1", true, "", false},
		{"nothing is not a domain", "", true, "", false},
		{"only a dot is not a domain", ".", true, "", false},
		{"inner whitespace is rejected", "corp .local", true, "", false},
		{"an empty label is rejected", "corp..local", true, "", false},
		{"a label cannot start with a hyphen", "-corp.local", true, "", false},
		{"a label cannot end with a hyphen", "corp-.local", true, "", false},
		{"a Kelvin sign is not the letter k, though lower-casing would say so", "corp\u212a.example.com", false, "", false},
		{"an underscore is an SRV label, not part of a domain", "_ldap._tcp.corp.local", true, "", false},
		{"a label over 63 bytes is rejected", strings.Repeat("a", 64) + ".local", true, "", false},
		{"a name over 253 bytes is rejected", strings.Repeat("abcdefghi.", 26) + "local", true, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := CredibleDomain(c.raw, c.proof)
			if got != c.want || ok != c.ok {
				t.Fatalf("CredibleDomain(%q, %v) = (%q, %v), want (%q, %v)", c.raw, c.proof, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestTheTierRanksAreTheSpecifiedOnes(t *testing.T) {
	// Written out here, not read from the constants, so a wrong constant is caught.
	cases := []struct {
		tier Tier
		want int
	}{
		{"joined", 4}, {"srv", 3}, {"artifact", 2}, {"inferred", 1}, {"", 0}, {"guess", 0},
	}
	for _, c := range cases {
		if got := c.tier.Rank(); got != c.want {
			t.Errorf("Tier(%q).Rank() = %d, want %d", c.tier, got, c.want)
		}
	}
}

func TestTheStrongestTierWinsPerFieldAndTheDCHostIsNeverDowngraded(t *testing.T) {
	s := NewStore()
	s.Add(Sighting{Domain: "corp.local", Tier: TierSRV, DCHost: "dc01.corp.local", DCPort: 389, Peer: "p1", Seen: t0})
	s.Add(Sighting{Domain: "CORP.LOCAL", Tier: TierJoined, Realm: "CORP.LOCAL", VLAN: 10, Peer: "p2", Seen: t0.Add(time.Minute)})

	got := s.Domains()
	if len(got) != 1 {
		t.Fatalf("want 1 domain, got %d", len(got))
	}
	d := got[0]
	if d.Tier != TierJoined {
		t.Errorf("Tier = %q, want joined (rank 4 beats srv rank 3)", d.Tier)
	}
	if d.DCHost != "dc01.corp.local" || d.DCPort != 389 {
		t.Errorf("DC = %s:%d, want dc01.corp.local:389 kept from the srv sighting", d.DCHost, d.DCPort)
	}
	if d.Realm != "CORP.LOCAL" || d.VLAN != 10 {
		t.Errorf("Realm/VLAN = %q/%d, want the joined sighting's values", d.Realm, d.VLAN)
	}

	// A weaker tier arriving later must not overwrite a stronger claim...
	s.Add(Sighting{Domain: "corp.local", Tier: TierInferred, DCHost: "rogue.corp.local", DCPort: 88, Realm: "ROGUE", VLAN: 99, Peer: "p3", Seen: t0.Add(2 * time.Minute)})
	d = s.Domains()[0]
	if d.Tier != TierJoined || d.DCHost != "dc01.corp.local" || d.DCPort != 389 || d.Realm != "CORP.LOCAL" || d.VLAN != 10 {
		t.Errorf("an inference overwrote stronger evidence: %+v", d)
	}

	// ...and a stronger one replaces the host, together with its own port.
	s.Add(Sighting{Domain: "corp.local", Tier: TierJoined, DCHost: "dc02.corp.local", DCPort: 636, Peer: "p1", Seen: t0.Add(3 * time.Minute)})
	d = s.Domains()[0]
	if d.DCHost != "dc02.corp.local" || d.DCPort != 636 {
		t.Errorf("DC = %s:%d, want dc02.corp.local:636 from the equal-or-stronger sighting", d.DCHost, d.DCPort)
	}
}

func TestAnEmptyFieldNeverClearsAKnownOne(t *testing.T) {
	s := NewStore()
	s.Add(Sighting{Domain: "corp.local", Tier: TierSRV, DCHost: "dc01.corp.local", DCPort: 389, Realm: "CORP", VLAN: 20, Peer: "p1", Seen: t0})
	s.Add(Sighting{Domain: "corp.local", Tier: TierJoined, DCHost: "dc01.corp.local", Peer: "p2", Seen: t0.Add(time.Second)})

	d := s.Domains()[0]
	if d.DCHost != "dc01.corp.local" || d.DCPort != 389 || d.Realm != "CORP" || d.VLAN != 20 {
		t.Errorf("a sighting that said less erased what was known: %+v", d)
	}
}

func TestEveryObserverIsRecordedOnceAndTheGraphHasOneNodePerDomain(t *testing.T) {
	s := NewStore()
	n := s.Add(
		Sighting{Domain: "corp.local", Tier: TierSRV, Peer: "peer-b", Seen: t0},
		Sighting{Domain: "corp.local", Tier: TierArtifact, Peer: "peer-a", Seen: t0.Add(time.Second)},
		Sighting{Domain: "corp.local", Tier: TierSRV, Peer: "peer-b", Seen: t0.Add(2 * time.Second)},
	)
	if n != 3 {
		t.Fatalf("Add returned %d, want 3 accepted", n)
	}

	d := s.Domains()[0]
	if want := []string{"peer-a", "peer-b"}; !reflect.DeepEqual(d.Observers, want) {
		t.Errorf("Observers = %v, want %v (sorted, deduped)", d.Observers, want)
	}
	if len(d.Sightings) != 3 {
		t.Errorf("kept %d sightings, want all 3", len(d.Sightings))
	}

	g := s.Graph()
	if len(g.Nodes) != 1 || len(g.Edges) != 2 {
		t.Fatalf("graph has %d nodes / %d edges, want 1 / 2", len(g.Nodes), len(g.Edges))
	}
	node := g.Nodes[0]
	if node.ID != "ad:corp.local" || node.Label != "corp.local" || node.Kind != "ad" || node.Tier != TierSRV {
		t.Errorf("node = %+v", node)
	}
	if node.Sub != "" {
		t.Errorf("Sub = %q, want empty when no DC is known", node.Sub)
	}
	wantEdges := []Edge{{From: "peer-a", To: "ad:corp.local"}, {From: "peer-b", To: "ad:corp.local"}}
	if !reflect.DeepEqual(g.Edges, wantEdges) {
		t.Errorf("edges = %v, want %v", g.Edges, wantEdges)
	}
}

func TestTheGraphNamesTheDCWhenOneIsKnown(t *testing.T) {
	cases := []struct {
		name string
		host string
		port int
		want string
	}{
		{"host and port", "dc01.corp.local", 389, "dc01.corp.local:389"},
		{"host alone", "dc01.corp.local", 0, "dc01.corp.local"},
		{"neither", "", 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := NewStore()
			s.Add(Sighting{Domain: "corp.local", Tier: TierSRV, DCHost: c.host, DCPort: c.port, Peer: "p", Seen: t0})
			if got := s.Graph().Nodes[0].Sub; got != c.want {
				t.Errorf("Sub = %q, want %q", got, c.want)
			}
		})
	}
}

func TestAnEmptyStoreGraphsAsEmptyListsNotNull(t *testing.T) {
	g := NewStore().Graph()
	if g.Nodes == nil || g.Edges == nil {
		t.Errorf("nil slice would marshal as null and break the UI: %+v", g)
	}
}

func TestTheSightingListIsCappedAndKeepsTheNewest(t *testing.T) {
	s := NewStore()
	total := MaxSightingsPerDomain + 5
	for i := 0; i < total; i++ {
		s.Add(Sighting{
			Domain:   "corp.local",
			Tier:     TierArtifact,
			Peer:     "p",
			Seen:     t0.Add(time.Duration(i) * time.Second),
			Evidence: fmt.Sprintf("#%d", i),
		})
	}

	d := s.Domains()[0]
	if len(d.Sightings) != MaxSightingsPerDomain {
		t.Fatalf("kept %d sightings, want %d", len(d.Sightings), MaxSightingsPerDomain)
	}
	newest := t0.Add(time.Duration(total-1) * time.Second)
	if last := d.Sightings[len(d.Sightings)-1]; !last.Seen.Equal(newest) {
		t.Errorf("newest sighting = %v, want %v", last.Seen, newest)
	}
	if first := d.Sightings[0].Evidence; first != "#5" {
		t.Errorf("oldest kept = %s, want #5 (the first five were dropped)", first)
	}
	if !d.LastSeen.Equal(newest) {
		t.Errorf("LastSeen = %v, want %v", d.LastSeen, newest)
	}
	if !d.FirstSeen.Equal(t0) {
		t.Errorf("FirstSeen = %v, want %v: dropping a sighting must not rewrite when the domain was first seen", d.FirstSeen, t0)
	}
}

func TestASightingArrivingLateDoesNotBecomeTheNewest(t *testing.T) {
	s := NewStore()
	s.Add(Sighting{Domain: "corp.local", Tier: TierSRV, Peer: "p", Seen: t0.Add(time.Hour), Evidence: "new"})
	s.Add(Sighting{Domain: "corp.local", Tier: TierSRV, Peer: "p", Seen: t0, Evidence: "old"})

	d := s.Domains()[0]
	if d.Sightings[0].Evidence != "old" || d.Sightings[1].Evidence != "new" {
		t.Errorf("sightings are not ordered by Seen: %+v", d.Sightings)
	}
	if !d.FirstSeen.Equal(t0) || !d.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("First/Last = %v / %v", d.FirstSeen, d.LastSeen)
	}
}

func TestAddRejectsASightingWithNoCredibleDomain(t *testing.T) {
	s := NewStore()
	if n := s.Add(Sighting{Domain: "WORKGROUP", Tier: TierJoined, Peer: "p", Seen: t0}); n != 0 {
		t.Errorf("Add accepted a workgroup answer: %d", n)
	}
	if n := s.Add(Sighting{Domain: "corp.local", Tier: TierInferred, Peer: "p", Seen: t0}); n != 0 {
		t.Errorf("Add accepted an inferred .local: %d", n)
	}
	if n := s.Add(Sighting{Domain: "corp.local", Tier: "guess", Peer: "p", Seen: t0}); n != 0 {
		t.Errorf("Add accepted a tier outside the vocabulary: %d", n)
	}
	if got := s.Domains(); len(got) != 0 {
		t.Errorf("Domains() = %+v, want none", got)
	}
	if g := s.Graph(); len(g.Nodes) != 0 || len(g.Edges) != 0 {
		t.Errorf("graph = %+v, want empty", g)
	}
}

func TestAnInferredPublicNameIsKeptAtTheInferredTier(t *testing.T) {
	s := NewStore()
	s.Add(Sighting{Domain: "corp.example.com", Tier: TierInferred, Peer: "p", Seen: t0})
	if d := s.Domains(); len(d) != 1 || d[0].Tier != TierInferred {
		t.Fatalf("got %+v", d)
	}
}

func TestTheStoreStoresTheDomainInTheCanonicalForm(t *testing.T) {
	s := NewStore()
	s.Add(
		Sighting{Domain: "Corp.Local.", Tier: TierSRV, Peer: "p", Seen: t0},
		Sighting{Domain: "corp.local", Tier: TierSRV, Peer: "p", Seen: t0},
	)
	d := s.Domains()
	if len(d) != 1 || d[0].Domain != "corp.local" {
		t.Fatalf("got %+v, want one corp.local", d)
	}
	for _, sg := range d[0].Sightings {
		if sg.Domain != "corp.local" {
			t.Errorf("stored sighting domain = %q", sg.Domain)
		}
	}
}

func TestDomainsAreSortedAndACallerCannotMutateTheStore(t *testing.T) {
	s := NewStore()
	s.Add(
		Sighting{Domain: "zeta.local", Tier: TierSRV, Peer: "p", Seen: t0},
		Sighting{Domain: "alpha.local", Tier: TierSRV, Peer: "p", Seen: t0},
	)
	got := s.Domains()
	if got[0].Domain != "alpha.local" || got[1].Domain != "zeta.local" {
		t.Fatalf("not sorted: %v, %v", got[0].Domain, got[1].Domain)
	}
	got[0].Observers[0] = "tampered"
	got[0].Sightings[0].Evidence = "tampered"
	got[0].DCHost = "tampered"

	again := s.Domains()[0]
	if again.Observers[0] != "p" || again.Sightings[0].Evidence != "" || again.DCHost != "" {
		t.Errorf("the store was mutated through a returned copy: %+v", again)
	}
}

func TestHonestySaysWhatPassiveMeansAndThatNothingRevalidates(t *testing.T) {
	all := strings.Join(NewStore().Honesty(), "\n")
	// The first three are the plan's; the rest are design §6's statements that
	// the plan left out.
	for _, want := range []string{
		"nothing was sent", "does not re-validate", "lost on restart",
		"host-side actions an EDR can see", "macOS peers cannot answer the join question", "absence of evidence",
		"An inferred domain is a guess",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("Honesty() is missing %q:\n%s", want, all)
		}
	}
	// The package reads no hostname, so it must not say it did.
	if strings.Contains(all, "from hostnames") || strings.Contains(all, ", hostnames") {
		t.Errorf("Honesty() claims domains were read from hostnames:\n%s", all)
	}
}

func TestFromInfoReadsTheDomainLineAndItsSource(t *testing.T) {
	out := "OS/Arch:   windows/amd64\nHostname:  kingslanding\nDomain:    sevenkingdoms.local (netapi32)\nPID:       4242\n"
	got := FromInfo("12D3KooWPeer", out)
	if len(got) != 1 {
		t.Fatalf("want one sighting, got %d: %+v", len(got), got)
	}
	s := got[0]
	if s.Domain != "sevenkingdoms.local" || s.Tier != TierJoined || s.Source != "info:netapi32" || s.Peer != "12D3KooWPeer" {
		t.Errorf("wrong sighting: %+v", s)
	}
	if !strings.Contains(s.Evidence, "Domain:    sevenkingdoms.local (netapi32)") {
		t.Errorf("evidence should carry the source line, got %q", s.Evidence)
	}
	if strings.Contains(s.Evidence, "\n") || strings.Contains(s.Evidence, "kingslanding") {
		t.Errorf("evidence should be that one line only, got %q", s.Evidence)
	}
	if s.Seen.IsZero() || s.Seen.Location() != time.UTC {
		t.Errorf("Seen should be set, in UTC: %v", s.Seen)
	}
}

func TestFromInfoMapsTheLinuxArtifactSourcesToTheArtifactTier(t *testing.T) {
	cases := []struct {
		how  string
		tier Tier
	}{
		{"netapi32", TierJoined},
		{"krb5", TierArtifact},
		{"sssd", TierArtifact},
		{"samba", TierArtifact},
	}
	for _, c := range cases {
		got := FromInfo("p", "Domain:    corp.example.com ("+c.how+")\n")
		if len(got) != 1 {
			t.Errorf("%s: want one sighting, got %d", c.how, len(got))
			continue
		}
		if got[0].Tier != c.tier || got[0].Source != "info:"+c.how {
			t.Errorf("%s: got tier %q source %q", c.how, got[0].Tier, got[0].Source)
		}
	}
}

func TestFromInfoParsesTheKeyTheWayNodeDetailsDoes(t *testing.T) {
	got := FromInfo("p", "  DOMAIN :  CORP.Example.com   (sssd)  \r\n")
	if len(got) != 1 || got[0].Domain != "corp.example.com" || got[0].Tier != TierArtifact {
		t.Fatalf("got %+v", got)
	}
	if got[0].Evidence != "DOMAIN :  CORP.Example.com   (sssd)" {
		t.Errorf("evidence should be the trimmed line, got %q", got[0].Evidence)
	}
}

func TestAnInfoReplyWithoutADomainLineProducesNothing(t *testing.T) {
	stock := "OS/Arch:   linux/amd64\nHostname:  web01\nUsername:  root\nElevated:  true\nPID:       77\nCWD:       /root\nBOFLoader: false\n"
	for name, out := range map[string]string{
		"stock info output": stock,
		"empty reply":       "",
		"blank lines":       "\n\n  \n",
		"empty value":       "Hostname:  web01\nDomain:    \n",
		"empty value, how":  "Domain:    (netapi32)\n",
		"key only":          "Domain\n",
	} {
		if got := FromInfo("p", out); got != nil {
			t.Errorf("%s: want nil, got %+v", name, got)
		}
	}
}

func TestFromInfoDoesNotMistakeAHostnameForADomain(t *testing.T) {
	for _, host := range []string{"Hackepeter-2.local", "dc01.corp.example.com"} {
		out := "OS/Arch:   darwin/arm64\nHostname:  " + host + "\nUsername:  me\n"
		if got := FromInfo("p", out); got != nil {
			t.Errorf("hostname %q invented a domain: %+v", host, got)
		}
	}
}

func TestFromInfoRejectsANameThatIsNotCredible(t *testing.T) {
	for _, line := range []string{
		"Domain:    WORKGROUP (netapi32)",
		"Domain:    10.1.10.10 (krb5)",
		"Domain:    bad_name.corp.local (sssd)",
	} {
		if got := FromInfo("p", line+"\n"); got != nil {
			t.Errorf("%q: want nil, got %+v", line, got)
		}
	}
}

func TestFromInfoRejectsAnUnknownOrMissingSource(t *testing.T) {
	for _, line := range []string{
		"Domain:    corp.local (guess)",
		"Domain:    corp.local (NETAPI32)",
		"Domain:    corp.local ()",
		"Domain:    corp.local",
		"Domain:    corp.local (netapi32",
	} {
		if got := FromInfo("p", line+"\n"); got != nil {
			t.Errorf("%q: want nil, got %+v", line, got)
		}
	}
}

func TestFromInfoSightingsFeedTheStore(t *testing.T) {
	s := NewStore()
	if n := s.Add(FromInfo("p1", "Domain:    sevenkingdoms.local (netapi32)\n")...); n != 1 {
		t.Fatalf("store should keep the sighting, kept %d", n)
	}
	g := s.Graph()
	if len(g.Nodes) != 1 || g.Nodes[0].ID != "ad:sevenkingdoms.local" || g.Nodes[0].Tier != TierJoined {
		t.Errorf("graph: %+v", g)
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// srvOf picks the sighting whose evidence mentions the given SRV service.
func srvOf(t *testing.T, got []Sighting, service string) Sighting {
	t.Helper()
	for _, s := range got {
		if strings.Contains(s.Evidence, service) {
			return s
		}
	}
	t.Fatalf("no sighting mentions %q in %+v", service, got)
	return Sighting{}
}

func TestAnSRVRecordYieldsTheDomainAndTheRealDC(t *testing.T) {
	got := FromNetintel("kali-1", readFixture(t, "netintel-goad.json"))
	if len(got) != 2 {
		t.Fatalf("want one sighting per SRV record and none for the A record or wpad, got %+v", got)
	}

	ldap := srvOf(t, got, "_ldap._tcp")
	if ldap.Domain != "sevenkingdoms.local" || ldap.DCHost != "kingslanding.sevenkingdoms.local" || ldap.DCPort != 389 {
		t.Fatalf("ldap sighting = %+v", ldap)
	}
	if ldap.Tier != TierSRV || ldap.Source != "netintel:srv" || ldap.Peer != "kali-1" || ldap.Seen.IsZero() {
		t.Fatalf("ldap sighting provenance = %+v", ldap)
	}

	krb := srvOf(t, got, "_kerberos._tcp")
	if krb.Domain != "sevenkingdoms.local" || krb.DCPort != 88 || krb.DCHost != ldap.DCHost || krb.Tier != TierSRV {
		t.Fatalf("kerberos sighting = %+v", krb)
	}
}

func TestTheTextReportIsParsedWhenThereIsNoJSON(t *testing.T) {
	fromJSON := FromNetintel("kali-1", readFixture(t, "netintel-goad.json"))
	fromText := FromNetintel("kali-1", readFixture(t, "netintel-goad.txt"))
	if len(fromText) != len(fromJSON) || len(fromText) != 2 {
		t.Fatalf("text %+v vs json %+v", fromText, fromJSON)
	}
	for i := range fromText {
		a, b := fromText[i], fromJSON[i]
		if a.Domain != b.Domain || a.DCHost != b.DCHost || a.DCPort != b.DCPort ||
			a.Tier != b.Tier || a.Source != b.Source || a.Peer != b.Peer {
			t.Fatalf("text and JSON disagree:\n text %+v\n json %+v", a, b)
		}
	}
	if got := srvOf(t, fromText, "_ldap._tcp"); got.DCPort != 389 || got.Domain != "sevenkingdoms.local" {
		t.Fatalf("text ldap sighting = %+v", got)
	}
}

func TestTheTextReportOnlyTrustsTheDNSSection(t *testing.T) {
	// An LLDP/CDP neighbour whose name happens to look like a DNS line must
	// not become a domain.
	report := "Passive network intel (iface=eth0, 35s, 9 frames):\n\n" +
		"CDP neighbours (upstream switches):\n" +
		"  - [A] dc._msdcs.corp.example native-vlan=10\n"
	if got := FromNetintel("p", []byte(report)); len(got) != 0 {
		t.Fatalf("a line outside the DNS section produced %+v", got)
	}
}

func TestAMalformedSRVTargetDoesNotInventAPort(t *testing.T) {
	cases := []struct {
		name, target, host string
	}{
		{"no port", "kingslanding.sevenkingdoms.local", "kingslanding.sevenkingdoms.local"},
		{"port is not a number", "kingslanding.sevenkingdoms.local:notaport", "kingslanding.sevenkingdoms.local"},
		{"port zero", "kingslanding.sevenkingdoms.local:0", "kingslanding.sevenkingdoms.local"},
		{"port out of range", "kingslanding.sevenkingdoms.local:65536", "kingslanding.sevenkingdoms.local"},
		{"negative port", "kingslanding.sevenkingdoms.local:-1", "kingslanding.sevenkingdoms.local"},
		{"trailing colon", "kingslanding.sevenkingdoms.local:", "kingslanding.sevenkingdoms.local"},
		{"an IP literal is an address claim, not a DC name", "192.168.56.10:389", ""},
		{"an IPv6 literal is not a host name", "fe80::1", ""},
		{"free text is not a host name", "not a host:389", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":"_ldap._tcp.sevenkingdoms.local","type":"SRV","srv_target":%q}]}`, c.target)
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 {
				t.Fatalf("the SRV name is still proof of the domain; got %+v", got)
			}
			if got[0].Domain != "sevenkingdoms.local" || got[0].Tier != TierSRV {
				t.Fatalf("sighting = %+v", got[0])
			}
			if got[0].DCHost != c.host {
				t.Fatalf("DCHost = %q, want %q", got[0].DCHost, c.host)
			}
			if got[0].DCPort != 0 {
				t.Fatalf("DCPort = %d: a malformed target must not invent a port", got[0].DCPort)
			}
		})
	}
}

func TestAnUnansweredSRVQueryIsInferredNeverADC(t *testing.T) {
	// netintel records DNS QUESTIONS too: a query arrives with the name and
	// type and an empty srv_target. Nobody answered, so no DC advertised itself.
	for _, name := range []string{
		"_ldap._tcp.sevenkingdoms.local",
		"_kerberos._tcp.sevenkingdoms.local",
		"_ldap._tcp.dc._msdcs.sevenkingdoms.local",
		"_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.sevenkingdoms.local",
	} {
		forms := map[string][]byte{
			"json":      []byte(fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV"}]}`, name)),
			"json null": []byte(fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV","srv_target":"  "}]}`, name)),
			"text":      []byte(fmt.Sprintf("DNS observations:\n  - [SRV] %s\n", name)),
		}
		for form, in := range forms {
			t.Run(form+" "+name, func(t *testing.T) {
				got := FromNetintel("p", in)
				if len(got) != 1 {
					t.Fatalf("got %+v", got)
				}
				s := got[0]
				if s.Domain != "sevenkingdoms.local" || s.Tier != TierInferred || s.Source != "netintel:dns" ||
					s.DCHost != "" || s.DCPort != 0 || !s.Directory {
					t.Fatalf("an unanswered query must be an inference with no DC: %+v", s)
				}
			})
		}
	}
}

func TestTheQuestionAndTheAnswerForTheSameNameLandOnDifferentTiers(t *testing.T) {
	// The shape of the live capture in docs/E2E_TESTLOG.md Test 163: the
	// segment is asked for the record and a DC answers it, so both lines exist.
	names := map[string]string{
		"_ldap._tcp.sevenkingdoms.local":           "kingslanding.sevenkingdoms.local:389",
		"_kerberos._tcp.sevenkingdoms.local":       "kingslanding.sevenkingdoms.local:88",
		"_gc._tcp.sevenkingdoms.local":             "kingslanding.sevenkingdoms.local:3268",
		"_ldap._tcp.north.sevenkingdoms.local":     "winterfell.north.sevenkingdoms.local:389",
		"_ldap._tcp.dc._msdcs.sevenkingdoms.local": "kingslanding.sevenkingdoms.local:389",
	}
	for name, target := range names {
		q := FromNetintel("p", []byte(fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV"}]}`, name)))
		a := FromNetintel("p", []byte(fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV","srv_target":%q}]}`, name, target)))
		if len(q) != 1 || q[0].Tier != TierInferred || q[0].DCHost != "" {
			t.Errorf("question %s = %+v, want inferred with no DC", name, q)
		}
		if len(a) != 1 || a[0].Tier != TierSRV || a[0].DCHost == "" {
			t.Errorf("answer %s = %+v, want srv with the DC", name, a)
		}
	}
}

func TestTheLabCaptureInTheE2ELogSplitsIntoQuestionsAndAnswers(t *testing.T) {
	// The text report of docs/E2E_TESTLOG.md Test 163, answer lines verbatim,
	// preceded by the question lines a segment emits for the same names.
	answers := []string{
		"_ldap._tcp.sevenkingdoms.local          -> kingslanding.sevenkingdoms.local:389",
		"_ldap._tcp.dc._msdcs.sevenkingdoms.local -> kingslanding.sevenkingdoms.local:389",
		"_kerberos._tcp.sevenkingdoms.local      -> kingslanding.sevenkingdoms.local:88",
		"_gc._tcp.sevenkingdoms.local            -> kingslanding.sevenkingdoms.local:3268",
		"_ldap._tcp.north.sevenkingdoms.local    -> winterfell.north.sevenkingdoms.local:389",
	}
	var q, a strings.Builder
	q.WriteString("DNS observations:\n")
	a.WriteString("DNS observations:\n")
	for _, l := range answers {
		q.WriteString("  - [SRV] " + strings.Fields(l)[0] + "\n")
		a.WriteString("  - [SRV] " + l + "\n")
	}
	for _, s := range FromNetintel("p", []byte(q.String())) {
		if s.Tier != TierInferred || s.DCHost != "" || s.DCPort != 0 {
			t.Errorf("question line produced %+v, want inferred with no DC", s)
		}
	}
	got := FromNetintel("p", []byte(a.String()))
	if len(got) != len(answers) {
		t.Fatalf("answers produced %d sightings, want %d: %+v", len(got), len(answers), got)
	}
	for _, s := range got {
		if s.Tier != TierSRV || s.DCHost == "" || s.DCPort == 0 {
			t.Errorf("answer line produced %+v, want srv with the DC", s)
		}
	}
}

func TestTheLastColonSplitsThePort(t *testing.T) {
	in := `{"dns":[{"name":"_kerberos._tcp.corp.example","type":"SRV","srv_target":"dc01.corp.example.:88"}]}`
	got := FromNetintel("p", []byte(in))
	if len(got) != 1 || got[0].DCHost != "dc01.corp.example" || got[0].DCPort != 88 {
		t.Fatalf("got %+v", got)
	}
}

func TestOnlyAnADSpecificNameYieldsAnInferredDomain(t *testing.T) {
	cases := []struct {
		name, typ, want string
	}{
		// AD by construction, no SRV target: inferred, and .local is fine
		// because these names are never mDNS.
		{"dc._msdcs.sevenkingdoms.local", "A", "sevenkingdoms.local"},
		{"DC._MSDCS.SevenKingdoms.Local.", "A", "sevenkingdoms.local"},
		{"pdc._msdcs.corp.example", "A", "corp.example"},
		{"gc._msdcs.corp.example", "CNAME", "corp.example"},
		{"domains._msdcs.corp.example", "A", "corp.example"},
		{"_msdcs.corp.example", "NS", "corp.example"},
		{"0b1c2d3e-0000-1111-2222-333344445555._msdcs.corp.example", "CNAME", "corp.example"},
		{"_ldap._tcp.dc._msdcs.sevenkingdoms.local", "A", "sevenkingdoms.local"},
		{"_kerberos._udp.corp.example", "A", "corp.example"},
		{"_kpasswd._tcp.corp.example", "A", "corp.example"},
		{"_gc._tcp.corp.example", "A", "corp.example"},
		{"_kerberos-master._udp.corp.example", "A", "corp.example"},
		{"_ldap._tcp.Default-First-Site-Name._sites.corp.example", "A", "corp.example"},
		{"_gc._tcp.Default-First-Site-Name._sites.corp.example", "A", "corp.example"},
		{"_ldap.corp.example", "A", "corp.example"},

		// Zone-partition locators are not domains: the partition label goes.
		{"_ldap._tcp.DomainDnsZones.corp.example", "A", "corp.example"},
		{"_ldap._tcp.ForestDnsZones.corp.example", "A", "corp.example"},
		{"_ldap._tcp.domaindnszones.corp.example", "A", "corp.example"},
		{"_LDAP._TCP.DOMAINDNSZONES.CORP.EXAMPLE", "A", "corp.example"},
		{"_ldap._tcp.fOrEsTdNsZoNeS.sevenkingdoms.local", "A", "sevenkingdoms.local"},
		{"_ldap._tcp.Default-First-Site-Name._sites.DomainDnsZones.corp.example", "A", "corp.example"},
		{"_ldap._tcp.Default-First-Site-Name._sites.ForestDnsZones.sevenkingdoms.local", "A", "sevenkingdoms.local"},
		{"_ldap._tcp.default-first-site-name._SITES.forestdnszones.corp.example", "A", "corp.example"},
		{"_ldap._tcp.DomainDnsZones", "A", ""},
		{"_ldap._tcp.DomainDnsZones.corp", "A", ""},

		// Not AD-specific: nothing at all, not even a first-label strip.
		{"www.google.com", "A", ""},
		{"api.github.com", "A", ""},
		{"wpad", "A", ""},
		{"dc01.corp.example", "A", ""},
		{"dc01.sevenkingdoms.local", "A", ""},
		{"Hackepeter-2.local", "A", ""},
		{"kingslanding.sevenkingdoms.local", "A", ""},
		{"_http._tcp.corp.example", "SRV", ""},
		{"_sites.corp.example", "A", ""},
		{"x._sites.corp.example", "A", ""},

		// AD-specific but with no credible domain left.
		{"_ldap._tcp", "A", ""},
		{"_ldap._tcp.workgroup", "A", ""},
		{"dc._msdcs", "A", ""},
		{"dc._msdcs.10.1.10.10", "A", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":%q,"type":%q}]}`, c.name, c.typ)
			got := FromNetintel("p", []byte(in))
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("a name that is not AD-specific must yield nothing, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			s := got[0]
			if s.Domain != c.want || s.Tier != TierInferred || s.Source != "netintel:dns" {
				t.Fatalf("sighting = %+v", s)
			}
			if s.DCHost != "" || s.DCPort != 0 {
				t.Fatalf("a name with no SRV target does not name a DC: %+v", s)
			}
		})
	}
}

func TestDCLocatorSRVRecordsResolveToTheirDomain(t *testing.T) {
	// The records a real domain's traffic is full of: the plain domain-wide
	// locator, and the site-scoped one. Both are SRV answers with a target,
	// so both are proof of the DC as well as the domain.
	for _, name := range []string{
		"_ldap._tcp.dc._msdcs.sevenkingdoms.local",
		"_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.sevenkingdoms.local",
		"_kerberos._tcp.dc._msdcs.sevenkingdoms.local",
	} {
		t.Run(name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV","srv_target":"kingslanding.sevenkingdoms.local:389"}]}`, name)
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			if got[0].Domain != "sevenkingdoms.local" || got[0].Tier != TierSRV || got[0].Source != "netintel:srv" ||
				got[0].DCHost != "kingslanding.sevenkingdoms.local" || got[0].DCPort != 389 {
				t.Fatalf("sighting = %+v", got[0])
			}
		})
	}
}

func TestZonePartitionLocatorsResolveToTheRealDomainAtTheSRVTier(t *testing.T) {
	// With an answer these used to arrive at TierSRV as domaindnszones.<d>:
	// a node for something that is not a domain, beside the real one.
	for _, name := range []string{
		"_ldap._tcp.DomainDnsZones.sevenkingdoms.local",
		"_ldap._tcp.ForestDnsZones.sevenkingdoms.local",
		"_ldap._tcp.default-first-site-name._sites.DomainDnsZones.sevenkingdoms.local",
		"_ldap._tcp.Default-First-Site-Name._sites.ForestDnsZones.sevenkingdoms.local",
		"_LDAP._TCP.DOMAINDNSZONES.SEVENKINGDOMS.LOCAL",
	} {
		t.Run(name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV","srv_target":"kingslanding.sevenkingdoms.local:389"}]}`, name)
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			if got[0].Domain != "sevenkingdoms.local" || got[0].Tier != TierSRV ||
				got[0].DCHost != "kingslanding.sevenkingdoms.local" || got[0].DCPort != 389 {
				t.Fatalf("sighting = %+v", got[0])
			}
		})
	}
}

func TestEveryDCLocatorSRVWithAUsableTargetIsSRVProof(t *testing.T) {
	cases := []struct {
		name, target string
		port         int
	}{
		{"_gc._tcp.sevenkingdoms.local", "kingslanding.sevenkingdoms.local:3268", 3268},
		{"_gc._tcp.Default-First-Site-Name._sites.sevenkingdoms.local", "kingslanding.sevenkingdoms.local:3268", 3268},
		{"_kerberos._udp.sevenkingdoms.local", "kingslanding.sevenkingdoms.local:88", 88},
		{"_kpasswd._tcp.sevenkingdoms.local", "kingslanding.sevenkingdoms.local:464", 464},
		{"_kpasswd._udp.sevenkingdoms.local", "kingslanding.sevenkingdoms.local:464", 464},
		{"_GC._TCP.SEVENKINGDOMS.LOCAL", "kingslanding.sevenkingdoms.local:3268", 3268},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":%q,"type":"SRV","srv_target":%q}]}`, c.name, c.target)
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			s := got[0]
			if s.Domain != "sevenkingdoms.local" || s.Tier != TierSRV || s.Source != "netintel:srv" ||
				s.DCHost != "kingslanding.sevenkingdoms.local" || s.DCPort != c.port || !s.Directory {
				t.Fatalf("sighting = %+v", s)
			}
		})
	}
}

func TestAnotherLocatorWithoutAUsableTargetStaysInferred(t *testing.T) {
	for name, target := range map[string]string{
		"no target":         "",
		"no port":           "kingslanding.sevenkingdoms.local",
		"port not a number": "kingslanding.sevenkingdoms.local:notaport",
		"port out of range": "kingslanding.sevenkingdoms.local:70000",
		"IP literal":        "192.168.56.10:3268",
		"free text":         "not a host:3268",
	} {
		t.Run(name, func(t *testing.T) {
			in := fmt.Sprintf(`{"dns":[{"name":"_gc._tcp.sevenkingdoms.local","type":"SRV","srv_target":%q}]}`, target)
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 {
				t.Fatalf("got %+v", got)
			}
			s := got[0]
			if s.Domain != "sevenkingdoms.local" || s.Tier != TierInferred || s.Source != "netintel:dns" || s.DCHost != "" || s.DCPort != 0 {
				t.Fatalf("sighting = %+v", s)
			}
		})
	}
}

func TestDCLocatorRecordsAreParsedFromTheTextReportToo(t *testing.T) {
	text := "DNS observations:\n" +
		"  - [SRV] _ldap._tcp.dc._msdcs.sevenkingdoms.local -> kingslanding.sevenkingdoms.local:389\n" +
		"  - [SRV] _ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.sevenkingdoms.local -> kingslanding.sevenkingdoms.local:389\n" +
		"  - [A] www.google.com\n"
	got := FromNetintel("p", []byte(text))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, s := range got {
		if s.Domain != "sevenkingdoms.local" || s.Tier != TierSRV || s.DCPort != 389 {
			t.Fatalf("sighting = %+v", s)
		}
	}
}

func TestAnSRVNameOnANonSRVRecordIsOnlyEverInferred(t *testing.T) {
	// Without an SRV answer there is no target and no DC; the name alone is
	// still AD-specific, so it suggests the domain, weakly.
	in := `{"dns":[{"name":"_ldap._tcp.sevenkingdoms.local","type":"A","srv_target":"kingslanding.sevenkingdoms.local:389"}]}`
	got := FromNetintel("p", []byte(in))
	if len(got) != 1 || got[0].Tier != TierInferred || got[0].DCHost != "" || got[0].DCPort != 0 || got[0].Source != "netintel:dns" {
		t.Fatalf("got %+v", got)
	}
}

func TestNoAddressIsClaimedForADCBecauseTheObservationHasNone(t *testing.T) {
	got := FromNetintel("kali-1", readFixture(t, "netintel-goad.json"))
	if len(got) == 0 {
		t.Fatal("the fixture carries SRV records")
	}
	for _, s := range got {
		// The struct has no address field; the fixture's ARP hosts must not
		// have leaked into any string the sighting does carry.
		if strings.Contains(fmt.Sprintf("%+v", s), "192.168.56.") || strings.Contains(fmt.Sprintf("%+v", s), "08:00:27") {
			t.Fatalf("an ARP address reached a sighting: %+v", s)
		}
		if s.VLAN != 10 {
			t.Fatalf("VLAN = %d, want the observing segment's 10", s.VLAN)
		}
		if !strings.Contains(s.Evidence, "observing peer's segment") || !strings.Contains(s.Evidence, "not the DC") {
			t.Fatalf("a VLAN must be disclaimed as the observer's segment: %q", s.Evidence)
		}
	}
}

func TestNoVLANIsGuessedWhenTheSourcesDisagree(t *testing.T) {
	cases := map[string]string{
		"two tagged VLANs on a trunk": `"vlans":[{"id":10,"frames":1,"source":"kernel"},{"id":20,"frames":1,"source":"kernel"}]`,
		"CDP disagrees with a tag":    `"vlans":[{"id":10,"frames":1,"source":"kernel"}],"cdp_neighbors":[{"native_vlan":99}]`,
		"no VLAN source at all":       `"arp_hosts":[{"ip":"192.168.56.10","mac":"08:00:27:11:22:01"}]`,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			in := `{` + extra + `,"dns":[{"name":"_ldap._tcp.corp.example","type":"SRV","srv_target":"dc01.corp.example:389"}]}`
			got := FromNetintel("p", []byte(in))
			if len(got) != 1 || got[0].VLAN != 0 || strings.Contains(got[0].Evidence, "VLAN") {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestACDPNativeVLANAloneIsEnoughForTheVLAN(t *testing.T) {
	in := `{"cdp_neighbors":[{"native_vlan":30}],"dns":[{"name":"dc._msdcs.corp.example","type":"A"}]}`
	got := FromNetintel("p", []byte(in))
	if len(got) != 1 || got[0].VLAN != 30 || !strings.Contains(got[0].Evidence, "observing peer's segment") {
		t.Fatalf("got %+v", got)
	}
}

func TestGarbageInProducesNothingRatherThanAPanic(t *testing.T) {
	blob := make([]byte, 2<<20)
	rand.New(rand.NewSource(1)).Read(blob)
	for name, in := range map[string][]byte{
		"nil":             nil,
		"empty":           {},
		"open brace":      []byte("{"),
		"null":            []byte("null"),
		"an array":        []byte("[1,2,3]"),
		"wrong types":     []byte(`{"dns":"nope","vlans":7}`),
		"random 2 MiB":    blob,
		"binary then SRV": append([]byte{0, 0xff, 0xfe}, []byte("\n  - [SRV] x")...),
	} {
		if got := FromNetintel("p", in); len(got) != 0 {
			t.Errorf("%s produced %+v", name, got)
		}
	}
}

func TestOnlyTheFirstMebibyteIsScanned(t *testing.T) {
	// A report padded past the cap: the SRV line sits after it, so it must
	// not be read. Mirrors controller autoLootMaxOutput.
	pad := strings.Repeat("x", maxReportBytes)
	text := "DNS observations:\n" + pad + "\n  - [SRV] _ldap._tcp.corp.example -> dc01.corp.example:389\n"
	if got := FromNetintel("p", []byte(text)); len(got) != 0 {
		t.Fatalf("read past the cap: %+v", got)
	}
}

// TestTheParserReadsWhatNetintelReallyEmits closes the tag-drift hole. The
// parser carries its own copy of the JSON tags (it must not import the
// Linux-gated capture package); this test, and only this test, imports the real
// types, so renaming a tag or changing the text line upstream fails here rather
// than silently finding nothing.
func TestTheParserReadsWhatNetintelReallyEmits(t *testing.T) {
	rep := netintel.Report{
		Interface: "eth0",
		Duration:  "35s",
		Frames:    4812,
		CDP:       []netintel.CDPNeighbor{{DeviceID: "sw-core-1", NativeVLAN: 10, IsSwitch: true}},
		VLANs:     []netintel.VLANSighting{{ID: 10, Frames: 311, Source: "kernel"}},
		Hosts:     []netintel.ARPHost{{IP: "192.168.56.10", MAC: "08:00:27:11:22:01", VLAN: 10}},
		DNS: []netintel.DNSObservation{
			{Name: "_ldap._tcp.sevenkingdoms.local", Type: "SRV", SRVTarget: "kingslanding.sevenkingdoms.local:389"},
			{Name: "www.google.com", Type: "A"},
		},
	}

	check := func(t *testing.T, got []Sighting, wantVLAN int) {
		t.Helper()
		if len(got) != 1 {
			t.Fatalf("want exactly the SRV sighting, got %+v", got)
		}
		s := got[0]
		if s.Domain != "sevenkingdoms.local" || s.DCHost != "kingslanding.sevenkingdoms.local" || s.DCPort != 389 ||
			s.Tier != TierSRV || s.Source != "netintel:srv" || s.VLAN != wantVLAN {
			t.Fatalf("sighting = %+v", s)
		}
	}

	t.Run("json", func(t *testing.T) {
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		check(t, FromNetintel("kali-1", b), 10)
	})
	t.Run("text", func(t *testing.T) {
		check(t, FromNetintel("kali-1", []byte(rep.String())), 0)
	})
}

func TestAnADSpecificLocalNameReachesTheGraphAtTheInferredTier(t *testing.T) {
	// The GOAD lab's real case: an AD-specific .local name observed with no
	// SRV answer. Nothing in the report is a proof tier, yet the name can only
	// be a directory, so the store must keep it, weakly.
	in := `{"dns":[{"name":"dc._msdcs.sevenkingdoms.local","type":"A"}]}`
	s := NewStore()
	if n := s.Add(FromNetintel("peer", []byte(in))...); n != 1 {
		t.Fatalf("Add kept %d, want 1", n)
	}
	ds := s.Domains()
	if len(ds) != 1 || ds[0].Domain != "sevenkingdoms.local" || ds[0].Tier != TierInferred || ds[0].DCHost != "" {
		t.Fatalf("domains = %+v", ds)
	}
}

func TestTheMDNSGuardStillRefusesAnUnmarkedInferredLocalName(t *testing.T) {
	s := NewStore()
	n := s.Add(Sighting{Domain: "sevenkingdoms.local", Tier: TierInferred, Source: "netintel:dns", Peer: "p", Seen: t0})
	if n != 0 || len(s.Domains()) != 0 {
		t.Fatalf("an inferred .local with no Directory mark was kept: n=%d %+v", n, s.Domains())
	}
}

func TestTheDirectoryMarkNeverRescuesANameThatIsNotADomain(t *testing.T) {
	s := NewStore()
	for _, d := range []string{"WORKGROUP", "10.1.10.10", "", "corp_x.local"} {
		if n := s.Add(Sighting{Domain: d, Tier: TierInferred, Directory: true, Source: "netintel:dns", Peer: "p", Seen: t0}); n != 0 {
			t.Errorf("Directory sighting for %q was kept", d)
		}
	}
	if len(s.Domains()) != 0 {
		t.Fatalf("domains = %+v", s.Domains())
	}
}

func TestEverySightingFromAnADSpecificNameIsMarkedDirectoryAndFromInfoIsNot(t *testing.T) {
	fromFixture := FromNetintel("p", readFixture(t, "netintel-goad.json"))
	if len(fromFixture) != 2 {
		t.Fatalf("the fixture carries two SRV records, got %+v", fromFixture)
	}
	for _, s := range fromFixture {
		if !s.Directory {
			t.Errorf("SRV-path sighting not marked Directory: %+v", s)
		}
	}

	inferred := FromNetintel("p", []byte(`{"dns":[{"name":"dc._msdcs.corp.example","type":"A"}]}`))
	if len(inferred) != 1 || inferred[0].Tier != TierInferred {
		t.Fatalf("want one inferred sighting, got %+v", inferred)
	}
	for _, s := range inferred {
		if !s.Directory {
			t.Errorf("inference-path sighting not marked Directory: %+v", s)
		}
	}

	joined := FromInfo("p", "Domain:    corp.local (netapi32)\n")
	if len(joined) != 1 {
		t.Fatalf("want one joined sighting, got %+v", joined)
	}
	for _, s := range joined {
		if s.Directory {
			t.Errorf("a join artifact is proof through its tier, not the mark: %+v", s)
		}
	}
}
