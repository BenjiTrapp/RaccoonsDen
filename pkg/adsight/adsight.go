// Package adsight remembers the Active Directory domains the mesh has noticed
// without anyone asking a domain controller, and hands the console one graph
// node per domain.
//
// WHY A PACKAGE AND NOT A HANDLER. The interesting part is not drawing the
// node, it is deciding what is allowed to become one. A domain name arrives
// from a join artifact, from an SRV record someone else's resolver asked for,
// or from a guess about a hostname; the rule that tells those apart, and the
// merge that keeps the strongest claim per field, are pure functions over data
// that arrived from elsewhere. That is the only shape in which they can be
// tested without a mesh. The same split pkg/adgraph uses.
//
// WHY IN RAM. A sighting is a claim, not a fact: nothing here re-checks it, so
// a copy that survived a restart would present a stale claim as if it were
// still true. Losing it costs one more observation. And the store holds no
// credential — a domain name, a DC name and the peer that saw them, nothing
// that opens a door.
package adsight

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxSightingsPerDomain bounds the evidence kept for one domain. A chatty
// segment can observe the same domain thousands of times; the newest few say
// everything the first thousand did.
const MaxSightingsPerDomain = 32

// Tier says how a domain came to be believed. It is the whole of the honesty
// the graph can offer, so the vocabulary is closed: anything else is rejected
// rather than rendered as a tier nobody can interpret.
type Tier string

const (
	TierJoined   Tier = "joined"   // a host that is a member said so
	TierSRV      Tier = "srv"      // a DC advertised itself in an SRV record
	TierArtifact Tier = "artifact" // a file or log mentioned it
	TierInferred Tier = "inferred" // worked out from a name; the weakest claim
)

// Rank orders the tiers for merging. An unknown tier is 0, below every real
// one, so it can never win a field.
func (t Tier) Rank() int {
	switch t {
	case TierJoined:
		return 4
	case TierSRV:
		return 3
	case TierArtifact:
		return 2
	case TierInferred:
		return 1
	}
	return 0
}

// Sighting is one observation of a domain by one peer.
//
// THERE IS NO IP OR MAC FIELD, deliberately. The observation this is built from
// carries a name and a record type but no address; an address here would be a
// guess dressed as evidence.
type Sighting struct {
	Domain   string    `json:"domain"`
	Realm    string    `json:"realm,omitempty"`
	DCHost   string    `json:"dc_host,omitempty"`
	DCPort   int       `json:"dc_port,omitempty"`
	VLAN     int       `json:"vlan,omitempty"`
	Tier     Tier      `json:"tier"`
	Source   string    `json:"source"`
	Peer     string    `json:"peer"`
	Seen     time.Time `json:"seen"`
	Evidence string    `json:"evidence,omitempty"`

	// Directory means the name came from a record only a directory emits (an
	// _msdcs or _ldap._tcp name), so it cannot be an mDNS name such as
	// Hackepeter-2.local. That is a different question from Tier: the tier says
	// how strong the evidence is, this says whether the name is a directory
	// name at all. It is what lets a weak (inferred) sighting of
	// sevenkingdoms.local past the .local guard.
	Directory bool `json:"directory,omitempty"`
}

// Domain is everything known about one domain, merged from its sightings.
type Domain struct {
	Domain    string     `json:"domain"`
	Realm     string     `json:"realm,omitempty"`
	Tier      Tier       `json:"tier"`
	DCHost    string     `json:"dc_host,omitempty"`
	DCPort    int        `json:"dc_port,omitempty"`
	VLAN      int        `json:"vlan,omitempty"`
	Observers []string   `json:"observers"`
	Sightings []Sighting `json:"sightings"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
}

// Node is what the console draws: one per domain.
type Node struct {
	ID        string   `json:"id"`    // "ad:<domain>"
	Label     string   `json:"label"` // the domain
	Kind      string   `json:"kind"`  // always "ad"
	Tier      Tier     `json:"tier"`
	Sub       string   `json:"sub,omitempty"` // "dc01.corp.local:389" when known
	Observers []string `json:"observers"`
}

// Edge joins an observing peer to the domain it saw.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// CredibleDomain decides whether raw is a name worth drawing, and returns it in
// the one canonical form (lower case, no trailing dot) the store keys on.
//
// fromProof is true when the caller's evidence is a join artifact or an SRV
// record, false when the domain was inferred.
//
// THE .local RULE IS THE POINT. corp.local is a real AD domain, and
// Hackepeter-2.local is a Mac announcing itself over mDNS; by spelling they
// are the same thing. Only a proof can tell them apart, so an inference that
// ends in .local is refused rather than allowed to invent a domain that does
// not exist.
//
// A single label (WORKGROUP, a NetBIOS answer) and an IP literal are refused
// whatever the proof: neither is a DNS domain.
func CredibleDomain(raw string, fromProof bool) (string, bool) {
	d := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if d == "" || len(d) > 253 {
		return "", false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !hostnameLabel(l) {
			return "", false
		}
	}
	// 10.1.10.10 passes the label rules; a top-level label with no letter is
	// how it is recognised. No real TLD is all digits.
	if allDigits(labels[len(labels)-1]) {
		return "", false
	}
	d = strings.ToLower(d)
	if strings.HasSuffix(d, ".local") && !fromProof {
		return "", false
	}
	return d, true
}

// hostnameLabel is the RFC 1123 label. Checked on the raw bytes, before
// lower-casing, because lower-casing is Unicode-aware and would turn a Kelvin
// sign into a plain "k".
func hostnameLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// entry is a Domain plus the tier each merged field was last set at. A field is
// only replaced by a claim at least as strong as the one that set it, so a
// weak inference arriving late cannot overwrite what a join artifact said.
type entry struct {
	d         Domain
	dcRank    int
	realmRank int
	vlanRank  int
}

// Store merges sightings into one entry per domain.
type Store struct {
	mu      sync.Mutex
	domains map[string]*entry
}

func NewStore() *Store {
	return &Store{domains: map[string]*entry{}}
}

// Add records the sightings that pass CredibleDomain and carry a known tier,
// and returns how many were kept. The rest are dropped without complaint: a
// workgroup answer is an observation, just not of a domain.
//
// A name is judged as a proof when its tier is a proof tier OR the sighting is
// marked Directory: the tier says how strong the evidence is, Directory says
// the name is a directory name and so cannot be mDNS. Directory never rescues a
// name that is still not a credible domain.
func (s *Store) Add(in ...Sighting) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	kept := 0
	for _, sg := range in {
		rank := sg.Tier.Rank()
		if rank == 0 {
			continue
		}
		proof := sg.Tier == TierJoined || sg.Tier == TierSRV || sg.Tier == TierArtifact || sg.Directory
		name, ok := CredibleDomain(sg.Domain, proof)
		if !ok {
			continue
		}
		sg.Domain = name

		e := s.domains[name]
		if e == nil {
			e = &entry{d: Domain{Domain: name, Tier: sg.Tier, FirstSeen: sg.Seen, LastSeen: sg.Seen}}
			s.domains[name] = e
		}
		e.merge(sg, rank)
		kept++
	}
	return kept
}

func (e *entry) merge(sg Sighting, rank int) {
	d := &e.d
	if rank > d.Tier.Rank() {
		d.Tier = sg.Tier
	}

	// The port belongs to the host: it is replaced with it, and a port with no
	// host is not recorded. The same host seen again without a port keeps the
	// port it had.
	if sg.DCHost != "" {
		switch {
		case strings.EqualFold(sg.DCHost, d.DCHost):
			if sg.DCPort != 0 && (d.DCPort == 0 || rank >= e.dcRank) {
				d.DCPort = sg.DCPort
			}
			e.dcRank = max(e.dcRank, rank)
		case rank >= e.dcRank:
			d.DCHost, d.DCPort = sg.DCHost, sg.DCPort
			e.dcRank = rank
		}
	}
	if sg.Realm != "" && rank >= e.realmRank {
		d.Realm, e.realmRank = sg.Realm, rank
	}
	if sg.VLAN != 0 && rank >= e.vlanRank {
		d.VLAN, e.vlanRank = sg.VLAN, rank
	}

	if sg.Peer != "" {
		i := sort.SearchStrings(d.Observers, sg.Peer)
		if i == len(d.Observers) || d.Observers[i] != sg.Peer {
			d.Observers = append(d.Observers, "")
			copy(d.Observers[i+1:], d.Observers[i:])
			d.Observers[i] = sg.Peer
		}
	}

	if sg.Seen.Before(d.FirstSeen) || len(d.Sightings) == 0 {
		d.FirstSeen = sg.Seen
	}
	if sg.Seen.After(d.LastSeen) || len(d.Sightings) == 0 {
		d.LastSeen = sg.Seen
	}
	d.Sightings = append(d.Sightings, sg)
	sort.SliceStable(d.Sightings, func(i, j int) bool { return d.Sightings[i].Seen.Before(d.Sightings[j].Seen) })
	if over := len(d.Sightings) - MaxSightingsPerDomain; over > 0 {
		d.Sightings = append([]Sighting(nil), d.Sightings[over:]...)
	}
}

// Domains returns a copy, sorted by domain, that shares no memory with the
// store: the console serialises it, and nothing it does to it may reach back.
func (s *Store) Domains() []Domain {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Domain, 0, len(s.domains))
	for _, e := range s.domains {
		d := e.d
		d.Observers = append([]string{}, d.Observers...)
		d.Sightings = append([]Sighting{}, d.Sightings...)
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

// Graph is one node per domain and one edge per peer that saw it. The slices
// are never nil, so an empty store serialises as [] and not null.
func (s *Store) Graph() Graph {
	g := Graph{Nodes: []Node{}, Edges: []Edge{}}
	for _, d := range s.Domains() {
		id := "ad:" + d.Domain
		sub := d.DCHost
		if sub != "" && d.DCPort != 0 {
			sub += ":" + strconv.Itoa(d.DCPort)
		}
		g.Nodes = append(g.Nodes, Node{
			ID: id, Label: d.Domain, Kind: "ad", Tier: d.Tier, Sub: sub, Observers: d.Observers,
		})
		for _, p := range d.Observers {
			g.Edges = append(g.Edges, Edge{From: p, To: id})
		}
	}
	return g
}

// Honesty is what the console must say beside the graph, so that a node is not
// read as more than it is.
func (s *Store) Honesty() []string {
	return []string{
		"Passive: nothing was sent to the domains or their controllers to find them. They were read from what the mesh already saw — join artifacts and SRV answers, not hostnames.",
		"A sighting is a claim. The console does not re-validate it: a domain may have been renamed, decommissioned or never reachable from where you stand.",
		"The tier says how strong the claim is: joined > srv > artifact > inferred. An inferred domain is a guess from a name.",
		"info and netintel are still host-side actions an EDR can see: the peer that ran them is touched, even though nothing reached the domain.",
		"macOS peers cannot answer the join question. A macOS peer that reports no domain has told you nothing: absence of evidence, not evidence of absence.",
		"The list is held in memory only and is lost on restart.",
	}
}

// FromInfo reads the domain an `info` reply names, if it names one.
//
// The line is `Domain:    <name> (<how>)`, where how says what the peer read it
// from: netapi32 is the Windows join itself (TierJoined); krb5, sssd and samba
// are Linux config files that mention a domain (TierArtifact). Any other how is
// a source this code has no tier for, so it yields nothing rather than a claim
// of unknown strength.
//
// A MISSING OR EMPTY LINE PRODUCES NOTHING. The peer leaving it out means it
// could not tell, not that it is not joined; a node drawn from that would be a
// domain nobody saw.
//
// THE HOSTNAME LINE IS NEVER READ. Hackepeter-2.local is a Mac announcing
// itself over mDNS, and a domain derived from it would not exist.
//
// The key is matched the way /api/node-details matches it: case-insensitively,
// on the first colon. The reply comes from a peer, so the name still goes
// through CredibleDomain. Evidence is the trimmed line, nothing more.
func FromInfo(peer, out string) []Sighting {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		key, val, found := strings.Cut(line, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "domain") {
			continue
		}
		// Only the first Domain line counts; a reply has one.
		return sightingFromDomainLine(peer, line, strings.TrimSpace(val))
	}
	return nil
}

func sightingFromDomainLine(peer, line, val string) []Sighting {
	open := strings.LastIndex(val, "(")
	if open < 0 || !strings.HasSuffix(val, ")") {
		return nil
	}
	how := strings.TrimSpace(val[open+1 : len(val)-1])
	var tier Tier
	switch how {
	case "netapi32":
		tier = TierJoined
	case "krb5", "sssd", "samba":
		tier = TierArtifact
	default:
		return nil
	}
	name, ok := CredibleDomain(val[:open], true)
	if !ok {
		return nil
	}
	return []Sighting{{
		Domain:   name,
		Tier:     tier,
		Source:   "info:" + how,
		Peer:     peer,
		Seen:     time.Now().UTC(),
		Evidence: line,
	}}
}

// maxReportBytes bounds the netintel report scanned. It mirrors
// autoLootMaxOutput in the controller: the report arrives from a peer, and a
// 50 MiB blob must cost a slice, not a parse.
const maxReportBytes = 1 << 20

// netintelReport mirrors only the fields of netintel.Report this package reads
// (pkg/netintel/netintel.go). The capture package is not something a pure
// parser should link against (its capture half is Linux-only), so the tags are
// copied, not shared. TestTheParserReadsWhatNetintelReallyEmits imports the
// real types and is what notices if netintel renames one.
type netintelReport struct {
	DNS []struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		SRVTarget string `json:"srv_target"`
	} `json:"dns"`
	VLANs []struct {
		ID int `json:"id"`
	} `json:"vlans"`
	CDP []struct {
		NativeVLAN int `json:"native_vlan"`
	} `json:"cdp_neighbors"`
}

// srvPrefixes are the service records that only a domain controller answers.
var srvPrefixes = []string{"_ldap._tcp.", "_kerberos._tcp."}

// dnsObs is one DNS observation, whichever form it was read from.
type dnsObs struct{ name, typ, target string }

// FromNetintel reads the DNS observations in a netintel report and returns what
// they say about domains. Nothing here transmits anything; it reads a report
// somebody already has.
//
// TWO INPUT FORMS. JSON is preferred, but an operator who types a bare
// `netintel` gets the text report, so a parser that only spoke JSON would find
// nothing in the common case. When the bytes are not JSON the DNS section of
// the text is scanned instead.
//
// AN SRV ANSWER IS PROOF, AN SRV QUESTION IS NOT. _ldap._tcp.<d> and
// _kerberos._tcp.<d> are answered by domain controllers, so an answered one
// makes <d> a domain (TierSRV) and the target a DC. netintel also records the
// QUESTION, with an empty srv_target; nobody answered it, so it is TierInferred
// with no DC, exactly like a _gc question. The port is split off the target's
// last colon and kept only when it is 1-65535: a malformed target names a host,
// never an invented port, and a target that is not a host name (an IP literal,
// free text) names no DC. The other locators (_gc, _kpasswd, _kerberos._udp)
// count as SRV proof only when the answer carries a usable host and port.
//
// AN AD-SPECIFIC NAME IS A GUESS, EVERYTHING ELSE IS SILENCE. A name that is
// AD by construction (anything under _msdcs, or one led by an AD service label
// such as _ldap._tcp, _kerberos._udp, _gc) names a domain even without an SRV
// target: dc._msdcs.corp.example suggests corp.example at TierInferred, with no
// DC claimed. An ordinary host name suggests nothing at all. www.google.com is
// not a domain controller's domain, and a node drawn from it would be exactly
// the invention this package exists to refuse; dc01.corp.example is a host, not
// evidence of AD, so it too yields nothing.
//
// TIER AND PROOF ARE DIFFERENT QUESTIONS. The tier says how strong the
// evidence is: a name seen in traffic with no target is weak, so Inferred.
// fromProof says whether the name is a directory name rather than mDNS: an
// _msdcs or _ldap._tcp name is never Bonjour, so the .local guard (which exists
// to stop Hackepeter-2.local becoming a domain) does not apply and
// dc._msdcs.sevenkingdoms.local yields sevenkingdoms.local.
//
// NO ADDRESS IS CLAIMED, EVER. A DNS observation carries a name and a type but
// no address, so there is nothing to join an ARP host to a DC on, and
// Sighting has nowhere to put one. arp_hosts is not read.
//
// THE VLAN, WHEN PRESENT, IS THE OBSERVER'S. It is read from the VLAN and CDP
// sections and used only when they name exactly one VLAN; the Evidence says
// the VLAN describes the segment of the peer that ran the capture, not the DC,
// which may be anywhere. Two VLANs on a trunk mean none is claimed.
//
// Garbage, an empty report and a report with no DNS section all produce
// nothing.
func FromNetintel(peer string, report []byte) []Sighting {
	if len(report) > maxReportBytes {
		report = report[:maxReportBytes]
	}

	var obs []dnsObs
	vlan := 0
	var rep netintelReport
	if err := json.Unmarshal(report, &rep); err == nil {
		for _, d := range rep.DNS {
			obs = append(obs, dnsObs{d.Name, d.Type, d.SRVTarget})
		}
		vlan = observerVLAN(rep)
	} else {
		obs = scanTextDNS(string(report))
	}

	now := time.Now().UTC()
	var out []Sighting
	for _, o := range obs {
		sg, ok := sightingFromDNS(o)
		if !ok {
			continue
		}
		sg.Peer, sg.Seen = peer, now
		if vlan != 0 {
			sg.VLAN = vlan
			sg.Evidence += fmt.Sprintf("; VLAN %d is the observing peer's segment, not the DC's", vlan)
		}
		out = append(out, sg)
	}
	return out
}

func sightingFromDNS(o dnsObs) (Sighting, bool) {
	name := strings.TrimSpace(o.name)
	dom, ok := adDomain(name)
	if !ok {
		return Sighting{}, false
	}

	// AN SRV SIGHTING NEEDS AN ANSWER. netintel records DNS questions as well
	// as answers, and a question is {name, type} with an empty srv_target: an
	// off-VPN laptop looking for its corporate domain, a typo and a name that
	// NXDOMAINs all produce one, and nobody replied to any of them. Tier srv
	// says a DC advertised itself, so a question must never reach it.
	//
	// Once something DID answer, two prefixes are proof of a DC whatever the
	// target looks like (the answer is malformed, not absent: the host and port
	// are filled only where usable). The other locators (_gc, _kpasswd,
	// _kerberos._udp) need an answer with a usable host AND port.
	if strings.EqualFold(strings.TrimSpace(o.typ), "SRV") && strings.TrimSpace(o.target) != "" {
		host, port := splitSRVTarget(o.target)
		if hasSRVPrefix(name) || (isDCLocator(name) && host != "" && port != 0) {
			return srvSighting(dom, name, o.target, host, port), true
		}
	}

	// AN AD-SPECIFIC NAME WITHOUT AN SRV ANSWER IS INFERRED, WITH NO DC. That
	// includes an _ldap._tcp.<d> question and the name on a non-SRV record:
	// somebody looked for a directory, but nothing answered, so no host or port
	// is claimed. Do not "fix" it into TierSRV.
	return Sighting{
		Domain:    dom,
		Tier:      TierInferred,
		Source:    "netintel:dns",
		Evidence:  fmt.Sprintf("DNS [%s] %s", clip(strings.TrimSpace(o.typ)), clip(name)),
		Directory: true,
	}, true
}

func srvSighting(dom, name, target, host string, port int) Sighting {
	return Sighting{
		Domain:    dom,
		DCHost:    host,
		DCPort:    port,
		Tier:      TierSRV,
		Source:    "netintel:srv",
		Evidence:  strings.TrimSpace(fmt.Sprintf("SRV %s -> %s", clip(name), clip(strings.TrimSpace(target)))),
		Directory: true,
	}
}

// isDCLocator is true for the SRV names a domain controller answers: the AD
// locator services over _tcp or _udp. _kerberos-master is left out; it is an
// MIT realm record, not something that names an AD DC.
func isDCLocator(name string) bool {
	l := strings.Split(strings.ToLower(name), ".")
	if len(l) < 3 || (l[1] != "_tcp" && l[1] != "_udp") {
		return false
	}
	switch l[0] {
	case "_ldap", "_kerberos", "_kpasswd", "_gc":
		return true
	}
	return false
}

func hasSRVPrefix(name string) bool {
	for _, pre := range srvPrefixes {
		if len(name) > len(pre) && strings.EqualFold(name[:len(pre)], pre) {
			return true
		}
	}
	return false
}

// adServiceLabels are the leading labels only a directory service answers to.
var adServiceLabels = map[string]bool{
	"_ldap": true, "_kerberos": true, "_kpasswd": true, "_gc": true, "_kerberos-master": true,
}

// adDomain returns the domain an AD-specific name belongs to, and false for any
// name that is not AD-specific (or whose remainder is not a credible domain).
//
// It strips, in order, the leading service label with its optional _tcp/_udp,
// a <site>._sites. infix, a DomainDnsZones/ForestDnsZones partition label, and
// everything up to and including _msdcs (which covers dc/pdc/gc/domains._msdcs
// and a plain _msdcs). What remains goes through
// CredibleDomain with fromProof true: see FromNetintel for why.
func adDomain(name string) (string, bool) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	labels := strings.Split(strings.ToLower(name), ".")
	orig := strings.Split(name, ".")
	i := 0

	service := false
	if adServiceLabels[labels[i]] {
		service = true
		i++
		if i < len(labels) && (labels[i] == "_tcp" || labels[i] == "_udp") {
			i++
		}
	}

	msdcs := -1
	for j := i; j < len(labels); j++ {
		if labels[j] == "_msdcs" {
			msdcs = j
			break
		}
	}
	switch {
	case msdcs >= 0:
		i = msdcs + 1
	case service:
		if i+1 < len(labels) && labels[i+1] == "_sites" {
			i += 2
		}
		// DomainDnsZones / ForestDnsZones are application partitions of the
		// domain, located by ordinary DC-locator queries. They are not
		// domains: leaving the label on would draw domaindnszones.<d> beside
		// the real node.
		if i+1 < len(labels) && (labels[i] == "domaindnszones" || labels[i] == "forestdnszones") {
			i++
		}
	default:
		return "", false
	}
	if i >= len(labels) {
		return "", false
	}
	return CredibleDomain(strings.Join(orig[i:], "."), true)
}

// splitSRVTarget splits host:port on the LAST colon. The host must be a host
// name; an IP literal is refused because naming a DC by address is exactly the
// claim this package does not make. The port is returned only when it parses
// into 1-65535.
func splitSRVTarget(target string) (string, int) {
	target = strings.TrimSpace(target)
	host, portStr := target, ""
	if i := strings.LastIndex(target, ":"); i >= 0 {
		host, portStr = target[:i], target[i+1:]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return "", 0
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !hostnameLabel(l) {
			return "", 0
		}
	}
	if allDigits(labels[len(labels)-1]) {
		return "", 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		port = 0
	}
	return host, port
}

// observerVLAN is the one VLAN the report names, or 0 when it names none or
// more than one. Guessing between two would put a segment on a node that is
// not in it.
func observerVLAN(r netintelReport) int {
	seen := map[int]bool{}
	for _, v := range r.VLANs {
		if v.ID > 0 && v.ID <= 4094 {
			seen[v.ID] = true
		}
	}
	for _, c := range r.CDP {
		if c.NativeVLAN > 0 && c.NativeVLAN <= 4094 {
			seen[c.NativeVLAN] = true
		}
	}
	if len(seen) != 1 {
		return 0
	}
	for id := range seen {
		return id
	}
	return 0
}

// scanTextDNS reads the lines of the "DNS observations:" section of the text
// report: `  - [SRV] <name> -> <host:port>` and `  - [A] <name>`. Lines outside
// that section are ignored, because a neighbour's name in another section is
// not a DNS answer.
func scanTextDNS(text string) []dnsObs {
	var obs []dnsObs
	in := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "DNS observations:":
			in = true
			continue
		case line == "":
			in = false
			continue
		case !in:
			continue
		}
		rest, ok := strings.CutPrefix(line, "- [")
		if !ok {
			continue
		}
		typ, rest, ok := strings.Cut(rest, "]")
		if !ok {
			continue
		}
		name, target, _ := strings.Cut(rest, " -> ")
		obs = append(obs, dnsObs{strings.TrimSpace(name), typ, strings.TrimSpace(target)})
	}
	return obs
}

// clip keeps a peer-supplied string from bloating Evidence.
func clip(s string) string {
	const max = 255
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
