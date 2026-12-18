package osint

// BGP / ASN analysis. Given an AS number, an IP, or a prefix, this builds a
// rich routing picture from KEYLESS public routing databases plus a set of
// looking-glass deep links. Two JSON sources, cross-referenced:
//
//   bgpview.io  — AS overview (name / org / country / RIR / abuse+email
//                 contacts / owner address), announced prefixes (v4 + v6),
//                 peers / upstreams / downstreams, and IX presence.
//   RIPEstat    — RIPE RIS route-collector "looking glass" for a prefix (the
//                 real BGP route view: which RRC collectors see it, the AS
//                 paths, next-hops and communities), plus a cross-source
//                 holder / announced check.
//
// Everything here is PASSIVE — it reads public routing databases; nothing is
// announced, injected, or probed. Egress is direct from the operator host, the
// same posture (and banner) as the rest of pkg/osint. No keys. The HTML looking
// glasses the operator asked for (bgp.he.net, bgp.tools, belwue, PeeringDB) are
// returned as LINKS to open in the operator's OWN browser — never fetched
// server-side (their attribution, not ours).

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	bgpviewAPI  = "https://api.bgpview.io"
	ripestatAPI = "https://stat.ripe.net/data"

	// Guards so a huge transit AS can't blow up the response / graph. Truncation
	// is reported honestly (Note / per-list caps), never silent.
	bgpMaxPeers  = 150
	bgpMaxPrefix = 400
	bgpMaxLGRows = 80
)

// BGPPrefix is one announced prefix (v4 or v6) with its covering parent.
type BGPPrefix struct {
	Prefix      string `json:"prefix"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Country     string `json:"country,omitempty"`
	Parent      string `json:"parent,omitempty"`
	IsV6        bool   `json:"isV6"`
}

// BGPNeighbour is a peer / upstream / downstream AS.
type BGPNeighbour struct {
	ASN         int    `json:"asn"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Country     string `json:"country,omitempty"`
	Rel         string `json:"rel"` // "peer" | "upstream" | "downstream"
	IsV6        bool   `json:"isV6"`
}

// BGPIX is one internet-exchange presence.
type BGPIX struct {
	Name     string `json:"name"`
	NameFull string `json:"nameFull,omitempty"`
	Country  string `json:"country,omitempty"`
	City     string `json:"city,omitempty"`
	IPv4     string `json:"ipv4,omitempty"`
	IPv6     string `json:"ipv6,omitempty"`
	SpeedMbs int    `json:"speed,omitempty"`
}

// LGRoute is one route as seen by a RIPE RIS route collector — the looking-glass
// row: which collector/peer saw the prefix, via which AS path.
type LGRoute struct {
	Collector   string   `json:"collector"`
	Peer        string   `json:"peer,omitempty"`
	ASPath      string   `json:"asPath,omitempty"`
	Origin      string   `json:"origin,omitempty"`
	NextHop     string   `json:"nextHop,omitempty"`
	Communities []string `json:"communities,omitempty"`
	LastUpdate  string   `json:"lastUpdate,omitempty"`
}

// BGPLink is a looking-glass / routing deep link to open in the operator's own
// browser.
type BGPLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
	Note  string `json:"note,omitempty"`
}

// BGPResult is the aggregated routing view returned to the UI.
type BGPResult struct {
	Query   string `json:"query"`
	Kind    string `json:"kind"` // "asn" | "ip" | "prefix"
	ASN     int    `json:"asn,omitempty"`
	ASName  string `json:"asName,omitempty"`
	Holder  string `json:"holder,omitempty"` // RIPEstat cross-source holder
	Desc    string `json:"desc,omitempty"`
	Country string `json:"country,omitempty"`
	RIR     string `json:"rir,omitempty"`
	Website string `json:"website,omitempty"`

	Allocated    string   `json:"allocated,omitempty"`
	TrafficRatio string   `json:"trafficRatio,omitempty"`
	TrafficEst   string   `json:"trafficEst,omitempty"`
	OwnerAddress []string `json:"ownerAddress,omitempty"`
	Abuse        []string `json:"abuse,omitempty"`
	Emails       []string `json:"emails,omitempty"`

	Prefixes4 []BGPPrefix `json:"prefixes4,omitempty"`
	Prefixes6 []BGPPrefix `json:"prefixes6,omitempty"`
	PrefixCap bool        `json:"prefixCap,omitempty"`

	Upstreams   []BGPNeighbour `json:"upstreams,omitempty"`
	Downstreams []BGPNeighbour `json:"downstreams,omitempty"`
	Peers       []BGPNeighbour `json:"peers,omitempty"`
	PeersTotal  int            `json:"peersTotal,omitempty"`
	PeerCap     bool           `json:"peerCap,omitempty"`
	IXs         []BGPIX        `json:"ixs,omitempty"`

	// Looking glass (RIPE RIS) for the representative prefix.
	LGPrefix     string    `json:"lgPrefix,omitempty"`
	LGRoutes     []LGRoute `json:"lgRoutes,omitempty"`
	LGCollectors int       `json:"lgCollectors,omitempty"`
	LGRowCap     bool      `json:"lgRowCap,omitempty"`

	// For an IP / prefix query: what covered it.
	MatchedPrefix string `json:"matchedPrefix,omitempty"`
	MatchedIP     string `json:"matchedIP,omitempty"`

	Links   []BGPLink `json:"links,omitempty"`
	Sources []string  `json:"sources,omitempty"`
	Errors  []string  `json:"errors,omitempty"`
	Note    string    `json:"note,omitempty"`
}

// ParseASN extracts an AS number from a string like "AS15169", "as15169",
// "15169", or "asn 15169". Returns (0,false) if it is not an AS number.
func ParseASN(s string) (int, bool) {
	t := strings.ToLower(strings.TrimSpace(s))
	t = strings.TrimPrefix(t, "asn")
	t = strings.TrimPrefix(t, "as")
	t = strings.TrimSpace(t)
	if t == "" {
		return 0, false
	}
	n, err := strconv.Atoi(t)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// bgpviewEnvelope is the common {status, data} wrapper bgpview.io returns.
type bgpviewEnvelope struct {
	Status  string `json:"status"`
	Message string `json:"status_message"`
}

// BGP resolves query (AS number, IP, or prefix) into a routing view. An IP or a
// prefix is first mapped to its origin ASN, then the full AS analysis runs. Each
// source failure is captured in Errors (non-fatal, Honesty-Contract style).
func BGP(ctx context.Context, c *http.Client, query string) *BGPResult {
	query = strings.TrimSpace(query)
	res := &BGPResult{Query: query}

	asn, isASN := ParseASN(query)
	switch {
	case isASN:
		res.Kind = "asn"
		res.ASN = asn
	default:
		kind, err := DetectKind(query)
		if err != nil {
			res.Errors = append(res.Errors, "input must be an AS number (AS15169), an IP, or a prefix")
			return res
		}
		switch kind {
		case KindIP:
			res.Kind = "ip"
			res.MatchedIP = query
			asn = bgpASNForIP(ctx, c, query, res)
		case KindCIDR:
			res.Kind = "prefix"
			res.MatchedPrefix = query
			asn = bgpASNForPrefix(ctx, c, query, res)
		default:
			res.Errors = append(res.Errors, "BGP analysis takes an AS number, IP, or prefix — not a domain")
			return res
		}
		if asn == 0 {
			res.Note = "no origin AS found for " + query + " (not in the public routing tables, or the source was unreachable)"
			res.Links = bgpLinks(res)
			return res
		}
		res.ASN = asn
	}

	// AS overview + detail (bgpview.io), cross-checked against RIPEstat.
	bgpFetchOverview(ctx, c, asn, res)
	bgpFetchPrefixes(ctx, c, asn, res)
	bgpFetchNeighbours(ctx, c, asn, res)
	bgpFetchIXs(ctx, c, asn, res)
	bgpFetchRIPEOverview(ctx, c, asn, res)

	// RIPEstat fallback: bgpview.io has prolonged outages. If it returned nothing
	// (prefixes / neighbours), fill from RIPE RIS so the tab still works. This is
	// noted so the operator knows the source degraded rather than the AS being empty.
	if len(res.Prefixes4) == 0 && len(res.Prefixes6) == 0 {
		bgpFetchPrefixesRIPE(ctx, c, asn, res)
	}
	if len(res.Upstreams) == 0 && len(res.Downstreams) == 0 && len(res.Peers) == 0 {
		bgpFetchNeighboursRIPE(ctx, c, asn, res)
	}

	// Looking glass: pick a representative prefix, then read the RIPE RIS view.
	res.LGPrefix = bgpPickLGPrefix(res)
	if res.LGPrefix != "" {
		bgpFetchLookingGlass(ctx, c, res.LGPrefix, res)
	}

	res.Links = bgpLinks(res)
	res.Sources = []string{"bgpview.io", "RIPEstat (RIS)"}
	collapseBGPViewErrors(res)
	return res
}

// collapseBGPViewErrors folds the (often several) bgpview.io transport failures
// into a single honest note when that provider is down, so the UI does not show
// five identical DNS errors. RIPEstat-sourced fields still populate the tab.
func collapseBGPViewErrors(res *BGPResult) {
	var kept []string
	down := false
	for _, e := range res.Errors {
		// bgpview-sourced failures are tagged either by the "bgpview " prefix the
		// fetch helpers add (HTTP-status errors carry no URL) or, for transport /
		// DNS errors, by the host itself.
		if strings.HasPrefix(e, "bgpview ") || strings.Contains(e, "bgpview.io") {
			down = true
			continue
		}
		kept = append(kept, e)
	}
	if down {
		kept = append(kept, "bgpview.io unavailable — used RIPEstat (RIS) instead; some fields (RIR, AS names on neighbours, IX list) may be sparse")
	}
	res.Errors = kept
}

// bgpASNForIP maps an IP to its origin ASN via bgpview /ip, recording the
// covering prefix.
func bgpASNForIP(ctx context.Context, c *http.Client, ip string, res *BGPResult) int {
	var out struct {
		bgpviewEnvelope
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
				ASN    struct {
					ASN  int    `json:"asn"`
					Name string `json:"name"`
				} `json:"asn"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/ip/"+url.PathEscape(ip), &out, "", ""); err == nil {
		// The last (most specific) prefix is the announced one; bgpview orders
		// least→most specific, so take the last with an ASN.
		for i := len(out.Data.Prefixes) - 1; i >= 0; i-- {
			p := out.Data.Prefixes[i]
			if p.ASN.ASN != 0 {
				res.MatchedPrefix = p.Prefix
				return p.ASN.ASN
			}
		}
	}
	// RIPEstat fallback (network-info): resource → announcing ASN + prefix.
	var ripe struct {
		Data struct {
			ASNs   []string `json:"asns"`
			Prefix string   `json:"prefix"`
		} `json:"data"`
	}
	u := ripestatAPI + "/network-info/data.json?resource=" + url.QueryEscape(ip) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &ripe, "", ""); err != nil {
		res.Errors = append(res.Errors, "ip lookup: "+err.Error())
		return 0
	}
	if ripe.Data.Prefix != "" {
		res.MatchedPrefix = ripe.Data.Prefix
	}
	for _, a := range ripe.Data.ASNs {
		if n, err := strconv.Atoi(a); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// bgpASNForPrefix maps a prefix to its origin ASN via bgpview /prefix.
func bgpASNForPrefix(ctx context.Context, c *http.Client, prefix string, res *BGPResult) int {
	var out struct {
		bgpviewEnvelope
		Data struct {
			Prefix string `json:"prefix"`
			ASNs   []struct {
				ASN  int    `json:"asn"`
				Name string `json:"name"`
			} `json:"asns"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/prefix/"+url.PathEscape(prefix), &out, "", ""); err == nil {
		if out.Data.Prefix != "" {
			res.MatchedPrefix = out.Data.Prefix
		}
		if len(out.Data.ASNs) > 0 {
			return out.Data.ASNs[0].ASN
		}
	}
	// RIPEstat fallback (prefix-overview): prefix → announcing ASNs.
	var ripe struct {
		Data struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN int `json:"asn"`
			} `json:"asns"`
		} `json:"data"`
	}
	u := ripestatAPI + "/prefix-overview/data.json?resource=" + url.QueryEscape(prefix) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &ripe, "", ""); err != nil {
		res.Errors = append(res.Errors, "prefix lookup: "+err.Error())
		return 0
	}
	if ripe.Data.Resource != "" {
		res.MatchedPrefix = ripe.Data.Resource
	}
	if len(ripe.Data.ASNs) > 0 {
		return ripe.Data.ASNs[0].ASN
	}
	return 0
}

func bgpFetchOverview(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		bgpviewEnvelope
		Data struct {
			Name             string   `json:"name"`
			DescriptionShort string   `json:"description_short"`
			CountryCode      string   `json:"country_code"`
			Website          string   `json:"website"`
			EmailContacts    []string `json:"email_contacts"`
			AbuseContacts    []string `json:"abuse_contacts"`
			OwnerAddress     []string `json:"owner_address"`
			TrafficRatio     string   `json:"traffic_ratio"`
			TrafficEst       string   `json:"traffic_estimation"`
			RIRAllocation    struct {
				RIRName       string `json:"rir_name"`
				CountryCode   string `json:"country_code"`
				DateAllocated string `json:"date_allocated"`
			} `json:"rir_allocation"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/asn/"+strconv.Itoa(asn), &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "bgpview asn overview: "+err.Error())
		return
	}
	res.ASName = out.Data.Name
	res.Desc = out.Data.DescriptionShort
	res.Country = out.Data.CountryCode
	res.Website = strings.TrimSpace(out.Data.Website)
	res.Emails = out.Data.EmailContacts
	res.Abuse = out.Data.AbuseContacts
	res.OwnerAddress = out.Data.OwnerAddress
	res.TrafficRatio = out.Data.TrafficRatio
	res.TrafficEst = out.Data.TrafficEst
	res.RIR = out.Data.RIRAllocation.RIRName
	res.Allocated = out.Data.RIRAllocation.DateAllocated
	if res.Country == "" {
		res.Country = out.Data.RIRAllocation.CountryCode
	}
}

func bgpFetchPrefixes(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		bgpviewEnvelope
		Data struct {
			IPv4 []bgpviewPrefix `json:"ipv4_prefixes"`
			IPv6 []bgpviewPrefix `json:"ipv6_prefixes"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/asn/"+strconv.Itoa(asn)+"/prefixes", &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "bgpview prefixes: "+err.Error())
		return
	}
	total := len(out.Data.IPv4) + len(out.Data.IPv6)
	res.Prefixes4 = capPrefixes(out.Data.IPv4, false)
	res.Prefixes6 = capPrefixes(out.Data.IPv6, true)
	if total > bgpMaxPrefix {
		res.PrefixCap = true
	}
}

type bgpviewPrefix struct {
	Prefix      string `json:"prefix"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CountryCode string `json:"country_code"`
	Parent      struct {
		Prefix string `json:"prefix"`
	} `json:"parent"`
}

func capPrefixes(in []bgpviewPrefix, v6 bool) []BGPPrefix {
	if len(in) > bgpMaxPrefix {
		in = in[:bgpMaxPrefix]
	}
	out := make([]BGPPrefix, 0, len(in))
	for _, p := range in {
		if p.Prefix == "" {
			continue
		}
		out = append(out, BGPPrefix{
			Prefix:      p.Prefix,
			Name:        p.Name,
			Description: p.Description,
			Country:     p.CountryCode,
			Parent:      p.Parent.Prefix,
			IsV6:        v6,
		})
	}
	return out
}

func bgpFetchNeighbours(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	res.Upstreams = bgpFetchRel(ctx, c, asn, "upstreams", res)
	res.Downstreams = bgpFetchRel(ctx, c, asn, "downstreams", res)
	peers := bgpFetchRel(ctx, c, asn, "peers", res)
	res.PeersTotal = len(peers)
	if len(peers) > bgpMaxPeers {
		peers = peers[:bgpMaxPeers]
		res.PeerCap = true
	}
	res.Peers = peers
}

func bgpFetchRel(ctx context.Context, c *http.Client, asn int, rel string, res *BGPResult) []BGPNeighbour {
	var out struct {
		bgpviewEnvelope
		Data map[string][]struct {
			ASN         int    `json:"asn"`
			Name        string `json:"name"`
			Description string `json:"description"`
			CountryCode string `json:"country_code"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/asn/"+strconv.Itoa(asn)+"/"+rel, &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "bgpview "+rel+": "+err.Error())
		return nil
	}
	relLabel := strings.TrimSuffix(rel, "s") // "peers"→"peer"
	seen := map[int]bool{}
	var list []BGPNeighbour
	// bgpview keys are ipv4_<rel> / ipv6_<rel> (plus a combined_ variant we skip
	// to avoid double counting). Fold both families, dedup by ASN.
	for key, arr := range out.Data {
		v6 := strings.HasPrefix(key, "ipv6_")
		if !strings.HasPrefix(key, "ipv4_") && !v6 {
			continue
		}
		for _, n := range arr {
			if n.ASN == 0 || seen[n.ASN] {
				continue
			}
			seen[n.ASN] = true
			list = append(list, BGPNeighbour{
				ASN: n.ASN, Name: n.Name, Description: n.Description,
				Country: n.CountryCode, Rel: relLabel, IsV6: v6,
			})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ASN < list[j].ASN })
	return list
}

func bgpFetchIXs(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		bgpviewEnvelope
		Data []struct {
			Name        string      `json:"name"`
			NameFull    string      `json:"name_full"`
			CountryCode string      `json:"country_code"`
			City        string      `json:"city"`
			IPv4        string      `json:"ipv4_address"`
			IPv6        string      `json:"ipv6_address"`
			Speed       json.Number `json:"speed"`
		} `json:"data"`
	}
	if err := getJSON(ctx, c, bgpviewAPI+"/asn/"+strconv.Itoa(asn)+"/ixs", &out, "", ""); err != nil {
		// IX presence is best-effort; a 404/none is not an error worth surfacing.
		return
	}
	for _, x := range out.Data {
		if x.Name == "" {
			continue
		}
		spd, _ := x.Speed.Int64()
		res.IXs = append(res.IXs, BGPIX{
			Name: x.Name, NameFull: x.NameFull, Country: x.CountryCode, City: x.City,
			IPv4: x.IPv4, IPv6: x.IPv6, SpeedMbs: int(spd),
		})
	}
}

// bgpFetchRIPEOverview cross-checks the holder from RIPEstat and fills the AS
// name if bgpview did not return one.
func bgpFetchRIPEOverview(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		Data struct {
			Holder    string `json:"holder"`
			Announced bool   `json:"announced"`
		} `json:"data"`
	}
	u := ripestatAPI + "/as-overview/data.json?resource=AS" + strconv.Itoa(asn) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &out, "", ""); err != nil {
		return // cross-source only; bgpview already carries the primary data
	}
	res.Holder = out.Data.Holder
	if res.ASName == "" && out.Data.Holder != "" {
		res.ASName = out.Data.Holder
	}
}

// bgpFetchPrefixesRIPE fills announced prefixes from RIPEstat when bgpview.io
// returned none (its outages are frequent). Family is inferred from the literal.
func bgpFetchPrefixesRIPE(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	u := ripestatAPI + "/announced-prefixes/data.json?resource=AS" + strconv.Itoa(asn) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &out, "", ""); err != nil {
		return
	}
	total := 0
	for _, p := range out.Data.Prefixes {
		if p.Prefix == "" {
			continue
		}
		total++
		bp := BGPPrefix{Prefix: p.Prefix, Country: res.Country}
		if strings.Contains(p.Prefix, ":") {
			bp.IsV6 = true
			if len(res.Prefixes6) < bgpMaxPrefix {
				res.Prefixes6 = append(res.Prefixes6, bp)
			}
		} else if len(res.Prefixes4) < bgpMaxPrefix {
			res.Prefixes4 = append(res.Prefixes4, bp)
		}
	}
	if total > bgpMaxPrefix {
		res.PrefixCap = true
	}
	if total > 0 {
		res.Note = strings.TrimSpace(res.Note + " Prefixes from RIPE RIS (bgpview.io unavailable).")
	}
}

// bgpFetchNeighboursRIPE fills upstream/downstream/peer ASNs from RIPEstat when
// bgpview.io returned none. RIS neighbour "type": left=upstream, right=
// downstream, uncertain=peer. RIS gives no AS names, so those stay empty.
func bgpFetchNeighboursRIPE(ctx context.Context, c *http.Client, asn int, res *BGPResult) {
	var out struct {
		Data struct {
			Neighbours []struct {
				ASN  int    `json:"asn"`
				Type string `json:"type"`
			} `json:"neighbours"`
		} `json:"data"`
	}
	u := ripestatAPI + "/asn-neighbours/data.json?resource=AS" + strconv.Itoa(asn) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &out, "", ""); err != nil {
		return
	}
	any := false
	for _, n := range out.Data.Neighbours {
		if n.ASN == 0 {
			continue
		}
		any = true
		nb := BGPNeighbour{ASN: n.ASN}
		switch n.Type {
		case "left":
			nb.Rel = "upstream"
			res.Upstreams = append(res.Upstreams, nb)
		case "right":
			nb.Rel = "downstream"
			res.Downstreams = append(res.Downstreams, nb)
		default:
			nb.Rel = "peer"
			if len(res.Peers) < bgpMaxPeers {
				res.Peers = append(res.Peers, nb)
			}
			res.PeersTotal++
		}
	}
	if res.PeersTotal > bgpMaxPeers {
		res.PeerCap = true
	}
	if any {
		res.Note = strings.TrimSpace(res.Note + " Neighbours from RIPE RIS (bgpview.io unavailable).")
	}
}

// bgpPickLGPrefix chooses the prefix to run the looking glass against: the one
// that matched an IP/prefix query if present, else the least-specific announced
// IPv4 prefix (the most likely to be widely visible), else the first IPv6.
func bgpPickLGPrefix(res *BGPResult) string {
	if res.MatchedPrefix != "" {
		return res.MatchedPrefix
	}
	best := ""
	bestOnes := 129
	for _, p := range res.Prefixes4 {
		if ones := prefixOnes(p.Prefix); ones >= 0 && ones < bestOnes {
			best, bestOnes = p.Prefix, ones
		}
	}
	if best != "" {
		return best
	}
	if len(res.Prefixes6) > 0 {
		return res.Prefixes6[0].Prefix
	}
	return ""
}

func prefixOnes(cidr string) int {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return -1
	}
	ones, _ := ipnet.Mask.Size()
	return ones
}

// bgpFetchLookingGlass reads the RIPE RIS looking-glass view for a prefix: which
// route collectors (RRCs) see it, and via which AS path / next-hop / communities.
func bgpFetchLookingGlass(ctx context.Context, c *http.Client, prefix string, res *BGPResult) {
	var out struct {
		Data struct {
			RRCs []struct {
				RRC      string `json:"rrc"`
				Location string `json:"location"`
				Peers    []struct {
					ASNOrigin  string `json:"asn_origin"`
					ASPath     string `json:"as_path"`
					Community  string `json:"community"`
					LastUpdate string `json:"last_updated"`
					Prefix     string `json:"prefix"`
					Peer       string `json:"peer"`
					Origin     string `json:"origin"`
					NextHop    string `json:"next_hop"`
				} `json:"peers"`
			} `json:"rrcs"`
		} `json:"data"`
	}
	u := ripestatAPI + "/looking-glass/data.json?resource=" + url.QueryEscape(prefix) + "&sourceapp=recon"
	if err := getJSON(ctx, c, u, &out, "", ""); err != nil {
		res.Errors = append(res.Errors, "looking-glass: "+err.Error())
		return
	}
	collectors := 0
	rows := 0
	for _, rrc := range out.Data.RRCs {
		if len(rrc.Peers) > 0 {
			collectors++
		}
		for _, p := range rrc.Peers {
			if rows >= bgpMaxLGRows {
				res.LGRowCap = true
				break
			}
			var comm []string
			if p.Community != "" {
				comm = strings.Fields(p.Community)
			}
			res.LGRoutes = append(res.LGRoutes, LGRoute{
				Collector:   rrc.RRC,
				Peer:        p.Peer,
				ASPath:      strings.TrimSpace(p.ASPath),
				Origin:      p.Origin,
				NextHop:     p.NextHop,
				Communities: comm,
				LastUpdate:  p.LastUpdate,
			})
			rows++
		}
		if res.LGRowCap {
			break
		}
	}
	res.LGCollectors = collectors
}

// bgpLinks builds the external looking-glass / routing deep links for the
// operator to open in their own browser. All are HTML tools; we link, never
// fetch them server-side.
func bgpLinks(res *BGPResult) []BGPLink {
	var links []BGPLink
	if res.ASN > 0 {
		as := strconv.Itoa(res.ASN)
		links = append(links,
			BGPLink{Label: "bgp.tools — AS" + as, URL: "https://bgp.tools/as/" + as, Note: "prefixes, peers, upstreams, live table"},
			BGPLink{Label: "bgp.he.net — AS" + as, URL: "https://bgp.he.net/AS" + as, Note: "Hurricane Electric routing view"},
			BGPLink{Label: "HE looking glass", URL: "https://bgp.he.net/lg/" + as, Note: "run a live LG query from HE routers"},
			BGPLink{Label: "bgpview.io — AS" + as, URL: "https://bgpview.io/asn/" + as, Note: "source of the data on this tab"},
			BGPLink{Label: "RIPEstat — AS" + as, URL: "https://stat.ripe.net/AS" + as, Note: "RIS routing, history, RPKI"},
			BGPLink{Label: "PeeringDB — AS" + as, URL: "https://www.peeringdb.com/asn/" + as, Note: "declared peering / IX / facilities"},
		)
	}
	if res.LGPrefix != "" {
		links = append(links,
			BGPLink{Label: "BelWü looking glass — " + res.LGPrefix, URL: "https://www.belwue.de/tools/looking-glass.html#prefix=" + url.QueryEscape(res.LGPrefix) + "&router=", Note: "regional (DE/BW) route view for this prefix"},
			BGPLink{Label: "RIPEstat LG — " + res.LGPrefix, URL: "https://stat.ripe.net/data/looking-glass/data.json?resource=" + url.QueryEscape(res.LGPrefix), Note: "raw RIS looking-glass JSON"},
		)
	}
	return links
}
