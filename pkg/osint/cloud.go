package osint

// Cloud-provider attribution for the OSINT world map. Two tiers, matching the
// geo tiers:
//
//   1. Org/ASN heuristic (DEFAULT, ZERO egress) — ClassifyCloudByOrg classifies
//      a host from the org/ASN string a scan already captured (Shodan/Censys
//      "org"/"asn"). Pure string matching, no network.
//
//   2. CIDR match (OPT-IN, egress) — LoadCloudRanges fetches the providers'
//      published IP-range lists once (AWS/GCP/Cloudflare/DigitalOcean/GitHub),
//      caches the parsed CIDRs, and CloudRanges.Lookup does a precise
//      longest-prefix-ish containment test per IP. This is a clean-room
//      reimplementation of the offline-CIDR-match idea (fetch the same public
//      range docs, parse them ourselves) — no upstream code is used, and
//      fetching the range docs is the only egress (never a packet to the target).
//
// Honest gap: Azure has no single stable public range JSON (its Service Tags
// download sits behind a rotating portal URL), so precise Azure matching is not
// wired here — the org/ASN heuristic still labels Azure/Microsoft hosts.

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

// cloudSig is one provider's offline fingerprint: substrings that appear in the
// org/ISP text and the AS numbers it announces.
type cloudSig struct {
	provider string
	orgSubs  []string // lowercased org/isp substrings
	asns     []string // "ASxxxx" tokens (matched case-insensitively)
}

// cloudSigs is our own curated provider table (public ASN/branding facts).
var cloudSigs = []cloudSig{
	{"aws", []string{"amazon", "aws", "a100 row"}, []string{"as16509", "as14618", "as8987", "as7224"}},
	{"gcp", []string{"google"}, []string{"as15169", "as396982", "as19527"}},
	{"azure", []string{"microsoft", "azure"}, []string{"as8075", "as8068", "as8069"}},
	{"cloudflare", []string{"cloudflare"}, []string{"as13335", "as209242"}},
	{"digitalocean", []string{"digitalocean", "digital ocean"}, []string{"as14061"}},
	{"github", []string{"github"}, []string{"as36459"}},
	{"oracle", []string{"oracle"}, []string{"as31898", "as class-e"}},
	{"hetzner", []string{"hetzner"}, []string{"as24940", "as213230", "as212317"}},
	{"ovh", []string{"ovh"}, []string{"as16276"}},
	{"alibaba", []string{"alibaba", "aliyun"}, []string{"as45102", "as37963"}},
	{"linode", []string{"linode", "akamai connected cloud", "akamai technologies"}, []string{"as63949", "as20940"}},
	{"vultr", []string{"vultr", "choopa", "constant company"}, []string{"as20473"}},
	{"scaleway", []string{"scaleway", "online s.a.s", "online sas"}, []string{"as12876"}},
}

// ClassifyCloudByOrg returns a provider id ("aws", "gcp", …) from the org and/or
// ASN text, or "" when nothing matches. Zero egress.
func ClassifyCloudByOrg(org, asn string) string {
	o := strings.ToLower(strings.TrimSpace(org))
	a := strings.ToLower(strings.TrimSpace(asn))
	for _, sig := range cloudSigs {
		for _, sub := range sig.orgSubs {
			if sub != "" && strings.Contains(o, sub) {
				return sig.provider
			}
		}
		for _, as := range sig.asns {
			// asn may be "AS15169", "15169", or "AS15169 Google LLC".
			if as != "" && (strings.Contains(a, as) || strings.Contains(a, strings.TrimPrefix(as, "as"))) {
				return sig.provider
			}
		}
	}
	return ""
}

// ── opt-in precise CIDR matcher ──────────────────────────────────────────────

type cloudNet struct {
	net      *net.IPNet
	provider string
	region   string
}

// CloudRanges is a parsed set of provider CIDRs for precise IP attribution.
type CloudRanges struct {
	nets      []cloudNet
	Providers []string `json:"providers"` // providers actually loaded
	Errors    []string `json:"errors,omitempty"`
}

// CloudRangeSources lists the providers LoadCloudRanges knows how to fetch.
var CloudRangeSources = []string{"aws", "gcp", "cloudflare", "digitalocean", "github"}

// LoadCloudRanges fetches and parses the requested providers' published IP-range
// lists. Unknown/failed providers are recorded in Errors (non-fatal). Passing an
// empty slice loads all known sources. This EGRESSES (fetches the range docs).
func LoadCloudRanges(ctx context.Context, c *http.Client, providers []string) *CloudRanges {
	if c == nil {
		c = &http.Client{}
	}
	if len(providers) == 0 {
		providers = CloudRangeSources
	}
	cr := &CloudRanges{}
	for _, p := range providers {
		var nets []cloudNet
		var err error
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "aws":
			nets, err = fetchAWSRanges(ctx, c)
		case "gcp":
			nets, err = fetchGCPRanges(ctx, c)
		case "cloudflare":
			nets, err = fetchCloudflareRanges(ctx, c)
		case "digitalocean":
			nets, err = fetchDORanges(ctx, c)
		case "github":
			nets, err = fetchGitHubRanges(ctx, c)
		default:
			cr.Errors = append(cr.Errors, "unknown cloud range source: "+p)
			continue
		}
		if err != nil {
			cr.Errors = append(cr.Errors, p+": "+err.Error())
			continue
		}
		cr.nets = append(cr.nets, nets...)
		cr.Providers = appendUniq(cr.Providers, p)
	}
	return cr
}

// Lookup reports the provider (and region, when known) whose range contains ip.
func (cr *CloudRanges) Lookup(ip string) (provider, region string, ok bool) {
	if cr == nil {
		return "", "", false
	}
	pip := net.ParseIP(ip)
	if pip == nil {
		return "", "", false
	}
	best := -1
	for _, cn := range cr.nets {
		if cn.net.Contains(pip) {
			ones, _ := cn.net.Mask.Size()
			if ones > best { // most specific wins
				best = ones
				provider, region, ok = cn.provider, cn.region, true
			}
		}
	}
	return provider, region, ok
}

func parseCIDRTo(list *[]cloudNet, cidr, provider, region string) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return
	}
	if _, n, err := net.ParseCIDR(cidr); err == nil {
		*list = append(*list, cloudNet{net: n, provider: provider, region: region})
	}
}

func fetchAWSRanges(ctx context.Context, c *http.Client) ([]cloudNet, error) {
	var doc struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Region   string `json:"region"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Region     string `json:"region"`
		} `json:"ipv6_prefixes"`
	}
	if err := getJSON(ctx, c, "https://ip-ranges.amazonaws.com/ip-ranges.json", &doc, "", ""); err != nil {
		return nil, err
	}
	var nets []cloudNet
	for _, p := range doc.Prefixes {
		parseCIDRTo(&nets, p.IPPrefix, "aws", p.Region)
	}
	for _, p := range doc.IPv6Prefixes {
		parseCIDRTo(&nets, p.IPv6Prefix, "aws", p.Region)
	}
	return nets, nil
}

func fetchGCPRanges(ctx context.Context, c *http.Client) ([]cloudNet, error) {
	var doc struct {
		Prefixes []struct {
			IPv4Prefix string `json:"ipv4Prefix"`
			IPv6Prefix string `json:"ipv6Prefix"`
			Scope      string `json:"scope"`
		} `json:"prefixes"`
	}
	if err := getJSON(ctx, c, "https://www.gstatic.com/ipranges/cloud.json", &doc, "", ""); err != nil {
		return nil, err
	}
	var nets []cloudNet
	for _, p := range doc.Prefixes {
		parseCIDRTo(&nets, p.IPv4Prefix, "gcp", p.Scope)
		parseCIDRTo(&nets, p.IPv6Prefix, "gcp", p.Scope)
	}
	return nets, nil
}

func fetchCloudflareRanges(ctx context.Context, c *http.Client) ([]cloudNet, error) {
	var nets []cloudNet
	for _, u := range []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"} {
		lines, err := fetchLines(ctx, c, u)
		if err != nil {
			return nets, err
		}
		for _, ln := range lines {
			parseCIDRTo(&nets, ln, "cloudflare", "")
		}
	}
	return nets, nil
}

func fetchDORanges(ctx context.Context, c *http.Client) ([]cloudNet, error) {
	// DigitalOcean publishes a CSV: cidr,country,region,city,postcode.
	lines, err := fetchLines(ctx, c, "https://www.digitalocean.com/geo/google.csv")
	if err != nil {
		return nil, err
	}
	var nets []cloudNet
	for _, ln := range lines {
		fields := strings.Split(ln, ",")
		region := ""
		if len(fields) >= 3 {
			region = strings.TrimSpace(fields[2])
		}
		parseCIDRTo(&nets, fields[0], "digitalocean", region)
	}
	return nets, nil
}

func fetchGitHubRanges(ctx context.Context, c *http.Client) ([]cloudNet, error) {
	var doc map[string]json.RawMessage
	if err := getJSON(ctx, c, githubAPI+"/meta", &doc, "", ""); err != nil {
		return nil, err
	}
	var nets []cloudNet
	// The relevant keys are arrays of CIDR strings (actions/web/api/hooks/…).
	for _, key := range []string{"hooks", "web", "api", "git", "actions", "packages", "pages", "importer"} {
		raw, ok := doc[key]
		if !ok {
			continue
		}
		var cidrs []string
		if json.Unmarshal(raw, &cidrs) == nil {
			for _, c := range cidrs {
				parseCIDRTo(&nets, c, "github", key)
			}
		}
	}
	return nets, nil
}

// fetchLines GETs a text body and returns its non-empty, non-comment lines.
func fetchLines(ctx context.Context, c *http.Client, url string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpUA)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		out = append(out, ln)
	}
	return out, sc.Err()
}
