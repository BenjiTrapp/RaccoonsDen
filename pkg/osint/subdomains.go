package osint

// Native passive subdomain discovery.
//
// This replaces shelling out to subfinder. The sources below are the ones that
// MEASURABLY answer without an API key — established by running subfinder with
// `-all` against a domain and recording which sources actually produced results:
//
//	21956  anubis            574 KB of JSON for one domain
//	 3077  crtname           newline-separated text
//	  490  subdomaincenter   JSON array
//	   15  hudsonrock        infostealer URLs, hostnames extracted
//	    2  scanmalware       CT-derived DNS records
//	    1  rapiddns          HTML table
//	    1  shodanct          JSON array
//
// Every OTHER keyless source subfinder ships returned nothing for that domain,
// and several are Cloudflare-fronted and refuse a plain client outright
// (digitorus 403, sitedossier 403, threatcrowd dead, the old jldc.me anubis
// endpoint 301→403). Implementing them would have added code that cannot be
// shown to work.
//
// WHAT IS DELIBERATELY NOT HERE, named rather than omitted: subfinder's ~30
// KEYED sources. Four of them this package already covers separately with its
// own key handling (securitytrails, shodan, censys, virustotal); the rest are
// listed in KeyedSourcesNotCovered() so the gap is visible in the result instead
// of being discovered later. A console that silently covers less than the tool it
// replaced is the failure mode this comment exists to prevent.
//
// Each source reports its OWN status. "No names" and "did not answer" are
// different facts, and a passive sweep that conflates them is unreadable: a thin
// result then cannot be told apart from a dead endpoint.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// SubSourceStatus is one source's outcome.
type SubSourceStatus struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	// State is "ok" (answered, names found), "empty" (answered, nothing for this
	// domain) or "failed" (did not answer). The distinction is the point.
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
	Duration string `json:"duration,omitempty"`
}

// SubHost is one discovered name and every source that produced it. Agreement
// between sources is the only confidence signal a passive sweep has.
type SubHost struct {
	Host    string   `json:"host"`
	Sources []string `json:"sources"`
}

// SubResult is one passive sweep.
type SubResult struct {
	Domain     string            `json:"domain"`
	Hosts      []SubHost         `json:"hosts,omitempty"`
	Statuses   []SubSourceStatus `json:"statuses"`
	Via        string            `json:"via"`
	Duration   string            `json:"duration"`
	Truncated  bool              `json:"truncated,omitempty"`
	NotCovered []string          `json:"notCovered,omitempty"`
	RestGaps   []string          `json:"restGaps,omitempty"`
}

// SubOptions tunes a sweep.
type SubOptions struct {
	Timeout    time.Duration // per source; default 20s
	Max        int           // cap on returned names; default 5000
	HTTPClient *http.Client  // override (tests + SOCKS routing)
	Only       []string      // restrict to these source names
	Skip       []string      // exclude these source names
}

// subSource is one implementation.
type subSource struct {
	name string
	fn   func(ctx context.Context, c *http.Client, domain string) ([]string, error)
}

// subSources is the registry, in the order their results are merged.
func subSources() []subSource {
	return []subSource{
		{"crtsh", func(ctx context.Context, c *http.Client, d string) ([]string, error) {
			return crtshSubdomains(ctx, c, d)
		}},
		{"anubis", anubisSubdomains},
		{"crtname", crtNameSubdomains},
		{"subdomaincenter", subdomainCenterSubdomains},
		{"shodanct", shodanCTSubdomains},
		{"scanmalware", scanMalwareSubdomains},
		{"rapiddns", rapidDNSSubdomains},
		{"hudsonrock", hudsonRockSubdomains},
	}
}

// SubSourceNames lists the keyless sources this package implements.
func SubSourceNames() []string {
	out := make([]string, 0, 8)
	for _, s := range subSources() {
		out = append(out, s.name)
	}
	return out
}

// KeyedSourcesNotCovered names subfinder's keyed sources that this package does
// NOT implement. Shipped with every result: the four it does cover elsewhere
// (securitytrails, shodan, censys, virustotal) are excluded from this list.
func KeyedSourcesNotCovered() []string {
	return []string{
		"alienvault", "bevigil", "bufferover", "builtwith", "c99", "chaos",
		"chinaz", "digitalyama", "dnsdb", "dnsdumpster", "dnsrepo",
		"domainsproject", "driftnet", "fofa", "fullhunt", "github", "intelx",
		"leakix", "merklemap", "netlas", "onyphe", "profundis", "pugrecon",
		"quake", "redhuntlabs", "robtex", "rsecloud", "thc", "threatbook",
		"urlscan", "whoisxmlapi", "windvane", "zoomeyeapi",
	}
}

// SubRestGaps is what a passive sweep does and does not establish.
func SubRestGaps() []string {
	return []string{
		"PASSIVE with respect to the TARGET — no request reaches it. NOT passive with " +
			"respect to YOU: each sweep tells eight third-party services which domain " +
			"interests you, from this host or the chosen SOCKS exit.",
		"Names are NOT resolved and NOT verified to exist. Expect dead records, " +
			"wildcards and CDN noise; the Attack Surface scan's DNS pass is what " +
			"separates the live ones.",
		"Only KEYLESS sources are implemented. subfinder's ~30 keyed sources are not " +
			"here — see notCovered — except securitytrails/shodan/censys/virustotal, " +
			"which this console covers with its own key handling.",
		"Certificate-transparency sources (crt.sh, crtname, shodanct, scanmalware) see " +
			"names that were ever CERTIFICATED, which includes long-dead hosts and " +
			"excludes anything served without a public cert.",
		"hudsonrock's names come from infostealer logs: a hit says a credential for that " +
			"host was stolen from somebody's browser, which is useful and is not the same " +
			"as the host existing today.",
		"A source answering with nothing and a source not answering at all are reported " +
			"separately (state=empty vs state=failed). A sweep where half the sources " +
			"failed is a thin result, not a small attack surface.",
	}
}

// Subdomains runs every enabled keyless source concurrently and merges the result.
func Subdomains(ctx context.Context, domain string, o SubOptions) (*SubResult, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, fmt.Errorf("no domain")
	}
	if strings.ContainsAny(domain, " \t/\\") || !strings.Contains(domain, ".") {
		return nil, fmt.Errorf("not a domain: %q", domain)
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	if o.Max <= 0 {
		o.Max = 5000
	}
	client := o.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: o.Timeout}
	}

	only := toSet(o.Only)
	skip := toSet(o.Skip)

	start := time.Now()
	type outcome struct {
		st    SubSourceStatus
		hosts []string
	}
	var (
		mu       sync.Mutex
		outcomes []outcome
		wg       sync.WaitGroup
	)
	for _, src := range subSources() {
		if len(only) > 0 && !only[src.name] {
			continue
		}
		if skip[src.name] {
			continue
		}
		wg.Add(1)
		go func(src subSource) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, o.Timeout)
			defer cancel()
			t0 := time.Now()
			hosts, err := src.fn(sctx, client, domain)
			st := SubSourceStatus{
				Name:     src.name,
				Duration: time.Since(t0).Round(time.Millisecond).String(),
			}
			switch {
			case err != nil:
				st.State, st.Error = "failed", err.Error()
			case len(hosts) == 0:
				st.State = "empty"
			default:
				st.State, st.Count = "ok", len(hosts)
			}
			mu.Lock()
			outcomes = append(outcomes, outcome{st, hosts})
			mu.Unlock()
		}(src)
	}
	wg.Wait()

	res := &SubResult{
		Domain:     domain,
		Via:        "direct",
		NotCovered: KeyedSourcesNotCovered(),
		RestGaps:   SubRestGaps(),
	}
	merged := map[string][]string{}
	for _, oc := range outcomes {
		res.Statuses = append(res.Statuses, oc.st)
		for _, h := range oc.hosts {
			merged[h] = appendUniq(merged[h], oc.st.Name)
		}
	}
	sort.Slice(res.Statuses, func(i, j int) bool { return res.Statuses[i].Name < res.Statuses[j].Name })

	names := make([]string, 0, len(merged))
	for h := range merged {
		names = append(names, h)
	}
	sort.Strings(names)
	if len(names) > o.Max {
		names = names[:o.Max]
		res.Truncated = true
	}
	for _, h := range names {
		srcs := merged[h]
		sort.Strings(srcs)
		res.Hosts = append(res.Hosts, SubHost{Host: h, Sources: srcs})
	}
	res.Duration = time.Since(start).Round(time.Millisecond).String()
	return res, nil
}

func toSet(xs []string) map[string]bool {
	if len(xs) == 0 {
		return nil
	}
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			m[x] = true
		}
	}
	return m
}

// ── shared fetch + hostname hygiene ─────────────────────────────────────────

// subUA is a plain browser string. Several of these endpoints sit behind
// Cloudflare and answer a browser-shaped request while refusing a bare Go
// client; measured — the same URL returns 403 without it.
const subUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

const maxSubBody = 16 << 20 // anubis alone returned 574 KB for one domain

func subGet(ctx context.Context, c *http.Client, raw string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", subUA)
	req.Header.Set("Accept", "application/json,text/plain,text/html;q=0.9,*/*;q=0.8")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Several of these return 404 for "nothing known about this domain",
		// which is an empty answer and not a failure.
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxSubBody))
}

// hostRe keeps the extracted strings to plausible hostnames. Without it, an HTML
// scrape happily returns table headers and JavaScript fragments as "subdomains".
var hostRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// cleanHosts normalises, filters to the queried domain, and dedupes. Every source
// goes through it: a source that returns a name OUTSIDE the domain is either
// confused or being helpful about something that was not asked, and in both cases
// it does not belong in this result.
func cleanHosts(domain string, in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	suffix := "." + domain
	for _, raw := range in {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if i := strings.IndexByte(h, '/'); i >= 0 {
			h = h[:i]
		}
		if i := strings.IndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		if h == "" || seen[h] {
			continue
		}
		if h != domain && !strings.HasSuffix(h, suffix) {
			continue
		}
		if !hostRe.MatchString(h) {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ── the sources ─────────────────────────────────────────────────────────────

// Endpoints are package vars so tests can point them at a local server; the
// production values are the real hosts.
var (
	anubisURL          = "https://anubisdb.com/anubis/subdomains/%s"
	crtNameURL         = "https://crt.name/v1/search?apex=%s"
	subdomainCenterURL = "https://api.subdomain.center/?domain=%s"
	shodanCTURL        = "https://ctl.shodan.io/api/v1/domain/%s/hostnames"
	scanMalwareURL     = "https://scanmalware.com/api/v1/ct/dns/%s?subdomain_limit=1000"
	rapidDNSURL        = "https://rapiddns.io/subdomain/%s?page=1&full=1"
	hudsonRockSubURL   = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=%s"
)

// anubis returns a flat JSON array of names.
func anubisSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(anubisURL, url.PathEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return cleanHosts(domain, names), nil
}

// crtname's response shape depends on the ACCEPT HEADER, which is how this went
// wrong once: a plain `curl` with no Accept got newline-separated text, while
// this package's own request (which asks for JSON) gets `[{"sub":"…"}]` — and a
// parser written against the text form reported the source as EMPTY while 102 KB
// of names sat in the body. Both forms are handled, because which one arrives is
// not ours to decide and the service is free to change its mind.
func crtNameSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(crtNameURL, url.QueryEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	if t := strings.TrimSpace(string(b)); strings.HasPrefix(t, "[") {
		var rows []struct {
			Sub string `json:"sub"`
		}
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		names := make([]string, 0, len(rows))
		for _, r := range rows {
			names = append(names, r.Sub)
		}
		return cleanHosts(domain, names), nil
	}
	return cleanHosts(domain, strings.Split(string(b), "\n")), nil
}

// subdomaincenter returns a flat JSON array.
func subdomainCenterSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(subdomainCenterURL, url.QueryEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return cleanHosts(domain, names), nil
}

// shodanct (ctl.shodan.io) returns a flat JSON array of hostnames seen in CT.
func shodanCTSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(shodanCTURL, url.PathEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return cleanHosts(domain, names), nil
}

// scanmalware returns CT-derived DNS records.
func scanMalwareSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(scanMalwareURL, url.PathEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var doc struct {
		DNSRecords []struct {
			Domain string `json:"domain"`
		} `json:"dns_records"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	names := make([]string, 0, len(doc.DNSRecords))
	for _, r := range doc.DNSRecords {
		names = append(names, r.Domain)
	}
	return cleanHosts(domain, names), nil
}

// rapidDNSCell matches the table cells of rapiddns.io's HTML result. It is a
// scrape and says so: the site has no API, and a markup change breaks this
// source alone rather than the sweep (its status then reads "empty", which is
// why the per-source state matters).
var rapidDNSCell = regexp.MustCompile(`(?is)<td[^>]*>\s*([^<\s][^<]*?)\s*</td>`)

func rapidDNSSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(rapidDNSURL, url.PathEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	m := rapidDNSCell.FindAllStringSubmatch(string(b), -1)
	names := make([]string, 0, len(m))
	for _, g := range m {
		names = append(names, g[1])
	}
	// cleanHosts drops the record-type and date cells: "A" and "2026-09-14" are
	// not hostnames inside the queried domain.
	return cleanHosts(domain, names), nil
}

// hudsonrock returns URLs from infostealer logs; the hostnames are what matters
// here. A name from this source means a credential for it was stolen from
// somebody's browser — stated in the rest-gaps, because that is a different
// claim from "this host exists".
func hudsonRockSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	b, err := subGet(ctx, c, fmt.Sprintf(hudsonRockSubURL, url.QueryEscape(domain)))
	if err != nil || len(b) == 0 {
		return nil, err
	}
	var doc struct {
		Data map[string][]struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var names []string
	for _, group := range doc.Data {
		for _, e := range group {
			u, perr := url.Parse(strings.TrimSpace(e.URL))
			if perr != nil || u.Host == "" {
				continue
			}
			names = append(names, u.Hostname())
		}
	}
	return cleanHosts(domain, names), nil
}
