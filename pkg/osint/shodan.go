package osint

import (
	"context"
	"net/http"
	"net/url"
)

// ── Shodan InternetDB (keyless, passive) ─────────────────────────────────────
//
// https://internetdb.shodan.io/<ip> returns a free, no-key summary of an IP:
// open ports, CPEs, hostnames and known CVEs. 404 ⇒ nothing indexed.

type internetDBResp struct {
	IP        string   `json:"ip"`
	Ports     []int    `json:"ports"`
	CPEs      []string `json:"cpes"`
	Hostnames []string `json:"hostnames"`
	Vulns     []string `json:"vulns"`
}

func internetDBHost(ctx context.Context, c *http.Client, ip string) (*Host, error) {
	var r internetDBResp
	if err := getJSON(ctx, c, "https://internetdb.shodan.io/"+url.PathEscape(ip), &r, "", ""); err != nil {
		return nil, err
	}
	if len(r.Ports) == 0 && len(r.CPEs) == 0 && len(r.Hostnames) == 0 && len(r.Vulns) == 0 {
		return nil, nil
	}
	return &Host{
		IP:        ip,
		Ports:     r.Ports,
		CPEs:      r.CPEs,
		CVEs:      r.Vulns,
		Hostnames: r.Hostnames,
		Source:    "internetdb",
	}, nil
}

// ── Shodan full API (keyed) ──────────────────────────────────────────────────

type shodanHostResp struct {
	Ports     []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Org       string   `json:"org"`
	ASN       string   `json:"asn"`
	Country   string   `json:"country_name"`
	Vulns     []string `json:"vulns"`
	Data      []struct {
		CPE   []string `json:"cpe"`
		Vulns map[string]struct {
			// verified/summary fields exist but we only need the CVE keys.
		} `json:"vulns"`
	} `json:"data"`
}

func shodanHost(ctx context.Context, c *http.Client, ip, key string) (*Host, error) {
	q := url.Values{}
	q.Set("key", key)
	q.Set("minify", "false")
	var r shodanHostResp
	if err := getJSON(ctx, c, "https://api.shodan.io/shodan/host/"+url.PathEscape(ip)+"?"+q.Encode(), &r, "", ""); err != nil {
		return nil, err
	}
	h := &Host{
		IP:        ip,
		Ports:     r.Ports,
		Hostnames: r.Hostnames,
		Org:       r.Org,
		ASN:       r.ASN,
		Country:   r.Country,
		CVEs:      r.Vulns,
		Source:    "shodan",
	}
	for _, d := range r.Data {
		h.CPEs = mergeStrings(h.CPEs, d.CPE)
		for cve := range d.Vulns {
			h.CVEs = mergeStrings(h.CVEs, []string{cve})
		}
	}
	return h, nil
}

type shodanDomainResp struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
}

// shodanDomain returns fully-qualified subdomains for a domain via the keyed
// Shodan DNS API.
func shodanDomain(ctx context.Context, c *http.Client, domain, key string) ([]string, error) {
	q := url.Values{}
	q.Set("key", key)
	var r shodanDomainResp
	if err := getJSON(ctx, c, "https://api.shodan.io/dns/domain/"+url.PathEscape(domain)+"?"+q.Encode(), &r, "", ""); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r.Subdomains))
	for _, s := range r.Subdomains {
		if s == "" {
			continue
		}
		out = append(out, s+"."+domain)
	}
	return out, nil
}
