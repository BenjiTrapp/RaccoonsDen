// Package osint runs passive external attack-surface reconnaissance against a
// domain or IP/CIDR: certificate-transparency subdomain enumeration (crt.sh)
// and public host databases (Shodan InternetDB, Shodan full API, Censys). It is
// pure Go over the standard library net/http — no third-party SDKs.
//
// HONESTY / OPSEC: every query in this package egresses DIRECTLY from the host
// it runs on (the operator's console), attributing the recon to that host's IP.
// It is passive — cert logs and host databases, never packets to the target —
// but it is still a phone-home. Callers must treat it as opt-in and warn the
// operator. Keyless providers (crt.sh, InternetDB) need no configuration; the
// keyed ones (Shodan full, Censys) self-disable when their env vars are unset.
package osint

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Kind classifies the scan target.
type Kind string

const (
	KindDomain Kind = "domain"
	KindIP     Kind = "ip"
	KindCIDR   Kind = "cidr"
)

// Host is one IP's aggregated public exposure.
type Host struct {
	IP        string   `json:"ip"`
	Ports     []int    `json:"ports,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
	CVEs      []string `json:"cves,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	Org       string   `json:"org,omitempty"`
	ASN       string   `json:"asn,omitempty"`
	Country   string   `json:"country,omitempty"`
	Source    string   `json:"source,omitempty"`
	// Tech is the set of technologies classified from this host's CPEs, for the
	// Asset Inventory. Populated by Scan (see techstack.go); not fetched.
	Tech []TechHit `json:"tech,omitempty"`
}

// Cert is a certificate-transparency observation.
type Cert struct {
	CommonName string   `json:"commonName,omitempty"`
	Names      []string `json:"names,omitempty"`
	Issuer     string   `json:"issuer,omitempty"`
	Source     string   `json:"source,omitempty"`
}

// Surface is the merged result of a scan across all enabled providers.
type Surface struct {
	Target     string   `json:"target"`
	Kind       Kind     `json:"kind"`
	Subdomains []string `json:"subdomains,omitempty"`
	Hosts      []*Host  `json:"hosts,omitempty"`
	Certs      []*Cert  `json:"certs,omitempty"`
	Sources    []string `json:"sources,omitempty"` // providers that contributed
	Errors     []string `json:"errors,omitempty"`  // non-fatal per-provider failures
}

// Options tunes a scan. Zero value is usable (sensible defaults applied).
type Options struct {
	Timeout     time.Duration // per-provider request timeout; default 12s
	MaxHosts    int           // cap on CIDR expansion; default 256 (a /24)
	ShodanKey   string        // RD_SHODAN_KEY; empty ⇒ full Shodan disabled
	CensysID    string        // RD_CENSYS_ID
	CensysKey   string        // RD_CENSYS_SECRET; both empty ⇒ Censys disabled
	STKey       string        // RD_SECURITYTRAILS_KEY; empty ⇒ SecurityTrails disabled
	GitHubToken string        // RD_GITHUB_TOKEN; empty ⇒ code-search dorks disabled (commit harvest still works, rate-limited)
	VTKey       string        // RD_VT_KEY; empty ⇒ VirusTotal disabled
	HIBPKey     string        // RD_HIBP_KEY; empty ⇒ HIBP disabled (Part C)

	// Job-portal enrichment (see jobs.go). Adzuna needs a free app id+key;
	// Arbeitnow and Remotive are keyless.
	AdzunaAppID  string // RD_ADZUNA_APP_ID
	AdzunaAppKey string // RD_ADZUNA_APP_KEY

	HTTPClient *http.Client // override (tests); default a short-timeout client

	// DNS-triage knobs (see dnstriage.go). Zero values are usable.
	Resolver string // DoH endpoint override; empty ⇒ Cloudflare dns-query
	DNSProbe bool   // also run the louder HTTP existence probes (on-prem MS/SaaS)
}

func (o *Options) applyDefaults() {
	if o.Timeout <= 0 {
		o.Timeout = 12 * time.Second
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = 256
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: o.Timeout}
	}
}

// DetectKind classifies a raw target string as a domain, single IP, or CIDR.
func DetectKind(target string) (Kind, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", fmt.Errorf("empty target")
	}
	if strings.Contains(t, "/") {
		if _, _, err := net.ParseCIDR(t); err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", t, err)
		}
		return KindCIDR, nil
	}
	if ip := net.ParseIP(t); ip != nil {
		return KindIP, nil
	}
	// Anything else is treated as a domain (validated lightly).
	if !strings.Contains(t, ".") || strings.ContainsAny(t, " \t/\\") {
		return "", fmt.Errorf("target %q is neither an IP, CIDR, nor a domain", t)
	}
	return KindDomain, nil
}

// expandCIDR returns up to max host IPs from a CIDR, and whether it was capped.
func expandCIDR(cidr string, max int) (ips []string, capped bool, err error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, false, err
	}
	ip := ipnet.IP.Mask(ipnet.Mask)
	for x := cloneIP(ip); ipnet.Contains(x); incIP(x) {
		if len(ips) >= max {
			capped = true
			break
		}
		ips = append(ips, x.String())
	}
	return ips, capped, nil
}

func cloneIP(ip net.IP) net.IP { c := make(net.IP, len(ip)); copy(c, ip); return c }
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// Scan runs the enabled providers against target and merges their output.
// Provider failures are recorded in Surface.Errors and never abort the scan.
func Scan(ctx context.Context, target string, opts Options) (*Surface, error) {
	opts.applyDefaults()
	kind, err := DetectKind(target)
	if err != nil {
		return nil, err
	}
	target = strings.TrimSpace(target)
	s := &Surface{Target: target, Kind: kind}

	switch kind {
	case KindDomain:
		// CT subdomain enumeration (keyless): crt.sh with retry, Cert Spotter fallback.
		if subs, src, err := ctSubdomains(ctx, opts.HTTPClient, target); err != nil {
			s.Errors = append(s.Errors, err.Error())
		} else if len(subs) > 0 {
			s.Subdomains = subs
			s.Sources = appendUniq(s.Sources, src)
		}
		// SecurityTrails passive-DNS subdomains (keyed).
		if opts.STKey != "" {
			if subs, err := securitytrailsSubdomains(ctx, opts.HTTPClient, target, opts.STKey); err != nil {
				s.Errors = append(s.Errors, "securitytrails: "+err.Error())
			} else if len(subs) > 0 {
				s.Subdomains = mergeStrings(s.Subdomains, subs)
				s.Sources = appendUniq(s.Sources, "securitytrails")
			}
		}
		// Shodan DNS (keyed) — subdomains + resolved hosts.
		if opts.ShodanKey != "" {
			if subs, err := shodanDomain(ctx, opts.HTTPClient, target, opts.ShodanKey); err != nil {
				s.Errors = append(s.Errors, "shodan: "+err.Error())
			} else if len(subs) > 0 {
				s.Subdomains = mergeStrings(s.Subdomains, subs)
				s.Sources = appendUniq(s.Sources, "shodan")
			}
		}
		// Censys cert search (keyed).
		if opts.CensysID != "" && opts.CensysKey != "" {
			if certs, err := censysCerts(ctx, opts.HTTPClient, target, opts.CensysID, opts.CensysKey); err != nil {
				s.Errors = append(s.Errors, "censys: "+err.Error())
			} else if len(certs) > 0 {
				s.Certs = append(s.Certs, certs...)
				s.Sources = appendUniq(s.Sources, "censys")
			}
		}

		// Resolve the apex + every discovered subdomain to IPs (DoH) so the scan
		// lands real host/IP assets, not just names. Passive — only the resolver
		// sees the queries.
		names := append([]string{target}, s.Subdomains...)
		rhosts, capped := resolveNames(ctx, opts.HTTPClient, opts.Resolver, names)
		if capped {
			s.Errors = append(s.Errors, fmt.Sprintf("DNS resolution capped at %d names (some subdomains were not resolved to IPs)", maxResolveNames))
		}
		if len(rhosts) > 0 {
			s.Sources = appendUniq(s.Sources, "dns")
		}
		for _, rh := range rhosts {
			s.Hosts = mergeHost(s.Hosts, &Host{IP: rh.ip, Hostnames: rh.names, Source: "dns"})
		}
		// Enrich each resolved IP with keyless InternetDB (+ Shodan full if keyed)
		// for ports/CPEs/CVEs/geo — same passive host databases as the IP branch.
		if len(s.Hosts) > 0 {
			ips := make([]string, 0, len(s.Hosts))
			for _, h := range s.Hosts {
				ips = append(ips, h.IP)
			}
			enriched, srcs, errs := enrichIPs(ctx, opts, ips)
			for _, h := range enriched {
				s.Hosts = mergeHost(s.Hosts, h)
			}
			for _, src := range srcs {
				s.Sources = appendUniq(s.Sources, src)
			}
			s.Errors = append(s.Errors, errs...)
		}

	case KindIP, KindCIDR:
		ips := []string{target}
		if kind == KindCIDR {
			exp, capped, err := expandCIDR(target, opts.MaxHosts)
			if err != nil {
				return nil, err
			}
			ips = exp
			if capped {
				s.Errors = append(s.Errors, fmt.Sprintf("CIDR expansion truncated to %d hosts (raise MaxHosts to scan more)", opts.MaxHosts))
			}
		}
		for _, ip := range ips {
			// Shodan InternetDB (keyless passive).
			if h, err := internetDBHost(ctx, opts.HTTPClient, ip); err != nil {
				// 404 = nothing indexed for this IP; only record real errors once.
				if !strings.Contains(err.Error(), "no data") {
					s.Errors = appendUniq(s.Errors, "internetdb: "+err.Error())
				}
			} else if h != nil {
				s.Hosts = append(s.Hosts, h)
				s.Sources = appendUniq(s.Sources, "internetdb")
			}
			// Shodan full host API (keyed) — enriches org/asn/geo.
			if opts.ShodanKey != "" {
				if h, err := shodanHost(ctx, opts.HTTPClient, ip, opts.ShodanKey); err != nil {
					s.Errors = appendUniq(s.Errors, "shodan: "+err.Error())
				} else if h != nil {
					s.Hosts = mergeHost(s.Hosts, h)
					s.Sources = appendUniq(s.Sources, "shodan")
				}
			}
			// Censys host API (keyed).
			if opts.CensysID != "" && opts.CensysKey != "" {
				if h, err := censysHost(ctx, opts.HTTPClient, ip, opts.CensysID, opts.CensysKey); err != nil {
					s.Errors = appendUniq(s.Errors, "censys: "+err.Error())
				} else if h != nil {
					s.Hosts = mergeHost(s.Hosts, h)
					s.Sources = appendUniq(s.Sources, "censys")
				}
			}
		}
	}

	// Classify each host's CPEs into inventory technologies (Asset Inventory).
	for _, h := range s.Hosts {
		seen := map[string]bool{}
		for _, cpe := range h.CPEs {
			if t, ok := cpeProduct(cpe); ok && !seen[t.Name] {
				seen[t.Name] = true
				h.Tech = append(h.Tech, t)
			}
		}
	}

	sort.Strings(s.Subdomains)
	return s, nil
}

// ── small merge helpers ──────────────────────────────────────────────────────

func appendUniq(sl []string, v string) []string {
	for _, x := range sl {
		if x == v {
			return sl
		}
	}
	return append(sl, v)
}

func mergeStrings(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range append(a, b...) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func mergeInts(a, b []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range append(a, b...) {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

// mergeHost folds a freshly-fetched host into the slice by IP, unioning fields.
func mergeHost(hosts []*Host, h *Host) []*Host {
	for _, ex := range hosts {
		if ex.IP == h.IP {
			ex.Ports = mergeInts(ex.Ports, h.Ports)
			ex.CPEs = mergeStrings(ex.CPEs, h.CPEs)
			ex.CVEs = mergeStrings(ex.CVEs, h.CVEs)
			ex.Hostnames = mergeStrings(ex.Hostnames, h.Hostnames)
			if ex.Org == "" {
				ex.Org = h.Org
			}
			if ex.ASN == "" {
				ex.ASN = h.ASN
			}
			if ex.Country == "" {
				ex.Country = h.Country
			}
			if h.Source != "" && !strings.Contains(ex.Source, h.Source) {
				if ex.Source == "" {
					ex.Source = h.Source
				} else {
					ex.Source += "+" + h.Source
				}
			}
			return hosts
		}
	}
	return append(hosts, h)
}
