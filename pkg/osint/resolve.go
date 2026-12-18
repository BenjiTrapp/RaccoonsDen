package osint

// Domain → IP resolution for the attack-surface scan. crt.sh / SecurityTrails /
// Shodan-DNS enumerate subdomain *names*; on their own they yield no IP assets,
// so a domain scan used to produce only domain nodes (nothing under Assets/Map).
// This resolves the apex + every discovered subdomain to its A/AAAA records over
// the same DoH resolver dnstriage uses, then enriches each unique IP with the
// keyless InternetDB (and Shodan full, when keyed) — so the scan lands real
// host/IP assets with ports/CPEs/CVEs/geo.
//
// HONESTY / OPSEC: this is passive resolution — no packets reach the target
// hosts, only the DoH resolver (which sees the queried names) and the passive
// host databases. It egresses directly from this host, same posture as the rest
// of the scan (the recon banner already warns). Resolution is capped and the cap
// is reported, never silent.

import (
	"context"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
)

const (
	// maxResolveNames caps how many names we resolve per domain scan. crt.sh can
	// return hundreds of subdomains; a DoH query per name is loud and slow, so we
	// cap and report the cap.
	maxResolveNames = 128
	// resolveConcurrency bounds in-flight DoH / InternetDB requests.
	resolveConcurrency = 12
)

// resolvedHost is one IP and the names observed pointing at it.
type resolvedHost struct {
	ip    string
	names []string
}

// resolveNames resolves each name's A + AAAA records over DoH with bounded
// concurrency and inverts the result into IP → sorted []names. Names that do
// not resolve are simply absent. Returns capped=true when the input exceeded
// maxResolveNames (only the first maxResolveNames were resolved).
func resolveNames(ctx context.Context, c *http.Client, resolver string, names []string) (hosts []resolvedHost, capped bool) {
	seen := map[string]bool{}
	uniq := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(n, ".")))
		if n == "" || seen[n] || strings.HasPrefix(n, "*.") {
			continue // empty, dup, or wildcard label — nothing to resolve
		}
		seen[n] = true
		uniq = append(uniq, n)
	}
	if len(uniq) > maxResolveNames {
		uniq = uniq[:maxResolveNames]
		capped = true
	}

	var mu sync.Mutex
	byIP := map[string]map[string]bool{} // ip → set of names
	sem := make(chan struct{}, resolveConcurrency)
	var wg sync.WaitGroup
	for _, n := range uniq {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var ips []string
			if a, err := dohStrings(ctx, c, resolver, name, rrA); err == nil {
				ips = append(ips, a...)
			}
			if a, err := dohStrings(ctx, c, resolver, name, rrAAAA); err == nil {
				ips = append(ips, a...)
			}
			if len(ips) == 0 {
				return
			}
			mu.Lock()
			for _, ip := range ips {
				ip = strings.TrimSpace(ip)
				parsed := net.ParseIP(ip)
				// Drop null-route placeholders (0.0.0.0 / ::) and loopback — they
				// are not real assets. Private/RFC1918 addresses are KEPT on
				// purpose: an internal IP leaking into public DNS is itself intel.
				if parsed == nil || parsed.IsUnspecified() || parsed.IsLoopback() {
					continue
				}
				if byIP[ip] == nil {
					byIP[ip] = map[string]bool{}
				}
				byIP[ip][name] = true
			}
			mu.Unlock()
		}(n)
	}
	wg.Wait()

	for ip, nameset := range byIP {
		ns := make([]string, 0, len(nameset))
		for n := range nameset {
			ns = append(ns, n)
		}
		sort.Strings(ns)
		hosts = append(hosts, resolvedHost{ip: ip, names: ns})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].ip < hosts[j].ip })
	return hosts, capped
}

// enrichIPs queries the keyless InternetDB (and Shodan full, when keyed) for
// each IP concurrently and returns the freshly-fetched hosts plus the provider
// names that contributed and any non-fatal errors. The caller merges these into
// the surface by IP.
func enrichIPs(ctx context.Context, opts Options, ips []string) (hosts []*Host, srcs, errs []string) {
	var mu sync.Mutex
	sem := make(chan struct{}, resolveConcurrency)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if h, err := internetDBHost(ctx, opts.HTTPClient, ip); err != nil {
				// 404 = nothing indexed for this IP; only record real errors.
				if !strings.Contains(err.Error(), "no data") {
					mu.Lock()
					errs = appendUniq(errs, "internetdb: "+err.Error())
					mu.Unlock()
				}
			} else if h != nil {
				mu.Lock()
				hosts = append(hosts, h)
				srcs = appendUniq(srcs, "internetdb")
				mu.Unlock()
			}
			if opts.ShodanKey != "" {
				if h, err := shodanHost(ctx, opts.HTTPClient, ip, opts.ShodanKey); err != nil {
					mu.Lock()
					errs = appendUniq(errs, "shodan: "+err.Error())
					mu.Unlock()
				} else if h != nil {
					mu.Lock()
					hosts = append(hosts, h)
					srcs = appendUniq(srcs, "shodan")
					mu.Unlock()
				}
			}
		}(ip)
	}
	wg.Wait()
	return hosts, srcs, errs
}
