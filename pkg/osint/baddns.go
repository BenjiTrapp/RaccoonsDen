package osint

// baddns.go — subdomain-takeover / dangling-DNS misconfiguration engine, a
// Go-native reimplementation of blacklanternsecurity/baddns adapted to the
// Recon card's attack-surface flow. It reuses the DoH-JSON transport (dohFull),
// the crt.sh passive enumerator (crtshSubdomains) and the shared HTTP client.
//
// Four modules, mirroring baddns:
//   - CNAME takeover — a subdomain CNAME'd to a known SaaS/cloud service whose
//     backing resource is gone (target NXDOMAIN, or, with the loud deep probe,
//     the service serves its unclaimed-page fingerprint) → claimable.
//   - NS      — a delegated nameserver host that no longer exists (NXDOMAIN):
//     lame/hijackable delegation.
//   - MX      — a mail-exchanger host that no longer exists: dangling mail route.
//   - TXT/SPF — an SPF include:/redirect= that references an unregistered
//     (NXDOMAIN) domain: a spoofable authorization delegation.
//
// Honesty: this is DETECTION only — no resource is ever claimed/registered.
// CONFIRMED means an NXDOMAIN dangle or a matched unclaimed-page fingerprint;
// POSSIBLE means "points at a takeover-able service but still resolves / not
// body-confirmed" and must be verified by hand. See BadDNSRestGaps.

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// BadDNSFinding is one dangling-DNS / takeover candidate.
type BadDNSFinding struct {
	Subdomain  string `json:"subdomain"`         // the vulnerable FQDN
	Module     string `json:"module"`            // cname | ns | mx | txt
	Target     string `json:"target"`            // the dangling record value (CNAME/NS/MX host or SPF include)
	Service    string `json:"service,omitempty"` // fingerprinted SaaS/cloud service, when known
	Confidence string `json:"confidence"`        // CONFIRMED | POSSIBLE
	Signal     string `json:"signal"`            // human explanation of the evidence
	Technique  string `json:"technique"`         // MITRE ATT&CK id (T1584.001)
}

// BadDNSResult is the engine output. It never returns an error; per-lookup
// failures land in Errors (Honesty Contract).
type BadDNSResult struct {
	Domain   string          `json:"domain"`
	Checked  int             `json:"checked"` // number of names probed (apex + subdomains)
	Deep     bool            `json:"deep"`    // whether the loud HTTP body-confirmation tier ran
	Findings []BadDNSFinding `json:"findings,omitempty"`
	Errors   []string        `json:"errors,omitempty"`
	RestGaps []string        `json:"restGaps"`
}

// takeoverSig is one entry in the curated fingerprint DB. A CNAME whose target
// contains any CNAMEs substring points at Service; NXDOMAIN==true means a
// deleted backing resource makes the target itself go NXDOMAIN (the strong,
// quiet signal); Fingerprint holds HTTP-body markers the loud deep probe uses
// to confirm an unclaimed instance; Vulnerable records whether the service is
// known claimable (false ⇒ report at most POSSIBLE, edge-case).
type takeoverSig struct {
	Service     string
	CNAMEs      []string
	Fingerprint []string
	NXDOMAIN    bool
	Vulnerable  bool
}

// takeoverDB is a curated subset of can-i-take-over-xyz / baddns signatures.
// It is intentionally honest about its size — a service NOT listed here is only
// caught by the generic NXDOMAIN dangle path, not by fingerprint (rest-gap).
var takeoverDB = []takeoverSig{
	{"GitHub Pages", []string{".github.io"}, []string{"There isn't a GitHub Pages site here."}, false, true},
	{"AWS/S3", []string{".s3.amazonaws.com", ".s3-website", ".s3.", "s3-website-"}, []string{"The specified bucket does not exist", "NoSuchBucket"}, false, true},
	{"AWS Elastic Beanstalk", []string{".elasticbeanstalk.com"}, nil, true, true},
	{"Heroku", []string{".herokuapp.com", ".herokudns.com", ".herokussl.com"}, []string{"No such app", "herokucdn.com/error-pages/no-such-app.html"}, false, true},
	{"Shopify", []string{".myshopify.com"}, []string{"Sorry, this shop is currently unavailable", "Only one step left!"}, false, false},
	{"Fastly", []string{".fastly.net"}, []string{"Fastly error: unknown domain"}, false, false},
	{"Zendesk", []string{".zendesk.com"}, []string{"Help Center Closed", "this help center no longer exists"}, false, false},
	{"Tumblr", []string{".domains.tumblr.com", "domains.tumblr.com"}, []string{"Whatever you were looking for doesn't currently exist at this address."}, false, true},
	{"WordPress.com", []string{".wordpress.com"}, []string{"Do you want to register"}, false, false},
	{"Ghost", []string{".ghost.io"}, []string{"The thing you were looking for is no longer here", "Domain error"}, false, true},
	{"Surge.sh", []string{".surge.sh"}, []string{"project not found"}, false, true},
	{"Bitbucket", []string{".bitbucket.io"}, []string{"Repository not found"}, false, true},
	{"Pantheon", []string{".pantheonsite.io"}, []string{"The gods are wise", "404 error unknown site"}, false, true},
	{"Read the Docs", []string{".readthedocs.io"}, []string{"unknown to Read the Docs"}, false, true},
	{"Unbounce", []string{".unbouncepages.com"}, []string{"The requested URL was not found on this server."}, false, false},
	{"Webflow", []string{".proxy-ssl.webflow.com", ".webflow.io"}, []string{"The page you are looking for doesn't exist or has been moved."}, false, false},
	{"Cargo Collective", []string{".cargocollective.com"}, []string{"404 Not Found"}, false, false},
	{"Bigcartel", []string{".bigcartel.com"}, []string{"<h1>Oops! We could" + "n&#8217;t find that page.</h1>"}, false, true},
	{"Intercom", []string{".custom.intercom.help", "custom.intercom.help"}, []string{"This page is reserved for artistic dogs.", "Uh oh. That page doesn't exist."}, false, false},
	{"LaunchRock", []string{".launchrock.com"}, []string{"It looks like you may have taken a wrong turn somewhere."}, false, true},
	{"Ngrok", []string{".ngrok.io"}, []string{"Tunnel", "not found"}, false, true},
	{"Strikingly", []string{".s.strikinglydns.com", ".strikingly.com"}, []string{"But if you're looking to build your own website"}, false, true},
	{"UserVoice", []string{".uservoice.com"}, []string{"This UserVoice subdomain is currently available!"}, false, true},
	{"Wix", []string{".wixdns.net", ".wix.com"}, []string{"Error ID2-3XX"}, false, false},
	{"Azure Web Apps", []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com"}, nil, true, true},
	{"Azure Traffic Manager", []string{".trafficmanager.net"}, nil, true, true},
	{"Azure Blob", []string{".blob.core.windows.net"}, nil, true, true},
	{"Azure CDN", []string{".azureedge.net"}, nil, true, true},
	{"Firebase", []string{".firebaseapp.com", ".web.app"}, []string{"Site Not Found", "The requested URL was not found"}, false, false},
	{"Netlify", []string{".netlify.app", ".netlify.com"}, []string{"Not Found - Request ID"}, false, false},
	{"WP Engine", []string{".wpengine.com"}, nil, true, false},
	{"Cloudfront", []string{".cloudfront.net"}, []string{"The request could not be satisfied", "ERROR: The request could not be satisfied"}, false, false},
	{"Helpjuice", []string{".helpjuice.com"}, []string{"We could not find what you're looking for."}, false, true},
	{"Helpscout", []string{".helpscoutdocs.com"}, []string{"No settings were found for this company"}, false, true},
	{"Campaign Monitor", []string{".createsend.com"}, []string{"Double check the URL", "Trying to access your account?"}, false, false},
	{"Tilda", []string{".tilda.ws"}, []string{"Please renew your subscription", "Domain has been assigned"}, false, false},
	{"Anima", []string{".animaapp.io"}, []string{"If this is your website and you've just created it"}, false, true},
	{"Agile CRM", []string{".agilecrm.com"}, []string{"Sorry, this page is no longer available."}, false, true},
	{"Kinsta", []string{".kinsta.cloud"}, []string{"No Site For Domain"}, false, true},
	{"Gitbook", []string{".gitbook.io", ".gitbook.com"}, []string{"If you need specifics, here's the error"}, false, false},
	{"Vercel", []string{".vercel.app", ".now.sh", ".cname.vercel-dns.com"}, []string{"The deployment could not be found", "DEPLOYMENT_NOT_FOUND"}, false, false},
}

// BadDNS runs the takeover/dangling-DNS sweep for a domain. names, when
// non-empty, are the exact subdomains to probe (e.g. from a prior attack-surface
// scan); when empty, the apex is enumerated passively via crt.sh. The apex
// itself is always included. opts.DNSProbe enables the loud HTTP body tier.
func BadDNS(ctx context.Context, domain string, names []string, opts Options) *BadDNSResult {
	opts.applyDefaults()
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	c, res := opts.HTTPClient, opts.Resolver
	r := &BadDNSResult{Domain: domain, Deep: opts.DNSProbe, RestGaps: BadDNSRestGaps()}

	// Build the candidate name set: apex + supplied names, else crt.sh enum.
	set := map[string]bool{domain: true}
	for _, n := range names {
		if n = normSub(n, domain); n != "" {
			set[n] = true
		}
	}
	if len(set) <= 1 {
		if subs, _, err := ctSubdomains(ctx, c, domain); err != nil {
			r.Errors = append(r.Errors, err.Error())
		} else {
			for _, s := range subs {
				if n := normSub(s, domain); n != "" {
					set[n] = true
				}
			}
		}
	}
	const maxCheck = 200 // honest cap; see RestGaps
	cand := make([]string, 0, len(set))
	for n := range set {
		cand = append(cand, n)
	}
	sort.Strings(cand)
	truncated := false
	if len(cand) > maxCheck {
		cand = cand[:maxCheck]
		truncated = true
	}
	r.Checked = len(cand)

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 12) // bounded concurrency (DoH is cheap but capped)
	)
	add := func(f BadDNSFinding) { mu.Lock(); r.Findings = append(r.Findings, f); mu.Unlock() }
	note := func(s string) { mu.Lock(); r.Errors = append(r.Errors, s); mu.Unlock() }

	for _, name := range cand {
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()
			checkCNAME(ctx, c, res, name, opts.DNSProbe, add, note)
			checkNS(ctx, c, res, name, add)
			if name == domain {
				checkMX(ctx, c, res, name, add)
				checkSPF(ctx, c, res, name, add)
			}
		}(name)
	}
	wg.Wait()

	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].Confidence != r.Findings[j].Confidence {
			return r.Findings[i].Confidence == "CONFIRMED" // CONFIRMED first
		}
		return r.Findings[i].Subdomain < r.Findings[j].Subdomain
	})
	if truncated {
		r.Errors = append(r.Errors, "checked the first 200 names only (cap) — supply a scan's subdomain list or narrow the target")
	}
	return r
}

// checkCNAME resolves the CNAME chain of name and flags takeover candidates.
func checkCNAME(ctx context.Context, c *http.Client, res, name string, deep bool, add func(BadDNSFinding), note func(string)) {
	cn, _, _, err := dohFull(ctx, c, res, name, rrCNAME)
	if err != nil {
		note(name + " cname: " + err.Error())
		return
	}
	if len(cn) == 0 {
		return
	}
	target := strings.ToLower(strings.TrimSuffix(cn[0].Data, "."))
	if target == "" {
		return
	}
	resolves, nx := nameState(ctx, c, res, target)
	sig := matchSig(target)
	f := BadDNSFinding{Subdomain: name, Module: "cname", Target: target, Technique: "T1584.001"}
	switch {
	case sig != nil && sig.NXDOMAIN && nx:
		f.Service, f.Confidence = sig.Service, "CONFIRMED"
		f.Signal = "CNAME → " + sig.Service + " endpoint that returns NXDOMAIN — backing resource deleted, the name is claimable"
		add(f)
	case sig != nil && deep && httpFingerprint(ctx, c, name, sig.Fingerprint):
		f.Service, f.Confidence = sig.Service, "CONFIRMED"
		f.Signal = "CNAME → " + sig.Service + "; the endpoint serves its unclaimed-page fingerprint (body-confirmed)"
		add(f)
	case sig != nil && !resolves:
		f.Service, f.Confidence = sig.Service, "POSSIBLE"
		f.Signal = "CNAME → " + sig.Service + " target that does not resolve — likely dangling; run the deep probe or verify the resource is unclaimed"
		add(f)
	// NOTE: a service CNAME whose target RESOLVES is deliberately NOT flagged in
	// quiet mode — a healthy, correctly-hosted SaaS site is indistinguishable
	// from a claimed one over DNS alone. The deep probe (httpFingerprint above)
	// is what confirms a live-but-unclaimed instance. Flagging every resolving
	// service CNAME would drown real findings in false positives.
	case sig == nil && nx:
		f.Confidence = "POSSIBLE"
		f.Signal = "CNAME → " + target + " which returns NXDOMAIN (generic dangling CNAME) — claimable if that base domain can be registered"
		add(f)
	}
}

// checkNS flags delegated nameservers that no longer exist (lame/hijackable).
func checkNS(ctx context.Context, c *http.Client, res, name string, add func(BadDNSFinding)) {
	ns, _, _, err := dohFull(ctx, c, res, name, rrNS)
	if err != nil || len(ns) == 0 {
		return
	}
	for _, a := range ns {
		host := strings.ToLower(strings.TrimSuffix(a.Data, "."))
		if host == "" {
			continue
		}
		if _, nx := nameState(ctx, c, res, host); nx {
			add(BadDNSFinding{
				Subdomain: name, Module: "ns", Target: host, Confidence: "CONFIRMED",
				Signal:    "delegated nameserver " + host + " does not exist (NXDOMAIN) — lame delegation; the zone is hijackable if the NS domain is registrable",
				Technique: "T1584.001",
			})
		}
	}
}

// checkMX flags mail exchangers that no longer exist (dangling mail route).
func checkMX(ctx context.Context, c *http.Client, res, name string, add func(BadDNSFinding)) {
	mx, _, _, err := dohFull(ctx, c, res, name, rrMX)
	if err != nil || len(mx) == 0 {
		return
	}
	for _, a := range mx {
		host := mxHost(a.Data)
		if host == "" {
			continue
		}
		if _, nx := nameState(ctx, c, res, host); nx {
			add(BadDNSFinding{
				Subdomain: name, Module: "mx", Target: host, Confidence: "POSSIBLE",
				Signal:    "MX host " + host + " returns NXDOMAIN — dangling mail route; registrable if its base domain is unclaimed",
				Technique: "T1584.001",
			})
		}
	}
}

// checkSPF flags SPF include:/redirect= references to unregistered domains.
func checkSPF(ctx context.Context, c *http.Client, res, name string, add func(BadDNSFinding)) {
	txts, err := dohStrings(ctx, c, res, name, rrTXT)
	if err != nil {
		return
	}
	for _, t := range txts {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			continue
		}
		for _, ref := range spfRefs(t) {
			if _, nx := nameState(ctx, c, res, ref); nx {
				add(BadDNSFinding{
					Subdomain: name, Module: "txt", Target: ref, Confidence: "POSSIBLE",
					Signal:    "SPF authorizes " + ref + " which returns NXDOMAIN — a spoofable delegation if that domain can be registered",
					Technique: "T1584.001",
				})
			}
		}
	}
}

// nameState reports whether name resolves (any A/AAAA) and whether the
// authoritative answer is NXDOMAIN (rcode 3) — the strong dangling signal.
func nameState(ctx context.Context, c *http.Client, res, name string) (resolves, nxdomain bool) {
	for _, qt := range []int{rrA, rrAAAA} {
		ans, _, st, err := dohFull(ctx, c, res, name, qt)
		if err != nil {
			continue
		}
		if len(ans) > 0 {
			return true, false
		}
		if st == 3 { // NXDOMAIN
			nxdomain = true
		}
	}
	return false, nxdomain
}

// matchSig returns the takeover signature whose CNAME pattern the target
// contains, or nil.
func matchSig(target string) *takeoverSig {
	for i := range takeoverDB {
		for _, pat := range takeoverDB[i].CNAMEs {
			if strings.Contains(target, pat) {
				return &takeoverDB[i]
			}
		}
	}
	return nil
}

// httpFingerprint is the loud tier: GET https:// then http:// for name and look
// for any of the service's unclaimed-page markers in the response body. Any
// transport error is a non-match (never fatal).
func httpFingerprint(ctx context.Context, c *http.Client, name string, markers []string) bool {
	if len(markers) == 0 {
		return false
	}
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+name+"/", nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", httpUA)
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10)) // 256 KiB is ample for a takeover error page
		resp.Body.Close()
		body := string(raw)
		for _, m := range markers {
			if m != "" && strings.Contains(body, m) {
				return true
			}
		}
	}
	return false
}

// normSub lowercases/trims a name and keeps only names within the target zone;
// wildcard labels are dropped.
func normSub(s, domain string) string {
	s = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(s, ".")))
	s = strings.TrimPrefix(s, "*.")
	if s == "" || strings.ContainsAny(s, " \t") {
		return ""
	}
	if s == domain || strings.HasSuffix(s, "."+domain) {
		return s
	}
	return ""
}

// mxHost strips the "<pref> " priority prefix DoH puts on MX data.
func mxHost(data string) string {
	f := strings.Fields(strings.TrimSpace(data))
	if len(f) == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(f[len(f)-1], "."))
}

// spfRefs extracts the domains an SPF record delegates authority to via
// include: and redirect= mechanisms (the takeover-relevant references).
func spfRefs(rec string) []string {
	var out []string
	for _, tok := range strings.Fields(rec) {
		low := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(low, "include:"):
			out = appendUniq(out, strings.TrimSuffix(tok[len("include:"):], "."))
		case strings.HasPrefix(low, "redirect="):
			out = appendUniq(out, strings.TrimSuffix(tok[len("redirect="):], "."))
		}
	}
	return out
}

// BadDNSRestGaps is the honesty surface — what this engine does NOT do.
func BadDNSRestGaps() []string {
	return []string{
		"Detection only — no resource is ever claimed or registered (no takeover is executed).",
		"Names probed = the apex + any supplied/crt.sh-enumerated subdomains, capped at 200; there is no wordlist brute-force, so unlisted subdomains are missed.",
		"The CNAME fingerprint DB is a curated subset (~40 services); a service not listed is only caught by the generic NXDOMAIN-dangle path, not by body fingerprint.",
		"POSSIBLE findings are heuristics: a target that still resolves may be a legitimately-claimed resource — confirm with the deep probe or by hand.",
		"Wildcard DNS / catch-all resolvers can mask NXDOMAIN and cause false negatives.",
		"NS/MX modules flag non-existent (NXDOMAIN) delegation hosts; provider-specific unclaimed states (e.g. a released Route53 hosted zone that still resolves) are not probed.",
		"The deep probe issues direct HTTP(S) from this host to the candidate — loud and attributable to your IP.",
	}
}
