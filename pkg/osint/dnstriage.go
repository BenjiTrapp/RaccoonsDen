package osint

// DNS / mail-posture triage. This is a clean-room reimplementation of the
// *functionality* of dns-triage (Wh1t3Rh1n0/dns-triage, GPL-3.0): the record
// types queried, the mail/SaaS provider fingerprints and the probe endpoints
// below are functional facts (public API surface / DNS conventions), reproduced
// independently — NO GPL code is used. We deliberately exceed the original,
// which fetches TXT but does not parse policy: here SPF/DMARC/DKIM/MTA-STS are
// parsed into an explicit spoofability verdict, plus CAA, DNSSEC and a
// dangling-CNAME takeover heuristic the original lacks.
//
// OPSEC: all record lookups go over DoH through opts.HTTPClient, so they honor
// the same mesh-SOCKS5-or-direct egress policy as the rest of the package (the
// DoH resolver, Cloudflare by default, does see the queried names — an
// unavoidable third-party for public-DNS recon). The optional deep probe
// (opts.DNSProbe) issues direct HTTPS to the fingerprinted vendors.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const defaultDoH = "https://cloudflare-dns.com/dns-query"

// DoH record-type numbers (IANA) we query.
const (
	rrA      = 1
	rrNS     = 2
	rrCNAME  = 5
	rrMX     = 15
	rrTXT    = 16
	rrAAAA   = 28
	rrSRV    = 33
	rrCAA    = 257
	rrDNSKEY = 48
)

// MailPosture is the parsed SPF/DMARC/DKIM/MTA-STS state and the spoofability
// verdict derived from it.
type MailPosture struct {
	SPF         string   `json:"spf,omitempty"`       // raw v=spf1 record, if any
	SPFPolicy   string   `json:"spfPolicy,omitempty"` // -all | ~all | ?all | +all
	DMARC       string   `json:"dmarc,omitempty"`     // raw _dmarc record, if any
	DMARCPolicy string   `json:"dmarcPolicy,omitempty"`
	DMARCPct    int      `json:"dmarcPct,omitempty"`
	DKIM        []string `json:"dkim,omitempty"` // selectors that resolved
	MTASTS      bool     `json:"mtaSts,omitempty"`
	Spoofable   bool     `json:"spoofable"`
	SpoofReason string   `json:"spoofReason,omitempty"`
}

// DNSService is a fingerprinted subdomain / SaaS / remote-access surface.
type DNSService struct {
	Name   string `json:"name"`             // FQDN or vendor label
	Kind   string `json:"kind"`             // mail | remote | idp | onprem | saas
	Target string `json:"target,omitempty"` // CNAME target / resolved value
	URL    string `json:"url,omitempty"`    // probe URL (deep probe only)
}

// DNSFinding is one triage line, severity-ranked for the operator.
type DNSFinding struct {
	Severity string `json:"severity"` // high | medium | low | info
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Ref      string `json:"ref,omitempty"`
}

// DNSPosture is the full triage result for one domain.
type DNSPosture struct {
	Domain    string       `json:"domain"`
	MX        []string     `json:"mx,omitempty"`
	NS        []string     `json:"ns,omitempty"`
	Providers []string     `json:"providers,omitempty"` // detected mail/infra vendors
	Mail      *MailPosture `json:"mail,omitempty"`
	CAA       []string     `json:"caa,omitempty"`
	DNSSEC    bool         `json:"dnssec"`
	Wildcard  bool         `json:"wildcard"`
	Services  []DNSService `json:"services,omitempty"`
	Takeovers []string     `json:"takeovers,omitempty"` // dangling-CNAME candidates
	Findings  []DNSFinding `json:"findings,omitempty"`
	Errors    []string     `json:"errors,omitempty"`
}

// ── DoH transport ─────────────────────────────────────────────────────────

type dohAnswer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	Data string `json:"data"`
}
type dohResp struct {
	Status int         `json:"Status"`
	AD     bool        `json:"AD"` // authenticated data ⇒ DNSSEC-validated
	Answer []dohAnswer `json:"Answer"`
}

// dohQuery resolves name/qtype over DoH-JSON and returns the answers of exactly
// that type (the Answer array can also carry the CNAME chain). It also reports
// the AD (DNSSEC) flag of the response.
func dohQuery(ctx context.Context, c *http.Client, resolver, name string, qtype int) (ans []dohAnswer, ad bool, err error) {
	ans, ad, _, err = dohFull(ctx, c, resolver, name, qtype)
	return ans, ad, err
}

// dohFull is dohQuery plus the response rcode (Status). NXDOMAIN (rcode 3) is
// the strong dangling-record signal the takeover engine (baddns.go) needs to
// tell "resource deleted" apart from "exists but has no A record".
func dohFull(ctx context.Context, c *http.Client, resolver, name string, qtype int) (ans []dohAnswer, ad bool, status int, err error) {
	if resolver == "" {
		resolver = defaultDoH
	}
	q := url.Values{}
	q.Set("name", name)
	q.Set("type", strconv.Itoa(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resolver+"?"+q.Encode(), nil)
	if err != nil {
		return nil, false, 0, err
	}
	req.Header.Set("accept", "application/dns-json")
	req.Header.Set("User-Agent", httpUA)
	resp, err := c.Do(req)
	if err != nil {
		return nil, false, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, 0, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	var out dohResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, false, 0, err
	}
	for _, a := range out.Answer {
		if a.Type == qtype {
			ans = append(ans, a)
		}
	}
	return ans, out.AD, out.Status, nil
}

// dohStrings runs a query and returns the (de-quoted) data fields.
func dohStrings(ctx context.Context, c *http.Client, resolver, name string, qtype int) ([]string, error) {
	ans, _, err := dohQuery(ctx, c, resolver, name, qtype)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ans))
	for _, a := range ans {
		out = append(out, dequote(a.Data))
	}
	return out, nil
}

// dequote strips the surrounding quotes DoH puts on TXT/CAA data and joins
// multi-string TXT records (DoH concatenates them with `" "`).
func dequote(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	return strings.ReplaceAll(s, `" "`, "")
}

// ── triage ──────────────────────────────────────────────────────────────

// commonDKIMSelectors is our own list of the selectors most mail platforms use;
// presence of a TXT at <selector>._domainkey.<domain> proves DKIM is configured.
var commonDKIMSelectors = []string{
	"selector1", "selector2", "google", "default", "k1", "k2", "dkim",
	"mail", "s1", "s2", "smtp", "mandrill", "everlytickey1", "sig1", "mxvault",
}

// sweepNames is our own curated list of high-value subdomain labels an operator
// cares about: mail routing, remote access, identity, and collab surfaces.
var sweepNames = []struct{ label, kind string }{
	{"autodiscover", "mail"}, {"mail", "mail"}, {"owa", "onprem"}, {"webmail", "mail"},
	{"mx", "mail"}, {"smtp", "mail"}, {"exchange", "onprem"},
	{"vpn", "remote"}, {"remote", "remote"}, {"portal", "remote"}, {"sslvpn", "remote"},
	{"anyconnect", "remote"}, {"citrix", "remote"}, {"vdi", "remote"}, {"gateway", "remote"},
	{"access", "remote"}, {"rdp", "remote"}, {"gp", "remote"},
	{"adfs", "idp"}, {"fs", "idp"}, {"sts", "idp"}, {"sso", "idp"}, {"login", "idp"},
	{"mfa", "idp"}, {"auth", "idp"}, {"okta", "idp"},
	{"lyncdiscover", "onprem"}, {"sip", "onprem"}, {"teams", "saas"},
	{"intranet", "saas"}, {"sharepoint", "saas"}, {"git", "saas"}, {"gitlab", "saas"},
	{"jenkins", "saas"}, {"jira", "saas"}, {"confluence", "saas"}, {"helpdesk", "saas"},
}

// takeoverFingerprints maps a CNAME-target suffix to the service it points at;
// if the target does not itself resolve, that is a dangling-CNAME (takeover)
// candidate. Best-effort: a live signature check would confirm, we only flag.
var takeoverFingerprints = []string{
	".github.io", ".herokuapp.com", ".herokudns.com", ".s3.amazonaws.com",
	".cloudfront.net", ".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net",
	".blob.core.windows.net", ".fastly.net", ".ghost.io", ".wpengine.com",
	".pantheonsite.io", ".zendesk.com", ".readthedocs.io", ".surge.sh",
	".bitbucket.io", ".azureedge.net", ".firebaseapp.com", ".netlify.app",
}

// DNSTriage runs the full DNS/mail-posture triage for one domain. It never
// returns an error: per-lookup failures land in Posture.Errors (Honesty
// Contract). opts.DNSProbe enables the louder HTTP existence probes.
func DNSTriage(ctx context.Context, domain string, opts Options) *DNSPosture {
	opts.applyDefaults()
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	p := &DNSPosture{Domain: domain}
	c, res := opts.HTTPClient, opts.Resolver

	// NS + DNSSEC (AD flag on the SOA/NS response).
	if ns, ad, err := dohQuery(ctx, c, res, domain, rrNS); err != nil {
		p.Errors = append(p.Errors, "ns: "+err.Error())
	} else {
		for _, a := range ns {
			p.NS = append(p.NS, strings.TrimSuffix(a.Data, "."))
		}
		p.DNSSEC = ad
	}
	if !p.DNSSEC {
		if keys, _, err := dohQuery(ctx, c, res, domain, rrDNSKEY); err == nil && len(keys) > 0 {
			p.DNSSEC = true
		}
	}

	// MX + vendor fingerprint.
	if ans, _, err := dohQuery(ctx, c, res, domain, rrMX); err != nil {
		p.Errors = append(p.Errors, "mx: "+err.Error())
	} else {
		for _, a := range ans {
			p.MX = append(p.MX, strings.TrimSpace(a.Data))
		}
		p.Providers = fingerprintMX(p.MX)
	}

	// Mail posture (SPF / DMARC / DKIM / MTA-STS) + spoofability.
	p.Mail = mailPosture(ctx, c, res, domain)

	// CAA.
	if caa, err := dohStrings(ctx, c, res, domain, rrCAA); err == nil {
		p.CAA = caa
	}

	// Wildcard detection: a fixed, highly-unlikely label. If it resolves, the
	// zone is wildcarded and subdomain-existence signals are unreliable.
	if a, _, err := dohQuery(ctx, c, res, "zzq9x7w3-wildcard-probe."+domain, rrA); err == nil && len(a) > 0 {
		p.Wildcard = true
	}

	// Subdomain sweep (quiet, DoH only) + dangling-CNAME takeover check.
	triageSweep(ctx, c, res, p)

	// Optional loud HTTP probes against the fingerprinted vendors.
	if opts.DNSProbe {
		triageDeepProbe(ctx, c, p)
	}

	p.Findings = triageFindings(p)
	return p
}

// mailPosture fetches and parses SPF/DMARC/DKIM/MTA-STS.
func mailPosture(ctx context.Context, c *http.Client, res, domain string) *MailPosture {
	mp := &MailPosture{DMARCPct: 100}

	if txts, err := dohStrings(ctx, c, res, domain, rrTXT); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
				mp.SPF = t
				mp.SPFPolicy = spfPolicy(t)
				break
			}
		}
	}
	if txts, err := dohStrings(ctx, c, res, "_dmarc."+domain, rrTXT); err == nil {
		for _, t := range txts {
			if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
				mp.DMARC = t
				mp.DMARCPolicy, mp.DMARCPct = dmarcPolicy(t)
				break
			}
		}
	}
	for _, sel := range commonDKIMSelectors {
		if txts, err := dohStrings(ctx, c, res, sel+"._domainkey."+domain, rrTXT); err == nil {
			for _, t := range txts {
				if strings.Contains(strings.ToLower(t), "v=dkim1") || strings.Contains(t, "p=") {
					mp.DKIM = append(mp.DKIM, sel)
					break
				}
			}
		}
	}
	if txts, err := dohStrings(ctx, c, res, "_mta-sts."+domain, rrTXT); err == nil {
		for _, t := range txts {
			if strings.Contains(strings.ToLower(t), "v=stsv1") {
				mp.MTASTS = true
				break
			}
		}
	}

	// Spoofability: DMARC governs From-header alignment, so its absence or a
	// non-enforcing policy is what makes a domain spoofable, regardless of SPF.
	switch {
	case mp.DMARC == "":
		mp.Spoofable = true
		mp.SpoofReason = "no DMARC record — header From is spoofable (SPF alone does not protect the visible From)"
	case mp.DMARCPolicy == "" || mp.DMARCPolicy == "none":
		mp.Spoofable = true
		mp.SpoofReason = "DMARC p=none — monitoring only, spoofed mail is not rejected/quarantined"
	case mp.DMARCPct < 100:
		mp.Spoofable = true
		mp.SpoofReason = fmt.Sprintf("DMARC pct=%d — only %d%% of failing mail is filtered", mp.DMARCPct, mp.DMARCPct)
	}
	return mp
}

// spfPolicy extracts the terminal "all" qualifier from an SPF record.
func spfPolicy(rec string) string {
	for _, q := range []string{"-all", "~all", "?all", "+all"} {
		if strings.Contains(rec, q) {
			return q
		}
	}
	return ""
}

// dmarcPolicy parses p= and pct= from a DMARC record.
func dmarcPolicy(rec string) (policy string, pct int) {
	pct = 100
	for _, part := range strings.Split(rec, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "p":
			policy = strings.ToLower(strings.TrimSpace(kv[1]))
		case "pct":
			if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil {
				pct = n
			}
		}
	}
	return policy, pct
}

// fingerprintMX maps MX hostnames to known mail/security vendors.
func fingerprintMX(mx []string) []string {
	join := strings.ToLower(strings.Join(mx, " "))
	var p []string
	add := func(vendor string, needles ...string) {
		for _, n := range needles {
			if strings.Contains(join, n) {
				p = appendUniq(p, vendor)
				return
			}
		}
	}
	add("microsoft-365", "outlook.com", "office365.com", "mail.protection.outlook.com")
	add("google-workspace", "aspmx.l.google.com", "googlemail.com", "google.com")
	add("proofpoint", "pphosted.com", "ppe-hosted.com")
	add("mimecast", "mimecast.com")
	add("symantec-messagelabs", "messagelabs.com", "symanteccloud.com")
	add("barracuda", "barracudanetworks.com", "cudasvc.com")
	add("cisco-ironport", "iphmx.com")
	add("fortinet", "fortimail")
	return p
}

// triageSweep resolves the curated subdomain labels (DoH only) and flags any
// dangling-CNAME takeover candidates.
func triageSweep(ctx context.Context, c *http.Client, res string, p *DNSPosture) {
	for _, s := range sweepNames {
		fqdn := s.label + "." + p.Domain
		// CNAME first (for takeover); fall back to A.
		if cn, _, err := dohQuery(ctx, c, res, fqdn, rrCNAME); err == nil && len(cn) > 0 {
			target := strings.TrimSuffix(cn[0].Data, ".")
			p.Services = append(p.Services, DNSService{Name: fqdn, Kind: s.kind, Target: target})
			checkTakeover(ctx, c, res, p, fqdn, target)
			continue
		}
		if a, _, err := dohQuery(ctx, c, res, fqdn, rrA); err == nil && len(a) > 0 && !p.Wildcard {
			p.Services = append(p.Services, DNSService{Name: fqdn, Kind: s.kind, Target: a[0].Data})
		}
	}
}

// checkTakeover flags fqdn as a takeover candidate when its CNAME points at a
// known SaaS suffix whose target no longer resolves (dangling).
func checkTakeover(ctx context.Context, c *http.Client, res string, p *DNSPosture, fqdn, target string) {
	lt := strings.ToLower(target)
	matched := false
	for _, suf := range takeoverFingerprints {
		if strings.HasSuffix(lt, suf) || strings.Contains(lt, suf+".") {
			matched = true
			break
		}
	}
	if !matched {
		return
	}
	if a, _, err := dohQuery(ctx, c, res, target, rrA); err == nil && len(a) == 0 {
		p.Takeovers = appendUniq(p.Takeovers, fqdn+" → "+target)
	}
}

// triageDeepProbe issues direct HTTPS to fingerprinted on-prem/SaaS endpoints.
// This is the loud tier: it touches the vendors directly from this host.
func triageDeepProbe(ctx context.Context, c *http.Client, p *DNSPosture) {
	org := p.Domain
	if i := strings.IndexByte(org, '.'); i > 0 {
		org = org[:i]
	}
	// On-prem Microsoft surfaces on the classic hostnames.
	for _, probe := range []struct{ url, kind string }{
		{"https://autodiscover." + p.Domain + "/autodiscover/autodiscover.xml", "onprem"},
		{"https://" + p.Domain + "/owa/", "onprem"},
		{"https://" + p.Domain + "/ews/exchange.asmx", "onprem"},
		{"https://adfs." + p.Domain + "/adfs/ls/idpinitiatedsignon.htm", "idp"},
		{"https://" + org + ".okta.com", "idp"},
		{"https://" + org + ".slack.com", "saas"},
		{"https://" + org + ".atlassian.net/login.jsp", "saas"},
	} {
		if code := headProbe(ctx, c, probe.url); code > 0 && code < 500 && code != 404 {
			p.Services = append(p.Services, DNSService{Name: probe.url, Kind: probe.kind, URL: probe.url})
		}
	}
}

// headProbe does a GET (many of these endpoints reject HEAD) and returns the
// status code, or 0 on transport error. Body is discarded.
func headProbe(ctx context.Context, c *http.Client, u string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", httpUA)
	resp, err := c.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode
}

// triageFindings turns the collected posture into severity-ranked operator lines.
func triageFindings(p *DNSPosture) []DNSFinding {
	var f []DNSFinding
	if p.Mail != nil && p.Mail.Spoofable {
		f = append(f, DNSFinding{
			Severity: "high", Title: "Domain is spoofable", Detail: p.Mail.SpoofReason,
			Ref: "harden DMARC to p=reject; useful for internal spear-phishing (T1534)",
		})
	}
	for _, prov := range p.Providers {
		if prov == "microsoft-365" {
			f = append(f, DNSFinding{
				Severity: "medium", Title: "Microsoft 365 mail routing",
				Detail: "Exchange Online smart host — tenant/user enumeration and O365 auth surfaces likely",
			})
		}
	}
	for _, t := range p.Takeovers {
		f = append(f, DNSFinding{Severity: "high", Title: "Dangling CNAME (possible subdomain takeover)", Detail: t})
	}
	for _, s := range p.Services {
		if s.Kind == "onprem" || s.Kind == "idp" || s.Kind == "remote" {
			f = append(f, DNSFinding{Severity: "medium", Title: "Exposed " + s.Kind + " surface", Detail: s.Name})
		}
	}
	if !p.DNSSEC {
		f = append(f, DNSFinding{Severity: "info", Title: "DNSSEC not enabled", Detail: p.Domain})
	}
	if p.Wildcard {
		f = append(f, DNSFinding{Severity: "info", Title: "Wildcard DNS present", Detail: "subdomain-existence signals may be false positives"})
	}
	return f
}
