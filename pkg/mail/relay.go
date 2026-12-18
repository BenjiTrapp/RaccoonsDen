package mail

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"sort"
	"strings"
	"time"
)

// Relay is a discovered (or operator-specified) internal SMTP relay.
type Relay struct {
	Host     string
	Port     int
	StartTLS bool
	Auth     smtp.Auth // nil = no per-message auth (typical internal port-25 relay)
	// Source records HOW the relay was found, for the operator-facing summary
	// ("autodiscover", "mx", "default:exchange", "manual").
	Source string
}

func (r *Relay) String() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s:%d (%s)", r.Host, r.Port, r.Source)
}

// netProbe abstracts the three network operations relay discovery needs, so
// tests can drive DiscoverRelay deterministically without touching DNS or the
// wire. The zero value (nil) selects the real, live implementation.
type netProbe struct {
	lookupMX func(domain string) ([]*net.MX, error)
	dial     func(host string, port int) bool
	httpGet  func(url string) (int, []byte, error)
}

func (p *netProbe) mx(domain string) ([]*net.MX, error) {
	if p != nil && p.lookupMX != nil {
		return p.lookupMX(domain)
	}
	return net.LookupMX(domain)
}

func (p *netProbe) tryDial(host string, port int) bool {
	if p != nil && p.dial != nil {
		return p.dial(host, port)
	}
	return liveDial(host, port)
}

func (p *netProbe) get(url string) (int, []byte, error) {
	if p != nil && p.httpGet != nil {
		return p.httpGet(url)
	}
	return liveGet(url)
}

// DiscoverRelay locates the internal SMTP relay for domain, trying three
// strategies in order of specificity:
//
//  1. Autodiscover v2 — GET https://autodiscover.<domain>/autodiscover/
//     autodiscover.json?...&Protocol=SMTP. Best-effort: many tenants don't
//     surface an SMTP endpoint here, so a miss just falls through (see the
//     honesty note in DiscoverRelayWithHint).
//  2. DNS MX lookup — the MX host almost always also speaks SMTP on 25.
//  3. Known default hostnames — exchange./smtp./mail.<domain> on 25 then 587.
//
// It returns the first relay that answers, or an error naming every strategy
// that was tried.
func DiscoverRelay(domain string) (*Relay, error) {
	return discoverRelay(domain, nil)
}

func discoverRelay(domain string, p *netProbe) (*Relay, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "@")
	if domain == "" {
		return nil, fmt.Errorf("mail: empty domain for relay discovery")
	}

	var tried []string

	if r, err := autodiscoverV2(domain, p); err == nil {
		return r, nil
	} else {
		tried = append(tried, "autodiscover("+err.Error()+")")
	}

	if r, err := mxLookup(domain, p); err == nil {
		return r, nil
	} else {
		tried = append(tried, "mx("+err.Error()+")")
	}

	for _, prefix := range []string{"exchange", "smtp", "mail", "relay"} {
		host := prefix + "." + domain
		if p.tryDial(host, 25) {
			return &Relay{Host: host, Port: 25, Source: "default:" + prefix}, nil
		}
		if p.tryDial(host, 587) {
			return &Relay{Host: host, Port: 587, StartTLS: true, Source: "default:" + prefix + ":587"}, nil
		}
	}
	tried = append(tried, "defaults(exchange/smtp/mail/relay:25,587)")

	return nil, fmt.Errorf("mail: no SMTP relay found for %s (tried %s)", domain, strings.Join(tried, ", "))
}

// autodiscoverJSON is the subset of the Autodiscover v2 JSON we consume. The
// endpoint most reliably answers for the "AutodiscoverV1"/"ActiveSync"
// protocols; SMTP support is inconsistent, so this is a best-effort strategy.
type autodiscoverJSON struct {
	Protocol   string `json:"Protocol"`
	Url        string `json:"Url"`
	Server     string `json:"Server"`
	SmtpServer string `json:"SmtpServer"`
	Port       int    `json:"Port"`
}

func autodiscoverV2(domain string, p *netProbe) (*Relay, error) {
	url := fmt.Sprintf("https://autodiscover.%s/autodiscover/autodiscover.json?Email=user@%s&Protocol=SMTP", domain, domain)
	status, body, err := p.get(url)
	if err != nil {
		return nil, fmt.Errorf("http: %v", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	var a autodiscoverJSON
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("json: %v", err)
	}
	host := firstNonEmpty(a.SmtpServer, a.Server)
	if host == "" && a.Url != "" {
		// Some responses give a URL rather than a bare host; keep the host part.
		host = hostOf(a.Url)
	}
	if host == "" {
		return nil, fmt.Errorf("no smtp host in response")
	}
	port := a.Port
	startTLS := false
	if port == 0 {
		port = 587
		startTLS = true
	}
	return &Relay{Host: host, Port: port, StartTLS: startTLS, Source: "autodiscover"}, nil
}

func mxLookup(domain string, p *netProbe) (*Relay, error) {
	mxs, err := p.mx(domain)
	if err != nil {
		return nil, fmt.Errorf("lookup: %v", err)
	}
	if len(mxs) == 0 {
		return nil, fmt.Errorf("no MX records")
	}
	// Lowest Pref = highest priority.
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	host := strings.TrimSuffix(mxs[0].Host, ".")
	return &Relay{Host: host, Port: 25, Source: "mx"}, nil
}

// ParseRelay parses an operator-supplied "host[:port]" override into a Relay.
// Port defaults to 25; :587 flips StartTLS on.
func ParseRelay(spec string) (*Relay, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("mail: empty relay spec")
	}
	host, portStr, err := net.SplitHostPort(spec)
	if err != nil {
		// No port given — default to 25.
		return &Relay{Host: spec, Port: 25, Source: "manual"}, nil
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port <= 0 {
		return nil, fmt.Errorf("mail: bad port in relay %q", spec)
	}
	return &Relay{Host: host, Port: port, StartTLS: port == 587, Source: "manual"}, nil
}

func liveDial(host string, port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 3*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func liveGet(url string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			// Autodiscover hosts frequently present a cert for the apex domain;
			// discovery is not a trust decision, so don't fail on the name.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if len(buf) > 1<<20 { // 1 MiB safety cap
			break
		}
		if rerr != nil {
			break
		}
	}
	return resp.StatusCode, buf, nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func hostOf(url string) string {
	s := url
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	return s
}

// DomainOf extracts the domain from an email address ("max@corp.de" → "corp.de").
func DomainOf(addr string) string {
	addr = addrOnly(addr)
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}
