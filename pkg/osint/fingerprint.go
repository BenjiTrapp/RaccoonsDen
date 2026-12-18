package osint

// Active HTTP technology fingerprint for the Asset Inventory.
//
// Given a discovered web host, we make a single clean GET and read the response
// headers plus a bounded slice of the HTML body, then match them against our own
// curated signature set (server / powered-by / generator headers, cookie names,
// well-known asset paths, CDN headers). This is a Wappalyzer-*style* idea with
// entirely our own rules — no GPL fingerprint database is ported or vendored;
// the signatures below are functional facts (a header value → a product name).
//
// HONESTY / OPSEC: unlike the passive scan sources, this sends a real request TO
// the target host — active, attributed to the operator's egress IP. It is opt-in
// per host and callers must warn the operator. We follow redirects (default
// client policy), read at most fpMaxBody of the body, and never execute JS, so a
// JS-only SPA yields only header/cookie/path signals (reported honestly).

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const fpMaxBody = 256 << 10 // read at most 256 KiB of HTML for body signatures

// FingerprintResult is the technology fingerprint of one web host.
type FingerprintResult struct {
	Target   string            `json:"target"`
	URL      string            `json:"url"`                // URL actually requested
	FinalURL string            `json:"finalUrl,omitempty"` // after redirects
	Status   int               `json:"status,omitempty"`
	Server   string            `json:"server,omitempty"`
	Cloud    string            `json:"cloud,omitempty"` // CDN/cloud inferred from headers
	Tech     []TechHit         `json:"tech,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"` // selected response headers
	Errors   []string          `json:"errors,omitempty"`
}

// headerSig matches a response header value (case-insensitive substring) to a
// catalogue token, which is then classified via ClassifyToken.
type headerSig struct {
	header string
	substr string
	token  string // classified via ClassifyToken; "" ⇒ use substr
}

var fpHeaderSigs = []headerSig{
	{header: "Server", substr: "nginx", token: "nginx"},
	{header: "Server", substr: "apache", token: "apache"},
	{header: "Server", substr: "microsoft-iis", token: "IIS"},
	{header: "Server", substr: "iis", token: "IIS"},
	{header: "Server", substr: "openresty", token: "nginx"},
	{header: "Server", substr: "caddy", token: "caddy"},
	{header: "Server", substr: "cloudflare", token: "cloudflare"},
	{header: "Server", substr: "tomcat", token: "tomcat"},
	{header: "Server", substr: "gunicorn", token: "python"},
	{header: "Server", substr: "kestrel", token: ".net"},
	{header: "X-Powered-By", substr: "php", token: "php"},
	{header: "X-Powered-By", substr: "asp.net", token: "asp.net"},
	{header: "X-Powered-By", substr: "express", token: "express"},
	{header: "X-Powered-By", substr: "next.js", token: "next.js"},
	{header: "X-AspNet-Version", substr: "", token: "asp.net"},
	{header: "X-Drupal-Cache", substr: "", token: "drupal"},
	{header: "X-Drupal-Dynamic-Cache", substr: "", token: "drupal"},
	{header: "X-Generator", substr: "drupal", token: "drupal"},
	{header: "X-Generator", substr: "typo3", token: "typo3"},
	{header: "X-Shopify-Stage", substr: "", token: "shopify"},
	{header: "X-Shopid", substr: "", token: "shopify"},
	{header: "Via", substr: "varnish", token: "fastly"},
}

// cookieSigs map a Set-Cookie name prefix to a catalogue token.
var fpCookieSigs = map[string]string{
	"phpsessid":         "php",
	"asp.net_sessionid": "asp.net",
	"jsessionid":        "java",
	"laravel_session":   "laravel",
	"csrftoken":         "django",
	"django":            "django",
	"_shopify":          "shopify",
	"wordpress_":        "wordpress",
	"wp-":               "wordpress",
}

// bodySig matches a compiled regex against the HTML body to a catalogue token.
type bodySig struct {
	re    *regexp.Regexp
	token string
}

var fpBodySigs = []bodySig{
	{re: regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`), token: ""}, // capture → classify
	{re: regexp.MustCompile(`(?i)/wp-content/|/wp-includes/`), token: "wordpress"},
	{re: regexp.MustCompile(`(?i)/sites/(default|all)/(files|themes|modules)/`), token: "drupal"},
	{re: regexp.MustCompile(`(?i)/_next/static/`), token: "next.js"},
	{re: regexp.MustCompile(`(?i)/_nuxt/`), token: "nuxt"},
	{re: regexp.MustCompile(`(?i)data-reactroot|__NEXT_DATA__|react-dom`), token: "react"},
	{re: regexp.MustCompile(`(?i)ng-version=`), token: "angular"},
	{re: regexp.MustCompile(`(?i)cdn\.shopify\.com|Shopify\.theme`), token: "shopify"},
	{re: regexp.MustCompile(`(?i)/typo3(conf|temp)/`), token: "typo3"},
	{re: regexp.MustCompile(`(?i)jquery[.-]\d`), token: "jquery"},
	{re: regexp.MustCompile(`(?i)bootstrap(\.min)?\.css`), token: "bootstrap"},
	{re: regexp.MustCompile(`(?i)wp-json`), token: "wordpress"},
}

// cloudHeaderSigs map a distinctive CDN/cloud header to a provider name.
var fpCloudSigs = []struct {
	header, value, provider string
}{
	{"cf-ray", "", "Cloudflare"},
	{"x-amz-cf-id", "", "AWS"},
	{"x-amz-request-id", "", "AWS"},
	{"x-azure-ref", "", "Azure"},
	{"x-msedge-ref", "", "Azure"},
	{"x-goog-generation", "", "Google Cloud"},
	{"x-served-by", "cache", "Fastly"},
	{"x-fastly-request-id", "", "Fastly"},
	{"x-akamai-transformed", "", "Akamai"},
	{"akamai-grn", "", "Akamai"},
}

// Fingerprint makes one GET to target (host, host:port, or full URL) and returns
// the technologies inferred from its headers and HTML body.
func Fingerprint(ctx context.Context, c *http.Client, target string) *FingerprintResult {
	target = strings.TrimSpace(target)
	res := &FingerprintResult{Target: target, Headers: map[string]string{}}
	if target == "" {
		res.Errors = append(res.Errors, "target required")
		return res
	}
	if c == nil {
		c = http.DefaultClient
	}
	res.URL = normalizeFPURL(target)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, res.URL, nil)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := c.Do(req)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	if resp.Request != nil && resp.Request.URL != nil {
		res.FinalURL = resp.Request.URL.String()
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, fpMaxBody))

	hits := map[string]TechHit{}
	add := func(h TechHit, ok bool) {
		if ok && h.Name != "" {
			hits[h.Name] = h
		}
	}

	// Selected headers (also surfaced raw in the result).
	for _, k := range []string{"Server", "X-Powered-By", "X-Generator", "X-AspNet-Version", "Via"} {
		if v := resp.Header.Get(k); v != "" {
			res.Headers[k] = v
		}
	}
	res.Server = resp.Header.Get("Server")

	// Header signatures.
	for _, sig := range fpHeaderSigs {
		v := strings.ToLower(resp.Header.Get(sig.header))
		if v == "" {
			continue
		}
		if sig.substr != "" && !strings.Contains(v, sig.substr) {
			continue
		}
		tok := sig.token
		if tok == "" {
			tok = sig.substr
		}
		add(ClassifyToken(tok))
	}

	// Cookie signatures.
	for _, ck := range resp.Cookies() {
		name := strings.ToLower(ck.Name)
		for prefix, tok := range fpCookieSigs {
			if strings.HasPrefix(name, prefix) {
				add(ClassifyToken(tok))
			}
		}
	}

	// Body signatures.
	bstr := string(body)
	for _, sig := range fpBodySigs {
		if sig.token == "" {
			// generator meta tag → classify the captured content
			if m := sig.re.FindStringSubmatch(bstr); len(m) > 1 {
				add(ClassifyToken(m[1]))
			}
			continue
		}
		if sig.re.MatchString(bstr) {
			add(ClassifyToken(sig.token))
		}
	}

	// Cloud/CDN from headers.
	for _, cs := range fpCloudSigs {
		v := strings.ToLower(resp.Header.Get(cs.header))
		if v == "" {
			continue
		}
		if cs.value != "" && !strings.Contains(v, cs.value) {
			continue
		}
		res.Cloud = cs.provider
		add(ClassifyToken(cs.provider))
		break
	}

	for _, h := range hits {
		res.Tech = append(res.Tech, h)
	}
	sort.Slice(res.Tech, func(i, j int) bool { return res.Tech[i].Name < res.Tech[j].Name })
	return res
}

// normalizeFPURL turns a bare host / host:port into an https URL, leaving an
// explicit http(s):// scheme untouched.
func normalizeFPURL(target string) string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	return "https://" + target
}
