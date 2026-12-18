// Package spider is a clean-room HTML crawler for authorised web assessment.
//
// WHERE THE DESIGN COMES FROM, AND WHAT WAS NOT TAKEN. The mechanics are modelled
// on the OWASP ZAP spider's *approach* — no ZAP code, no ZAP data, nothing
// ported. Four of its ideas are the reason a crawler is useful rather than a
// loop that fetches the same page forever, and all four are implemented here
// from scratch:
//
//  1. Duplicate detection by a URL FINGERPRINT rather than by the URL. A site
//     with ?page=1…?page=5000 is one template, not five thousand pages; keying on
//     the parameter NAMES and ignoring their VALUES collapses it. This is the
//     single most important mechanic — without it a crawl of any paginated or
//     id-parameterised application never ends.
//  2. Session tokens removed from that fingerprint. A server that rotates
//     jsessionid on every response otherwise makes every URL unique forever.
//  3. A cap on children per node, so one page with 4000 links cannot consume the
//     whole page budget.
//  4. Default EXCLUSIONS for destructive links. A spider that follows /logout
//     loses its session on page three and the rest of the crawl is anonymous —
//     and one that follows /delete?id= is not a spider any more.
//
// NOT taken from ZAP, and deliberately absent: the AJAX spider. That one drives
// a real browser (Crawljax) to reach DOM states only JavaScript produces. This
// package executes NO JavaScript — it parses the HTML the server sent. For a
// single-page application it will see the shell and nothing else, and it says so
// rather than reporting an empty site as a finished crawl. katana's headless
// mode is the tool for that and the console offers it alongside this one.
package spider

import (
	"net/url"
	"sort"
	"strings"
)

// sessionParams are query/path parameter names that identify a SESSION rather
// than a resource. They are dropped from the fingerprint: a server that issues a
// fresh one per response would otherwise make every URL unique and the crawl
// endless.
//
// Lower-case; matching is case-insensitive.
var sessionParams = map[string]bool{
	"jsessionid":        true,
	"phpsessid":         true,
	"aspsessionid":      true,
	"asp.net_sessionid": true,
	"sid":               true,
	"sessionid":         true,
	"session_id":        true,
	"session":           true,
	"cfid":              true,
	"cftoken":           true,
	"zenid":             true,
	// Anti-CSRF tokens behave the same way for crawl purposes: a new value on
	// every page, carrying no resource identity.
	"csrf":                       true,
	"csrftoken":                  true,
	"csrf_token":                 true,
	"_csrf":                      true,
	"authenticity_token":         true,
	"__requestverificationtoken": true,
	"_token":                     true,
	"nonce":                      true,
	// Cache-busters.
	"_":          true,
	"cachebust":  true,
	"cache_bust": true,
	"ts":         true,
	"timestamp":  true,
	"rnd":        true,
	"random":     true,
}

// Canonical returns the URL in a comparable form: lower-case scheme and host,
// the default port removed, the fragment dropped, an empty path normalised to
// "/", and query parameters sorted. It is still a USABLE url — this is what gets
// requested — unlike Fingerprint below.
func Canonical(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	u.RawFragment = ""
	// A fragment-only difference is the same resource; dropping it is what stops
	// a page full of #anchor links from looking like a page full of pages.
	if h, p := splitPort(u.Host); (u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443") {
		u.Host = h
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if q := u.Query(); len(q) > 0 {
		// Sorting makes ?b=2&a=1 and ?a=1&b=2 one URL rather than two.
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// Fingerprint reduces a URL to its IDENTITY for duplicate detection: scheme,
// host, path, and the SORTED NAMES of its query parameters — values excluded,
// session/CSRF/cache-bust parameters removed entirely.
//
// This is the mechanic that makes a crawl terminate. ?page=1 and ?page=4999
// share the fingerprint "https|example.com|/list|page", so the frontier visits
// one of them. The cost is stated rather than hidden: a site where the VALUE
// selects genuinely different content (a CMS using ?id= for every article) is
// under-crawled, and ParamValuesMatter in Options turns the behaviour off for
// exactly that case.
func Fingerprint(raw string, paramValuesMatter bool) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	host := strings.ToLower(u.Host)
	if h, p := splitPort(host); (strings.EqualFold(u.Scheme, "http") && p == "80") ||
		(strings.EqualFold(u.Scheme, "https") && p == "443") {
		host = h
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	// Strip a trailing slash so /dir and /dir/ are one node — except for the
	// root, where "" would be ambiguous.
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	// Some servers carry the session in a path segment: /app;jsessionid=XYZ/page
	if i := strings.Index(path, ";"); i >= 0 {
		seg := strings.ToLower(path[i+1:])
		if j := strings.Index(seg, "="); j > 0 && sessionParams[seg[:j]] {
			path = path[:i]
		}
	}

	parts := make([]string, 0, 8)
	for name, vals := range u.Query() {
		if sessionParams[strings.ToLower(name)] {
			continue
		}
		if paramValuesMatter {
			sorted := append([]string(nil), vals...)
			sort.Strings(sorted)
			parts = append(parts, name+"="+strings.Join(sorted, ","))
			continue
		}
		parts = append(parts, name)
	}
	sort.Strings(parts)

	return strings.ToLower(u.Scheme) + "|" + host + "|" + path + "|" + strings.Join(parts, "&")
}

// splitPort returns host and port; port is "" when the host carries none. It
// handles the bracketed IPv6 form, which a plain strings.LastIndex(":") does not.
func splitPort(host string) (string, string) {
	if strings.HasPrefix(host, "[") {
		if i := strings.LastIndex(host, "]"); i >= 0 {
			if i+1 < len(host) && host[i+1] == ':' {
				return host[:i+1], host[i+2:]
			}
			return host, ""
		}
		return host, ""
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i], host[i+1:]
	}
	return host, ""
}

// Resolve turns a possibly relative href found on base into an absolute URL.
// Non-HTTP schemes (mailto:, javascript:, tel:, data:) return "" — they are not
// crawl targets, and treating "javascript:void(0)" as a page is how a crawler
// ends up requesting nonsense.
func Resolve(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") {
		return ""
	}
	switch {
	case strings.HasPrefix(strings.ToLower(href), "javascript:"),
		strings.HasPrefix(strings.ToLower(href), "mailto:"),
		strings.HasPrefix(strings.ToLower(href), "tel:"),
		strings.HasPrefix(strings.ToLower(href), "data:"),
		strings.HasPrefix(strings.ToLower(href), "about:"):
		return ""
	}
	ref, err := url.Parse(href)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ref)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	c, err := Canonical(abs.String())
	if err != nil {
		return ""
	}
	return c
}
