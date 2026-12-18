package osint

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// certspotterBaseURL is the Cert Spotter issuances endpoint; a package var so
// tests can point it at a local server.
var certspotterBaseURL = "https://api.certspotter.com/v1/issuances"

// certspotterEntry is one issuance row (expand=dns_names).
type certspotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

// certspotterSubdomains enumerates subdomains from Certificate Transparency
// logs via SSLMate's Cert Spotter API (keyless, passive). It is the fallback
// for crt.sh — unauthenticated use is heavily rate-limited (HTTP 429), which is
// acceptable for a fallback. Names are lower-cased, deduped, wildcard-stripped
// and constrained to the queried zone (same normalisation as crt.sh).
func certspotterSubdomains(ctx context.Context, c *http.Client, domain string) ([]string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	q := url.Values{}
	q.Set("domain", domain)
	q.Set("include_subdomains", "true")
	q.Set("expand", "dns_names")
	var entries []certspotterEntry
	if err := getJSON(ctx, c, certspotterBaseURL+"?"+q.Encode(), &entries, "", ""); err != nil {
		return nil, err
	}
	raw := make([]string, 0, len(entries)*2)
	for _, e := range entries {
		raw = append(raw, e.DNSNames...)
	}
	return zoneNames(collectZoneNames(raw, domain)), nil
}
