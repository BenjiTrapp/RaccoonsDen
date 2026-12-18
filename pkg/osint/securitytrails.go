package osint

// SecurityTrails passive-DNS subdomain enumeration (keyed). Complements crt.sh
// (CT logs) with historical/passive-DNS subdomains that never appeared in a
// public certificate. Pure stdlib net/http; the API key rides the APIKEY
// header only — never on argv or in logs.

import (
	"context"
	"net/http"
	"strings"
)

// stSubdomainsResp is the shape of /v1/domain/<domain>/subdomains.
type stSubdomainsResp struct {
	Subdomains []string `json:"subdomains"` // labels (prefixes), not FQDNs
	Count      int      `json:"subdomain_count"`
	Endpoint   string   `json:"endpoint"`
}

// securitytrailsSubdomains returns FQDNs discovered via SecurityTrails passive
// DNS. The API returns bare labels, which we join onto the apex domain.
func securitytrailsSubdomains(ctx context.Context, c *http.Client, domain, key string) ([]string, error) {
	u := "https://api.securitytrails.com/v1/domain/" + domain + "/subdomains?children_only=false&include_inactive=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("APIKEY", key) // header only — never logged / argv
	var out stSubdomainsResp
	if err := doJSONReq(ctx, c, req, &out); err != nil {
		return nil, err
	}
	fqdns := make([]string, 0, len(out.Subdomains))
	for _, label := range out.Subdomains {
		label = strings.TrimSpace(strings.TrimSuffix(label, "."))
		if label == "" {
			continue
		}
		fqdns = append(fqdns, label+"."+domain)
	}
	return fqdns, nil
}
