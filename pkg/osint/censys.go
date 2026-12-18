package osint

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Censys Search API v2 (https://search.censys.io/api/v2). Authenticated with an
// API ID + secret via HTTP basic auth. Two calls are used: a host lookup for an
// IP, and a certificate name search for a domain. When the account lacks access
// to an endpoint the call errors and the caller records it honestly (non-fatal).

type censysHostResp struct {
	Result struct {
		IP       string `json:"ip"`
		Services []struct {
			Port        int    `json:"port"`
			ServiceName string `json:"service_name"`
		} `json:"services"`
		AutonomousSystem struct {
			ASN  int    `json:"asn"`
			Name string `json:"name"`
		} `json:"autonomous_system"`
		Location struct {
			Country string `json:"country"`
		} `json:"location"`
		DNS struct {
			Names []string `json:"names"`
		} `json:"dns"`
	} `json:"result"`
}

func censysHost(ctx context.Context, c *http.Client, ip, id, secret string) (*Host, error) {
	var r censysHostResp
	err := getJSON(ctx, c, "https://search.censys.io/api/v2/hosts/"+url.PathEscape(ip), &r, id, secret)
	if err != nil {
		return nil, err
	}
	h := &Host{IP: ip, Source: "censys"}
	for _, svc := range r.Result.Services {
		h.Ports = mergeInts(h.Ports, []int{svc.Port})
	}
	h.Hostnames = r.Result.DNS.Names
	if r.Result.AutonomousSystem.Name != "" {
		h.Org = r.Result.AutonomousSystem.Name
	}
	if r.Result.AutonomousSystem.ASN != 0 {
		h.ASN = "AS" + strconv.Itoa(r.Result.AutonomousSystem.ASN)
	}
	h.Country = r.Result.Location.Country
	if len(h.Ports) == 0 && len(h.Hostnames) == 0 && h.Org == "" {
		return nil, nil
	}
	return h, nil
}

type censysCertResp struct {
	Result struct {
		Hits []struct {
			Names  []string `json:"names"`
			Parsed struct {
				Subject struct {
					CommonName []string `json:"common_name"`
				} `json:"subject"`
				Issuer struct {
					Organization []string `json:"organization"`
				} `json:"issuer"`
			} `json:"parsed"`
		} `json:"hits"`
	} `json:"result"`
}

// censysCerts searches Censys certificates for a domain and returns the
// observed certificate name sets.
func censysCerts(ctx context.Context, c *http.Client, domain, id, secret string) ([]*Cert, error) {
	q := url.Values{}
	q.Set("q", "names: "+domain)
	q.Set("per_page", "50")
	var r censysCertResp
	err := getJSON(ctx, c, "https://search.censys.io/api/v2/certificates/search?"+q.Encode(), &r, id, secret)
	if err != nil {
		return nil, err
	}
	var out []*Cert
	for _, hit := range r.Result.Hits {
		cn := ""
		if len(hit.Parsed.Subject.CommonName) > 0 {
			cn = hit.Parsed.Subject.CommonName[0]
		}
		issuer := ""
		if len(hit.Parsed.Issuer.Organization) > 0 {
			issuer = hit.Parsed.Issuer.Organization[0]
		}
		out = append(out, &Cert{
			CommonName: cn,
			Names:      hit.Names,
			Issuer:     strings.TrimSpace(issuer),
			Source:     "censys",
		})
	}
	return out, nil
}
