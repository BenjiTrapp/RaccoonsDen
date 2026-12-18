package osint

// VirusTotal (API v3) as a company-intel source: for a domain it yields passive
// DNS (subdomains + historical resolutions) and — the "leaks & co" angle — files
// that communicate with or reference the domain (malware samples, documents,
// installers that embed the company's URLs). Pure stdlib net/http; the API key
// rides the x-apikey header only — never argv, never logged.
//
// Keyed (RD_VT_KEY). Public tier is heavily rate-limited (≈4 req/min, 500/day),
// so we cap page sizes and report partial results honestly rather than looping.

import (
	"context"
	"net/http"
	"strings"
)

const vtAPI = "https://www.virustotal.com/api/v3"

// VTFile is one file VirusTotal associates with the domain.
type VTFile struct {
	SHA256     string `json:"sha256"`
	Name       string `json:"name,omitempty"`
	Detections int    `json:"detections,omitempty"` // # AV engines flagging it
	Relation   string `json:"relation,omitempty"`   // communicating | referrer
}

// VTResolution is one passive-DNS observation.
type VTResolution struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
}

// VTDomainIntel is the aggregated VirusTotal view of a domain.
type VTDomainIntel struct {
	Domain      string         `json:"domain"`
	Subdomains  []string       `json:"subdomains,omitempty"`
	Resolutions []VTResolution `json:"resolutions,omitempty"`
	Files       []VTFile       `json:"files,omitempty"` // communicating + referrer
	Errors      []string       `json:"errors,omitempty"`
}

func vtReq(ctx context.Context, u, key string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("x-apikey", key) // header only — never logged / argv
	return req, nil
}

// VTDomain fetches subdomains, resolutions and associated files for a domain.
func VTDomain(ctx context.Context, c *http.Client, domain, key string) *VTDomainIntel {
	intel := &VTDomainIntel{Domain: domain}
	if key == "" {
		intel.Errors = append(intel.Errors, "VirusTotal requires a key (set $RD_VT_KEY or store it)")
		return intel
	}

	// Subdomains (data[].id = FQDN).
	var subs struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if req, _ := vtReq(ctx, vtAPI+"/domains/"+domain+"/subdomains?limit=40", key); req != nil {
		if err := doJSONReq(ctx, c, req, &subs); err != nil {
			intel.Errors = append(intel.Errors, "subdomains: "+err.Error())
		} else {
			for _, d := range subs.Data {
				if d.ID != "" {
					intel.Subdomains = appendUniq(intel.Subdomains, d.ID)
				}
			}
		}
	}

	// Resolutions (passive DNS): data[].attributes.{ip_address,host_name}.
	var reso struct {
		Data []struct {
			Attributes struct {
				IPAddress string `json:"ip_address"`
				HostName  string `json:"host_name"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if req, _ := vtReq(ctx, vtAPI+"/domains/"+domain+"/resolutions?limit=40", key); req != nil {
		if err := doJSONReq(ctx, c, req, &reso); err != nil {
			intel.Errors = append(intel.Errors, "resolutions: "+err.Error())
		} else {
			for _, d := range reso.Data {
				if d.Attributes.IPAddress != "" {
					intel.Resolutions = append(intel.Resolutions, VTResolution{IP: d.Attributes.IPAddress, Hostname: d.Attributes.HostName})
				}
			}
		}
	}

	// Communicating + referrer files (the leaked-artifact angle).
	for _, rel := range []string{"communicating_files", "referrer_files"} {
		var files struct {
			Data []struct {
				ID         string `json:"id"` // sha256
				Attributes struct {
					MeaningfulName string `json:"meaningful_name"`
					LastAnalysis   struct {
						Malicious int `json:"malicious"`
					} `json:"last_analysis_stats"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if req, _ := vtReq(ctx, vtAPI+"/domains/"+domain+"/"+rel+"?limit=10", key); req != nil {
			if err := doJSONReq(ctx, c, req, &files); err != nil {
				intel.Errors = append(intel.Errors, rel+": "+err.Error())
				continue
			}
			for _, d := range files.Data {
				intel.Files = append(intel.Files, VTFile{
					SHA256:     d.ID,
					Name:       d.Attributes.MeaningfulName,
					Detections: d.Attributes.LastAnalysis.Malicious,
					Relation:   strings.TrimSuffix(rel, "_files"),
				})
			}
		}
	}
	return intel
}
