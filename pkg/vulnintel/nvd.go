package vulnintel

// NIST NVD CVE search (REST API v2). Keyless and reliable but rate-limited
// (5 requests / 30s); an API key (RD_NVD_KEY, sent via the apiKey header) raises
// the limit to 50 / 30s. A single-CVE query uses cveId; anything else uses
// keywordSearch with keywordExactMatch off.

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const nvdAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"

func searchNVD(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	q := url.Values{}
	limit := opts.Limit
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	if isCVE(opts.Query) {
		q.Set("cveId", strings.ToUpper(strings.TrimSpace(opts.Query)))
	} else {
		q.Set("keywordSearch", opts.Query)
		q.Set("resultsPerPage", strconv.Itoa(limit))
	}
	hdr := map[string]string{}
	if opts.NVDKey != "" {
		hdr["apiKey"] = opts.NVDKey // header only — never logged
	}

	var body struct {
		Vulnerabilities []struct {
			Cve struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V31 []nvdMetric `json:"cvssMetricV31"`
					V30 []nvdMetric `json:"cvssMetricV30"`
					V2  []nvdMetric `json:"cvssMetricV2"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := doJSON(ctx, opts.HTTPClient, http.MethodGet, nvdAPI+"?"+q.Encode(), nil, hdr, &body); err != nil {
		return nil, err
	}
	var out []Exploit
	for _, v := range body.Vulnerabilities {
		desc := ""
		for _, d := range v.Cve.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		score, sev := bestScore(v.Cve.Metrics.V31, v.Cve.Metrics.V30, v.Cve.Metrics.V2)
		title := v.Cve.ID
		if sev != "" {
			title += " [" + sev + "]"
		}
		if desc != "" {
			title += " — " + truncate(desc, 200)
		}
		out = append(out, Exploit{
			Source:    "nvd",
			ID:        v.Cve.ID,
			Title:     title,
			URL:       "https://nvd.nist.gov/vuln/detail/" + v.Cve.ID,
			Type:      "cve",
			Published: v.Cve.Published,
			Score:     score,
			CVEs:      []string{v.Cve.ID},
		})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

type nvdMetric struct {
	CvssData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 puts severity here
}

func bestScore(sets ...[]nvdMetric) (float64, string) {
	for _, set := range sets {
		if len(set) > 0 {
			m := set[0]
			sev := m.CvssData.BaseSeverity
			if sev == "" {
				sev = m.BaseSeverity
			}
			return m.CvssData.BaseScore, sev
		}
	}
	return 0, ""
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
