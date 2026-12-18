package vulnintel

// GitHub Security Advisories (GHSA) — the global advisory database via the
// public REST endpoint GET /advisories. Works unauthenticated (rate-limited);
// $RD_GITHUB_TOKEN (the same token the other GitHub source uses) raises the
// limit and rides the Authorization header only.
//
// The endpoint has NO free-text search. A single-CVE query is routed to the
// cve_id filter; anything else is treated as a package name and passed to the
// affects filter (so "log4j-core" works, but a bare product like "nginx" that
// is not a package-registry name will legitimately return nothing — surfaced,
// not pretended away).

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

var ghsaAPI = "https://api.github.com/advisories" // var so tests can httptest-override

func searchGHSA(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	q := url.Values{}
	if isCVE(opts.Query) {
		q.Set("cve_id", strings.ToUpper(strings.TrimSpace(opts.Query)))
	} else {
		q.Set("affects", strings.TrimSpace(opts.Query))
	}
	if strings.ToLower(opts.Sort) == "date" {
		q.Set("sort", "published")
	} else {
		q.Set("sort", "updated")
	}
	q.Set("direction", "desc")
	q.Set("per_page", strconv.Itoa(clampLimit(opts.Limit, 25)))

	hdr := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if opts.GitHubToken != "" {
		hdr["Authorization"] = "Bearer " + opts.GitHubToken // header only — never logged
	}

	var body []struct {
		GhsaID      string `json:"ghsa_id"`
		CveID       string `json:"cve_id"`
		HTMLURL     string `json:"html_url"`
		Summary     string `json:"summary"`
		Severity    string `json:"severity"`
		PublishedAt string `json:"published_at"`
		// legacy single cvss + the newer cvss_severities{cvss_v3,cvss_v4}
		Cvss struct {
			Score float64 `json:"score"`
		} `json:"cvss"`
		CvssSeverities struct {
			V3 struct {
				Score float64 `json:"score"`
			} `json:"cvss_v3"`
			V4 struct {
				Score float64 `json:"score"`
			} `json:"cvss_v4"`
		} `json:"cvss_severities"`
		Vulnerabilities []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
		} `json:"vulnerabilities"`
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := doJSON(ctx, opts.HTTPClient, http.MethodGet, ghsaAPI+"?"+q.Encode(), nil, hdr, &body); err != nil {
		return nil, err
	}

	var out []Exploit
	for _, a := range body {
		// Prefer CVSS v4, then v3, then the legacy field.
		score := a.CvssSeverities.V4.Score
		if score == 0 {
			score = a.CvssSeverities.V3.Score
		}
		if score == 0 {
			score = a.Cvss.Score
		}
		sev := strings.ToUpper(a.Severity)
		title := a.GhsaID
		if sev != "" {
			title += " [" + sev + "]"
		}
		if a.Summary != "" {
			title += " — " + truncate(a.Summary, 180)
		}
		// Affected package(s) → platform hint.
		var plat string
		if len(a.Vulnerabilities) > 0 {
			p := a.Vulnerabilities[0].Package
			plat = strings.TrimSpace(p.Ecosystem + ":" + p.Name)
			plat = strings.Trim(plat, ":")
		}
		// CVE list: cve_id plus any CVE identifiers.
		cves := findCVEs(a.CveID)
		for _, id := range a.Identifiers {
			if strings.EqualFold(id.Type, "CVE") {
				cves = append(cves, findCVEs(id.Value)...)
			}
		}
		out = append(out, Exploit{
			Source:    "ghsa",
			ID:        a.GhsaID,
			Title:     title,
			URL:       a.HTMLURL,
			Type:      "advisory",
			Platform:  plat,
			Published: a.PublishedAt,
			Score:     score,
			CVEs:      dedupeStrings(cves),
		})
		if len(out) >= opts.Limit {
			break
		}
	}
	return out, nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
