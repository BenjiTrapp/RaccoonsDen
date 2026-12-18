package vulnintel

// GitHub PoC / exploit-code search: query the public repository-search API for
// repos matching the term (or CVE). Works unauthenticated (rate-limited);
// $RD_GITHUB_TOKEN — the same token the Recon module uses — raises the limit
// and rides the Authorization header only.

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const ghSearchAPI = "https://api.github.com/search/repositories"

func searchGitHubPoC(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	// Bias the query toward exploit/PoC repos unless the term already says so.
	term := strings.TrimSpace(opts.Query)
	ql := strings.ToLower(term)
	if !strings.Contains(ql, "poc") && !strings.Contains(ql, "exploit") && !isCVE(term) {
		term += " exploit"
	}
	q := url.Values{}
	q.Set("q", term)
	q.Set("sort", "stars")
	q.Set("order", "desc")
	q.Set("per_page", strconv.Itoa(clampLimit(opts.Limit, 25)))

	hdr := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if opts.GitHubToken != "" {
		hdr["Authorization"] = "Bearer " + opts.GitHubToken // header only — never logged
	}
	var body struct {
		Items []struct {
			FullName    string `json:"full_name"`
			HTMLURL     string `json:"html_url"`
			Description string `json:"description"`
			Stars       int    `json:"stargazers_count"`
			PushedAt    string `json:"pushed_at"`
		} `json:"items"`
	}
	if err := doJSON(ctx, opts.HTTPClient, http.MethodGet, ghSearchAPI+"?"+q.Encode(), nil, hdr, &body); err != nil {
		return nil, err
	}
	var out []Exploit
	for _, it := range body.Items {
		title := it.FullName
		if it.Description != "" {
			title += " — " + truncate(it.Description, 160)
		}
		out = append(out, Exploit{
			Source:    "github",
			ID:        it.FullName,
			Title:     title,
			URL:       it.HTMLURL,
			Type:      "poc-repo",
			Published: it.PushedAt,
			Score:     float64(it.Stars),
			CVEs:      findCVEs(it.FullName + " " + it.Description),
		})
		if len(out) >= opts.Limit {
			break
		}
	}
	return out, nil
}

func clampLimit(n, def int) int {
	if n <= 0 {
		n = def
	}
	if n > 100 {
		n = 100
	}
	return n
}
