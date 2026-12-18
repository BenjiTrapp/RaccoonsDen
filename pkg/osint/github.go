package osint

// GitHub intelligence: (1) commit-email harvesting for person hunting — given a
// GitHub username, walk their public repos + push events and extract the
// author/committer identities (name+email) baked into commit metadata; and
// (2) code-search "dorks" — scoped queries against a company domain/org that
// surface secrets and leaked references in public code.
//
// Clean-room reimplementation of the *functionality* of ghintel
// (NikhilPanwar/ghintel, no license = all rights reserved): the GitHub REST
// endpoints and the fact that commit metadata carries author emails are public
// API facts, reproduced independently — NO upstream code is used.
//
// Auth: the token (RD_GITHUB_TOKEN / stored) rides the Authorization header
// only — never argv, never logged. Commit-email harvest works unauthenticated
// (60 req/h shared limit); code search REQUIRES a token (GitHub returns 422/403
// without one) — GitHubDorks reports that honestly rather than failing silent.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const githubAPI = "https://api.github.com"

// GitHubIdentity is one name+email harvested from commit metadata.
type GitHubIdentity struct {
	Name    string `json:"name,omitempty"`
	Email   string `json:"email"`
	Repo    string `json:"repo,omitempty"`    // where it was observed
	Kind    string `json:"kind,omitempty"`    // author | committer
	NoReply bool   `json:"noReply,omitempty"` // @users.noreply.github.com (anonymized)
}

// GitHubHit is one code-search dork match.
type GitHubHit struct {
	Query string `json:"query"`
	Repo  string `json:"repo"`
	Path  string `json:"path"`
	URL   string `json:"url"`
}

// GitHubResult aggregates a person/org GitHub sweep.
type GitHubResult struct {
	User       string           `json:"user,omitempty"`
	Domain     string           `json:"domain,omitempty"`
	Identities []GitHubIdentity `json:"identities,omitempty"`
	Emails     []string         `json:"emails,omitempty"` // deduped real (non-noreply) emails
	Repos      []string         `json:"repos,omitempty"`
	Hits       []GitHubHit      `json:"hits,omitempty"` // dork matches
	Authed     bool             `json:"authed"`
	Errors     []string         `json:"errors,omitempty"`
}

// ghReq builds an authenticated GitHub API request (token via header only).
func ghReq(ctx context.Context, u, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token) // header only — never logged
	}
	return req, nil
}

// GitHubHarvest walks a username's public repos and push events and extracts the
// commit-author identities. maxRepos caps repo enumeration (0 ⇒ 20). It works
// without a token (rate-limited); a token widens the limit.
func GitHubHarvest(ctx context.Context, c *http.Client, username, token string, maxRepos int) *GitHubResult {
	if maxRepos <= 0 {
		maxRepos = 20
	}
	res := &GitHubResult{User: username, Authed: token != ""}
	seenEmail := map[string]bool{}
	addID := func(id GitHubIdentity) {
		id.Email = strings.ToLower(strings.TrimSpace(id.Email))
		if id.Email == "" {
			return
		}
		id.NoReply = strings.HasSuffix(id.Email, "@users.noreply.github.com")
		key := id.Email + "|" + id.Repo + "|" + id.Kind
		if seenEmail[key] {
			return
		}
		seenEmail[key] = true
		res.Identities = append(res.Identities, id)
		if !id.NoReply {
			res.Emails = appendUniq(res.Emails, id.Email)
		}
	}

	// 1) Public repos, most-recently-pushed first.
	var repos []struct {
		Name string `json:"name"`
		Fork bool   `json:"fork"`
		Full string `json:"full_name"`
	}
	req, _ := ghReq(ctx, githubAPI+"/users/"+url.PathEscape(username)+"/repos?per_page=100&sort=pushed", token)
	if err := doJSONReq(ctx, c, req, &repos); err != nil {
		res.Errors = append(res.Errors, "repos: "+err.Error())
	}
	n := 0
	for _, r := range repos {
		if r.Fork { // forks are noise — the target rarely authored their commits
			continue
		}
		if n >= maxRepos {
			break
		}
		n++
		res.Repos = append(res.Repos, r.Full)
		// 2) Commits authored by this user in the repo → author/committer emails.
		var commits []struct {
			Commit struct {
				Author    struct{ Name, Email string } `json:"author"`
				Committer struct{ Name, Email string } `json:"committer"`
			} `json:"commit"`
		}
		cu := githubAPI + "/repos/" + r.Full + "/commits?author=" + url.QueryEscape(username) + "&per_page=100"
		creq, _ := ghReq(ctx, cu, token)
		if err := doJSONReq(ctx, c, creq, &commits); err != nil {
			continue // empty repo / 409 / conflict — skip quietly
		}
		for _, cm := range commits {
			addID(GitHubIdentity{Name: cm.Commit.Author.Name, Email: cm.Commit.Author.Email, Repo: r.Full, Kind: "author"})
			addID(GitHubIdentity{Name: cm.Commit.Committer.Name, Email: cm.Commit.Committer.Email, Repo: r.Full, Kind: "committer"})
		}
	}

	// 3) Public push events also carry commit-author emails (recent activity).
	var events []struct {
		Type    string                `json:"type"`
		Repo    struct{ Name string } `json:"repo"`
		Payload struct {
			Commits []struct {
				Author struct{ Name, Email string } `json:"author"`
			} `json:"commits"`
		} `json:"payload"`
	}
	ereq, _ := ghReq(ctx, githubAPI+"/users/"+url.PathEscape(username)+"/events/public?per_page=100", token)
	if err := doJSONReq(ctx, c, ereq, &events); err == nil {
		for _, ev := range events {
			if ev.Type != "PushEvent" {
				continue
			}
			for _, cm := range ev.Payload.Commits {
				addID(GitHubIdentity{Name: cm.Author.Name, Email: cm.Author.Email, Repo: ev.Repo.Name, Kind: "author"})
			}
		}
	}
	return res
}

// DefaultDorks returns the code-search queries run for a company domain. These
// are our own curated dork set (functional queries, not copied data): leaked
// credentials/secrets and hardcoded references to the company's mail domain.
// The set mirrors the classic GitHub-dork cheat-sheets — credential keywords,
// cloud/service key *signatures* (AWS AKIA, GitHub ghp_/gho_/ghs_, OpenAI sk-,
// Slack xox…), private-key headers, and common secret variable names — each
// scoped to the domain so a hit is about the target, not the whole internet.
// Every query stays within what the /search/code REST API accepts (a single
// qualifier plus quoted literals; no unsupported boolean OR chains).
func DefaultDorks(domain string) []string {
	d := strings.ToLower(strings.TrimSpace(domain))
	at := `"@` + d + `"` // an address at the company mail domain
	dom := `"` + d + `"` // the domain as a literal string
	return []string{
		// ── credentials referencing the company mail domain ──
		at + ` password`,
		at + ` api_key`,
		at + ` secret`,
		dom + ` smtp password`,
		// ── cloud / service key signatures ──
		at + ` AKIA`, // AWS access-key id prefix
		dom + ` AKIA`,
		at + ` BEGIN RSA PRIVATE KEY`,
		dom + ` "BEGIN PRIVATE KEY"`,
		dom + ` "ghp_"`,  // GitHub personal access token
		dom + ` "gho_"`,  // GitHub OAuth token
		dom + ` "ghs_"`,  // GitHub App server-to-server token
		dom + ` "sk-"`,   // OpenAI secret key
		dom + ` "xoxb-"`, // Slack bot token
		dom + ` "xoxp-"`, // Slack user token
		// ── secret variable names in config files ──
		at + ` filename:.env`,
		at + ` filename:.npmrc _auth`,
		dom + ` AWS_SECRET_ACCESS_KEY`,
		dom + ` DB_PASSWORD`,
		dom + ` NPM_TOKEN`,
		dom + ` SLACK_TOKEN`,
		dom + ` extension:pem private`,
	}
}

// GitHubDorks runs code-search dorks for a domain. Code search REQUIRES a token;
// without one it returns an honest error rather than a silent empty result.
func GitHubDorks(ctx context.Context, c *http.Client, domain, token string, queries []string, maxPerQuery int) *GitHubResult {
	res := &GitHubResult{Domain: domain, Authed: token != ""}
	if token == "" {
		res.Errors = append(res.Errors, "code search requires a GitHub token (set $RD_GITHUB_TOKEN or store it) — no dorks run")
		return res
	}
	if maxPerQuery <= 0 {
		maxPerQuery = 10
	}
	if len(queries) == 0 {
		queries = DefaultDorks(domain)
	}
	for _, q := range queries {
		var out struct {
			TotalCount int `json:"total_count"`
			Items      []struct {
				Path       string `json:"path"`
				HTMLURL    string `json:"html_url"`
				Repository struct {
					FullName string `json:"full_name"`
				} `json:"repository"`
			} `json:"items"`
		}
		u := githubAPI + "/search/code?per_page=" + fmt.Sprint(maxPerQuery) + "&q=" + url.QueryEscape(q)
		req, _ := ghReq(ctx, u, token)
		if err := doJSONReq(ctx, c, req, &out); err != nil {
			res.Errors = append(res.Errors, "dork "+q+": "+err.Error())
			continue
		}
		for _, it := range out.Items {
			res.Hits = append(res.Hits, GitHubHit{Query: q, Repo: it.Repository.FullName, Path: it.Path, URL: it.HTMLURL})
		}
	}
	return res
}
