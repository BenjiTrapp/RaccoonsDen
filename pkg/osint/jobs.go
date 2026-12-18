package osint

// Job-portal enrichment for the Asset Inventory. Given a company name we pull
// public job postings from ToS-clean APIs and mine their text for the tech stack
// the company hires for — a cheap, high-signal way to enrich the inventory with
// technologies/tools/cloud without touching the target's own infrastructure.
//
// Sources (all opt-in egress from the operator host):
//   - Adzuna    — real keyword search API, DACH + global coverage; free app
//                 id+key (RD_ADZUNA_APP_ID / RD_ADZUNA_APP_KEY).
//   - Remotive  — keyless remote-job search API (?search=), tech-heavy.
//   - Arbeitnow — keyless DACH job board; no server-side search, so we fetch the
//                 latest page and filter by company name (honest: recent postings
//                 only). Bounded to one page to keep egress small.
//
// HONESTY: the bot-walled majors (LinkedIn / Indeed / StepStone / Xing) have no
// ToS-clean API and scraping hits the same soft-404/challenge trap the username
// hunt settled — those are covered by the keyless click-to-open dork generator in
// jobdorks.go, not here.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// JobPosting is one posting with the technologies mined from its text.
type JobPosting struct {
	Title    string    `json:"title"`
	Company  string    `json:"company,omitempty"`
	Location string    `json:"location,omitempty"`
	URL      string    `json:"url,omitempty"`
	Source   string    `json:"source"`
	Tech     []TechHit `json:"tech,omitempty"`
}

// TechTally is an aggregated technology across all postings, with a frequency.
type TechTally struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// JobResult is the merged enrichment output for a company.
type JobResult struct {
	Company  string       `json:"company"`
	Postings []JobPosting `json:"postings,omitempty"`
	Tech     []TechTally  `json:"tech,omitempty"`
	Sources  []string     `json:"sources,omitempty"`
	Errors   []string     `json:"errors,omitempty"`
}

// JobOptions tunes job enrichment. Zero value is usable.
type JobOptions struct {
	AdzunaAppID  string
	AdzunaAppKey string
	Countries    []string // Adzuna country codes; default {"de","gb","us"}
	MaxPerSource int      // cap postings pulled per source; default 25
	HTTPClient   *http.Client
}

var htmlTagRE = regexp.MustCompile(`<[^>]+>`)

// stripHTML removes tags and collapses whitespace so ExtractTech sees clean text.
func stripHTML(s string) string {
	s = htmlTagRE.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&nbsp;", " ")
	return strings.Join(strings.Fields(s), " ")
}

// SearchJobs enriches a company from the enabled job sources and tallies tech.
func SearchJobs(ctx context.Context, company string, opts JobOptions) *JobResult {
	company = strings.TrimSpace(company)
	out := &JobResult{Company: company}
	if company == "" {
		out.Errors = append(out.Errors, "company name required")
		return out
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = http.DefaultClient
	}
	if opts.MaxPerSource <= 0 {
		opts.MaxPerSource = 25
	}
	if len(opts.Countries) == 0 {
		opts.Countries = []string{"de", "gb", "us"}
	}

	// Adzuna (keyed) — the strongest source when configured.
	if opts.AdzunaAppID != "" && opts.AdzunaAppKey != "" {
		ps, err := adzunaSearch(ctx, opts, company)
		if err != nil {
			out.Errors = append(out.Errors, "adzuna: "+err.Error())
		} else if len(ps) > 0 {
			out.Postings = append(out.Postings, ps...)
			out.Sources = appendUniq(out.Sources, "adzuna")
		}
	} else {
		out.Errors = append(out.Errors, "adzuna: set $RD_ADZUNA_APP_ID and $RD_ADZUNA_APP_KEY to enable (keyless Remotive/Arbeitnow still run)")
	}

	// Remotive (keyless).
	if ps, err := remotiveSearch(ctx, opts, company); err != nil {
		out.Errors = append(out.Errors, "remotive: "+err.Error())
	} else if len(ps) > 0 {
		out.Postings = append(out.Postings, ps...)
		out.Sources = appendUniq(out.Sources, "remotive")
	}

	// Arbeitnow (keyless, recent-only filter).
	if ps, err := arbeitnowSearch(ctx, opts, company); err != nil {
		out.Errors = append(out.Errors, "arbeitnow: "+err.Error())
	} else if len(ps) > 0 {
		out.Postings = append(out.Postings, ps...)
		out.Sources = appendUniq(out.Sources, "arbeitnow")
	}

	out.Tech = tallyTech(out.Postings)
	return out
}

// tallyTech aggregates per-posting tech hits into frequency-sorted tallies.
func tallyTech(postings []JobPosting) []TechTally {
	idx := map[string]*TechTally{}
	for _, p := range postings {
		for _, t := range p.Tech {
			if cur, ok := idx[t.Name]; ok {
				cur.Count++
			} else {
				idx[t.Name] = &TechTally{Name: t.Name, Category: t.Category, Count: 1}
			}
		}
	}
	out := make([]TechTally, 0, len(idx))
	for _, t := range idx {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// companyMatches is a loose containment test used to filter un-searchable feeds.
func companyMatches(want, got string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	got = strings.ToLower(strings.TrimSpace(got))
	if want == "" || got == "" {
		return false
	}
	return strings.Contains(got, want) || strings.Contains(want, got)
}

// ── Adzuna ───────────────────────────────────────────────────────────────────

type adzunaResp struct {
	Results []struct {
		Title    string `json:"title"`
		Redirect string `json:"redirect_url"`
		Desc     string `json:"description"`
		Company  struct {
			Name string `json:"display_name"`
		} `json:"company"`
		Location struct {
			Name string `json:"display_name"`
		} `json:"location"`
	} `json:"results"`
}

func adzunaSearch(ctx context.Context, opts JobOptions, company string) ([]JobPosting, error) {
	var all []JobPosting
	var lastErr error
	per := opts.MaxPerSource
	if per > 50 {
		per = 50 // Adzuna page cap
	}
	for _, cc := range opts.Countries {
		u := fmt.Sprintf("https://api.adzuna.com/v1/api/jobs/%s/search/1?app_id=%s&app_key=%s&what=%s&results_per_page=%d&content-type=application/json",
			url.PathEscape(cc), url.QueryEscape(opts.AdzunaAppID), url.QueryEscape(opts.AdzunaAppKey),
			url.QueryEscape(company), per)
		var r adzunaResp
		if err := getJSON(ctx, opts.HTTPClient, u, &r, "", ""); err != nil {
			lastErr = err
			continue
		}
		for _, it := range r.Results {
			if !companyMatches(company, it.Company.Name) {
				continue
			}
			all = append(all, JobPosting{
				Title:    strings.TrimSpace(it.Title),
				Company:  it.Company.Name,
				Location: it.Location.Name,
				URL:      it.Redirect,
				Source:   "adzuna",
				Tech:     ExtractTech(it.Title + " " + stripHTML(it.Desc)),
			})
			if len(all) >= opts.MaxPerSource {
				return all, nil
			}
		}
	}
	if len(all) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return all, nil
}

// ── Remotive ─────────────────────────────────────────────────────────────────

type remotiveResp struct {
	Jobs []struct {
		Title    string   `json:"title"`
		URL      string   `json:"url"`
		Company  string   `json:"company_name"`
		Location string   `json:"candidate_required_location"`
		Desc     string   `json:"description"`
		Tags     []string `json:"tags"`
	} `json:"jobs"`
}

func remotiveSearch(ctx context.Context, opts JobOptions, company string) ([]JobPosting, error) {
	u := "https://remotive.com/api/remote-jobs?search=" + url.QueryEscape(company)
	var r remotiveResp
	if err := getJSON(ctx, opts.HTTPClient, u, &r, "", ""); err != nil {
		return nil, err
	}
	var out []JobPosting
	for _, j := range r.Jobs {
		if !companyMatches(company, j.Company) {
			continue
		}
		text := j.Title + " " + strings.Join(j.Tags, " ") + " " + stripHTML(j.Desc)
		out = append(out, JobPosting{
			Title:    strings.TrimSpace(j.Title),
			Company:  j.Company,
			Location: j.Location,
			URL:      j.URL,
			Source:   "remotive",
			Tech:     ExtractTech(text),
		})
		if len(out) >= opts.MaxPerSource {
			break
		}
	}
	return out, nil
}

// ── Arbeitnow ────────────────────────────────────────────────────────────────

type arbeitnowResp struct {
	Data []struct {
		Title    string   `json:"title"`
		Company  string   `json:"company_name"`
		URL      string   `json:"url"`
		Desc     string   `json:"description"`
		Location string   `json:"location"`
		Tags     []string `json:"tags"`
	} `json:"data"`
}

func arbeitnowSearch(ctx context.Context, opts JobOptions, company string) ([]JobPosting, error) {
	// No server-side search param — fetch the latest page and filter locally.
	u := "https://www.arbeitnow.com/api/job-board-api"
	var r arbeitnowResp
	if err := getJSON(ctx, opts.HTTPClient, u, &r, "", ""); err != nil {
		return nil, err
	}
	var out []JobPosting
	for _, j := range r.Data {
		if !companyMatches(company, j.Company) {
			continue
		}
		text := j.Title + " " + strings.Join(j.Tags, " ") + " " + stripHTML(j.Desc)
		out = append(out, JobPosting{
			Title:    strings.TrimSpace(j.Title),
			Company:  j.Company,
			Location: j.Location,
			URL:      j.URL,
			Source:   "arbeitnow",
			Tech:     ExtractTech(text),
		})
		if len(out) >= opts.MaxPerSource {
			break
		}
	}
	return out, nil
}
