package osint

// Job-portal dork generator for company tech-stack recon.
//
// The auto-enrich APIs in jobs.go (Adzuna / Remotive / Arbeitnow) cover only the
// job boards that expose a ToS-clean API. The majors operators actually care
// about for DACH — LinkedIn, Indeed, StepStone, Xing — are bot-walled: scraping
// them hits the same challenge / soft-404 trap the username hunt fought. So, as
// with dorks.go, we issue NO requests here — we GENERATE ready-to-click portal
// search URLs plus search-engine site: dorks and let the operator open them in a
// browser (their own attribution, nothing leaves this host). Postings are read by
// hand and their tech folded into the inventory via the Assets tab.

import (
	"net/url"
	"strings"
)

// JobDork is one generated job-search entry: a direct portal URL and/or a
// search-engine dork with per-engine links.
type JobDork struct {
	Portal string    `json:"portal"`
	Query  string    `json:"query,omitempty"` // raw dork string (search engines)
	URL    string    `json:"url,omitempty"`   // direct portal search URL
	Note   string    `json:"note,omitempty"`
	Links  DorkLinks `json:"links,omitempty"` // populated for search-engine dorks
}

// JobDorkResult is the generated job-dork set for a company.
type JobDorkResult struct {
	Company string    `json:"company"`
	Dorks   []JobDork `json:"dorks"`
	Note    string    `json:"note,omitempty"`
}

// BuildJobDorks returns click-to-open job searches for a company across the
// bot-walled majors plus tech-focused search-engine dorks. Performs no I/O.
func BuildJobDorks(company string) JobDorkResult {
	c := strings.TrimSpace(company)
	res := JobDorkResult{
		Company: c,
		Note: "generated only — no requests were sent from this host. Open each link in a browser (your attribution). " +
			"Read the postings for the tech stack, then add technologies via the Assets tab.",
	}
	if c == "" {
		return res
	}
	q := url.QueryEscape(c)
	quoted := `"` + c + `"`

	// Direct portal search URLs (the operator opens these; the sites are
	// bot-walled to automated fetches but fine in a real browser).
	res.Dorks = append(res.Dorks,
		JobDork{Portal: "LinkedIn", URL: "https://www.linkedin.com/jobs/search/?keywords=" + q,
			Note: "LinkedIn Jobs — company keyword search"},
		JobDork{Portal: "Indeed", URL: "https://www.indeed.com/jobs?q=" + q,
			Note: "Indeed — company keyword search"},
		JobDork{Portal: "StepStone", URL: "https://www.stepstone.de/jobs/" + url.PathEscape(strings.ReplaceAll(c, " ", "-")),
			Note: "StepStone (DACH)"},
		JobDork{Portal: "Xing", URL: "https://www.xing.com/jobs/search?keywords=" + q,
			Note: "Xing Jobs (DACH)"},
		JobDork{Portal: "Glassdoor", URL: "https://www.glassdoor.com/Job/jobs.htm?sc.keyword=" + q,
			Note: "Glassdoor — also review the tech-stack / interview notes"},
	)

	// Search-engine dorks scoped to each portal's own domain — surface the
	// company's postings even when the portal search UI hides them.
	add := func(portal, query, note string) {
		res.Dorks = append(res.Dorks, JobDork{Portal: portal, Query: query, Note: note, Links: dorkLinks(query)})
	}
	add("LinkedIn (dork)", "site:linkedin.com/jobs "+quoted, "company postings indexed off LinkedIn")
	add("Indeed (dork)", "site:indeed.com "+quoted, "company postings indexed off Indeed")
	add("StepStone (dork)", "site:stepstone.de "+quoted, "DACH postings indexed off StepStone")
	add("Xing (dork)", "site:xing.com/jobs "+quoted, "DACH postings indexed off Xing")

	// Tech-stack focused dorks — pull the company's postings that mention the
	// stack, across any job board a search engine has indexed.
	add("Tech stack", quoted+` (jobs OR careers OR stellenangebot OR karriere) (AWS OR Azure OR "Google Cloud" OR Kubernetes OR Terraform OR Docker)`,
		"cloud / infra hiring signals")
	add("Tech stack", quoted+` (jobs OR careers) (Java OR Golang OR Python OR ".NET" OR TypeScript OR Kotlin)`,
		"language hiring signals")
	add("Tech stack", quoted+` (jobs OR careers) (SAP OR Salesforce OR Workday OR ServiceNow OR Okta OR Splunk)`,
		"enterprise-SaaS / security-tooling signals")

	return res
}
