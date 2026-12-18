package osint

// Web-search "dork" generator for company/domain reconnaissance.
//
// Unlike the GitHub code-search dorks (github.go), this issues NO requests of
// its own. Google/Bing/DuckDuckGo have no free, ToS-clean search API, and
// scraping their result pages hits the exact bot-wall / soft-404 problem the
// username hunt just fought (a plain HTTP probe cannot tell a real result page
// from a JS challenge). So rather than guess, we GENERATE the dork query
// strings plus ready-to-click search-engine URLs and let the operator run them
// in a browser — their own attribution, and nothing leaves this host. Hits are
// folded back into the OSINT graph by hand.
//
// The dork set is our own curated selection of public search operators
// (site: / filetype: / ext: / intitle: / inurl: / intext: + boolean OR),
// scoped to the target domain — functional facts, nothing copied.

import (
	"net/url"
	"strings"
)

// DorkLinks holds the ready-to-open search URL for one dork on each engine.
type DorkLinks struct {
	Google     string `json:"google"`
	Bing       string `json:"bing"`
	DuckDuckGo string `json:"duckduckgo"`
}

// WebDork is one generated search-engine dork.
type WebDork struct {
	Category string    `json:"category"`
	Query    string    `json:"query"` // the raw dork string (copy/paste-able)
	Note     string    `json:"note,omitempty"`
	Links    DorkLinks `json:"links"`
}

// WebDorkResult is the generated dork set for a domain.
type WebDorkResult struct {
	Domain string    `json:"domain"`
	Dorks  []WebDork `json:"dorks"`
	Note   string    `json:"note,omitempty"`
}

// dorkLinks builds the three per-engine search URLs for a query. All three
// engines accept the same URL-encoded q= parameter and honour site:/filetype:/
// intitle:/inurl:/intext: + OR (a few advanced operators are Google-only).
func dorkLinks(q string) DorkLinks {
	e := url.QueryEscape(q)
	return DorkLinks{
		Google:     "https://www.google.com/search?q=" + e,
		Bing:       "https://www.bing.com/search?q=" + e,
		DuckDuckGo: "https://duckduckgo.com/?q=" + e,
	}
}

// BuildWebDorks returns a curated set of search-engine dorks scoped to domain.
// It performs no I/O — the operator runs the returned queries/links themselves.
// An empty/invalid domain yields an empty set.
func BuildWebDorks(domain string) WebDorkResult {
	d := strings.ToLower(strings.TrimSpace(domain))
	res := WebDorkResult{
		Domain: d,
		Note: "generated only — no requests were sent from this host. Open each dork in a browser (your attribution). " +
			"site:/filetype:/ext:/intitle:/inurl:/intext: + OR work on all three engines; a few advanced operators are Google-only.",
	}
	if d == "" {
		return res
	}
	add := func(cat, q, note string) {
		res.Dorks = append(res.Dorks, WebDork{Category: cat, Query: q, Note: note, Links: dorkLinks(q)})
	}
	site := "site:" + d + " " // scopes a dork to the company's own web properties
	at := `"@` + d + `"`      // an email at the company domain (off-site leaks)
	dom := `"` + d + `"`      // the domain mentioned as a literal string

	// ── documents & spreadsheets exposed on the company's own sites ──
	add("Exposed documents", site+"(filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR filetype:pptx OR filetype:csv)",
		"office / PDF files published on the domain")
	add("Exposed documents", site+`(filetype:pdf OR filetype:docx) (confidential OR "internal use only" OR "not for distribution" OR proprietary)`,
		"sensitivity-marked documents")

	// ── config, backup, database and log files ──
	add("Config & backups", site+"(ext:env OR ext:ini OR ext:conf OR ext:cfg OR ext:yaml OR ext:yml OR ext:properties)",
		"configuration files served on the domain")
	add("Config & backups", site+"(ext:bak OR ext:old OR ext:backup OR ext:swp OR ext:tmp OR ext:save)",
		"editor / backup leftovers")
	add("Config & backups", site+"(ext:sql OR ext:db OR ext:dbf OR ext:mdb OR ext:sqlite)",
		"database dumps / files")
	add("Config & backups", site+"(ext:log OR ext:txt) (password OR passwd OR pwd OR secret OR api_key)",
		"secrets left in logs / text files")

	// ── open directory listings ──
	add("Directory listings", `intitle:"index of" `+site, "auto-index pages (open directories)")
	add("Directory listings", `intitle:"index of" ("parent directory") `+site+"(backup OR admin OR config OR db OR .git)",
		"sensitive open directories")

	// ── login / admin / infrastructure surfaces ──
	add("Admin & login", site+"(inurl:admin OR inurl:login OR inurl:signin OR inurl:portal OR inurl:dashboard)",
		"authentication surfaces")
	add("Admin & login", site+"(inurl:.git OR inurl:.svn OR inurl:.env OR inurl:wp-config OR inurl:phpinfo)",
		"exposed VCS / config / debug paths")

	// ── domain / email references leaked OFF the company's own sites ──
	add("Off-site leaks", at+" (filetype:env OR filetype:txt OR filetype:log OR filetype:sql)",
		"employee emails inside leaked files anywhere on the web")
	add("Off-site leaks", dom+" (site:pastebin.com OR site:gist.github.com OR site:controlc.com OR site:paste.ee OR site:ghostbin.com)",
		"domain mentioned on paste sites")
	add("Off-site leaks", dom+" (site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com OR site:digitaloceanspaces.com)",
		"domain inside public cloud buckets")
	add("Off-site leaks", dom+" (site:trello.com OR site:atlassian.net OR site:docs.google.com OR site:drive.google.com)",
		"domain inside public SaaS docs / boards")
	add("Off-site leaks", dom+" password (site:pastebin.com OR ext:txt OR ext:csv)",
		"credentials referencing the domain")

	// ── code hosts (browser search complements the GitHub REST dorks) ──
	add("Code hosts", dom+" (site:github.com OR site:gitlab.com OR site:bitbucket.org)",
		"domain hardcoded in public repositories")

	return res
}
