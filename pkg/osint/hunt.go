package osint

// Native username hunting: a clean-room, pure-Go reimplementation of the
// "hunt a username across many sites + leak databases" capability. It does NOT
// contain, port, or vendor any GPL-licensed code (e.g. gosearch) — the site
// list here is our own curated selection of public URL patterns (uncopyrightable
// functional facts), and the breach lookups call the same public APIs any client
// may call. That is what lets it live natively in this tree without the GPL
// contamination a source port would carry.
//
// HONESTY / OPSEC: a hunt fans out HTTP requests to dozens of sites plus a few
// leak APIs. Like the rest of this package it egresses DIRECTLY from the host it
// runs on (attributable to that IP) and is loud — it is opt-in per hunt and the
// UI warns before running. Site detection is best-effort: platforms rate-limit,
// cloak behind JS, or return soft-404s, so both false positives and false
// negatives are possible; the result carries per-source errors rather than
// hiding them.

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// reValidUser bounds the username to a safe charset (also used controller-side).
var reValidUser = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidUsername reports whether s is an acceptable hunt username.
func ValidUsername(s string) bool { return reValidUser.MatchString(s) }

// HuntAccount is one site where the username resolves to a live profile.
//
// Confidence records HOW the hit was detected, so the caller can separate
// verified hits from ones worth a human look:
//   - "confirmed": a positive content signature matched, or the platform's own
//     "not found" marker was absent on a page that carries it when missing.
//   - "fuzzy": detected by HTTP status alone (the handle resolves to a non-404
//     page, but no profile content/identity was positively verified — it may be
//     a reserved handle, an app-landing shell, or a namesake). The UI surfaces
//     these separately for the operator to accept or discard.
type HuntAccount struct {
	Site       string `json:"site"`
	Category   string `json:"category,omitempty"`
	URL        string `json:"url"`
	Confidence string `json:"confidence,omitempty"` // "confirmed" | "fuzzy"
}

// HuntStealer is one infostealer-infection record (HudsonRock Cavalier).
type HuntStealer struct {
	Family       string   `json:"family,omitempty"`
	Date         string   `json:"date,omitempty"`
	Computer     string   `json:"computer,omitempty"`
	OS           string   `json:"os,omitempty"`
	IP           string   `json:"ip,omitempty"`
	Antiviruses  []string `json:"antiviruses,omitempty"`
	TopPasswords []string `json:"topPasswords,omitempty"`
	TopLogins    []string `json:"topLogins,omitempty"`
}

// HuntCred is one leaked-credential hit (ProxyNova COMB or BreachDirectory).
type HuntCred struct {
	Source   string `json:"source"`             // "proxynova" | "breachdirectory"
	Login    string `json:"login,omitempty"`    // email/username portion, when present
	Password string `json:"password,omitempty"` // plaintext, when the source exposes it
	Hash     string `json:"hash,omitempty"`     // hash, when that is all the source has
	Ref      string `json:"ref,omitempty"`      // originating breach/source name
}

// HuntSourceInfo describes one hunt source's availability for the UI. It never
// carries a secret — only whether the source is enabled and, if keyed and
// disabled, how to enable it.
type HuntSourceInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"` // "sites" | "stealer" | "leaks"
	Keyed    bool   `json:"keyed"`
	Enabled  bool   `json:"enabled"`
	Hint     string `json:"hint,omitempty"`
	Note     string `json:"note,omitempty"`
	Count    int    `json:"count,omitempty"` // for the site enumerator: number of sites
}

// HuntResult is the aggregate outcome of a native hunt.
type HuntResult struct {
	Username      string        `json:"username"`
	Accounts      []HuntAccount `json:"accounts"`                // confirmed hits (auto-fed to the graph)
	FuzzyAccounts []HuntAccount `json:"fuzzyAccounts,omitempty"` // status-only matches — review before including
	Stealers      []HuntStealer `json:"stealers,omitempty"`
	Creds         []HuntCred    `json:"creds,omitempty"`
	SitesChecked  int           `json:"sitesChecked"`
	SitesFound    int           `json:"sitesFound"`              // confirmed only
	Indeterminate int           `json:"indeterminate,omitempty"` // sites behind a bot-wall/challenge — could not verify
	Sources       []string      `json:"sources,omitempty"`       // sources that contributed a hit
	Errors        []string      `json:"errors,omitempty"`        // non-fatal per-source failures
	Via           string        `json:"via,omitempty"`           // filled by the controller (direct|socks5)
	Note          string        `json:"note,omitempty"`          // honest caveat
}

// HuntOptions tunes a hunt. Zero value is usable: it runs every keyless source.
type HuntOptions struct {
	Timeout          time.Duration // per-request timeout; default 8s
	Concurrency      int           // parallel site probes; default 24
	HTTPClient       *http.Client  // override (proxy routing / tests)
	BreachDirKey     string        // enables BreachDirectory when set
	SkipSites        bool          // skip site enumeration
	SkipBreach       bool          // skip HudsonRock/ProxyNova/BreachDirectory
	NoFalsePositives bool          // only probe sites with an explicit content signature
}

func (o *HuntOptions) applyHuntDefaults() {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 24
	}
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: o.Timeout}
	}
}

// HuntSources reports each source's availability for the UI (no secrets). It is
// what the "sources" panel + the Set-me-up flow render off. breachKeyed says
// whether a BreachDirectory key is resolvable (env or store).
func HuntSources(breachKeyed bool) []HuntSourceInfo {
	return []HuntSourceInfo{
		{ID: "sites", Name: "Site enumeration", Category: "sites", Enabled: true, Count: len(huntSites),
			Note: "checks public profile URLs across social/dev/gaming/etc — no key needed"},
		{ID: "hudsonrock", Name: "HudsonRock (infostealer DB)", Category: "stealer", Enabled: true,
			Note: "Cavalier free OSINT endpoint — no key needed"},
		{ID: "proxynova", Name: "ProxyNova (COMB leaks)", Category: "leaks", Enabled: true,
			Note: "public combolist search — no key needed"},
		{ID: "breachdirectory", Name: "BreachDirectory", Category: "leaks", Keyed: true, Enabled: breachKeyed,
			Hint: hintIf(!breachKeyed, "add a BreachDirectory (RapidAPI) key in Settings ▸ Engagement ▸ Recon API keys, or set $RD_BREACHDIR_KEY")},
	}
}

// HuntUsername runs the enabled sources for username and merges their hits.
// Source failures are recorded in Errors and never abort the hunt.
func HuntUsername(ctx context.Context, username string, opts HuntOptions) HuntResult {
	res := HuntResult{Username: username, Accounts: []HuntAccount{}}
	username = strings.TrimSpace(username)
	if !ValidUsername(username) {
		res.Note = "invalid username (allowed: letters, digits, . _ -)"
		return res
	}
	opts.applyHuntDefaults()

	if !opts.SkipSites {
		huntSitesConcurrent(ctx, &res, username, opts)
	}
	if !opts.SkipBreach {
		huntBreachSources(ctx, &res, username, opts)
	}

	res.SitesFound = len(res.Accounts)
	byCatThenSite := func(list []HuntAccount) func(i, j int) bool {
		return func(i, j int) bool {
			if list[i].Category != list[j].Category {
				return list[i].Category < list[j].Category
			}
			return list[i].Site < list[j].Site
		}
	}
	sort.Slice(res.Accounts, byCatThenSite(res.Accounts))
	sort.Slice(res.FuzzyAccounts, byCatThenSite(res.FuzzyAccounts))
	return res
}

// huntSitesConcurrent probes every curated site with a bounded worker pool.
func huntSitesConcurrent(ctx context.Context, res *HuntResult, username string, opts HuntOptions) {
	sites := huntSites
	sem := make(chan struct{}, opts.Concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	checked := 0
	indet := 0
	for _, s := range sites {
		if opts.NoFalsePositives && s.ExistsText == "" && s.MissingText == "" {
			continue // status-only detection is FP-prone; skip in strict mode
		}
		s := s
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			found, url, err := probeSite(ctx, opts.HTTPClient, s, username)
			mu.Lock()
			checked++
			switch {
			case err == errIndeterminate:
				indet++ // bot-wall/challenge — neither a hit nor a clean miss
			case err == nil && found:
				// A positive content signature (ExistsText) or the platform's own
				// not-found marker (MissingText) is a confirmed hit. A status-only
				// match (200, no signature) is fuzzy: the handle resolves, but the
				// profile content/identity was not verified — let the operator decide.
				if s.ExistsText != "" || s.MissingText != "" {
					res.Accounts = append(res.Accounts, HuntAccount{Site: s.Name, Category: s.Cat, URL: url, Confidence: "confirmed"})
				} else {
					res.FuzzyAccounts = append(res.FuzzyAccounts, HuntAccount{Site: s.Name, Category: s.Cat, URL: url, Confidence: "fuzzy"})
				}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	res.SitesChecked = checked
	res.Indeterminate = indet
	if len(res.Accounts) > 0 || len(res.FuzzyAccounts) > 0 {
		res.Sources = appendUniq(res.Sources, "sites")
	}
}
