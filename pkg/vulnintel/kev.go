package vulnintel

// CISA Known Exploited Vulnerabilities (KEV) catalog — the U.S. government's
// canonical, authoritative list of CVEs with reliable evidence of active
// exploitation in the wild. A KEV hit is the single strongest triage signal
// available: it is a confirmed fact, not a prediction (EPSS) or a PoC's mere
// existence. Keyless, CVE-keyed.
//
// The feed has no per-CVE endpoint — it ships as one ~1.5 MB JSON catalog of all
// ~1300 entries. So the whole catalog is fetched once and memoised for a few
// hours; concurrent exploit searches share the cache. A cache miss (CVE absent
// from the catalog) is GOOD news — the CVE is not known-exploited — and yields
// an honest empty result, never a per-source error.
//
// HONESTY: parser is compile/KAT-verified against the documented catalog shape
// (vulnerabilities[].cveID / dateAdded / dueDate / requiredAction /
// knownRansomwareCampaignUse). A fetch/parse failure surfaces a per-source note.

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// kevCatalogURL is a var so tests can point it at a local server.
var kevCatalogURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

const kevTTL = 6 * time.Hour

type kevEntry struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
	DateAdded         string `json:"dateAdded"`
	DueDate           string `json:"dueDate"`
	RequiredAction    string `json:"requiredAction"`
	KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	ShortDescription  string `json:"shortDescription"`
}

var (
	kevMu      sync.Mutex
	kevByCVE   map[string]kevEntry
	kevFetched time.Time
)

// loadKEV returns the CVE→entry map, refetching the catalog if the cache is
// empty or stale. The network fetch happens under the mutex so a burst of
// concurrent CVE searches results in exactly one download.
func loadKEV(ctx context.Context, c *http.Client) (map[string]kevEntry, error) {
	kevMu.Lock()
	defer kevMu.Unlock()
	if kevByCVE != nil && !kevFetched.IsZero() && time.Since(kevFetched) < kevTTL {
		return kevByCVE, nil
	}
	var body struct {
		Vulnerabilities []kevEntry `json:"vulnerabilities"`
	}
	if err := doJSON(ctx, c, http.MethodGet, kevCatalogURL, nil, nil, &body); err != nil {
		return nil, err
	}
	m := make(map[string]kevEntry, len(body.Vulnerabilities))
	for _, v := range body.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(v.CVEID)); id != "" {
			m[id] = v
		}
	}
	kevByCVE = m
	kevFetched = time.Now()
	return kevByCVE, nil
}

func searchKEV(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	if !isCVE(opts.Query) {
		return nil, errNotCVE
	}
	cve := strings.ToUpper(strings.TrimSpace(opts.Query))
	cat, err := loadKEV(ctx, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	e, ok := cat[cve]
	if !ok {
		// Not in the catalog = not known-exploited. Honest empty, not an error.
		return nil, nil
	}

	title := "CISA KEV — CONFIRMED exploited in the wild"
	if e.VulnerabilityName != "" {
		title = "CISA KEV: " + truncate(e.VulnerabilityName, 160)
	}
	// Fold the actionable detail into the note the UI renders under the title.
	var bits []string
	if vp := strings.TrimSpace(strings.TrimSpace(e.VendorProject) + " " + strings.TrimSpace(e.Product)); vp != "" {
		bits = append(bits, vp)
	}
	if e.DueDate != "" {
		bits = append(bits, "CISA remediation due "+e.DueDate)
	}
	if strings.EqualFold(strings.TrimSpace(e.KnownRansomware), "known") {
		bits = append(bits, "⚠ used in known ransomware campaigns")
	}
	if e.RequiredAction != "" {
		bits = append(bits, truncate(e.RequiredAction, 200))
	}

	return []Exploit{{
		Source:    "kev",
		ID:        cve + "-kev",
		Title:     title,
		URL:       "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		Type:      "kev",
		Author:    strings.TrimSpace(e.VendorProject),
		Published: e.DateAdded,
		Note:      strings.Join(bits, " · "),
		CVEs:      []string{cve},
	}}, nil
}
