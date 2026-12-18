package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSearchKEVAndEPSSRejectNonCVE(t *testing.T) {
	if _, err := searchKEV(context.Background(), ExploitOptions{Query: "nginx", HTTPClient: http.DefaultClient, Limit: 25}); err != errNotCVE {
		t.Errorf("KEV non-CVE query should return errNotCVE, got %v", err)
	}
	if _, err := searchEPSS(context.Background(), ExploitOptions{Query: "log4j", HTTPClient: http.DefaultClient, Limit: 25}); err != errNotCVE {
		t.Errorf("EPSS non-CVE query should return errNotCVE, got %v", err)
	}
}

func TestSearchKEVHitAndMiss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"count":1,"vulnerabilities":[{
			"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2",
			"vulnerabilityName":"Apache Log4j2 Remote Code Execution",
			"dateAdded":"2021-12-10","dueDate":"2021-12-24",
			"requiredAction":"Apply updates per vendor instructions.",
			"knownRansomwareCampaignUse":"Known"}]}`))
	}))
	defer srv.Close()
	old := kevCatalogURL
	kevCatalogURL = srv.URL
	// Force a refetch and restore global cache state afterwards (package-level).
	kevByCVE = nil
	defer func() { kevCatalogURL = old; kevByCVE = nil; kevFetched = time.Time{} }()

	hits, err := searchKEV(context.Background(), ExploitOptions{Query: "cve-2021-44228", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("want 1 KEV hit, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.Source != "kev" || h.Type != "kev" {
		t.Errorf("source/type should be kev: %+v", h)
	}
	if len(h.CVEs) != 1 || h.CVEs[0] != "CVE-2021-44228" {
		t.Errorf("CVE should be upper-cased and set: %v", h.CVEs)
	}
	if h.Published != "2021-12-10" {
		t.Errorf("dateAdded not mapped: %q", h.Published)
	}
	if !contains(h.Note, "ransomware") || !contains(h.Note, "due 2021-12-24") {
		t.Errorf("note missing ransomware / due-date detail: %q", h.Note)
	}

	// A CVE absent from the catalog is a clean miss (not-known-exploited), not
	// an error — and must be served from the cache without a second fetch.
	miss, err := searchKEV(context.Background(), ExploitOptions{Query: "CVE-2000-0001", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("cache miss should not error: %v", err)
	}
	if len(miss) != 0 {
		t.Errorf("CVE absent from KEV should yield no hits, got %+v", miss)
	}
}

func TestSearchEPSSParsesScore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cve"); got != "CVE-2021-44228" {
			t.Errorf("cve query param not passed through: %q", got)
		}
		w.Write([]byte(`{"status":"OK","total":1,"data":[{
			"cve":"CVE-2021-44228","epss":"0.975440000","percentile":"0.999980000","date":"2026-09-22"}]}`))
	}))
	defer srv.Close()
	old := epssBase
	epssBase = srv.URL
	defer func() { epssBase = old }()

	hits, err := searchEPSS(context.Background(), ExploitOptions{Query: "cve-2021-44228", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("want 1 EPSS hit, got %d", len(hits))
	}
	h := hits[0]
	if h.Source != "epss" || h.Type != "epss" {
		t.Errorf("source/type should be epss: %+v", h)
	}
	// 0.97544 → ~97.54 as a percentage Score.
	if h.Score < 97.0 || h.Score > 98.0 {
		t.Errorf("EPSS score should be ~97.5%%, got %v", h.Score)
	}
	if h.Published != "2026-09-22" {
		t.Errorf("date not mapped: %q", h.Published)
	}
	if !contains(h.Note, "percentile") {
		t.Errorf("note should mention percentile: %q", h.Note)
	}
}

func TestSearchEPSSEmptyDataIsCleanMiss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"OK","total":0,"data":[]}`))
	}))
	defer srv.Close()
	old := epssBase
	epssBase = srv.URL
	defer func() { epssBase = old }()

	hits, err := searchEPSS(context.Background(), ExploitOptions{Query: "CVE-1999-0001", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("empty EPSS data should not error: %v", err)
	}
	if len(hits) != 0 {
		t.Errorf("unscored CVE should yield no hits, got %+v", hits)
	}
}

func contains(hay, needle string) bool { return strings.Contains(hay, needle) }
