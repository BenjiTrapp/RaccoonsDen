package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSearchGHSAByCVE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cve_id"); got != "CVE-2021-44228" {
			t.Errorf("a CVE query should route to cve_id, got %q (affects=%q)", got, r.URL.Query().Get("affects"))
		}
		w.Write([]byte(`[{
			"ghsa_id":"GHSA-jfh8-c2jp-5v3q","cve_id":"CVE-2021-44228",
			"html_url":"https://github.com/advisories/GHSA-jfh8-c2jp-5v3q",
			"summary":"Log4Shell RCE in log4j-core","severity":"critical",
			"published_at":"2021-12-10T00:00:00Z",
			"cvss":{"score":9.1},
			"cvss_severities":{"cvss_v3":{"score":10.0},"cvss_v4":{"score":9.8}},
			"vulnerabilities":[{"package":{"ecosystem":"maven","name":"org.apache.logging.log4j:log4j-core"}}],
			"identifiers":[{"type":"GHSA","value":"GHSA-jfh8-c2jp-5v3q"},{"type":"CVE","value":"CVE-2021-44228"}]
		}]`))
	}))
	defer srv.Close()
	old := ghsaAPI
	ghsaAPI = srv.URL
	defer func() { ghsaAPI = old }()

	hits, err := searchGHSA(context.Background(), ExploitOptions{Query: "CVE-2021-44228", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("want 1 advisory, got %d", len(hits))
	}
	h := hits[0]
	if h.Source != "ghsa" || h.Type != "advisory" {
		t.Errorf("source/type wrong: %+v", h)
	}
	if h.Score != 9.8 {
		t.Errorf("should prefer CVSS v4 (9.8), got %v", h.Score)
	}
	if h.Platform != "maven:org.apache.logging.log4j:log4j-core" {
		t.Errorf("platform hint wrong: %q", h.Platform)
	}
	if len(h.CVEs) != 1 || h.CVEs[0] != "CVE-2021-44228" {
		t.Errorf("CVEs should dedupe to the single id: %v", h.CVEs)
	}
	if h.URL == "" || h.ID != "GHSA-jfh8-c2jp-5v3q" {
		t.Errorf("id/url mapping wrong: %+v", h)
	}
}

func TestSearchGHSAByPackagePrefersV3(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("affects"); got != "nginx" {
			t.Errorf("a non-CVE query should route to affects, got %q", got)
		}
		if r.URL.Query().Get("cve_id") != "" {
			t.Errorf("non-CVE query should not set cve_id")
		}
		// No v4 score → must fall back to v3.
		w.Write([]byte(`[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"issue","severity":"high",
			"cvss_severities":{"cvss_v3":{"score":7.5},"cvss_v4":{"score":0}}}]`))
	}))
	defer srv.Close()
	old := ghsaAPI
	ghsaAPI = srv.URL
	defer func() { ghsaAPI = old }()

	hits, err := searchGHSA(context.Background(), ExploitOptions{Query: "nginx", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 1 || hits[0].Score != 7.5 {
		t.Fatalf("should fall back to CVSS v3 (7.5): %+v", hits)
	}
}

func TestSearchInTheWildRejectsNonCVE(t *testing.T) {
	// Must short-circuit BEFORE any HTTP call for a non-CVE query.
	_, err := searchInTheWild(context.Background(), ExploitOptions{Query: "nginx", HTTPClient: http.DefaultClient, Limit: 25})
	if err != errNotCVE {
		t.Fatalf("non-CVE query should return errNotCVE, got %v", err)
	}
}

func TestSearchInTheWildMapsExploitsAndUseCases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{
			"id":"CVE-2021-44228",
			"description":"Log4Shell",
			"exploits":[{"referenceURL":"https://example.com/poc","sourceID":"exploit-db","description":"PoC","timeStamp":"2021-12-11"}],
			"useCases":[{"referenceURL":"https://cisa.gov/kev","sourceID":"cisa","description":"Added to CISA KEV","dateAdded":"2021-12-12"}]
		}`))
	}))
	defer srv.Close()
	old := inTheWildBase
	inTheWildBase = srv.URL
	defer func() { inTheWildBase = old }()

	hits, err := searchInTheWild(context.Background(), ExploitOptions{Query: "cve-2021-44228", HTTPClient: http.DefaultClient, Limit: 25})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("want 1 exploit + 1 use-case, got %d: %+v", len(hits), hits)
	}
	var sawExploit, sawITW bool
	for _, h := range hits {
		if h.Source != "inthewild" {
			t.Errorf("source should be inthewild: %+v", h)
		}
		if len(h.CVEs) != 1 || h.CVEs[0] != "CVE-2021-44228" {
			t.Errorf("CVE should be upper-cased and set: %v", h.CVEs)
		}
		switch h.Type {
		case "exploit":
			sawExploit = true
			if h.Published != "2021-12-11" {
				t.Errorf("timeStamp coalescing failed: %q", h.Published)
			}
		case "in-the-wild":
			sawITW = true
			if h.Published != "2021-12-12" {
				t.Errorf("dateAdded coalescing failed: %q", h.Published)
			}
		}
	}
	if !sawExploit || !sawITW {
		t.Errorf("both record kinds should map: exploit=%v itw=%v", sawExploit, sawITW)
	}
}
