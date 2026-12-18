package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestOSINT4AllHandler checks the curated hub serves cleanly and the method
// guard holds.
func TestOSINT4AllHandler(t *testing.T) {
	// Wrong method → 405.
	rec := httptest.NewRecorder()
	handleReconOSINT4All(rec, httptest.NewRequest(http.MethodPost, "/api/recon/osint4all", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: want 405, got %d", rec.Code)
	}

	// GET → 200 + a well-formed catalog.
	rec = httptest.NewRecorder()
	handleReconOSINT4All(rec, httptest.NewRequest(http.MethodGet, "/api/recon/osint4all", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: want 200, got %d", rec.Code)
	}
	var out struct {
		Categories []o4aCategory          `json:"categories"`
		Meta       map[string]interface{} `json:"meta"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Categories) == 0 {
		t.Fatal("no categories served")
	}
	// linkCnt in meta must equal the real count.
	got, want := 0, 0
	if v, ok := out.Meta["linkCnt"].(float64); ok {
		want = int(v)
	}
	for _, c := range out.Categories {
		got += len(c.Links)
	}
	if got != want || got == 0 {
		t.Fatalf("linkCnt mismatch: meta=%d actual=%d", want, got)
	}
}

// TestOSINT4AllCatalogURLsSane guards against a typo'd / non-https / empty entry
// sneaking in — every link must have a title and a parseable https URL.
func TestOSINT4AllCatalogURLsSane(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range osint4allCatalog {
		if strings.TrimSpace(c.Name) == "" {
			t.Error("category with empty name")
		}
		for _, l := range c.Links {
			if strings.TrimSpace(l.Title) == "" {
				t.Errorf("%s: link with empty title (%s)", c.Name, l.URL)
			}
			u, err := url.Parse(l.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" {
				t.Errorf("%s: bad URL %q (%v)", c.Name, l.URL, err)
			}
			if seen[l.URL] {
				t.Errorf("duplicate URL across catalog: %s", l.URL)
			}
			seen[l.URL] = true
		}
	}
}
