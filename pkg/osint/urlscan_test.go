package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestURLScanSearch verifies the keyless search path parses existing scans into
// hits with the derived public result-page URL, and that no submission is made
// when submit=false.
func TestURLScanSearch(t *testing.T) {
	var gotQuery string
	var submitted bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/search/", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		w.Write([]byte(`{"total":2,"results":[
			{"_id":"uuid-1","task":{"url":"https://corp.com/","time":"2026-01-01T00:00:00Z"},
			 "page":{"domain":"corp.com","ip":"203.0.113.5","asn":"AS64500","asnname":"CORP","server":"nginx","country":"DE"},
			 "screenshot":"https://urlscan.io/screenshots/uuid-1.png"},
			{"_id":"uuid-2","task":{"url":"https://corp.com/login"},"page":{"domain":"corp.com","ip":"203.0.113.6"}}
		]}`))
	})
	mux.HandleFunc("/api/v1/scan/", func(w http.ResponseWriter, r *http.Request) {
		submitted = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	res := URLScan(context.Background(), c, "corp.com", false, "")

	if gotQuery != "domain:corp.com" {
		t.Errorf("domain search should query domain:<t>, got %q", gotQuery)
	}
	if submitted {
		t.Errorf("submit=false must not POST a new scan")
	}
	if res.Total != 2 || len(res.Hits) != 2 {
		t.Fatalf("expected 2 hits, got total=%d hits=%d", res.Total, len(res.Hits))
	}
	h := res.Hits[0]
	if h.UUID != "uuid-1" || h.IP != "203.0.113.5" || h.ASN != "AS64500" || h.Server != "nginx" || h.Country != "DE" {
		t.Errorf("hit not parsed: %+v", h)
	}
	if h.ResultURL != "https://urlscan.io/result/uuid-1/" {
		t.Errorf("public result URL wrong: %q", h.ResultURL)
	}
	if res.Keyed {
		t.Errorf("no key ⇒ Keyed=false")
	}
}

// TestURLScanIPQuery verifies an IP target uses the ip: search field.
func TestURLScanIPQuery(t *testing.T) {
	var gotQuery string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/search/", func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("q")
		w.Write([]byte(`{"total":0,"results":[]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	res := URLScan(context.Background(), c, "203.0.113.5", false, "")
	if gotQuery != "ip:203.0.113.5" {
		t.Errorf("IP search should query ip:<t>, got %q", gotQuery)
	}
	if res.Kind != "ip" {
		t.Errorf("kind should be ip, got %q", res.Kind)
	}
}

// TestURLScanSubmitNeedsKey verifies submit=true without a key reports an honest
// error (and never POSTs) while the keyless search still runs.
func TestURLScanSubmitNeedsKey(t *testing.T) {
	var submitted bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/search/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"total":0,"results":[]}`))
	})
	mux.HandleFunc("/api/v1/scan/", func(w http.ResponseWriter, r *http.Request) {
		submitted = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	res := URLScan(context.Background(), c, "corp.com", true, "")
	if submitted {
		t.Errorf("submit without a key must not POST")
	}
	if len(res.Errors) == 0 || !strings.Contains(strings.Join(res.Errors, " "), "key") {
		t.Errorf("submit without a key should report an honest key error, got %v", res.Errors)
	}
}
