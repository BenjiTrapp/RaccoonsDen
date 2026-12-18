package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCanaryHitDNSQuery: a bare DNS token hit relayed via the query string is
// classified as a passive DNS trip, defaults to notify, and records ok. The
// surfacing globals (auditLog/engStore/blueCheck) are nil in the test — the
// handler must nil-guard and still 200.
func TestCanaryHitDNSQuery(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/canary/hit?token=d1&detail=8.8.8.8", nil)
	rec := httptest.NewRecorder()
	handleCanaryHit(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if out["status"] != "recorded" {
		t.Fatalf("status field: want recorded, got %q", out["status"])
	}
	if out["source"] != "dns" || out["reason"] != "dns" {
		t.Fatalf("classification: want dns/dns, got %s/%s", out["source"], out["reason"])
	}
}

// TestCanaryHitHTTPJSON: a POST JSON body with src=http and react=morph classifies
// as an HTTP trip and normalizes the requested reaction through the shared parser.
func TestCanaryHitHTTPJSON(t *testing.T) {
	body := `{"token":"u2","build":"deadbeef","src":"http","react":"morph","host":"vm-01"}`
	req := httptest.NewRequest(http.MethodPost, "/api/canary/hit", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handleCanaryHit(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status: want 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["source"] != "http" || out["reason"] != "http" {
		t.Fatalf("classification: want http/http, got %s/%s", out["source"], out["reason"])
	}
}

// TestCanaryHitNeedsTokenOrBuild: a hit with neither token nor build is a 400 —
// there is nothing to correlate.
func TestCanaryHitNeedsTokenOrBuild(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/canary/hit", nil)
	rec := httptest.NewRecorder()
	handleCanaryHit(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status: want 400, got %d", rec.Code)
	}
}

// TestCanaryHitPersistsAndDedups drives the FULL V5 ingestion path against a REAL
// encrypted engagement store: two identical passive hits collapse to one deduped
// row with count=2, and `canary trips` reads it back. This is the store leg of the
// end-to-end (bake → mesh → surface) chain — the passive (V1/V2) analog.
func TestCanaryHitPersistsAndDedups(t *testing.T) {
	withStore(t) // sets the real engStore global + cleans it up

	post := func() {
		req := httptest.NewRequest(http.MethodGet, "/api/canary/hit?token=d7&build=cafef00d&detail=1.1.1.1", nil)
		rec := httptest.NewRecorder()
		handleCanaryHit(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("hit status: want 200, got %d", rec.Code)
		}
	}
	post()
	post() // identical → dedup, count increments

	trips, err := engStore.CanaryTrips()
	if err != nil {
		t.Fatalf("CanaryTrips: %v", err)
	}
	if len(trips) != 1 {
		t.Fatalf("want 1 deduped trip row, got %d", len(trips))
	}
	got := trips[0]
	if got.TokenID != "d7" || got.BuildID != "cafef00d" || got.Source != "dns" {
		t.Fatalf("row fields: %+v", got)
	}
	if got.Count != 2 {
		t.Fatalf("dedup count: want 2, got %d", got.Count)
	}
}
