package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// withFastRetry shrinks the crt.sh back-off so tests don't sleep half a second.
func withFastRetry(t *testing.T) {
	t.Helper()
	prev := crtshRetryBase
	crtshRetryBase = time.Millisecond
	t.Cleanup(func() { crtshRetryBase = prev })
}

// TestCrtshRetriesThroughTransient502 verifies that a couple of 502s are ridden
// out and the eventual 200 body is parsed.
func TestCrtshRetriesThroughTransient502(t *testing.T) {
	withFastRetry(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 { // first two attempts fail
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"name_value":"a.corp.example\nb.corp.example","common_name":"corp.example"}]`))
	}))
	defer srv.Close()

	prev := crtshBaseURL
	crtshBaseURL = srv.URL + "/"
	defer func() { crtshBaseURL = prev }()

	subs, err := crtshSubdomains(context.Background(), &http.Client{Timeout: 5 * time.Second}, "corp.example")
	if err != nil {
		t.Fatalf("expected success after retries, got %v", err)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Errorf("expected 3 attempts, got %d", got)
	}
	want := map[string]bool{"a.corp.example": true, "b.corp.example": true, "corp.example": true}
	if len(subs) != len(want) {
		t.Fatalf("subs = %v, want %v", subs, want)
	}
	for _, s := range subs {
		if !want[s] {
			t.Errorf("unexpected name %q", s)
		}
	}
}

// TestCrtshNoRetryOn4xx verifies a client error is not retried.
func TestCrtshNoRetryOn4xx(t *testing.T) {
	withFastRetry(t)
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	prev := crtshBaseURL
	crtshBaseURL = srv.URL + "/"
	defer func() { crtshBaseURL = prev }()

	if _, err := crtshSubdomains(context.Background(), &http.Client{}, "corp.example"); err == nil {
		t.Fatal("expected error on 400")
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("400 must not be retried: got %d attempts", got)
	}
}

// TestCtSubdomainsFallsBackToCertspotter verifies that a persistently-502 crt.sh
// hands off to the keyless Cert Spotter fallback, and the source is reported.
func TestCtSubdomainsFallsBackToCertspotter(t *testing.T) {
	withFastRetry(t)
	crtsh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway) // always down
	}))
	defer crtsh.Close()
	cspot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[{"dns_names":["www.corp.example","*.corp.example","other.tld"]}]`))
	}))
	defer cspot.Close()

	pc, pf := crtshBaseURL, certspotterBaseURL
	crtshBaseURL, certspotterBaseURL = crtsh.URL+"/", cspot.URL
	defer func() { crtshBaseURL, certspotterBaseURL = pc, pf }()

	subs, src, err := ctSubdomains(context.Background(), &http.Client{Timeout: 5 * time.Second}, "corp.example")
	if err != nil {
		t.Fatalf("fallback should succeed: %v", err)
	}
	if src != "certspotter" {
		t.Errorf("source = %q, want certspotter", src)
	}
	// wildcard stripped → corp.example; out-of-zone other.tld dropped.
	want := map[string]bool{"www.corp.example": true, "corp.example": true}
	if len(subs) != len(want) {
		t.Fatalf("subs = %v, want %v", subs, want)
	}
	for _, s := range subs {
		if !want[s] {
			t.Errorf("unexpected name %q", s)
		}
	}
}

// TestCtSubdomainsBothDown verifies the honest combined error naming SecurityTrails.
func TestCtSubdomainsBothDown(t *testing.T) {
	withFastRetry(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()
	pc, pf := crtshBaseURL, certspotterBaseURL
	crtshBaseURL, certspotterBaseURL = down.URL+"/", down.URL
	defer func() { crtshBaseURL, certspotterBaseURL = pc, pf }()

	_, _, err := ctSubdomains(context.Background(), &http.Client{Timeout: 5 * time.Second}, "corp.example")
	if err == nil {
		t.Fatal("expected combined error")
	}
	if s := err.Error(); !strings.Contains(s, "crt.sh") || !strings.Contains(s, "certspotter") || !strings.Contains(s, "SECURITYTRAILS") {
		t.Errorf("error should name both sources + SecurityTrails: %q", s)
	}
}
