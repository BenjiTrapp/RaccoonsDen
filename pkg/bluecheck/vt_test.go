package bluecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// vtServer spins an httptest server that answers /files/{hash} and records the
// HTTP methods it saw (so tests can assert nothing is ever uploaded).
func vtServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *[]string) {
	t.Helper()
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &methods
}

func TestLookup_Present(t *testing.T) {
	srv, methods := vtServer(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-apikey"); got != "KEY" {
			t.Errorf("expected x-apikey header, got %q", got)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":42,"suspicious":3},"first_submission_date":1609459200}}}`))
	})

	res, err := lookup(context.Background(), srv.Client(), srv.URL, "KEY", "abc")
	if err != nil {
		t.Fatalf("lookup error: %v", err)
	}
	if res.status != vtPresent {
		t.Fatalf("expected vtPresent, got %d", res.status)
	}
	if res.malicious != 42 || res.suspicious != 3 {
		t.Errorf("stats parsed wrong: mal=%d susp=%d", res.malicious, res.suspicious)
	}
	if res.firstSeen == "" {
		t.Errorf("expected firstSeen to be populated")
	}
	// Never anything but GET.
	for _, m := range *methods {
		if m != http.MethodGet {
			t.Fatalf("VT lookup issued a non-GET method %q (would risk an upload)", m)
		}
	}
}

func TestLookup_NotFound(t *testing.T) {
	srv, _ := vtServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	res, err := lookup(context.Background(), srv.Client(), srv.URL, "KEY", "abc")
	if err != nil {
		t.Fatalf("lookup error: %v", err)
	}
	if res.status != vtNotFound {
		t.Fatalf("expected vtNotFound, got %d", res.status)
	}
}

func TestLookup_RateLimitedAndUnauthorized(t *testing.T) {
	for _, tc := range []struct {
		code int
		want vtLookupStatus
	}{
		{429, vtRateLimited},
		{401, vtUnauthorized},
		{403, vtUnauthorized},
	} {
		srv, _ := vtServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.code) })
		res, err := lookup(context.Background(), srv.Client(), srv.URL, "KEY", "abc")
		if err != nil {
			t.Fatalf("code %d: unexpected error %v", tc.code, err)
		}
		if res.status != tc.want {
			t.Errorf("code %d: expected status %d, got %d", tc.code, tc.want, res.status)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	r := newRateLimiter(4, 500)
	base := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	// 4 allowed in the first minute, 5th denied.
	for i := 0; i < 4; i++ {
		if !r.allow(base) {
			t.Fatalf("request %d should be allowed", i)
		}
	}
	if r.allow(base) {
		t.Errorf("5th request in the same minute must be denied")
	}
	// Next minute resets the per-minute counter.
	if !r.allow(base.Add(time.Minute)) {
		t.Errorf("request in the next minute should be allowed")
	}
}

func TestRateLimiter_DailyCap(t *testing.T) {
	r := newRateLimiter(0, 2) // no per-min cap, daily cap 2
	base := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	if !r.allow(base) || !r.allow(base.Add(time.Hour)) {
		t.Fatalf("first two daily requests should be allowed")
	}
	if r.allow(base.Add(2 * time.Hour)) {
		t.Errorf("third request should exceed the daily cap")
	}
	// New UTC day resets.
	if !r.allow(base.Add(25 * time.Hour)) {
		t.Errorf("request on the next day should be allowed")
	}
}
