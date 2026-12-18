package proxyfn

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/egress"
)

// upstream is a stand-in target that echoes method + path + a marker header.
func upstream(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", "yes")
		_, _ = io.WriteString(w, r.Method+" "+r.URL.RequestURI())
	}))
}

func TestJumpHostForwardsToHeaderTarget(t *testing.T) {
	up := upstream(t)
	defer up.Close()

	h := Handler(Config{Mode: egress.BackendJumpHost, Secret: "s3cr3t"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/ignored", nil)
	req.Header.Set(egress.HdrAuth, "s3cr3t")
	req.Header.Set(egress.HdrTarget, up.URL+"/deep?q=1")
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("code = %d, body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != "GET /deep?q=1" {
		t.Fatalf("body = %q, want GET /deep?q=1", got)
	}
	if rec.Header().Get("X-Upstream") != "yes" {
		t.Fatalf("upstream response header not propagated")
	}
}

func TestJumpHostRejectsBadSecret(t *testing.T) {
	h := Handler(Config{Mode: egress.BackendJumpHost, Secret: "correct"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/", nil)
	req.Header.Set(egress.HdrAuth, "wrong")
	req.Header.Set(egress.HdrTarget, "https://example.com/")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403", rec.Code)
	}
}

func TestJumpHostMissingTarget(t *testing.T) {
	h := Handler(Config{Mode: egress.BackendJumpHost})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), egress.HdrTarget) {
		t.Fatalf("error should name the missing header: %q", rec.Body.String())
	}
}

func TestJumpHostRejectsRelativeTarget(t *testing.T) {
	h := Handler(Config{Mode: egress.BackendJumpHost})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/", nil)
	req.Header.Set(egress.HdrTarget, "not-a-url")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
}

func TestProxyPerRegionAppendsPath(t *testing.T) {
	up := upstream(t)
	defer up.Close()

	// Target baked in; incoming path+query appended (fireprox model).
	h := Handler(Config{Mode: egress.BackendProxyPerRegion, Target: up.URL})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/api/v1?x=2", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("code = %d, body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != "GET /api/v1?x=2" {
		t.Fatalf("body = %q, want GET /api/v1?x=2", got)
	}
}

func TestProxyPerRegionNoTargetConfigured(t *testing.T) {
	h := Handler(Config{Mode: egress.BackendProxyPerRegion})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/x", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
}

func TestControlHeadersNotForwarded(t *testing.T) {
	var sawTarget, sawAuth string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTarget = r.Header.Get(egress.HdrTarget)
		sawAuth = r.Header.Get(egress.HdrAuth)
	}))
	defer up.Close()

	h := Handler(Config{Mode: egress.BackendJumpHost, Secret: "k"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/", nil)
	req.Header.Set(egress.HdrAuth, "k")
	req.Header.Set(egress.HdrTarget, up.URL+"/")
	req.Header.Set("X-Keep", "1")
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("code = %d", rec.Code)
	}
	if sawTarget != "" || sawAuth != "" {
		t.Fatalf("control headers leaked upstream: target=%q auth=%q", sawTarget, sawAuth)
	}
}

func TestHealthz(t *testing.T) {
	h := Handler(Config{Mode: egress.BackendJumpHost})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://proxy.invalid/healthz", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "ok" {
		t.Fatalf("healthz code=%d body=%q", rec.Code, rec.Body.String())
	}
}
