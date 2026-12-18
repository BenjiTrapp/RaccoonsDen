package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFingerprint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.0")
		w.Header().Set("X-Powered-By", "PHP/8.2.0")
		w.Header().Set("cf-ray", "abc123-FRA")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "x"})
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4"></head>` +
			`<body><link href="/wp-content/themes/x/style.css"></body></html>`))
	}))
	defer srv.Close()

	res := Fingerprint(context.Background(), srv.Client(), srv.URL)
	if res.Status != 200 {
		t.Fatalf("status = %d, want 200 (errors: %v)", res.Status, res.Errors)
	}
	for _, want := range []string{"Nginx", "PHP", "WordPress"} {
		if !hasTech(res.Tech, want) {
			t.Errorf("expected %q in fingerprint tech %v", want, res.Tech)
		}
	}
	if res.Cloud != "Cloudflare" {
		t.Errorf("cf-ray header should infer Cloudflare, got %q", res.Cloud)
	}
	if res.Server != "nginx/1.25.0" {
		t.Errorf("raw Server header = %q", res.Server)
	}
}

func TestFingerprintEmptyTarget(t *testing.T) {
	res := Fingerprint(context.Background(), http.DefaultClient, "  ")
	if len(res.Errors) == 0 {
		t.Error("empty target should report an error")
	}
}

func TestNormalizeFPURL(t *testing.T) {
	if got := normalizeFPURL("example.com"); got != "https://example.com" {
		t.Errorf("bare host = %q", got)
	}
	if got := normalizeFPURL("http://x.test"); got != "http://x.test" {
		t.Errorf("explicit scheme must be preserved, got %q", got)
	}
}
