package lots

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestCDNFront_HostRewrite verifies the front dials the edge (the test server)
// while presenting the origin/backend Host header for onward routing.
func TestCDNFront_HostRewrite(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		w.Header().Set("X-Seen-Path", r.URL.Path)
		io.WriteString(w, "edge-ok")
	}))
	ts.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	ts.StartTLS()
	defer ts.Close()

	edge := mustHost(t, ts.URL) // 127.0.0.1:PORT
	front := NewCDNFront(edge, "backend.operator.example")
	client := front.Client(0)

	// Request an arbitrary origin URL; the front must redirect the dial to edge.
	resp, err := client.Get("https://origin.ignored.example/c2/path")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "edge-ok" {
		t.Fatalf("body = %q, want edge-ok (dial did not reach the edge)", body)
	}
	if h := resp.Header.Get("X-Seen-Host"); h != "backend.operator.example" {
		t.Errorf("edge saw Host %q, want backend.operator.example", h)
	}
	if p := resp.Header.Get("X-Seen-Path"); p != "/c2/path" {
		t.Errorf("edge saw path %q, want /c2/path", p)
	}
}

func mustHost(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Host
}
