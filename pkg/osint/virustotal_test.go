package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestVTDomainNeedsKey(t *testing.T) {
	c := &http.Client{Timeout: 5 * time.Second}
	intel := VTDomain(context.Background(), c, "corp.com", "")
	if len(intel.Errors) == 0 || !strings.Contains(intel.Errors[0], "key") {
		t.Errorf("no key must yield an honest key error, got %v", intel.Errors)
	}
	if len(intel.Subdomains) != 0 || len(intel.Files) != 0 {
		t.Errorf("no key ⇒ no data")
	}
}

func TestVTDomain(t *testing.T) {
	var gotKey string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v3/domains/corp.com/subdomains", func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-apikey")
		w.Write([]byte(`{"data":[{"id":"mail.corp.com"},{"id":"vpn.corp.com"}]}`))
	})
	mux.HandleFunc("/api/v3/domains/corp.com/resolutions", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"attributes":{"ip_address":"203.0.113.5","host_name":"corp.com"}}]}`))
	})
	mux.HandleFunc("/api/v3/domains/corp.com/communicating_files", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[{"id":"abc123","attributes":{"meaningful_name":"invoice.exe","last_analysis_stats":{"malicious":42}}}]}`))
	})
	mux.HandleFunc("/api/v3/domains/corp.com/referrer_files", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	intel := VTDomain(context.Background(), c, "corp.com", "vtkey")

	if gotKey != "vtkey" {
		t.Errorf("key must ride the x-apikey header, got %q", gotKey)
	}
	if len(intel.Subdomains) != 2 {
		t.Errorf("expected 2 subdomains, got %v", intel.Subdomains)
	}
	if len(intel.Resolutions) != 1 || intel.Resolutions[0].IP != "203.0.113.5" {
		t.Errorf("resolution not parsed: %+v", intel.Resolutions)
	}
	if len(intel.Files) != 1 || intel.Files[0].Name != "invoice.exe" || intel.Files[0].Detections != 42 || intel.Files[0].Relation != "communicating" {
		t.Errorf("file not parsed: %+v", intel.Files)
	}
}
