package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDetectKind(t *testing.T) {
	cases := map[string]Kind{
		"example.com":    KindDomain,
		"sub.example.io": KindDomain,
		"1.1.1.1":        KindIP,
		"2606:4700::1":   KindIP,
		"10.0.0.0/24":    KindCIDR,
	}
	for in, want := range cases {
		got, err := DetectKind(in)
		if err != nil {
			t.Fatalf("DetectKind(%q) error: %v", in, err)
		}
		if got != want {
			t.Errorf("DetectKind(%q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "not a domain", "10.0.0.0/99", "no spaces here"} {
		if _, err := DetectKind(bad); err == nil {
			t.Errorf("DetectKind(%q) expected error", bad)
		}
	}
}

func TestExpandCIDRCap(t *testing.T) {
	ips, capped, err := expandCIDR("10.0.0.0/24", 256)
	if err != nil {
		t.Fatal(err)
	}
	if capped {
		t.Errorf("/24 within cap should not be capped")
	}
	if len(ips) != 256 {
		t.Errorf("/24 expanded to %d hosts, want 256", len(ips))
	}

	ips, capped, err = expandCIDR("10.0.0.0/16", 256)
	if err != nil {
		t.Fatal(err)
	}
	if !capped {
		t.Errorf("/16 should be capped at 256")
	}
	if len(ips) != 256 {
		t.Errorf("capped expansion returned %d, want 256", len(ips))
	}
}

func TestCrtshParse(t *testing.T) {
	body := `[
		{"name_value":"www.example.com\n*.example.com","common_name":"example.com"},
		{"name_value":"mail.example.com","common_name":"mail.example.com"},
		{"name_value":"other.notexample.com","common_name":"other.notexample.com"}
	]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	defer srv.Close()

	// Point crt.sh parser at the test server by faking via a custom RoundTripper.
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	subs, err := crtshSubdomains(context.Background(), c, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "mail.example.com", "www.example.com"}
	if !reflect.DeepEqual(subs, want) {
		t.Errorf("subdomains = %v, want %v (wildcard stripped, off-domain dropped)", subs, want)
	}
}

func TestInternetDBParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"1.1.1.1","ports":[80,443],"cpes":["cpe:/a:nginx"],"hostnames":["one.one.one.one"],"vulns":["CVE-2021-1234"]}`))
	}))
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	h, err := internetDBHost(context.Background(), c, "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if h == nil || h.IP != "1.1.1.1" || len(h.Ports) != 2 || h.Source != "internetdb" {
		t.Fatalf("unexpected host: %+v", h)
	}
	if h.CVEs[0] != "CVE-2021-1234" {
		t.Errorf("CVE not parsed: %+v", h.CVEs)
	}
}

func TestInternetDB404IsNoData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"detail":"No information available for that IP."}`))
	}))
	defer srv.Close()
	c := &http.Client{Transport: rewriteHost(srv.URL), Timeout: 5 * time.Second}
	_, err := internetDBHost(context.Background(), c, "203.0.113.9")
	if err == nil || !strings.Contains(err.Error(), "no data") {
		t.Fatalf("404 should map to 'no data', got %v", err)
	}
}

func TestMergeHostUnions(t *testing.T) {
	hosts := []*Host{{IP: "9.9.9.9", Ports: []int{80}, Source: "internetdb"}}
	hosts = mergeHost(hosts, &Host{IP: "9.9.9.9", Ports: []int{443}, Org: "Quad9", Source: "shodan"})
	if len(hosts) != 1 {
		t.Fatalf("hosts should merge by IP, got %d", len(hosts))
	}
	h := hosts[0]
	if !reflect.DeepEqual(h.Ports, []int{80, 443}) {
		t.Errorf("ports = %v, want [80 443]", h.Ports)
	}
	if h.Org != "Quad9" {
		t.Errorf("org not merged: %q", h.Org)
	}
	if !strings.Contains(h.Source, "internetdb") || !strings.Contains(h.Source, "shodan") {
		t.Errorf("source not unioned: %q", h.Source)
	}
}

func TestAvailableReflectsKeys(t *testing.T) {
	got := Available(Options{})
	byID := map[string]ProviderInfo{}
	for _, p := range got {
		byID[p.ID] = p
	}
	if !byID["crtsh"].Enabled || !byID["internetdb"].Enabled {
		t.Error("keyless providers must always be enabled")
	}
	if byID["shodan"].Enabled || byID["censys"].Enabled {
		t.Error("keyed providers must be disabled without keys")
	}
	if byID["shodan"].Hint == "" || byID["censys"].Hint == "" {
		t.Error("disabled keyed providers must carry an enable hint")
	}
	got = Available(Options{ShodanKey: "x", CensysID: "a", CensysKey: "b"})
	byID = map[string]ProviderInfo{}
	for _, p := range got {
		byID[p.ID] = p
	}
	if !byID["shodan"].Enabled || !byID["censys"].Enabled {
		t.Error("keyed providers must enable when creds present")
	}
}

// rewriteHost is a RoundTripper that redirects every request to the test
// server, preserving the original path+query. It lets the provider functions
// keep their real production URLs while the test serves canned JSON.
type rewriteHost string

func (h rewriteHost) RoundTrip(req *http.Request) (*http.Response, error) {
	base := string(h)
	u := base + req.URL.Path
	if req.URL.RawQuery != "" {
		u += "?" + req.URL.RawQuery
	}
	nr, err := http.NewRequestWithContext(req.Context(), req.Method, u, req.Body)
	if err != nil {
		return nil, err
	}
	nr.Header = req.Header
	return http.DefaultTransport.RoundTrip(nr)
}
