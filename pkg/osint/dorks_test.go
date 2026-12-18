package osint

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildWebDorksScopedAndLinked(t *testing.T) {
	r := BuildWebDorks("Example.COM")
	if r.Domain != "example.com" {
		t.Fatalf("domain not normalized: %q", r.Domain)
	}
	if len(r.Dorks) < 10 {
		t.Fatalf("expected a rich dork set, got %d", len(r.Dorks))
	}
	sawSite, sawOffsite := false, false
	for _, d := range r.Dorks {
		if d.Query == "" || d.Category == "" {
			t.Fatalf("empty dork field: %+v", d)
		}
		if strings.Contains(d.Query, "site:example.com") {
			sawSite = true
		}
		if strings.Contains(d.Query, "@example.com") {
			sawOffsite = true
		}
		// every dork must carry all three engine links, correctly encoded.
		want := url.QueryEscape(d.Query)
		if !strings.Contains(d.Links.Google, want) {
			t.Errorf("google link missing encoded query for %q: %s", d.Query, d.Links.Google)
		}
		if !strings.HasPrefix(d.Links.Google, "https://www.google.com/search?q=") {
			t.Errorf("bad google URL: %s", d.Links.Google)
		}
		if !strings.HasPrefix(d.Links.Bing, "https://www.bing.com/search?q=") {
			t.Errorf("bad bing URL: %s", d.Links.Bing)
		}
		if !strings.HasPrefix(d.Links.DuckDuckGo, "https://duckduckgo.com/?q=") {
			t.Errorf("bad ddg URL: %s", d.Links.DuckDuckGo)
		}
	}
	if !sawSite {
		t.Error("expected at least one site:-scoped dork")
	}
	if !sawOffsite {
		t.Error("expected at least one @domain off-site dork")
	}
}

func TestBuildWebDorksEmpty(t *testing.T) {
	if r := BuildWebDorks("  "); len(r.Dorks) != 0 {
		t.Fatalf("empty domain should yield no dorks, got %d", len(r.Dorks))
	}
}

func TestDefaultDorksEnriched(t *testing.T) {
	q := strings.Join(DefaultDorks("example.com"), "\n")
	for _, want := range []string{"ghp_", "gho_", "sk-", "xoxb-", "AKIA", "filename:.env", "AWS_SECRET_ACCESS_KEY", "NPM_TOKEN"} {
		if !strings.Contains(q, want) {
			t.Errorf("DefaultDorks missing signature/keyword %q", want)
		}
	}
	// every query must be scoped to the domain, not a bare internet-wide search.
	for _, dk := range DefaultDorks("example.com") {
		if !strings.Contains(dk, "example.com") {
			t.Errorf("dork not scoped to the domain: %q", dk)
		}
	}
}
