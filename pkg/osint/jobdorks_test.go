package osint

import (
	"net/url"
	"strings"
	"testing"
)

func TestBuildJobDorksEmpty(t *testing.T) {
	if r := BuildJobDorks("   "); len(r.Dorks) != 0 {
		t.Errorf("empty company should yield no dorks, got %d", len(r.Dorks))
	}
}

func TestBuildJobDorks(t *testing.T) {
	company := "Nordbrücke AG"
	r := BuildJobDorks(company)
	if len(r.Dorks) == 0 {
		t.Fatal("expected dorks")
	}
	enc := url.QueryEscape(company)
	var haveLinkedInURL, haveXingURL, haveTechDork, haveEngineLinks bool
	for _, d := range r.Dorks {
		if d.Portal == "LinkedIn" && strings.Contains(d.URL, enc) {
			haveLinkedInURL = true
		}
		if d.Portal == "Xing" && strings.Contains(d.URL, enc) {
			haveXingURL = true
		}
		if d.Portal == "Tech stack" && strings.Contains(d.Query, "Kubernetes") {
			haveTechDork = true
		}
		if d.Query != "" {
			// search-engine dorks must carry all three engine links
			if d.Links.Google != "" && d.Links.Bing != "" && d.Links.DuckDuckGo != "" {
				haveEngineLinks = true
			}
		}
	}
	if !haveLinkedInURL {
		t.Error("missing LinkedIn portal URL with encoded company")
	}
	if !haveXingURL {
		t.Error("missing Xing portal URL")
	}
	if !haveTechDork {
		t.Error("missing tech-stack dork")
	}
	if !haveEngineLinks {
		t.Error("search-engine dorks must have Google/Bing/DDG links")
	}
}
