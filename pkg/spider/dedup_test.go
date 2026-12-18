package spider

// Duplicate tests. The behaviour under test is as much about what is KEPT as
// about what is counted: a byte-identical mirror is evidence, so the assertions
// check that both pages survive and merely learn about each other.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAssetGroupKeyStripsOnlyCachebusters(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://x.test/app.js?v=7", "https://x.test/app.js"},
		{"https://x.test/app.js?ver=6.4.2", "https://x.test/app.js"},
		{"https://x.test/app.js?_=1699999999", "https://x.test/app.js"},
		{"https://x.test/app.js?cb=abc&v=2", "https://x.test/app.js"},
		// Not a cachebuster: dropping it would merge two different responses.
		{"https://x.test/app.js?lang=de", "https://x.test/app.js?lang=de"},
		{"https://x.test/app.js?v=7&lang=de", "https://x.test/app.js?lang=de"},
		// Nothing to strip: returned untouched, not re-encoded.
		{"https://x.test/app.js", "https://x.test/app.js"},
	}
	for _, c := range cases {
		if got := assetGroupKey(c.in); got != c.want {
			t.Errorf("assetGroupKey(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestGroupAssetsKeepsOriginalsAndCountsFiles(t *testing.T) {
	in := []string{
		"https://x.test/app.js?v=1",
		"https://x.test/app.js?v=2",
		"https://x.test/app.js?v=3",
		"https://x.test/site.css",
		// An endpoint is NOT grouped: "?v=2" there may select another API, and
		// merging them would be a claim about the target's routing.
		"https://x.test/api/items?v=1",
		"https://x.test/api/items?v=2",
	}
	groups, unique := groupAssets(in)

	if unique != 4 {
		t.Errorf("unique files = %d, want 4 (app.js, site.css, and the two endpoints "+
			"kept apart)", unique)
	}
	variants, ok := groups["https://x.test/app.js?v=1"]
	if !ok || len(variants) != 2 {
		t.Fatalf("groups = %v, want app.js?v=1 to carry its two other variants", groups)
	}
	if variants[0] != "https://x.test/app.js?v=2" || variants[1] != "https://x.test/app.js?v=3" {
		t.Errorf("variants = %v, want the ORIGINAL URLs, unrewritten", variants)
	}
	if _, grouped := groups["https://x.test/api/items?v=1"]; grouped {
		t.Error("endpoints were grouped by cachebuster — that is a routing claim, not a fact")
	}
}

// TestCrawlFindsIdenticalBodiesUnderDifferentURLs: the mirror is reported as a
// relationship, and BOTH pages stay in the result.
func TestCrawlFindsIdenticalBodiesUnderDifferentURLs(t *testing.T) {
	const twin = `<html><title>Twin</title><body>exactly the same bytes</body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><title>Index</title><body>`+
				`<a href="/a">a</a><a href="/b">b</a></body></html>`)
		case "/a", "/b":
			fmt.Fprint(w, twin)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    1,
		MaxPages:    10,
		MaxDuration: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.Fetched != 3 {
		t.Fatalf("fetched = %d, want 3 — nothing may be dropped for being a duplicate",
			res.Stats.Fetched)
	}
	if res.Stats.DistinctBodies != 2 {
		t.Errorf("DistinctBodies = %d, want 2 for three pages with one twin",
			res.Stats.DistinctBodies)
	}

	byURL := map[string]Page{}
	for _, p := range res.Pages {
		byURL[p.URL] = p
	}
	a, b := byURL[srv.URL+"/a"], byURL[srv.URL+"/b"]
	if a.ContentHash == "" || a.ContentHash != b.ContentHash {
		t.Errorf("hashes = %q / %q, want both set and equal", a.ContentHash, b.ContentHash)
	}
	// Exactly one of the pair points at the other: the first keeps no marker.
	switch {
	case a.SameAs == "" && b.SameAs == srv.URL+"/a":
	case b.SameAs == "" && a.SameAs == srv.URL+"/b":
	default:
		t.Errorf("sameAs = %q / %q, want exactly one pointing at the other",
			a.SameAs, b.SameAs)
	}
	if byURL[srv.URL+"/"].SameAs != "" {
		t.Error("the index points at a twin it does not have")
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "IDENTICAL") && strings.Contains(n, "kept, not dropped") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note explains the identical bodies; notes = %v", res.Notes)
	}
}

// TestCrawlCountsURLVariantsPerPage turns "1732 collapsed as duplicates" into
// an attributable number: which page absorbed them, and what varied.
func TestCrawlCountsURLVariantsPerPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html><title>Index</title><body>")
			for i := 1; i <= 6; i++ {
				fmt.Fprintf(w, `<a href="/list?page=%d">p%d</a>`, i, i)
			}
			fmt.Fprint(w, "</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><title>List %s</title><body>rows</body></html>",
			r.URL.Query().Get("page"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    1,
		MaxPages:    20,
		MaxDuration: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	// Parameter VALUES do not matter by default, so the six list URLs are one
	// page — and the other five are now attributable to it.
	if res.Stats.Fetched != 2 {
		t.Fatalf("fetched = %d, want 2 (index + one list page); pages = %+v",
			res.Stats.Fetched, res.Pages)
	}
	if res.Stats.Duplicates != 5 {
		t.Errorf("Duplicates = %d, want 5", res.Stats.Duplicates)
	}
	var list *Page
	for i := range res.Pages {
		if strings.Contains(res.Pages[i].URL, "/list") {
			list = &res.Pages[i]
		}
	}
	if list == nil {
		t.Fatal("no list page in the result")
	}
	if list.Variants != 5 {
		t.Errorf("page variants = %d, want 5 — the count belongs to the page that "+
			"absorbed them", list.Variants)
	}
	if len(list.VariantSample) != dupSampleMax {
		t.Errorf("sample = %v, want %d examples so it is visible WHAT varied",
			list.VariantSample, dupSampleMax)
	}
	if len(res.Stats.DuplicateTop) == 0 {
		t.Fatal("DuplicateTop is empty: the total has no account behind it")
	}
	top := res.Stats.DuplicateTop[0]
	if top.Count != 5 || !strings.Contains(top.Canonical, "/list") {
		t.Errorf("DuplicateTop[0] = %+v, want the list page with 5", top)
	}
}
