package spider

// The headless path, against a page whose links do not exist in the HTML the
// server sent. This is the whole reason the path exists, so the test is built so
// that the STATIC crawler must fail it and the headless one must pass — if both
// passed, the test would not be measuring rendering.
//
// Skips when no Chromium is installed, because there is then nothing to measure.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func jsSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		// Not one <a href> in the markup. The links are assembled at runtime
		// from parts, so no amount of regexing the source finds them — which is
		// exactly the case an HTML parser cannot cover.
		fmt.Fprint(w, `<html><head><title>Shell</title></head><body>
<div id="app"></div>
<script>
  var base = "/sec" + "tion/";
  var ids  = ["alpha", "beta"];
  var html = "";
  for (var i = 0; i < ids.length; i++) { html += '<a href="' + base + ids[i] + '">' + ids[i] + '</a>'; }
  document.getElementById("app").innerHTML = html;
  // And a computed API call: the URL appears nowhere as a literal.
  fetch("/a" + "pi/v9/" + "profile");
</script>
</body></html>`)
	})
	for _, p := range []string{"/section/alpha", "/section/beta", "/api/v9/profile"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><title>%s</title><body>ok</body></html>`, r.URL.Path)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The control: the static crawler must see the shell and NOTHING else. If this
// ever starts finding the links, the headless test below has stopped proving
// anything and both need rewriting.
func TestStaticCrawlerCannotSeeJavaScriptBuiltLinks(t *testing.T) {
	srv := jsSite(t)

	res, err := Crawl(context.Background(), Options{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 2, MaxPages: 20,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.Fetched != 1 {
		t.Errorf("the static crawler fetched %d pages; the markup contains no links at all, "+
			"so it must see the seed and stop", res.Stats.Fetched)
	}
	for _, p := range res.Pages {
		if strings.Contains(p.URL, "/section/") {
			t.Errorf("the static crawler reached %s — then this test proves nothing about "+
				"rendering and the headless one must be re-examined", p.URL)
		}
	}
	// And its rest-gaps must say why, rather than presenting one page as a site.
	if !strings.Contains(strings.Join(res.RestGaps, " "), "NO JavaScript is executed") {
		t.Error("the static result does not state that it executed no JavaScript")
	}
}

func TestHeadlessCrawlerFindsJavaScriptBuiltLinksAndComputedFetches(t *testing.T) {
	path, browser, ok := HeadlessAvailable()
	if !ok {
		t.Skip("no Chromium-based browser on this host; there is nothing to render with")
	}
	t.Logf("rendering with %s at %s", browser, path)
	srv := jsSite(t)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	res, err := Crawl(ctx, Options{
		Seeds:          []string{srv.URL + "/"},
		MaxDepth:       2,
		MaxPages:       10,
		MaxDuration:    90 * time.Second,
		Headless:       true,
		HeadlessSettle: 1200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	t.Logf("fetched=%d assets=%d stopped=%s in %s",
		res.Stats.Fetched, res.Stats.AssetsFound, res.Stats.StoppedBy, res.Stats.Duration)
	for _, p := range res.Pages {
		t.Logf("  d%d %s  %q", p.Depth, p.URL, p.Title)
	}

	got := map[string]bool{}
	for _, p := range res.Pages {
		got[p.URL] = true
	}
	for _, want := range []string{"/section/alpha", "/section/beta"} {
		found := false
		for u := range got {
			if strings.HasSuffix(u, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("never reached %s — it is built by JavaScript and rendering is the "+
				"only way to see it", want)
		}
	}

	// The computed fetch() URL exists nowhere as a literal, so it can only come
	// from OBSERVING what the page requested.
	var sawAPI bool
	for _, a := range res.Assets {
		if strings.Contains(a, "/api/v9/profile") {
			sawAPI = true
		}
	}
	if !sawAPI {
		t.Errorf("the computed fetch() URL /api/v9/profile was not observed; assets were %v",
			res.Assets)
	}

	// The status now comes from the browser's own Document responses. It used to
	// be 0 with a rest-gap explaining why, which read in the table as a failed
	// request beside a title that proved the page had rendered.
	for _, p := range res.Pages {
		if p.Status != 200 {
			t.Errorf("page %s has status %d, want 200 correlated from the Document "+
				"response", p.URL, p.Status)
		}
	}

	// The headless rest-gaps must replace the JavaScript gap with its real cost,
	// not keep claiming no scripts ran.
	gaps := strings.Join(res.RestGaps, " ")
	if strings.Contains(gaps, "NO JavaScript is executed") {
		t.Error("the headless result still claims no JavaScript was executed")
	}
	if strings.Contains(gaps, "status codes are NOT reported") {
		t.Error("the headless rest-gaps still claim statuses are unavailable; they are " +
			"correlated now, and a stale gap is as misleading as a missing one")
	}
	for _, want := range []string{"RAN on this machine", "correlated to", "SERIALISED",
		"paces NAVIGATIONS"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("the headless rest-gaps omit %q", want)
		}
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n, "HEADLESS") {
			noted = true
		}
	}
	if !noted {
		t.Error("the result's notes do not record that pages were rendered")
	}
}
