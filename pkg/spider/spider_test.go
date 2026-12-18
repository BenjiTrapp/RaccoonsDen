package spider

// The crawler, measured against a site built to break crawlers: an infinite
// pagination trap, a rotating session id, a logout link, a redirect chain, a
// meta-refresh, an iframe, a <base href> that changes what relative links mean,
// an off-scope link, a huge binary, and a page with far too many children.
//
// Every one of these is a way a real crawl goes wrong, and none of them is
// visible in a test that fetches one static page.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func trapSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	// The root links to everything interesting, including the traps.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Home</title>
<link rel="canonical" href="/">
<link rel="stylesheet" href="/static/app.css">
<meta http-equiv="refresh" content="0; url=/welcome">
<script src="/static/app.js"></script>
<script>fetch("/api/v1/users");var x="/api/v1/orders";</script>
</head><body>
<a href="/list?page=1">page 1</a>
<a href="/list?page=2">page 2</a>
<a href="/list?page=3">page 3</a>
<a href="/detail;jsessionid=AAAA/x">session in path</a>
<a href="/search?q=a&amp;sid=111">search a</a>
<a href="/search?sid=222&amp;q=b">search b</a>
<a href="/logout">log out</a>
<a href="/delete?id=7">delete</a>
<a href="/redirect">redirect</a>
<a href="/framed">framed</a>
<a href="/big.bin">download</a>
<a href="/formpage">a form</a>
<a href="/fanout">many links</a>
<a href="https://elsewhere.invalid/x">off scope</a>
<a href="/nofollow" rel="nofollow">nofollow</a>
<a href="javascript:void(0)">not a page</a>
<a href="mailto:a@b.c">mail</a>
<a href="#top">anchor</a>
<iframe src="/iframed"></iframe>
<img src="/static/logo.png" srcset="/static/logo2x.png 2x">
</body></html>`)
	})

	// Pagination trap: every page links to the next, forever.
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("page")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><title>List %s</title><body>
<a href="/list?page=%s9">next</a></body></html>`, p, p)
	})

	// Rotating session id: a new one on every response.
	n := 0
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><title>Search</title><body>
<a href="/search?q=next&sid=%d">more</a></body></html>`, n)
	})

	mux.HandleFunc("/welcome", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Welcome</title><body>ok</body></html>`)
	})
	mux.HandleFunc("/detail", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Detail</title><body>ok</body></html>`)
	})
	mux.HandleFunc("/iframed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Iframed</title><body>ok</body></html>`)
	})
	mux.HandleFunc("/framed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Framed</title><body>ok</body></html>`)
	})
	mux.HandleFunc("/nofollow", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>NoFollow</title><body>ok</body></html>`)
	})

	// A logout that would end the session, and a delete that would mutate.
	// Reaching either is a test failure.
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		t.Error("the crawler followed /logout — a real crawl would now be anonymous")
	})
	mux.HandleFunc("/delete", func(w http.ResponseWriter, r *http.Request) {
		t.Error("the crawler followed /delete — that is a mutation, not reconnaissance")
	})

	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/redirected", http.StatusFound)
	})
	mux.HandleFunc("/redirected", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Redirected</title><body>ok</body></html>`)
	})

	// A <base href> that re-points every relative link in the document.
	mux.HandleFunc("/based/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><base href="/elsewhere/"></head><body>
<a href="thing">relative</a></body></html>`)
	})
	mux.HandleFunc("/elsewhere/thing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Based</title><body>ok</body></html>`)
	})

	mux.HandleFunc("/formpage", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Forms</title><body>
<form action="/find" method="get">
  <input name="q" value="term"><input type="submit" value="Go">
</form>
<form action="/account/update" method="post">
  <input name="email" value="a@b.c"><input name="pw" type="password" value="hunter2">
  <textarea name="bio"></textarea><select name="role"></select>
</form>
</body></html>`)
	})
	mux.HandleFunc("/find", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><title>Found %s</title><body>ok</body></html>`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/account/update", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the crawler submitted a POST form (%s) — that changes data", r.Method)
	})

	// 200 children from one page.
	mux.HandleFunc("/fanout", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var sb strings.Builder
		sb.WriteString(`<html><title>Fanout</title><body>`)
		for i := 0; i < 200; i++ {
			fmt.Fprintf(&sb, `<a href="/child/%d">c%d</a>`, i, i)
		}
		sb.WriteString(`</body></html>`)
		fmt.Fprint(w, sb.String())
	})
	mux.HandleFunc("/child/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Child</title><body>ok</body></html>`)
	})

	// A large non-markup body: must be counted, not parsed, and not read whole.
	mux.HandleFunc("/big.bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		buf := make([]byte, 1<<16)
		for i := 0; i < 64; i++ { // 4 MiB
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	})

	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /admin\nDisallow: /secret/*\nSitemap: /sitemap.xml\n")
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<?xml version="1.0"?><urlset><url><loc>/from-sitemap</loc></url></urlset>`)
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Admin</title><body>ok</body></html>`)
	})
	mux.HandleFunc("/from-sitemap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>FromSitemap</title><body>ok</body></html>`)
	})

	return httptest.NewServer(mux)
}

func crawled(res *Result) map[string]Page {
	m := map[string]Page{}
	for _, p := range res.Pages {
		u, err := url.Parse(p.URL)
		if err != nil {
			continue
		}
		key := u.Path
		if u.RawQuery != "" {
			key += "?" + u.RawQuery
		}
		m[key] = p
	}
	return m
}

func TestCrawlSurvivesEveryTrapOnThePage(t *testing.T) {
	srv := trapSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    4,
		MaxPages:    120,
		MaxDuration: 30 * time.Second,
		Concurrency: 6,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	got := crawled(res)
	t.Logf("fetched=%d queued=%d dupes=%d stoppedBy=%s in %s",
		res.Stats.Fetched, res.Stats.Queued, res.Stats.Duplicates, res.Stats.StoppedBy, res.Stats.Duration)
	for reason, n := range res.Stats.Skipped {
		t.Logf("  skipped %3d  %s", n, reason)
	}

	// The crawl must END. With the pagination trap and the rotating session id,
	// a naive crawler runs until the page budget is exhausted.
	if res.Stats.StoppedBy != "complete" {
		t.Errorf("the crawl did not finish on its own (stoppedBy=%q). The pagination "+
			"trap or the rotating session id defeated duplicate detection",
			res.Stats.StoppedBy)
	}

	// The whole point of fingerprinting: ?page=1/2/3 is ONE node.
	var listPages int
	for k := range got {
		if strings.HasPrefix(k, "/list") {
			listPages++
		}
	}
	if listPages != 1 {
		t.Errorf("fetched %d /list pages; parameter VALUES must not create new nodes "+
			"or a paginated site is infinite", listPages)
	}
	// And the rotating session id must not either.
	var searchPages int
	for k := range got {
		if strings.HasPrefix(k, "/search") {
			searchPages++
		}
	}
	if searchPages != 1 {
		t.Errorf("fetched %d /search pages; a rotating sid made every URL unique", searchPages)
	}

	// Reached through the structures a link-only crawler misses. (The GET-form
	// submission is SubmitForms-only and has its own test.)
	for path, why := range map[string]string{
		"/welcome":    "meta-refresh is the only way onward from some landing pages",
		"/iframed":    "an iframe often holds the real application",
		"/redirect":   "the redirect itself is a page in the graph",
		"/redirected": "the redirect's target must be queued like any other link",
	} {
		if _, ok := got[path]; !ok {
			t.Errorf("never fetched %s — %s", path, why)
		}
	}

	// Never reached: the destructive links and off-scope hosts.
	for _, path := range []string{"/logout", "/delete"} {
		if _, ok := got[path]; ok {
			t.Errorf("fetched %s, which the default exclusions exist to prevent", path)
		}
	}
	for _, p := range res.Pages {
		if strings.Contains(p.URL, "elsewhere.invalid") {
			t.Errorf("left the scope: %s", p.URL)
		}
	}

	// The fan-out cap held.
	var children int
	for k := range got {
		if strings.HasPrefix(k, "/child/") {
			children++
		}
	}
	if children > 50 {
		t.Errorf("queued %d children from one page; MaxChildren defaults to 50", children)
	}
	if children == 0 {
		t.Error("queued no children at all from the fan-out page")
	}

	// The big binary was counted, not parsed — and not read past the cap. Asserted
	// unconditionally: an `if ok` here would pass silently when the crawl never
	// reached it, which is exactly the shape of check this package exists to avoid.
	big, haveBig := got["/big.bin"]
	if !haveBig {
		t.Fatal("never fetched /big.bin, so the body cap was not exercised at all")
	}
	if big.Bytes > 2<<20 {
		t.Errorf("read %d bytes of a non-markup body; MaxBody defaults to 2 MiB", big.Bytes)
	}
	if big.Links != 0 {
		t.Error("parsed links out of an octet-stream body")
	}
	if big.Title != "" {
		t.Errorf("gave an octet-stream a title (%q) — it was parsed as markup", big.Title)
	}

	// Assets are recorded but not crawled as pages.
	var sawJS, sawCSS, sawAPI bool
	for _, a := range res.Assets {
		switch {
		case strings.HasSuffix(a, "/static/app.js"):
			sawJS = true
		case strings.HasSuffix(a, "/static/app.css"):
			sawCSS = true
		case strings.HasSuffix(a, "/api/v1/users"):
			sawAPI = true
		}
	}
	if !sawJS || !sawCSS {
		t.Errorf("script/stylesheet sources missing from assets (js=%v css=%v)", sawJS, sawCSS)
	}
	if !sawAPI {
		t.Error("no endpoint recovered from inline script text — a fetch() URL is " +
			"often the only trace of an API in server-rendered HTML")
	}
	for _, p := range res.Pages {
		if strings.HasSuffix(p.URL, ".css") || strings.HasSuffix(p.URL, ".js") {
			t.Errorf("fetched an asset as a page: %s", p.URL)
		}
	}

	// The result must carry its own limits.
	if len(res.RestGaps) == 0 {
		t.Error("the result ships no rest-gaps; an empty crawl of an SPA would look complete")
	}
	if len(res.Notes) == 0 {
		t.Error("the result records no notes, so the operator cannot see what was decided for them")
	}
}

// bundleSite is a page whose useful endpoints live only in a linked JavaScript
// bundle — the gospider case. The markup holds one <a> and one <script src>;
// everything else is assembled by reading the bundle's TEXT.
func bundleSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>App</title>
<script src="/static/app.js"></script></head><body>
<a href="/second">second</a></body></html>`)
	})
	mux.HandleFunc("/second", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// The SAME bundle, so a correct crawl fetches it exactly once.
		fmt.Fprint(w, `<html><head><title>Second</title>
<script src="/static/app.js"></script></head><body>ok</body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// An API endpoint, an admin route, a static image and a third-party
		// bundle. None of these appear anywhere in the HTML.
		fmt.Fprint(w, `fetch("/api/v1/things");
var panel = "/admin/panel";
var img = "/img/logo.png";
var cdn = "https://cdn.example.invalid/lib.js";`)
	})
	for _, p := range []string{"/api/v1/things", "/admin/panel"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><title>%s</title><body>ok</body></html>`, r.URL.Path)
		})
	}
	return httptest.NewServer(mux)
}

func TestParseJSBundlesFindsEndpointsTheMarkupDoesNot(t *testing.T) {
	srv := bundleSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 2, MaxPages: 30, ParseJS: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	got := crawled(res)

	// The endpoints exist ONLY in the bundle text. If they are fetched, the
	// bundle was actually read and parsed.
	for _, path := range []string{"/api/v1/things", "/admin/panel"} {
		if _, ok := got[path]; !ok {
			t.Errorf("never fetched %s — it appears only in /static/app.js and a crawler "+
				"that does not read the bundle cannot see it", path)
		}
	}

	// A bundle shared by two pages is fetched ONCE.
	if res.Stats.JSFilesParsed != 1 {
		t.Errorf("parsed %d JS bundles; one bundle shared by two pages must be fetched once",
			res.Stats.JSFilesParsed)
	}

	// Found URLs are classified: a static file is an asset, never a page.
	var sawJS, sawImg, sawCDN bool
	for _, a := range res.Assets {
		switch {
		case strings.HasSuffix(a, "/static/app.js"):
			sawJS = true
		case strings.HasSuffix(a, "/img/logo.png"):
			sawImg = true
		case strings.Contains(a, "cdn.example.invalid/lib.js"):
			sawCDN = true
		}
	}
	if !sawJS || !sawImg || !sawCDN {
		t.Errorf("bundle-discovered assets missing (js=%v img=%v cdn=%v): %v",
			sawJS, sawImg, sawCDN, res.Assets)
	}
	for _, p := range res.Pages {
		if strings.HasSuffix(p.URL, ".js") || strings.HasSuffix(p.URL, ".png") {
			t.Errorf("fetched a static file as a page: %s", p.URL)
		}
	}

	// Every asset carries where it came from: the page for markup, the bundle
	// for an endpoint scraped out of one. This is gospider's "[url] - [source]".
	if src := res.AssetSource[srv.URL+"/static/app.js"]; src != srv.URL+"/" {
		t.Errorf("app.js source = %q, want the page that linked it (%q)", src, srv.URL+"/")
	}
	if src := res.AssetSource[srv.URL+"/img/logo.png"]; src != srv.URL+"/static/app.js" {
		t.Errorf("logo.png source = %q, want the bundle that named it (%q)", src, srv.URL+"/static/app.js")
	}
}

// The control: with ParseJS OFF (the library default) the bundle is not fetched,
// so the same site yields only the seed. If this ever fails, the feature has
// become unconditional and every crawl is now making requests nobody asked for.
func TestParseJSIsOptIn(t *testing.T) {
	srv := bundleSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 2, MaxPages: 30,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.JSFilesParsed != 0 {
		t.Errorf("parsed %d bundles with ParseJS off", res.Stats.JSFilesParsed)
	}
	got := crawled(res)
	if _, ok := got["/api/v1/things"]; ok {
		t.Error("reached a bundle-only endpoint with ParseJS off — the bundle was fetched anyway")
	}
}

// A crawl whose every request fails must not report itself as "complete" beside
// "0 pages": that reads like an empty site when the target was never reached.
func TestCrawlThatReachesNothingSaysSo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	seed := srv.URL + "/"
	srv.Close() // nothing is listening now — every connection is refused

	res, err := Crawl(context.Background(), Options{
		Seeds: []string{seed}, MaxDepth: 1, MaxPages: 5, MaxDuration: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.Fetched != 0 {
		t.Fatalf("fetched %d pages from a closed server", res.Stats.Fetched)
	}
	if res.Stats.Errors == 0 {
		t.Fatal("a refused connection produced no error entry")
	}
	if res.Stats.StoppedBy != "all-requests-failed" {
		t.Errorf("stoppedBy = %q; a crawl that reached nothing must not say %q",
			res.Stats.StoppedBy, "complete")
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "NOTHING was fetched") {
		t.Error("the result does not explain that nothing was fetched")
	}
}

func TestFormsAreReportedAndOnlyGetFormsAreSubmitted(t *testing.T) {
	srv := trapSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/formpage"},
		MaxDepth:    2,
		MaxPages:    20,
		SubmitForms: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(res.Forms) != 2 {
		t.Fatalf("found %d forms, want 2", len(res.Forms))
	}
	var get, post *Form
	for i := range res.Forms {
		switch strings.ToUpper(res.Forms[i].Method) {
		case "GET":
			get = &res.Forms[i]
		case "POST":
			post = &res.Forms[i]
		}
	}
	if get == nil || post == nil {
		t.Fatal("expected one GET and one POST form")
	}
	// The POST form is REPORTED in full...
	if !strings.HasSuffix(post.Action, "/account/update") {
		t.Errorf("POST form action = %q", post.Action)
	}
	var names []string
	for _, f := range post.Fields {
		names = append(names, f.Name+":"+f.Type)
	}
	if len(post.Fields) < 4 {
		t.Errorf("POST form fields = %v; textarea and select must be recorded too", names)
	}
	// ...but a password's default value must not travel into a report.
	for _, f := range post.Fields {
		if f.Type == "password" && f.Value != "" {
			t.Errorf("a password field's default value was kept: %q", f.Value)
		}
	}
	// ...and never submitted (the handler fails the test if it is).

	// The GET form's default submission was fetched.
	if _, ok := crawled(res)["/find?q=term"]; !ok {
		t.Error("SubmitForms did not reach the GET form's default submission")
	}
}

func TestRobotsAndSitemapAreUsedAsPathsNotAsRules(t *testing.T) {
	srv := trapSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:          []string{srv.URL + "/"},
		MaxDepth:       2,
		MaxPages:       60,
		SeedFromRobots: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	got := crawled(res)
	// A Disallow entry names a path worth looking at in an authorised test.
	if _, ok := got["/admin"]; !ok {
		t.Error("robots.txt named /admin as Disallow and the crawl never looked at it")
	}
	if _, ok := got["/from-sitemap"]; !ok {
		t.Error("the sitemap's <loc> was not crawled")
	}
	var noted bool
	for _, n := range res.Notes {
		if strings.Contains(n, "not obeyed") {
			noted = true
		}
	}
	if !noted {
		t.Error("reading robots.txt without obeying it is a CHOICE and must appear in Notes")
	}
}

func TestBaseHrefChangesWhatRelativeLinksMean(t *testing.T) {
	srv := trapSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:    []string{srv.URL + "/based/"},
		MaxDepth: 2,
		MaxPages: 10,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	got := crawled(res)
	if _, ok := got["/elsewhere/thing"]; !ok {
		t.Error(`<base href="/elsewhere/"> was ignored: "thing" resolved against the ` +
			`page URL instead, which is a different resource`)
	}
	if _, ok := got["/based/thing"]; ok {
		t.Error("resolved the relative link against the page instead of the <base>")
	}
}

func TestBudgetsAreHonoured(t *testing.T) {
	srv := trapSite(t)
	defer srv.Close()

	// MaxPages is exact, not "a wave more".
	res, err := Crawl(context.Background(), Options{
		Seeds:    []string{srv.URL + "/"},
		MaxDepth: 5,
		MaxPages: 7,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.Fetched > 7 {
		t.Errorf("fetched %d pages with MaxPages=7", res.Stats.Fetched)
	}
	if res.Stats.StoppedBy != "max-pages" {
		t.Errorf("stoppedBy = %q, want max-pages", res.Stats.StoppedBy)
	}

	// Depth 0 means the seeds and nothing else.
	res, err = Crawl(context.Background(), Options{
		Seeds:    []string{srv.URL + "/"},
		MaxDepth: 1, // the seed is depth 0; its children are depth 1
		MaxPages: 500,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	for _, p := range res.Pages {
		if p.Depth > 1 {
			t.Errorf("fetched %s at depth %d with MaxDepth=1", p.URL, p.Depth)
		}
	}

	// Three different ways to stop early, which used to be ONE word ("budget")
	// and therefore told an operator nothing. Each is now named.

	// (a) The CALLER's deadline fires while the crawl's own budget is untouched.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	res, err = Crawl(ctx, Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    5,
		MaxPages:    10000,
		Delay:       80 * time.Millisecond,
		Concurrency: 1,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.StoppedBy != "caller-deadline" {
		t.Errorf("stoppedBy = %q after the caller's deadline, want caller-deadline",
			res.Stats.StoppedBy)
	}

	// (b) The crawl's OWN time budget runs out.
	res, err = Crawl(context.Background(), Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    5,
		MaxPages:    10000,
		MaxDuration: 200 * time.Millisecond,
		Delay:       80 * time.Millisecond,
		Concurrency: 1,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.StoppedBy != "time-budget" {
		t.Errorf("stoppedBy = %q after MaxDuration, want time-budget", res.Stats.StoppedBy)
	}

	// (c) Somebody cancels it. "cancelled" was documented in Stats from the
	// start and never once set.
	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		ccancel()
	}()
	res, err = Crawl(cctx, Options{
		Seeds:       []string{srv.URL + "/"},
		MaxDepth:    5,
		MaxPages:    10000,
		Delay:       80 * time.Millisecond,
		Concurrency: 1,
	})
	ccancel()
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.StoppedBy != "cancelled" {
		t.Errorf("stoppedBy = %q after a cancel, want cancelled", res.Stats.StoppedBy)
	}
}

func TestScopeModes(t *testing.T) {
	sc, err := NewScope(ScopeHost, []string{"https://a.example.com/x"}, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if !sc.Check("https://a.example.com/y").Allowed {
		t.Error("same host rejected")
	}
	if sc.Check("https://b.example.com/y").Allowed {
		t.Error("ScopeHost allowed a different subdomain")
	}

	sc, err = NewScope(ScopeSuffix, []string{"https://a.example.com/"}, []string{".example.com"}, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if !sc.Check("https://b.example.com/y").Allowed {
		t.Error("ScopeSuffix rejected a host inside the suffix")
	}
	if sc.Check("https://example.com.evil.test/y").Allowed {
		t.Error("ScopeSuffix matched a host that merely CONTAINS the suffix — " +
			"example.com.evil.test is not inside example.com")
	}

	if _, err := NewScope(ScopeSuffix, nil, nil, nil, nil, ""); err == nil {
		t.Error("ScopeSuffix without a suffix must be an error, not a silent allow-all")
	}
	if _, err := NewScope(ScopeRegex, nil, nil, nil, nil, ""); err == nil {
		t.Error("ScopeRegex without a pattern must be an error")
	}
}

func TestFingerprintCollapsesTheRightThingsAndNotMore(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
		why  string
	}{
		{"https://x.test/a?page=1", "https://x.test/a?page=2", true,
			"parameter values must not create nodes, or pagination is infinite"},
		{"https://x.test/a?b=1&c=2", "https://x.test/a?c=9&b=8", true,
			"parameter order is not identity"},
		{"https://x.test/a?jsessionid=AAA", "https://x.test/a?jsessionid=BBB", true,
			"a rotating session id must not make every URL unique"},
		{"https://x.test/a#one", "https://x.test/a#two", true, "a fragment is not a resource"},
		{"https://x.test/a/", "https://x.test/a", true, "a trailing slash is not a resource"},
		{"https://x.test:443/a", "https://x.test/a", true, "the default port is not identity"},
		{"https://X.TEST/a", "https://x.test/a", true, "the host is case-insensitive"},
		{"https://x.test/a?page=1", "https://x.test/a?size=1", false,
			"different parameter NAMES are different surface"},
		{"https://x.test/a", "https://x.test/b", false, "different paths"},
		{"http://x.test/a", "https://x.test/a", false, "scheme is part of identity"},
		{"https://x.test/a;jsessionid=AAA/b", "https://x.test/a;jsessionid=BBB/b", true,
			"some servers carry the session in a path segment"},
	} {
		fa, fb := Fingerprint(tc.a, false), Fingerprint(tc.b, false)
		if (fa == fb) != tc.same {
			t.Errorf("Fingerprint(%q)==Fingerprint(%q) is %v, want %v — %s\n  %s\n  %s",
				tc.a, tc.b, fa == fb, tc.same, tc.why, fa, fb)
		}
	}
	// And with values honoured, pagination becomes distinct again.
	if Fingerprint("https://x.test/a?page=1", true) == Fingerprint("https://x.test/a?page=2", true) {
		t.Error("ParamValuesMatter did not make differing values distinct")
	}
}

func TestNonHTTPSchemesAreNotCrawlTargets(t *testing.T) {
	base, _ := url.Parse("https://x.test/dir/page")
	for _, href := range []string{
		"javascript:void(0)", "mailto:a@b.c", "tel:+123", "data:text/html,x",
		"about:blank", "", "#anchor",
	} {
		if got := Resolve(base, href); got != "" {
			t.Errorf("Resolve(%q) = %q; not a page", href, got)
		}
	}
	if got := Resolve(base, "other"); got != "https://x.test/dir/other" {
		t.Errorf("relative resolution broke: %q", got)
	}
	if got := Resolve(base, "//cdn.test/x.js"); got != "https://cdn.test/x.js" {
		t.Errorf("scheme-relative resolution broke: %q", got)
	}
}
