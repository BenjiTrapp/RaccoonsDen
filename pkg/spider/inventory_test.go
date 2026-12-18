package spider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifyURL(t *testing.T) {
	cases := []struct {
		url  string
		want AssetClass
	}{
		{"https://cdn.example.com/static/app.js", ClassScript},
		{"https://cdn.example.com/app.mjs", ClassScript},
		{"https://cdn.example.com/site.css", ClassStyle},
		{"https://cdn.example.com/img/logo.png", ClassImage},
		{"https://cdn.example.com/fonts/inter.woff2", ClassFont},
		{"https://cdn.example.com/intro.mp4", ClassMedia},
		{"https://example.com/api/v1/users", ClassEndpoint},
		{"https://example.com/", ClassEndpoint},
		{"https://example.com/api/v1.2/status", ClassEndpoint}, // dot, but not an extension
		{"https://example.com/backup.sql", ClassArchive},
		{"https://acme-prod.s3.amazonaws.com/logo.png", ClassBucket}, // bucket wins over .png
		{"https://s3.eu-west-1.amazonaws.com/acme/logo.png", ClassBucket},
		{"https://storage.googleapis.com/acme/logo.png", ClassBucket},
		{"https://acme.blob.core.windows.net/logo.png", ClassBucket},
		{"https://github.com/acme/widget", ClassRepo},
		{"https://gitlab.com/acme/widget", ClassRepo},
		{"https://github.com/acme", ClassEndpoint}, // a user page, not a repo
		{"https://example.com/licence.txt", ClassOther},
	}
	for _, c := range cases {
		if got := ClassifyURL(c.url); got != c.want {
			t.Errorf("ClassifyURL(%q) = %q, want %q", c.url, got, c.want)
		}
	}
}

func TestSensitiveReason(t *testing.T) {
	cases := []struct{ url, want string }{
		{"https://x.test/.env", "dotenv file"},
		{"https://x.test/.git/config", "git metadata"},
		{"https://x.test/wp-config.php", "wp-config"},
		{"https://x.test/backup/db.sql", "database dump"},
		{"https://x.test/index.php.bak", "backup file"},
		{"https://x.test/.aws/credentials", "aws credentials"},
		{"https://x.test/assets/app.js", ""},
		{"https://x.test/", ""},
	}
	for _, c := range cases {
		if got := SensitiveReason(c.url); got != c.want {
			t.Errorf("SensitiveReason(%q) = %q, want %q", c.url, got, c.want)
		}
	}
}

func TestProductVersion(t *testing.T) {
	cases := []struct {
		raw, product, version string
		ok                    bool
	}{
		{"nginx/1.24.0", "nginx", "1.24.0", true},
		{"Apache/2.4.57 (Debian)", "Apache", "2.4.57", true},
		{"Microsoft-IIS/10.0", "Microsoft-IIS", "10.0", true},
		{"PHP/8.1.27", "PHP", "8.1.27", true},
		{"WordPress 6.4.2", "WordPress", "6.4.2", true},
		{"Drupal 10 (https://www.drupal.org)", "Drupal", "10", true},
		{"TYPO3 CMS 12.4.5", "TYPO3 CMS", "12.4.5", true},
		{"Express", "", "", false},
		{"cloudflare", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		p, v, ok := productVersion(c.raw)
		if ok != c.ok || p != c.product || v != c.version {
			t.Errorf("productVersion(%q) = (%q,%q,%v), want (%q,%q,%v)",
				c.raw, p, v, ok, c.product, c.version, c.ok)
		}
	}
}

func TestNormalizeProductSlugs(t *testing.T) {
	cases := map[string]string{
		"Apache":        "apache-http-server",
		"Microsoft-IIS": "iis",
		"ASP.NET":       "aspnet",
		"Ruby on Rails": "ruby-on-rails",
		"WordPress":     "wordpress",
		"Next.js":       "nextjs",
		"SomeCustom":    "somecustom",
	}
	for in, want := range cases {
		if got := normalizeProduct(in); got != want {
			t.Errorf("normalizeProduct(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExtractTech(t *testing.T) {
	pages := []Page{
		{URL: "https://x.test/", Server: "nginx/1.22.1", PoweredBy: "PHP/8.1.27",
			Generator: "WordPress 6.4.2"},
	}
	assets := []string{
		"https://x.test/wp-includes/js/wp-embed.min.js?ver=6.4.2",
		"https://x.test/assets/jquery-3.6.0.min.js",
		"https://cdn.test/bootstrap-5.3.2.min.css",
	}
	got := extractTech(pages, assets)
	want := map[string]string{
		"nginx": "1.22.1", "php": "8.1.27", "wordpress": "6.4.2",
		"jquery": "3.6.0", "bootstrap": "5.3.2",
	}
	seen := map[string]string{}
	for _, tv := range got {
		seen[tv.Product] = tv.Version
	}
	for p, v := range want {
		if seen[p] != v {
			t.Errorf("tech %s = %q, want %q (got %v)", p, seen[p], v, got)
		}
	}
}

func TestBuildGraphClassifiesAndLinks(t *testing.T) {
	res := &Result{
		Seeds: []string{"https://app.test/"},
		Pages: []Page{
			{URL: "https://app.test/", Status: 200},
			{URL: "https://app.test/admin", Status: 403, From: "https://app.test/"},
			{URL: "https://api.app.test/v1", Status: 200, From: "https://app.test/"},
		},
		Assets: []string{
			"https://app.test/static/app.js",
			"https://acme-prod.s3.amazonaws.com/logo.png",
			"https://github.com/acme/widget",
			"https://app.test/.env",
		},
		AssetSource: map[string]string{
			"https://app.test/static/app.js":              "https://app.test/",
			"https://acme-prod.s3.amazonaws.com/logo.png": "https://app.test/",
			"https://github.com/acme/widget":              "https://app.test/",
			"https://app.test/.env":                       "https://app.test/",
		},
		Techs: []TechVersion{{Product: "nginx", Version: "1.22.1", Host: "app.test",
			Source: "Server header"}},
	}
	g := BuildGraph(res)
	if g == nil || len(g.Entities) == 0 {
		t.Fatal("BuildGraph produced nothing")
	}
	byType := map[string][]GraphEntity{}
	for _, e := range g.Entities {
		byType[e.Type] = append(byType[e.Type], e)
	}
	for _, typ := range []string{"domain", "url", "script", "bucket", "repo", "asset", "tech"} {
		if len(byType[typ]) == 0 {
			t.Errorf("no %q node in the graph (types: %v)", typ, keysOf(byType))
		}
	}
	// The subdomain must be present AND linked from the seed domain.
	var sub *GraphEntity
	for i := range g.Entities {
		if g.Entities[i].Type == "domain" && g.Entities[i].Label == "api.app.test" {
			sub = &g.Entities[i]
		}
	}
	if sub == nil {
		t.Fatal("subdomain api.app.test is not a node")
	}
	if !hasTag(*sub, "subdomain") {
		t.Errorf("api.app.test tags = %v, want a subdomain tag", sub.Tags)
	}
	// The .env asset must be flagged, not buried.
	var env *GraphEntity
	for i := range g.Entities {
		if g.Entities[i].Label == "https://app.test/.env" {
			env = &g.Entities[i]
		}
	}
	if env == nil || !hasTag(*env, "sensitive") {
		t.Errorf(".env node = %+v, want a sensitive tag", env)
	}
	// Every edge must point at ids that exist.
	ids := map[string]bool{}
	for _, e := range g.Entities {
		ids[e.ID] = true
	}
	for _, ed := range g.Edges {
		if !ids[ed.From] || !ids[ed.To] {
			t.Errorf("edge %s -> %s references a missing node", ed.From, ed.To)
		}
	}
}

func keysOf(m map[string][]GraphEntity) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func hasTag(e GraphEntity, tag string) bool {
	for _, t := range e.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// versionedSite leaks a version through every route the recovery understands:
// two headers, the generator meta, a ?ver= WordPress asset, and library
// filenames. It exists so the end-to-end test can prove the values reach the
// result without a single extra request.
func versionedSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx/1.22.1")
		w.Header().Set("X-Powered-By", "PHP/8.1.27")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Versioned</title>
<meta name="generator" content="WordPress 6.4.2">
<script src="/assets/jquery-3.6.0.min.js"></script>
<link rel="stylesheet" href="https://cdn.example.invalid/bootstrap-5.3.2.min.css">
<img src="https://mybucket.s3.amazonaws.com/logo.png">
</head><body><a href="/about">about</a>
<a href="https://github.com/acme/widgets">widgets repo</a>
<a href="https://acme-backups.s3.amazonaws.com/">backups</a>
</body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>About</title><body>ok</body></html>`)
	})
	return httptest.NewServer(mux)
}

func TestCrawlRecoversVersionsAndGraph(t *testing.T) {
	srv := versionedSite(t)
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 1, MaxPages: 10,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	// Versions from headers, the generator meta and asset filenames.
	got := map[string]string{}
	for _, tv := range res.Techs {
		got[tv.Product] = tv.Version
	}
	for p, v := range map[string]string{
		"nginx": "1.22.1", "php": "8.1.27", "wordpress": "6.4.2",
		"jquery": "3.6.0", "bootstrap": "5.3.2",
	} {
		if got[p] != v {
			t.Errorf("recovered %s = %q, want %q (techs: %v)", p, got[p], v, res.Techs)
		}
	}
	// The bucket is classified as such and reaches the graph.
	if k := res.AssetKinds["https://mybucket.s3.amazonaws.com/logo.png"]; k != "bucket" {
		t.Errorf("bucket asset kind = %q, want bucket", k)
	}
	// A repo and a bucket published as ordinary <a href> links are OUT of scope
	// for following, but they must still be recorded and classified — a linked
	// repository is exactly the surface this crawl is meant to surface.
	if k := res.AssetKinds["https://github.com/acme/widgets"]; k != "repo" {
		t.Errorf("linked repo asset kind = %q, want repo (assets: %v)", k, res.Assets)
	}
	if k := res.AssetKinds["https://acme-backups.s3.amazonaws.com/"]; k != "bucket" {
		t.Errorf("linked bucket asset kind = %q, want bucket", k)
	}
	if res.Graph == nil {
		t.Fatal("no graph produced")
	}
	var bucket, tech, repo int
	for _, e := range res.Graph.Entities {
		switch e.Type {
		case "bucket":
			bucket++
		case "repo":
			repo++
			if e.Label != "https://github.com/acme/widgets" {
				t.Errorf("repo node label = %q", e.Label)
			}
		case "tech":
			tech++
		}
	}
	if repo == 0 {
		t.Errorf("no repo node in graph: %+v", res.Graph.Entities)
	}
	if bucket == 0 {
		t.Errorf("no bucket node in graph: %+v", res.Graph.Entities)
	}
	if tech < 3 {
		t.Errorf("only %d tech nodes; the versions did not become nodes", tech)
	}
}

// ParseJS off must not stop the version work: headers and filenames come from
// pages and assets the crawl was already going to fetch.
func TestVersionRecoveryNeedsNoParseJS(t *testing.T) {
	srv := versionedSite(t)
	defer srv.Close()
	res, err := Crawl(context.Background(), Options{
		Seeds: []string{srv.URL + "/"}, MaxDepth: 1, MaxPages: 10, ParseJS: false,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.JSFilesParsed != 0 {
		t.Errorf("parsed %d bundles with ParseJS off", res.Stats.JSFilesParsed)
	}
	found := false
	for _, tv := range res.Techs {
		if strings.EqualFold(tv.Product, "nginx") {
			found = true
		}
	}
	if !found {
		t.Errorf("no nginx version recovered without ParseJS (techs: %v)", res.Techs)
	}
}
