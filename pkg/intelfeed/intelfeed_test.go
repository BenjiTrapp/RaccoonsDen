package intelfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ── parsing ────────────────────────────────────────────────────────────────

const rssBody = `<?xml version="1.0"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
 <channel><title>Advisories</title>
  <item>
   <title>Actively exploited flaw in Acme Gateway</title>
   <link>https://example.test/a?utm_source=rss&amp;id=7#top</link>
   <description>&lt;p&gt;An &lt;b&gt;unauthenticated RCE&lt;/b&gt; in Acme Gateway 4.2&lt;/p&gt;</description>
   <pubDate>Tue, 07 Oct 2026 09:30:00 +0000</pubDate>
   <dc:creator>CERT</dc:creator>
  </item>
 </channel></rss>`

func TestRSSIsParsedAndTextIsCleaned(t *testing.T) {
	items, kind, err := Parse("f1", []byte(rssBody), KindAuto)
	if err != nil {
		t.Fatal(err)
	}
	if kind != KindRSS || len(items) != 1 {
		t.Fatalf("kind=%s items=%d", kind, len(items))
	}
	it := items[0]
	// Markup must be stripped and entities decoded: matching a keyword over raw
	// HTML both misses hits (a term split by a <b>) and invents them (a term
	// inside an attribute or a tracking URL).
	if strings.Contains(it.Summary, "<") || strings.Contains(it.Summary, "&lt;") {
		t.Errorf("summary still carries markup: %q", it.Summary)
	}
	if !strings.Contains(it.Summary, "unauthenticated RCE in Acme Gateway 4.2") {
		t.Errorf("summary lost its text: %q", it.Summary)
	}
	if it.Author != "CERT" {
		t.Errorf("dc:creator lost: %q", it.Author)
	}
	if it.Published.IsZero() || it.Published.Year() != 2026 {
		t.Errorf("pubDate not parsed: %v", it.Published)
	}
}

func TestItemIdentityIgnoresTrackingParamsAndFragments(t *testing.T) {
	// The same article arriving with different tracking junk is ONE item, or
	// every refresh looks like news.
	base := ItemID("f1", "https://example.test/a", "T")
	for _, variant := range []string{
		"https://example.test/a/",
		"https://example.test/a#section",
		"https://example.test/a?utm_source=rss",
		"https://example.test/a?utm_campaign=x&utm_medium=y",
		"HTTPS://EXAMPLE.TEST/a",
	} {
		if got := ItemID("f1", variant, "T"); got != base {
			t.Errorf("%q produced a different id than the canonical link", variant)
		}
	}
	// A real query parameter is part of the identity.
	if ItemID("f1", "https://example.test/a?id=7", "T") == base {
		t.Error("a meaningful query parameter was stripped from the identity")
	}
	// And the same link under two FEEDS is two items, so disabling one feed
	// cannot silently remove the other's history.
	if ItemID("f2", "https://example.test/a", "T") == base {
		t.Error("item identity is not scoped to its feed")
	}
}

func TestAtomPicksTheArticleLinkNotSelf(t *testing.T) {
	atom := `<feed xmlns="http://www.w3.org/2005/Atom">
	 <entry>
	  <title>Post</title>
	  <link rel="self" href="https://example.test/feeds/1"/>
	  <link rel="edit" href="https://example.test/edit/1"/>
	  <link rel="alternate" href="https://example.test/post/1"/>
	  <updated>2026-10-01T10:00:00Z</updated>
	  <summary>text</summary>
	 </entry></feed>`
	items, kind, err := Parse("f", []byte(atom), KindAuto)
	if err != nil || kind != KindAtom || len(items) != 1 {
		t.Fatalf("kind=%s items=%d err=%v", kind, len(items), err)
	}
	// Blogspot and several advisory feeds ship four links per entry; picking the
	// first one gives the operator a link to the feed instead of the article.
	if items[0].Link != "https://example.test/post/1" {
		t.Errorf("link = %q, want the rel=alternate one", items[0].Link)
	}
}

func TestFlatJSONArrayIsUnderstood(t *testing.T) {
	// The shape CISA's KEV endpoint uses: a wrapper object around an array whose
	// objects have no JSON-Feed field names at all.
	kev := `{"title":"KEV","vulnerabilities":[
	  {"cveID":"CVE-2015-5477","vendorProject":"ISC","vulnerabilityName":"BIND denial of service",
	   "dateAdded":"2021-11-03","shortDescription":"An assertion failure","requiredAction":"Apply updates"}]}`
	items, kind, err := Parse("kev", []byte(kev), KindAuto)
	if err != nil || kind != KindJSON {
		t.Fatalf("kind=%s err=%v", kind, err)
	}
	if len(items) != 1 || items[0].Title != "CVE-2015-5477" {
		t.Fatalf("items=%+v", items)
	}
	if !strings.Contains(items[0].Summary, "assertion failure") {
		t.Errorf("summary not taken from shortDescription: %q", items[0].Summary)
	}
	if items[0].Published.IsZero() {
		t.Error("dateAdded was not used as the published date")
	}
}

func TestUndatedItemsDoNotGetTodaysDate(t *testing.T) {
	// Inventing time.Now() for a missing date makes an undated item look like
	// breaking news on every single refresh.
	items, _, err := Parse("f", []byte(`<rss><channel><item><title>No date</title></item></channel></rss>`), KindAuto)
	if err != nil {
		t.Fatal(err)
	}
	if !items[0].Published.IsZero() {
		t.Errorf("an undated item got a published date: %v", items[0].Published)
	}
}

func TestGarbageIsRefusedWithWhatWasTried(t *testing.T) {
	if _, _, err := Parse("f", []byte("not a feed at all"), KindAuto); err == nil {
		t.Error("arbitrary text parsed as a feed")
	}
	if _, _, err := Parse("f", []byte(""), KindAuto); err == nil {
		t.Error("an empty body parsed as a feed")
	}
}

// ── matching ───────────────────────────────────────────────────────────────

func TestMatchingIsWholeWordByDefaultAndOneAlertPerKeyword(t *testing.T) {
	item := Item{
		ID:      "i1",
		Title:   "Gradual rollout: READ the advisory about AD and ADFS",
		Summary: "AD is mentioned again here, and AD once more",
	}
	kws := []Keyword{
		{ID: "k1", Term: "AD", Crit: CritHigh, WholeWord: true, Enabled: true},
	}
	alerts, err := Match(item, kws, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("got %d alerts, want exactly 1 — a keyword appearing four times in "+
			"one item is one finding, and four rows would bury the next item", len(alerts))
	}
	// Whole-word is what keeps "AD" out of "GRADUAL", "READ" and "ADFS".
	if !strings.Contains(alerts[0].Snippet, "AD") {
		t.Errorf("snippet does not show the match: %q", alerts[0].Snippet)
	}
	noWord := []Keyword{{ID: "k2", Term: "AD", Crit: CritLow, WholeWord: false, Enabled: true}}
	if a, _ := Match(Item{ID: "i2", Title: "GRADUAL"}, noWord, time.Now()); len(a) != 1 {
		t.Error("without whole-word the substring should match — the option must actually do something")
	}
	if a, _ := Match(Item{ID: "i3", Title: "GRADUAL"}, kws, time.Now()); len(a) != 0 {
		t.Error("whole-word matched inside GRADUAL, which is the false-positive mill " +
			"this option exists to prevent")
	}
}

func TestDisabledKeywordsAndBadRegexesDoNotSilentlyVanish(t *testing.T) {
	item := Item{ID: "i", Title: "ransomware in the wild"}
	off := []Keyword{{ID: "k", Term: "ransomware", Crit: CritHigh, Enabled: false}}
	if a, _ := Match(item, off, time.Now()); len(a) != 0 {
		t.Error("a disabled keyword matched")
	}
	// A watch list with an uncompilable pattern must report it, not quietly stop
	// covering that term.
	bad := []Keyword{{ID: "k", Term: "([unclosed", Crit: CritHigh, Regex: true, Enabled: true}}
	if _, err := Match(item, bad, time.Now()); err == nil {
		t.Error("an invalid regex produced no error — the term would never match and " +
			"nothing would say so")
	}
}

func TestAlertsSortCriticalFirst(t *testing.T) {
	item := Item{ID: "i", Title: "citrix ransomware actively exploited"}
	kws := []Keyword{
		{ID: "a", Term: "citrix", Crit: CritLow, WholeWord: true, Enabled: true},
		{ID: "b", Term: "actively exploited", Crit: CritCritical, Enabled: true},
		{ID: "c", Term: "ransomware", Crit: CritMedium, WholeWord: true, Enabled: true},
	}
	alerts, _ := Match(item, kws, time.Now())
	if len(alerts) != 3 {
		t.Fatalf("got %d alerts", len(alerts))
	}
	if alerts[0].Crit != CritCritical || alerts[2].Crit != CritLow {
		t.Errorf("order = %s,%s,%s; critical must come first",
			alerts[0].Crit, alerts[1].Crit, alerts[2].Crit)
	}
}

// ── fetching ───────────────────────────────────────────────────────────────

// The bug this test exists for: setting Accept-Encoding by hand turns OFF
// net/http's transparent decompression, so the body arrives as gzip and every
// feed "fails to parse". Nine of thirteen default feeds did exactly that.
func TestFetchLetsTheTransportHandleCompression(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ae := r.Header.Get("Accept-Encoding"); !strings.Contains(ae, "gzip") {
			t.Errorf("the transport did not offer gzip: %q", ae)
		}
		// net/http only gunzips when IT added the header. Serving gzip here and
		// getting readable XML back is the whole assertion.
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/rss+xml")
		gz := gzipBytes(t, []byte(rssBody))
		w.Write(gz)
	}))
	defer srv.Close()

	c, err := NewClient("", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res := c.Fetch(context.Background(), Feed{ID: "f1", Name: "t", URL: srv.URL})
	if res.Status != "ok" {
		t.Fatalf("status = %q (a gzip body that reaches the parser is the bug)", res.Status)
	}
	if res.Parsed != 1 {
		t.Errorf("parsed %d items", res.Parsed)
	}
}

func TestConditionalGetIsSentAndNotModifiedIsNotAnError(t *testing.T) {
	var sawINM, sawIMS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawINM, sawIMS = r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since")
		if sawINM != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc"`)
		w.Header().Set("Last-Modified", "Tue, 07 Oct 2026 09:30:00 GMT")
		w.Write([]byte(rssBody))
	}))
	defer srv.Close()
	c, _ := NewClient("", 10*time.Second)

	first := c.Fetch(context.Background(), Feed{ID: "f", Name: "t", URL: srv.URL})
	if first.Status != "ok" || first.Feed.ETag != `"abc"` {
		t.Fatalf("first fetch: status=%q etag=%q", first.Status, first.Feed.ETag)
	}
	second := c.Fetch(context.Background(), first.Feed)
	if sawINM != `"abc"` || sawIMS == "" {
		t.Errorf("validators not sent back: INM=%q IMS=%q", sawINM, sawIMS)
	}
	// A 304 is the quiet, cheap answer — treating it as a failure would make an
	// unchanged feed look broken.
	if second.Status != "not-modified" {
		t.Errorf("304 reported as %q", second.Status)
	}
	if len(second.Items) != 0 {
		t.Error("a 304 produced items")
	}
}

func TestOversizedAndBrokenSourcesReportWhy(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1<<20)
		for i := 0; i < 9; i++ { // 9 MiB > the 8 MiB cap
			w.Write(buf)
		}
	}))
	defer big.Close()
	c, _ := NewClient("", 20*time.Second)
	if res := c.Fetch(context.Background(), Feed{ID: "f", Name: "big", URL: big.URL}); !strings.Contains(res.Status, "cap") {
		t.Errorf("an oversized body gave %q, want the cap named", res.Status)
	}

	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gone.Close()
	res := c.Fetch(context.Background(), Feed{ID: "f", Name: "gone", URL: gone.URL})
	if res.Status != "HTTP 404" {
		t.Errorf("404 reported as %q", res.Status)
	}
	// A source that is down must record WHY, so it does not look untried.
	if res.Feed.LastStatus != "HTTP 404" || res.Feed.LastFetch.IsZero() {
		t.Errorf("the feed's own state was not updated on failure: %+v", res.Feed)
	}

	// Parsed cleanly, nothing in it: a finding about the source, not a success.
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<rss version="2.0"><channel><title>x</title></channel></rss>`))
	}))
	defer empty.Close()
	if res := c.Fetch(context.Background(), Feed{ID: "f", Name: "empty", URL: empty.URL}); !strings.Contains(res.Status, "0 items") {
		t.Errorf("an empty feed reported %q", res.Status)
	}
}

// ── the default set ────────────────────────────────────────────────────────

func TestDefaultsAreSmallKeylessAndHonestlyShaped(t *testing.T) {
	feeds := DefaultFeeds()
	if len(feeds) < 8 {
		t.Fatalf("only %d default feeds", len(feeds))
	}
	seen := map[string]bool{}
	for _, f := range feeds {
		if seen[f.URL] {
			t.Errorf("duplicate default feed URL: %s", f.URL)
		}
		seen[f.URL] = true
		if !strings.HasPrefix(f.URL, "https://") {
			t.Errorf("%s is not https: %s", f.Name, f.URL)
		}
		// A default that needs a key would quietly spend somebody's quota.
		for _, bad := range []string{"api_key", "apikey", "token=", "&key="} {
			if strings.Contains(strings.ToLower(f.URL), bad) {
				t.Errorf("%s looks keyed: %s", f.Name, f.URL)
			}
		}
		// No .onion: this package does not ship a Tor proxy, and a default that
		// cannot work without one is a default that always fails.
		if strings.Contains(f.URL, ".onion") {
			t.Errorf("%s is an onion address; --socks is the supported route for those", f.Name)
		}
		if f.Category == "" {
			t.Errorf("%s has no category", f.Name)
		}
	}
	// The watch list must stay short. A long default list produces hundreds of
	// matches a day, the operator stops reading them, and the one that mattered
	// scrolls past.
	if n := len(DefaultKeywords()); n > 6 {
		t.Errorf("%d default keywords — this list is examples of the SHAPE of a useful "+
			"term, not a monitoring strategy", n)
	}
	for _, k := range DefaultKeywords() {
		if k.Note == "" {
			t.Errorf("default keyword %q has no note saying why it is there", k.Term)
		}
		if !k.Crit.Valid() {
			t.Errorf("default keyword %q has an invalid criticality", k.Term)
		}
	}
}
