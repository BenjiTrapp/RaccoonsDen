package spider

// Rate-limit tests. Two directions matter equally: that adaptation DOES what it
// claims (waits the stated time, reduces the rate, retries once), and that with
// adaptation off the crawl does NOT quietly wait anyway — and says so.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// limitSite refuses the first refuseFirst requests to each path with 429, or
// every request when always is set, and records how often each path was asked
// for — which is how "retried exactly once" is measured.
type limitSite struct {
	srv *httptest.Server

	mu          sync.Mutex
	hits        map[string]int
	refuseFirst int
	always      bool
	retryAfter  string
	status      int
}

func newLimitSite(t *testing.T, s *limitSite) *limitSite {
	t.Helper()
	s.hits = map[string]int{}
	if s.status == 0 {
		s.status = http.StatusTooManyRequests
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		n := s.hits[r.URL.Path]
		refuse := s.always || n <= s.refuseFirst
		s.mu.Unlock()

		if refuse {
			if s.retryAfter != "" {
				w.Header().Set("Retry-After", s.retryAfter)
			}
			w.WriteHeader(s.status)
			fmt.Fprint(w, "<html><title>Too many requests</title><body>slow down</body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>ok</title><body><a href="/b">b</a></body></html>`)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *limitSite) hitsFor(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

// TestParseRetryAfterHandlesBothForms — RFC 9110 allows seconds AND an HTTP
// date, and supporting only the first fails in the direction that keeps
// hammering: the date parses as "no wait requested".
func TestParseRetryAfterHandlesBothForms(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		in    string
		want  time.Duration
		ok    bool
		label string
	}{
		{"5", 5 * time.Second, true, "seconds"},
		{"0", 0, true, "zero seconds is still an instruction"},
		{" 7 ", 7 * time.Second, true, "padded seconds"},
		{"-3", 0, false, "negative is nonsense, not a wait"},
		{"", 0, false, "absent"},
		{"soon", 0, false, "not a value this spec allows"},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second, true, "HTTP date"},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0, true, "a past date means now, not never"},
	}
	for _, c := range cases {
		got, ok := parseRetryAfter(c.in, now)
		if ok != c.ok {
			t.Errorf("parseRetryAfter(%q) ok = %v, want %v (%s)", c.in, ok, c.ok, c.label)
			continue
		}
		// Dates lose sub-second precision through formatting; allow a second.
		if d := got - c.want; d > time.Second || d < -time.Second {
			t.Errorf("parseRetryAfter(%q) = %v, want %v (%s)", c.in, got, c.want, c.label)
		}
	}
}

// TestRateSignalAssertsOnlyWhatTheServerSays. The important negative is the
// bare 503: far more often an outage than a limit, and guessing would turn a
// broken site into an accusation.
func TestRateSignalAssertsOnlyWhatTheServerSays(t *testing.T) {
	cases := []struct {
		status     int
		header     map[string]string
		wantSignal bool
		wantHard   bool
		label      string
	}{
		{429, nil, true, true, "429 needs no header to mean what it means"},
		{503, nil, false, false, "a bare 503 is an outage, not a claim about rate"},
		{503, map[string]string{"Retry-After": "30"}, true, true, "503 that says when to return"},
		{200, map[string]string{"RateLimit-Remaining": "0"}, true, false,
			"a warning on a response that succeeded"},
		{200, map[string]string{"X-RateLimit-Remaining": "0"}, true, false, "vendor spelling"},
		{200, map[string]string{"RateLimit-Remaining": "57"}, false, false, "budget left"},
		{200, nil, false, false, "an ordinary page"},
		{404, nil, false, false, "missing is not limited"},
	}
	for _, c := range cases {
		h := http.Header{}
		for k, v := range c.header {
			h.Set(k, v)
		}
		sig, hard := rateSignal(c.status, h)
		if (sig != "") != c.wantSignal {
			t.Errorf("rateSignal(%d, %v) signal = %q, want signal=%v (%s)",
				c.status, c.header, sig, c.wantSignal, c.label)
		}
		if hard != c.wantHard {
			t.Errorf("rateSignal(%d, %v) hard = %v, want %v (%s)",
				c.status, c.header, hard, c.wantHard, c.label)
		}
	}
}

// TestCrawlAdaptsToARateLimit: the refusal is waited out, the rate drops, the
// URL gets its one retry, and the page is actually collected.
func TestCrawlAdaptsToARateLimit(t *testing.T) {
	site := newLimitSite(t, &limitSite{refuseFirst: 1, retryAfter: "1"})

	start := time.Now()
	res, err := Crawl(context.Background(), Options{
		Seeds: []string{site.srv.URL + "/"},
		// MaxPages, not MaxDepth: applyDefaults raises a zero depth to 3, so
		// "only the seed" has to be said with the page budget.
		MaxPages:       1,
		MaxDuration:    20 * time.Second,
		AdaptRateLimit: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	elapsed := time.Since(start)

	if site.hitsFor("/") != 2 {
		t.Errorf("target saw %d requests for /, want 2 (the refusal and one retry)",
			site.hitsFor("/"))
	}
	if res.Stats.Fetched != 1 {
		t.Errorf("fetched = %d, want 1: the retry should have succeeded", res.Stats.Fetched)
	}
	if res.Stats.RateLimited != 1 {
		t.Errorf("RateLimited = %d, want 1", res.Stats.RateLimited)
	}
	if len(res.RateEvents) != 1 {
		t.Fatalf("RateEvents = %d, want 1: %+v", len(res.RateEvents), res.RateEvents)
	}
	ev := res.RateEvents[0]
	if !strings.Contains(ev.Signal, "429") || ev.RetryAfter != "1" {
		t.Errorf("event = %+v, want a 429 carrying Retry-After: 1", ev)
	}
	if !strings.Contains(ev.Action, "re-queued") {
		t.Errorf("event action = %q, want it to state the retry", ev.Action)
	}
	if res.Stats.Slowdowns != 1 {
		t.Errorf("Slowdowns = %d, want 1", res.Stats.Slowdowns)
	}
	if res.Stats.PacedRate <= 0 {
		t.Errorf("PacedRate = %v: a crawl that was told to slow down must END paced",
			res.Stats.PacedRate)
	}
	// The whole point of honouring Retry-After is the waiting.
	if elapsed < 900*time.Millisecond {
		t.Errorf("crawl took %v, want >= ~1s: Retry-After: 1 was not honoured", elapsed)
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "RATE LIMITED") && strings.Contains(n, "ADAPTED") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note says the crawl adapted; notes = %v", res.Notes)
	}
}

// TestCrawlWithoutAdaptationDoesNotWaitAndSaysSo. "Detection always, reaction
// by choice" is only true if the choice is real: nothing may wait here.
func TestCrawlWithoutAdaptationDoesNotWaitAndSaysSo(t *testing.T) {
	site := newLimitSite(t, &limitSite{refuseFirst: 1, retryAfter: "3"})

	start := time.Now()
	res, err := Crawl(context.Background(), Options{
		Seeds:          []string{site.srv.URL + "/"},
		MaxPages:       1,
		MaxDuration:    20 * time.Second,
		AdaptRateLimit: false,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("crawl took %v with adaptation off — it waited out a Retry-After it was "+
			"told to ignore", elapsed)
	}
	if site.hitsFor("/") != 1 {
		t.Errorf("target saw %d requests, want 1: nothing should be retried", site.hitsFor("/"))
	}
	if res.Stats.RateLimited != 1 {
		t.Errorf("RateLimited = %d, want 1: detection is unconditional", res.Stats.RateLimited)
	}
	if res.Stats.Slowdowns != 0 || res.Stats.PacedRate != 0 {
		t.Errorf("Slowdowns = %d, PacedRate = %v, want 0/0: nothing may change the rate",
			res.Stats.Slowdowns, res.Stats.PacedRate)
	}
	if len(res.RateEvents) != 1 || !strings.Contains(res.RateEvents[0].Action, "IGNORED") {
		t.Errorf("events = %+v, want one recorded as IGNORED", res.RateEvents)
	}
	// The refusal is still a response, so it is reported as the page it is.
	if res.Stats.Fetched != 1 || len(res.Pages) != 1 || res.Pages[0].Status != 429 {
		t.Errorf("fetched = %d, pages = %+v, want the 429 recorded as a page",
			res.Stats.Fetched, res.Pages)
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "adaptation was OFF") && strings.Contains(n, "AS PAGES") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note explains that the refusals are the rows you see; notes = %v", res.Notes)
	}
}

// TestRateLimitedURLIsRetriedOnlyOnce — a target that refuses everything must
// not turn the frontier into a loop, and the result must not call that
// "complete".
func TestRateLimitedURLIsRetriedOnlyOnce(t *testing.T) {
	site := newLimitSite(t, &limitSite{always: true, retryAfter: "0"})

	res, err := Crawl(context.Background(), Options{
		Seeds:          []string{site.srv.URL + "/"},
		MaxDepth:       1,
		MaxPages:       10,
		MaxDuration:    15 * time.Second,
		AdaptRateLimit: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if got := site.hitsFor("/"); got != 2 {
		t.Errorf("target saw %d requests for /, want exactly 2 (one retry, then give up)", got)
	}
	if res.Stats.Fetched != 0 {
		t.Errorf("fetched = %d, want 0: every request was refused", res.Stats.Fetched)
	}
	if res.Stats.Skipped["refused twice by a rate limit"] != 1 {
		t.Errorf("skipped = %v, want the give-up recorded", res.Stats.Skipped)
	}
	// "complete" beside "0 pages" is the cryptic result this package exists to
	// avoid: say that the target declined instead.
	if res.Stats.StoppedBy != "all-requests-rate-limited" {
		t.Errorf("stoppedBy = %q, want all-requests-rate-limited", res.Stats.StoppedBy)
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "NOTHING was fetched") && strings.Contains(n, "REFUSED") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note explains the empty result; notes = %v", res.Notes)
	}
}

// TestRateLimitWarningSlowsWithoutRetrying: RateLimit-Remaining: 0 arrives on a
// response that SUCCEEDED, so the page is kept and only the rate moves.
func TestRateLimitWarningSlowsWithoutRetrying(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("RateLimit-Remaining", "0")
		fmt.Fprint(w, "<html><title>ok</title><body>fine</body></html>")
	}))
	defer srv.Close()

	res, err := Crawl(context.Background(), Options{
		Seeds:          []string{srv.URL + "/"},
		MaxPages:       1,
		MaxDuration:    10 * time.Second,
		AdaptRateLimit: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 1 {
		t.Errorf("target saw %d requests, want 1: a warning is not a refusal to retry", got)
	}
	if res.Stats.Fetched != 1 {
		t.Errorf("fetched = %d, want 1: the response succeeded and is a page", res.Stats.Fetched)
	}
	if res.Stats.Slowdowns != 1 {
		t.Errorf("Slowdowns = %d, want 1: the warning should still slow the crawl",
			res.Stats.Slowdowns)
	}
	if len(res.RateEvents) != 1 || res.RateEvents[0].Status != 200 {
		t.Errorf("events = %+v, want one recorded against the 200", res.RateEvents)
	}
	if strings.Contains(res.RateEvents[0].Action, "re-queued") {
		t.Errorf("action = %q, must not claim a retry for a response that succeeded",
			res.RateEvents[0].Action)
	}
}

// A server may ask for a wait far longer than a crawl can sensibly give it.
// Honouring "Retry-After: 600" literally turns a crawl into a hang, and
// silently ignoring it would be worse — so it is capped, and the event says
// what was asked for as well as what was done.
func TestAnAbsurdRetryAfterIsCappedAndBothNumbersAreKept(t *testing.T) {
	// The cap IS throttleCeiling, so proving it was applied costs that wait —
	// 30 seconds of real time. Skipped under -short (which is how CI runs
	// ./pkg/...) rather than weakened into an assertion that does not wait,
	// because the thing under test is precisely that the crawl waited the
	// capped time and not the ten minutes it was told to.
	if testing.Short() {
		t.Skip("waits out throttleCeiling (" + throttleCeiling.String() + ")")
	}
	site := newLimitSite(t, &limitSite{refuseFirst: 1, retryAfter: "600"})

	start := time.Now()
	res, err := Crawl(context.Background(), Options{
		Seeds:          []string{site.srv.URL + "/"},
		MaxPages:       1,
		MaxDuration:    60 * time.Second,
		AdaptRateLimit: true,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	// It must not have waited ten minutes.
	if elapsed := time.Since(start); elapsed > throttleCeiling+10*time.Second {
		t.Fatalf("crawl took %v — a 600s Retry-After was taken literally", elapsed)
	}
	if len(res.RateEvents) != 1 {
		t.Fatalf("events = %+v, want 1", res.RateEvents)
	}
	ev := res.RateEvents[0]
	if ev.RetryAfter != "600" {
		t.Errorf("retryAfter = %q, want the header as the server sent it", ev.RetryAfter)
	}
	if !strings.Contains(ev.Waited, "capped from") {
		t.Errorf("waited = %q, want it to state that the wait was capped — otherwise the "+
			"record disagrees with what happened", ev.Waited)
	}
}
