package spider

// Pacing tests. The claim a rate limit makes is about what the TARGET sees, so
// the end-to-end test records arrival times in the handler and measures the gaps
// there rather than trusting the client's own clock or the configured number.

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

// pacedSite serves a small ring of linked pages and records when each request
// arrived, so a test can measure the spacing the server experienced.
type pacedSite struct {
	srv *httptest.Server

	mu       sync.Mutex
	arrivals []time.Time
}

func newPacedSite(t *testing.T, pages int) *pacedSite {
	t.Helper()
	s := &pacedSite{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.arrivals = append(s.arrivals, time.Now())
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>")
		for i := 0; i < pages; i++ {
			fmt.Fprintf(w, `<a href="/p%d">p%d</a>`, i, i)
		}
		fmt.Fprint(w, "</body></html>")
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

// gaps returns the intervals between consecutive arrivals, sorted by arrival.
func (s *pacedSite) gaps() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]time.Duration, 0, len(s.arrivals))
	for i := 1; i < len(s.arrivals); i++ {
		out = append(out, s.arrivals[i].Sub(s.arrivals[i-1]))
	}
	return out
}

func (s *pacedSite) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.arrivals)
}

// TestThrottleSpacesAcrossConcurrentWorkers is the whole point of the gate: the
// spacing must hold no matter how many goroutines ask at once, because Delay —
// which waits inside each worker — does not.
func TestThrottleSpacesAcrossConcurrentWorkers(t *testing.T) {
	const n = 5
	th := newThrottle(20) // 50ms apart

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := th.wait(context.Background()); err != nil {
				t.Errorf("wait: %v", err)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	// Four gaps of 50ms between five requests. A generous floor, because this
	// asserts "the gate held", not the scheduler's precision.
	if min := 4 * 35 * time.Millisecond; elapsed < min {
		t.Errorf("5 paced requests took %v, want at least %v — the gate did not space them",
			elapsed, min)
	}
	if granted, _, _, _ := th.stats(); granted != n {
		t.Errorf("granted = %d, want %d", granted, n)
	}
	if got := th.rate(); got != 20 {
		t.Errorf("rate = %v, want 20", got)
	}
}

// TestUnpacedThrottleOnlyCounts: with no rate asked for, the gate must not add
// latency — but it must still count, because the result reports the number of
// requests the target saw whether or not pacing was on.
func TestUnpacedThrottleOnlyCounts(t *testing.T) {
	th := newThrottle(0)
	start := time.Now()
	for i := 0; i < 10; i++ {
		if err := th.wait(context.Background()); err != nil {
			t.Fatalf("wait: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("10 unpaced requests took %v, want ~0 — an unpaced gate must not delay", elapsed)
	}
	granted, waited, slowdowns, adapted := th.stats()
	if granted != 10 || waited != 0 || slowdowns != 0 || adapted {
		t.Errorf("stats = (%d, %v, %d, %v), want (10, 0, 0, false)",
			granted, waited, slowdowns, adapted)
	}
	if got := th.rate(); got != 0 {
		t.Errorf("rate = %v, want 0 for an unpaced crawl", got)
	}
}

// TestSlowDownPacesACrawlThatWasNotPaced is the case that made the gate always
// exist: a 429 against an unpaced crawl has to be able to slow it down.
func TestSlowDownPacesACrawlThatWasNotPaced(t *testing.T) {
	th := newThrottle(0)
	if th.rate() != 0 {
		t.Fatal("precondition: should start unpaced")
	}
	th.slowDown()
	if got, want := th.rate(), 2.0; got != want {
		t.Errorf("rate after slowDown on an unpaced crawl = %v, want %v", got, want)
	}
	if _, _, slowdowns, adapted := th.stats(); slowdowns != 1 || !adapted {
		t.Errorf("slowdowns = %d, adapted = %v, want 1, true", slowdowns, adapted)
	}
}

// TestSlowDownHalvesTheRateAndStopsAtTheCeiling: multiplicative decrease, and a
// bound, so a server that 429s forever cannot turn the crawl into a hang.
func TestSlowDownHalvesTheRateAndStopsAtTheCeiling(t *testing.T) {
	th := newThrottle(10) // 100ms
	th.slowDown()
	if got, want := th.rate(), 5.0; got != want {
		t.Errorf("rate after one slowDown = %v, want %v", got, want)
	}
	for i := 0; i < 20; i++ {
		th.slowDown()
	}
	floor := float64(time.Second) / float64(throttleCeiling)
	if got := th.rate(); got < floor-0.001 {
		t.Errorf("rate = %v fell below the ceiling's floor %v — adaptation is unbounded", got, floor)
	}
}

// TestRelaxReturnsToWhatWasAskedFor, including the symmetric case: if no pacing
// was requested, recovering all the way means pacing goes away again.
func TestRelaxReturnsToWhatWasAskedFor(t *testing.T) {
	th := newThrottle(10)
	th.slowDown() // 5/s
	for i := 0; i < 200; i++ {
		th.relax()
	}
	if got, want := th.rate(), 10.0; got != want {
		t.Errorf("rate after relaxing = %v, want the requested %v", got, want)
	}

	un := newThrottle(0)
	un.slowDown() // adaptation introduced pacing
	for i := 0; i < 200; i++ {
		un.relax()
	}
	if got := un.rate(); got != 0 {
		t.Errorf("rate = %v, want 0: a crawl that asked for no pacing should end unpaced again", got)
	}
}

// TestPauseHoldsEvenWhenUnpaced: honouring Retry-After must not depend on
// whether the operator happened to set a rate.
func TestPauseHoldsEvenWhenUnpaced(t *testing.T) {
	th := newThrottle(0)
	th.pause(120 * time.Millisecond)
	start := time.Now()
	if err := th.wait(context.Background()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 90*time.Millisecond {
		t.Errorf("wait after a 120ms pause returned in %v — the pause was ignored", elapsed)
	}
}

// TestWaitReturnsWhenTheContextEnds: a cancelled crawl must not sit in the gate,
// and must not make the request it was queued for.
func TestWaitReturnsWhenTheContextEnds(t *testing.T) {
	th := newThrottle(0.5) // 2s apart
	if err := th.wait(context.Background()); err != nil {
		t.Fatalf("first wait: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := th.wait(ctx); err == nil {
		t.Error("wait returned nil for a context that ended — the caller would make the request anyway")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("wait took %v to notice the context ended", elapsed)
	}
}

// TestCrawlPacingIsMeasuredAtTheTarget crawls a real server with a rate set and
// checks the gaps the HANDLER saw, plus that the result reports the measured
// rate rather than the configured one.
func TestCrawlPacingIsMeasuredAtTheTarget(t *testing.T) {
	site := newPacedSite(t, 8)

	// 5/s over 6 pages is five gaps of 200ms, so the crawl runs past the one
	// second below which the result withholds a measured rate on purpose.
	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{site.srv.URL + "/"},
		MaxDepth:    2,
		MaxPages:    6,
		Concurrency: 4, // deliberately more than one: the gate, not the worker count, decides
		RateLimit:   5,
		MaxDuration: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if site.count() < 2 {
		t.Fatalf("target saw %d requests, cannot measure spacing", site.count())
	}
	for i, g := range site.gaps() {
		if g < 140*time.Millisecond {
			t.Errorf("gap %d at the target was %v, want >= 140ms for a 5/s limit "+
				"(gaps: %v)", i, g, site.gaps())
		}
	}
	if res.Stats.Requests < site.count() {
		t.Errorf("Stats.Requests = %d but the target saw %d — the counter misses requests",
			res.Stats.Requests, site.count())
	}
	if res.Stats.PacedRate != 5 {
		t.Errorf("PacedRate = %v, want 5", res.Stats.PacedRate)
	}
	if res.Stats.EffectiveRate <= 0 || res.Stats.EffectiveRate > 8 {
		t.Errorf("EffectiveRate = %v, want a measured value at or below the limit",
			res.Stats.EffectiveRate)
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "paced to") && strings.Contains(n, "across the whole crawl") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note states the pacing that was applied; notes = %v", res.Notes)
	}
}

// TestCrawlWithoutPacingSaysSo — the absence of a limit is a fact about the
// crawl's footprint, so it is reported rather than left as a missing number.
func TestCrawlWithoutPacingSaysSo(t *testing.T) {
	site := newPacedSite(t, 3)
	res, err := Crawl(context.Background(), Options{
		Seeds:       []string{site.srv.URL + "/"},
		MaxDepth:    1,
		MaxPages:    3,
		MaxDuration: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if res.Stats.PacedRate != 0 {
		t.Errorf("PacedRate = %v, want 0", res.Stats.PacedRate)
	}
	if res.Stats.Requests == 0 {
		t.Error("Stats.Requests = 0: an unpaced crawl must still count its requests")
	}
	// A three-page crawl finishes in milliseconds, and "1223 requests/second"
	// from a 2ms window is a number that looks measured and means nothing — so
	// the rate is withheld and the note says why.
	if res.Stats.EffectiveRate != 0 {
		t.Errorf("EffectiveRate = %v for a sub-second crawl, want it withheld",
			res.Stats.EffectiveRate)
	}
	var said bool
	for _, n := range res.Notes {
		if strings.Contains(n, "NO pacing") && strings.Contains(n, "too short to measure") {
			said = true
		}
	}
	if !said {
		t.Errorf("no note states that nothing was paced and the rate was not measurable; "+
			"notes = %v", res.Notes)
	}
}

// A rate so high that one request every zero nanoseconds would be required is
// not a rate. It is reported as unpaced rather than as a gate that lets
// everything through while claiming to pace it.
func TestAnImpossiblyHighRateIsUnpacedRatherThanAFiction(t *testing.T) {
	th := newThrottle(1e12)
	if th.rate() != 0 {
		t.Errorf("rate = %v for an absurd limit, want 0 (unpaced)", th.rate())
	}
	if err := th.wait(context.Background()); err != nil {
		t.Errorf("wait: %v", err)
	}
	if granted, waited, _, _ := th.stats(); granted != 1 || waited != 0 {
		t.Errorf("stats = (%d, %v), want (1, 0)", granted, waited)
	}
}
