package main

// Phase-2 tests for the crawl API: the budget ceilings, the throttle the
// percentage resolves to, and the job lifecycle.
//
// The clamping tests are the ones worth having. The previous code read
// `if secs <= 0 || secs > 900 { secs = 180 }`, so asking for MORE than the
// ceiling silently produced LESS than asking for the ceiling, and nothing in
// the result mentioned it. That is not a limit, it is a trap, and only a test
// that asks for too much can tell the difference.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"internal/sync-mesh/pkg/audit"
)

// settleCrawlJobs makes a test that starts crawls wait, when it ends, until
// every crawl job has finished. A job's goroutine outlives the request that
// started it by design. One still running when the next test resets the
// package's globals (auditLog among them) is a data race in the test binary,
// and it is reported against whichever unrelated test happens to run next.
// Registered first, so it runs after the test's other clean-ups have unblocked
// whatever the jobs were waiting on. It runs after the test's defers too, since
// every defer runs before any clean-up. So a defer that waits on something a
// clean-up releases (a server's Close waiting on handlers blocked until a
// clean-up closes their channel) hangs before this ever runs. Such a wait must
// be a clean-up registered before the one it depends on.
func settleCrawlJobs(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		crawlJobsMu.Lock()
		jobs := make([]*crawlJob, 0, len(crawlJobs))
		for _, j := range crawlJobs {
			jobs = append(jobs, j)
		}
		crawlJobsMu.Unlock()
		for _, j := range jobs {
			j.stop()
			select {
			case <-j.done:
			case <-time.After(15 * time.Second):
				t.Errorf("crawl job %s had not finished 15s after it was stopped", j.ID)
			}
		}
	})
}

func TestSpiderPlanClampsAndSaysSo(t *testing.T) {
	opts, notes := spiderPlan(spiderRequest{
		MaxPages:    999999,
		MaxSeconds:  99999999,
		MaxChildren: 999999,
		Concurrency: 4096,
	}, []string{"http://x.test/"}, "")

	if opts.MaxPages != spiderMaxPagesStatic {
		t.Errorf("MaxPages = %d, want the ceiling %d — asking for too much must give the "+
			"ceiling, not the default", opts.MaxPages, spiderMaxPagesStatic)
	}
	if opts.MaxDuration != time.Duration(spiderMaxSeconds)*time.Second {
		t.Errorf("MaxDuration = %v, want %ds", opts.MaxDuration, spiderMaxSeconds)
	}
	if opts.MaxChildren != spiderMaxChildren {
		t.Errorf("MaxChildren = %d, want %d", opts.MaxChildren, spiderMaxChildren)
	}
	if opts.Concurrency != spiderMaxConcurrency {
		t.Errorf("Concurrency = %d, want %d", opts.Concurrency, spiderMaxConcurrency)
	}
	joined := strings.Join(notes, " | ")
	for _, want := range []string{"pages", "seconds", "links per page", "parallel fetches"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no override note mentions %q; notes = %v", want, notes)
		}
	}
	if !strings.Contains(joined, "capped at the server's ceiling") {
		t.Errorf("the notes do not say the request was overridden; notes = %v", notes)
	}
}

func TestSpiderPlanKeepsWhatFitsAndDefaultsWhatIsMissing(t *testing.T) {
	opts, notes := spiderPlan(spiderRequest{MaxPages: 42, MaxSeconds: 77},
		[]string{"http://x.test/"}, "")
	if opts.MaxPages != 42 || opts.MaxDuration != 77*time.Second {
		t.Errorf("a request inside the ceiling was altered: %d pages, %v",
			opts.MaxPages, opts.MaxDuration)
	}
	if len(notes) != 0 {
		t.Errorf("nothing was overridden, so there should be no override notes: %v", notes)
	}

	// Absent means the mode's default, not zero (which the engine would read as
	// "use the package default" — a different number).
	st, _ := spiderPlan(spiderRequest{}, []string{"http://x.test/"}, "")
	if st.MaxPages != 300 || st.MaxDuration != 120*time.Second {
		t.Errorf("static defaults = %d pages / %v, want 300 / 2m0s", st.MaxPages, st.MaxDuration)
	}
	hl, _ := spiderPlan(spiderRequest{Headless: true}, []string{"http://x.test/"}, "")
	if hl.MaxPages != 60 || hl.MaxDuration != 180*time.Second {
		t.Errorf("headless defaults = %d pages / %v, want 60 / 3m0s", hl.MaxPages, hl.MaxDuration)
	}
}

// The percentage has to resolve to a number the result can state. A slider that
// says "40%" of something unstated is a feeling, not a rate.
func TestThrottlePercentResolvesToAStatedRate(t *testing.T) {
	cases := []struct {
		pct      int
		headless bool
		want     float64
	}{
		{100, false, spiderFullRateStatic},
		{50, false, spiderFullRateStatic / 2},
		{10, false, spiderFullRateStatic / 10},
		{100, true, spiderFullRateHeadless},
		{50, true, spiderFullRateHeadless / 2},
	}
	for _, c := range cases {
		opts, notes := spiderPlan(spiderRequest{ThrottlePercent: c.pct, Headless: c.headless},
			[]string{"http://x.test/"}, "")
		if opts.RateLimit != c.want {
			t.Errorf("%d%% (headless=%v) = %v req/s, want %v",
				c.pct, c.headless, opts.RateLimit, c.want)
		}
		if !strings.Contains(strings.Join(notes, " "), "req/s") {
			t.Errorf("%d%% produced no note naming the rate it applied: %v", c.pct, notes)
		}
	}

	// An explicit rate wins over the percentage.
	opts, _ := spiderPlan(spiderRequest{RateLimit: 3.5, ThrottlePercent: 90},
		[]string{"http://x.test/"}, "")
	if opts.RateLimit != 3.5 {
		t.Errorf("RateLimit = %v, want the explicit 3.5 to win over the percentage",
			opts.RateLimit)
	}

	// And "no pacing" must be asked for, not inferred from an empty field.
	off, notes := spiderPlan(spiderRequest{NoThrottle: true, ThrottlePercent: 50},
		[]string{"http://x.test/"}, "")
	if off.RateLimit != 0 {
		t.Errorf("RateLimit = %v with noThrottle set, want 0", off.RateLimit)
	}
	if !strings.Contains(strings.Join(notes, " "), "switched OFF explicitly") {
		t.Errorf("turning pacing off is not reported: %v", notes)
	}
}

// Adaptation defaults ON, because a crawl that keeps hammering a 429 collects
// the target's defences instead of its content — but an explicit false stands.
func TestAdaptRateLimitDefaultsOnAndHonoursAnExplicitFalse(t *testing.T) {
	on, _ := spiderPlan(spiderRequest{}, []string{"http://x.test/"}, "")
	if !on.AdaptRateLimit {
		t.Error("AdaptRateLimit = false when the field was absent, want true")
	}
	no := false
	off, _ := spiderPlan(spiderRequest{AdaptRateLimit: &no}, []string{"http://x.test/"}, "")
	if off.AdaptRateLimit {
		t.Error("an explicit adaptRateLimit:false was ignored")
	}
	yes := true
	ex, _ := spiderPlan(spiderRequest{AdaptRateLimit: &yes}, []string{"http://x.test/"}, "")
	if !ex.AdaptRateLimit {
		t.Error("an explicit adaptRateLimit:true was ignored")
	}
}

func TestUnboundedLiftsTheBudgetsAndSaysWhatDoesNotApply(t *testing.T) {
	opts, notes := spiderPlan(spiderRequest{Unbounded: true, MaxPages: 500},
		[]string{"http://x.test/"}, "")
	if !opts.Unbounded {
		t.Error("Unbounded did not reach the engine options")
	}
	if !strings.Contains(strings.Join(notes, " "), "NO BUDGET") {
		t.Errorf("an unbounded crawl does not announce itself: %v", notes)
	}
	if !strings.Contains(strings.Join(notes, " "), "do not apply") {
		t.Errorf("the notes do not say the page cap is inert: %v", notes)
	}
}

// The blocking endpoint must REFUSE an unbounded crawl and name the alternative
// — hours of requests lost to a dropped connection is the worst failure here.
func TestBlockingEndpointRefusesAnUnboundedCrawl(t *testing.T) {
	withStore(t)
	rec, out := postJSON(t, handleReconSpider, "/api/recon/spider",
		`{"seeds":["http://127.0.0.1:1/"],"unbounded":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "/api/recon/spider/start") {
		t.Errorf("the refusal does not name the endpoint to use instead: %q", msg)
	}
}

// A crawl can run for hours, so the audit log must show it STARTING and not
// only its eventual completion — a record written on finish says nothing about
// the hours of requests in between. Guarded by `auditLog != nil`, which is why
// this is asserted here rather than against the running demo (whose console is
// started without an audit file at all).
func TestCrawlJobAuditsStartAndFinish(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := audit.New(path)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	prev := auditLog
	auditLog = lg
	t.Cleanup(func() { auditLog = prev })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>a</title><body>ok</body></html>`)
	}))
	defer srv.Close()

	opts, _ := spiderPlan(spiderRequest{MaxPages: 1, MaxSeconds: 10},
		[]string{srv.URL + "/"}, "")
	job := startCrawlJob(opts, nil, "direct", "static")
	select {
	case <-job.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the job never finished")
	}
	// No pause: the finish entry is written before done closes.

	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatalf("read audit: %v", rerr)
	}
	log := string(raw)
	if !strings.Contains(log, "spider static started") {
		t.Errorf("the audit log has no START entry — an hours-long crawl would be "+
			"invisible while it ran:\n%s", log)
	}
	if !strings.Contains(log, "spider static (1 pages)") {
		t.Errorf("the audit log has no completion entry:\n%s", log)
	}
	if !strings.Contains(log, "seed="+srv.URL+"/") {
		t.Errorf("the audit entries do not name the seed:\n%s", log)
	}
}

// done must mean "finished and on the record". Writing the finish entry needs
// the controller's mu (auditCrawl reads selectedPeer under it), so while this
// test holds mu a correct job cannot close done. If done closes anyway, it was
// closed before the entry was written. That is the order that let a crawl
// goroutine outlive its waiter and race the next test's reset of auditLog.
func TestACrawlIsOnTheRecordByTheTimeItIsDone(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := audit.New(path)
	if err != nil {
		t.Fatal(err)
	}
	prev := auditLog
	auditLog = lg
	t.Cleanup(func() { auditLog = prev })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>a</title><body>ok</body></html>`)
	}))
	defer srv.Close()

	opts, _ := spiderPlan(spiderRequest{MaxPages: 1, MaxSeconds: 10}, []string{srv.URL + "/"}, "")
	job := startCrawlJob(opts, nil, "direct", "static")
	mu.Lock()
	select {
	case <-job.done:
		raw, _ := os.ReadFile(path)
		mu.Unlock()
		if !strings.Contains(string(raw), "spider static (1 pages)") {
			t.Fatalf("the job was done before its finish was audited:\n%s", raw)
		}
		return
	case <-time.After(time.Second):
	}
	mu.Unlock()
	select {
	case <-job.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the job never finished")
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "spider static (1 pages)") {
		t.Errorf("the job is done and its finish is not in the audit log:\n%s", raw)
	}
}

func TestCrawlJobEndpointsAreRegistered(t *testing.T) {
	mux := http.NewServeMux()
	registerCrawlHandlers(mux)
	for _, path := range []string{
		"/api/recon/spider/start",
		"/api/recon/spider/status",
		"/api/recon/spider/stop",
	} {
		h, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, path, nil))
		if h == nil || pattern == "" {
			t.Errorf("%s is not routed", path)
		}
	}
}

// The job lifecycle against a real server: start, follow, and read the result —
// plus the 404 that explains that jobs live in memory.
func TestCrawlJobRunsAndReportsProgress(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>job</title><body><a href="/a">a</a></body></html>`)
	}))
	defer srv.Close()

	rec, out := postJSON(t, handleReconSpiderStart, "/api/recon/spider/start",
		`{"seeds":["`+srv.URL+`/"],"maxPages":3,"maxSeconds":20}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("start status %d: %v", rec.Code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("start returned no job id: %v", out)
	}

	var status map[string]interface{}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest(http.MethodGet,
			"/api/recon/spider/status?id="+id, nil)
		r2 := httptest.NewRecorder()
		handleReconSpiderStatus(r2, req)
		if r2.Code != http.StatusOK {
			t.Fatalf("status %d: %s", r2.Code, r2.Body.String())
		}
		_ = json.Unmarshal(r2.Body.Bytes(), &status)
		if running, _ := status["running"].(bool); !running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if running, _ := status["running"].(bool); running {
		t.Fatal("the job never finished")
	}
	result, ok := status["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("a finished job carries no result: %v", status)
	}
	stats, _ := result["stats"].(map[string]interface{})
	if f, _ := stats["fetched"].(float64); f < 1 {
		t.Errorf("fetched = %v, want at least the seed", stats["fetched"])
	}
	// Progress must have been reported, not only the final state.
	prog, _ := status["progress"].(map[string]interface{})
	if done, _ := prog["done"].(bool); !done {
		t.Errorf("the final progress snapshot is not marked done: %v", prog)
	}

	// An unknown id explains the memory-only lifetime instead of just 404ing.
	r3 := httptest.NewRecorder()
	handleReconSpiderStatus(r3, httptest.NewRequest(http.MethodGet,
		"/api/recon/spider/status?id=crawl-does-not-exist", nil))
	if r3.Code != http.StatusNotFound {
		t.Errorf("status for an unknown job = %d, want 404", r3.Code)
	}
	if !strings.Contains(r3.Body.String(), "MEMORY") {
		t.Errorf("the 404 does not explain that jobs are not persisted: %s", r3.Body.String())
	}
}

// Stopping keeps what the crawl already has: a stop is not a loss.
func TestCrawlJobStopKeepsThePartialResult(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	var served int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>slow</title><body>`)
		for i := 0; i < 20; i++ {
			fmt.Fprintf(w, `<a href="/p%d/%d">x</a>`, served, i)
		}
		fmt.Fprint(w, `</body></html>`)
	}))
	defer srv.Close()

	// Paced slowly enough that the crawl is certainly still running when the
	// stop arrives, without the test depending on timing to be correct.
	_, out := postJSON(t, handleReconSpiderStart, "/api/recon/spider/start",
		`{"seeds":["`+srv.URL+`/"],"maxPages":500,"maxSeconds":60,"rateLimit":4}`)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("no job id: %v", out)
	}
	time.Sleep(600 * time.Millisecond)

	r2 := httptest.NewRecorder()
	handleReconSpiderStop(r2, httptest.NewRequest(http.MethodPost,
		"/api/recon/spider/stop?id="+id, nil))
	if r2.Code != http.StatusOK {
		t.Fatalf("stop status %d: %s", r2.Code, r2.Body.String())
	}
	var status map[string]interface{}
	_ = json.Unmarshal(r2.Body.Bytes(), &status)

	result, ok := status["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("stop returned no partial result: %v", status)
	}
	stats, _ := result["stats"].(map[string]interface{})
	if f, _ := stats["fetched"].(float64); f < 1 {
		t.Errorf("fetched = %v after a stop, want the pages it already had", stats["fetched"])
	}
	if by, _ := stats["stoppedBy"].(string); by != "cancelled" {
		t.Errorf("stoppedBy = %q after a stop, want cancelled", by)
	}
}

// The blocking endpoint is the backwards-compatible one: anything scripted
// against this console still POSTs here and expects the whole result in the
// response. Its success path was the one thing coverage showed untested — it
// shares the job machinery with the async endpoints, so a break here would be a
// break in the shared waiting, not in the crawl.
func TestBlockingEndpointStillReturnsAWholeResult(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>sync</title><body><a href="/a">a</a></body></html>`)
	}))
	defer srv.Close()

	rec, out := postJSON(t, handleReconSpider, "/api/recon/spider",
		`{"seeds":["`+srv.URL+`/"],"maxPages":2,"maxSeconds":20,"throttlePercent":100}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %v", rec.Code, out)
	}
	stats, _ := out["stats"].(map[string]interface{})
	if stats == nil {
		t.Fatalf("no stats in the response: %v", out)
	}
	if f, _ := stats["fetched"].(float64); f < 1 {
		t.Errorf("fetched = %v, want at least the seed", stats["fetched"])
	}
	// The overrides and the egress line must travel with the result, because
	// they are the record of what was done on the operator's behalf.
	notes, _ := out["notes"].([]interface{})
	var egress bool
	for _, n := range notes {
		if s, ok := n.(string); ok && strings.Contains(s, "egress: direct") {
			egress = true
		}
	}
	if !egress {
		t.Errorf("the result does not state its egress; notes = %v", notes)
	}
	// And the pacing the percentage resolved to is reported, not the percentage.
	if pr, _ := stats["pacedRate"].(float64); pr != spiderFullRateStatic {
		t.Errorf("pacedRate = %v, want %v for 100%%", stats["pacedRate"], spiderFullRateStatic)
	}
}

// A console that queued crawls without limit would be the thing that falls
// over. The refusal names the count and the limit, because "try again later"
// without a number is not an answer.
func TestTooManyCrawlJobsIsRefusedWithTheNumbers(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	// A target that never answers, so the jobs stay running while the limit is
	// probed. The crawl's own budget ends them if anything goes wrong here.
	//
	// Order matters. srv.Close waits for every in-flight handler, and these
	// handlers return only once block is closed, so Close must run after
	// close(block). A defer cannot be that: every defer runs before any
	// clean-up. Registered as a clean-up before close(block), it runs after it.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })

	var started []*crawlJob
	t.Cleanup(func() {
		for _, j := range started {
			j.stop()
		}
	})
	for i := 0; i < crawlJobMax; i++ {
		opts, _ := spiderPlan(spiderRequest{MaxPages: 1, MaxSeconds: 30},
			[]string{srv.URL + "/"}, "")
		started = append(started, startCrawlJob(opts, nil, "direct", "static"))
	}
	if n := runningCrawlJobs(); n < crawlJobMax {
		t.Fatalf("only %d of %d jobs are running; the limit cannot be probed", n, crawlJobMax)
	}

	rec, out := postJSON(t, handleReconSpiderStart, "/api/recon/spider/start",
		`{"seeds":["`+srv.URL+`/"],"maxPages":1,"maxSeconds":10}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429 once %d crawls are running", rec.Code, crawlJobMax)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, strconv.Itoa(crawlJobMax)) {
		t.Errorf("the refusal does not name the limit: %q", msg)
	}
}

// The egress switch has to be consulted BEFORE a job starts, not after. A
// crawl that began and then egressed directly while the console said "via
// mesh" is the failure this refusal exists to prevent, and the job endpoint is
// the one the console actually uses now.
func TestStartRefusesViaMeshWithNoProxyBeforeStartingAnything(t *testing.T) {
	withStore(t)
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port != "" {
		t.Skip("a mesh SOCKS proxy is active in this process; the refusal cannot be observed")
	}

	before := runningCrawlJobs()
	rec, out := postJSON(t, handleReconSpiderStart, "/api/recon/spider/start",
		`{"seeds":["http://127.0.0.1:1/"],"viaMesh":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400 when viaMesh cannot be honoured", rec.Code)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "will not quietly") {
		t.Errorf("the refusal does not say it refuses rather than falling back: %q", msg)
	}
	if after := runningCrawlJobs(); after != before {
		t.Errorf("running jobs went %d → %d: a job was started despite the refusal",
			before, after)
	}
}

// Status and stop need an id, and the refusal has to say which problem it is:
// a job that never existed and one this console has forgotten are different
// situations with different answers.
func TestJobEndpointsRefuseAMissingOrUnknownId(t *testing.T) {
	withStore(t)

	rec := httptest.NewRecorder()
	handleReconSpiderStatus(rec, httptest.NewRequest(http.MethodGet,
		"/api/recon/spider/status", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status with no id = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	handleReconSpiderStop(rec, httptest.NewRequest(http.MethodPost,
		"/api/recon/spider/stop?id=crawl-nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("stop on an unknown id = %d, want 404", rec.Code)
	}
}

// With an engagement open, the method check is the one that answers — the
// repo's existing method test runs WITHOUT a store, so the gate replies 409
// first and the 405 branch is never actually reached. Asserted here so "only
// POST" is a contract rather than "not 200".
func TestStartAndStopAnswer405ToAGetWithAnEngagementOpen(t *testing.T) {
	withStore(t)
	for name, h := range map[string]http.HandlerFunc{
		"start": handleReconSpiderStart,
		"stop":  handleReconSpiderStop,
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, "/api/recon/spider/"+name+"?id=x", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s answered %d to a GET, want 405", name, rec.Code)
		}
	}
}

// If the caller hangs up, the crawl must stop. Otherwise it keeps making real
// requests at somebody's site to produce a response nobody will ever read —
// and the blocking endpoint is exactly where a client timeout does that.
func TestBlockingEndpointStopsTheCrawlWhenTheCallerGoesAway(t *testing.T) {
	withStore(t)
	settleCrawlJobs(t)

	// srv.Close after close(block), for the reason given in
	// TestTooManyCrawlJobsIsRefusedWithTheNumbers.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })

	before := runningCrawlJobs()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/api/recon/spider",
		strings.NewReader(`{"seeds":["`+srv.URL+`/"],"maxPages":5,"maxSeconds":60}`)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() { defer close(done); handleReconSpider(rec, req) }()
	time.Sleep(300 * time.Millisecond)
	cancel() // the client hangs up

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not return after the caller went away")
	}
	// The job must wind down rather than keep crawling for nobody.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if runningCrawlJobs() <= before {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("running jobs stayed at %d (was %d before): the crawl kept going after the "+
		"caller disconnected", runningCrawlJobs(), before)
}
