package main

// Crawl jobs: the same engine run, either waited for or followed.
//
// WHY A JOB AT ALL. A crawl is the one Recon action that can legitimately run
// for hours, and the console's answer to "scan it completely" used to be a
// single blocking POST. That shape fails in the way that costs the most: the
// requests have already been made against the target, and a dropped connection
// throws the entire result away with nothing to show for them. A job keeps the
// result on this side, reports progress while it runs, and can be stopped.
//
// WHAT A JOB IS NOT. It is in MEMORY. A controller restart loses every job, and
// the console says so rather than letting an operator discover it after three
// hours. Persisting a crawl mid-flight would mean writing partial results into
// the engagement store on a schedule, which is a different feature with its own
// questions about what a half-crawl in a report means.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/spider"
)

// crawlJobTTL is how long a finished job stays readable. Long enough to come
// back to a tab, short enough that a day of crawling is not held in memory.
const crawlJobTTL = 30 * time.Minute

// crawlJobMax caps concurrently tracked jobs. A crawl is heavy; letting the
// console queue an unbounded number of them is how a console becomes the thing
// that falls over.
const crawlJobMax = 8

type crawlJob struct {
	ID      string `json:"id"`
	Seeds   []string
	Mode    string // static | headless
	Via     string
	Started time.Time

	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.Mutex
	snap      spider.Snapshot
	res       *spider.Result
	err       error
	finished  time.Time
	stopAsked bool
}

var (
	crawlJobsMu sync.Mutex
	crawlJobs   = map[string]*crawlJob{}
	crawlJobSeq int
)

// startCrawlJob begins a crawl in the background and returns immediately.
func startCrawlJob(opts spider.Options, overrides []string, via, mode string) *crawlJob {
	reapCrawlJobs()

	crawlJobsMu.Lock()
	crawlJobSeq++
	id := "crawl-" + strconv.Itoa(crawlJobSeq) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	crawlJobsMu.Unlock()

	// Deliberately NOT the request's context: a job outlives the POST that
	// started it, which is the entire point. Only stop() and the crawl's own
	// budget end it.
	ctx, cancel := context.WithCancel(context.Background())
	j := &crawlJob{
		ID: id, Seeds: opts.Seeds, Mode: mode, Via: via,
		Started: time.Now(), cancel: cancel, done: make(chan struct{}),
	}
	opts.Progress = func(s spider.Snapshot) {
		j.mu.Lock()
		j.snap = s
		j.mu.Unlock()
	}

	crawlJobsMu.Lock()
	crawlJobs[id] = j
	crawlJobsMu.Unlock()

	// Audit the START as well as the end. An unbounded crawl that is still
	// running has to be visible in the log while it runs — a record written only
	// on completion says nothing about the hours in between.
	auditCrawl("spider "+mode+" started", via, opts.Seeds)

	go func() {
		defer cancel()
		res, err := spider.Crawl(ctx, opts)
		if res != nil {
			for _, o := range overrides {
				res.Notes = append(res.Notes, o)
			}
			res.Notes = append(res.Notes, "egress: "+via)
		}
		j.mu.Lock()
		j.res, j.err, j.finished = res, err, time.Now()
		// The engine's own final emit already set a Done snapshot, with the last
		// URL and the real elapsed time in it. Only synthesise one when there
		// was none — a crawl that failed before it started never emits.
		if res != nil && !j.snap.Done {
			j.snap = spider.Snapshot{
				Fetched: res.Stats.Fetched, Queued: res.Stats.Queued,
				Errors: res.Stats.Errors, Duplicates: res.Stats.Duplicates,
				Requests: res.Stats.Requests, RateLimited: res.Stats.RateLimited,
				PacedRate: res.Stats.PacedRate, Elapsed: res.Stats.Duration, Done: true,
			}
		}
		if err != nil {
			j.snap.Done = true
		}
		j.mu.Unlock()

		// Audited before done closes, so "done" means "finished and on the
		// record". Closing first let every waiter (the blocking endpoint, stop's
		// response, a test) act on a crawl whose completion was not yet in the
		// log, and left this goroutine reading auditLog after its waiter had
		// moved on. That was the controller package's -race failure: a crawl
		// test returned on done, the next test reset auditLog, and this read
		// raced the write.
		pages := 0
		if res != nil {
			pages = res.Stats.Fetched
		}
		auditCrawl("spider "+mode+" ("+strconv.Itoa(pages)+" pages)", via, opts.Seeds)
		close(j.done)
	}()
	return j
}

func auditCrawl(what, via string, seeds []string) {
	if auditLog == nil {
		return
	}
	mu.RLock()
	peer := selectedPeer
	mu.RUnlock()
	host := ""
	if len(seeds) > 0 {
		host = " seed=" + seeds[0]
	}
	auditLog.Log(audit.EventExternalTool, peer, what, "via="+via+host)
}

// stop cancels the crawl. The engine returns what it already has, with
// stoppedBy "cancelled", so stopping is not the same as losing.
func (j *crawlJob) stop() {
	j.mu.Lock()
	j.stopAsked = true
	j.mu.Unlock()
	j.cancel()
}

func (j *crawlJob) result() (*spider.Result, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.err != nil {
		return nil, j.err
	}
	if j.res == nil {
		return nil, errors.New("crawl produced no result")
	}
	return j.res, nil
}

// view is what the status endpoint returns: always the counters, and the full
// result only once there is one.
func (j *crawlJob) view(withResult bool) map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	running := j.res == nil && j.err == nil
	out := map[string]any{
		"id":        j.ID,
		"seeds":     j.Seeds,
		"mode":      j.Mode,
		"via":       j.Via,
		"running":   running,
		"stopping":  j.stopAsked && running,
		"startedAt": j.Started.UTC().Format(time.RFC3339),
		"elapsed":   time.Since(j.Started).Round(time.Second).String(),
		"progress":  j.snap,
	}
	if !j.finished.IsZero() {
		out["finishedAt"] = j.finished.UTC().Format(time.RFC3339)
		out["expiresIn"] = time.Until(j.finished.Add(crawlJobTTL)).Round(time.Second).String()
	}
	if j.err != nil {
		out["error"] = j.err.Error()
	}
	if withResult && j.res != nil {
		out["result"] = j.res
	}
	return out
}

func lookupCrawlJob(id string) (*crawlJob, bool) {
	crawlJobsMu.Lock()
	defer crawlJobsMu.Unlock()
	j, ok := crawlJobs[id]
	return j, ok
}

// reapCrawlJobs drops finished jobs past their TTL, and refuses to start a new
// one when too many are already running — with the running count named, because
// "try again later" without a number is not an answer.
func reapCrawlJobs() {
	crawlJobsMu.Lock()
	defer crawlJobsMu.Unlock()
	for id, j := range crawlJobs {
		j.mu.Lock()
		expired := !j.finished.IsZero() && time.Since(j.finished) > crawlJobTTL
		j.mu.Unlock()
		if expired {
			delete(crawlJobs, id)
		}
	}
}

func runningCrawlJobs() int {
	crawlJobsMu.Lock()
	defer crawlJobsMu.Unlock()
	n := 0
	for _, j := range crawlJobs {
		j.mu.Lock()
		if j.res == nil && j.err == nil {
			n++
		}
		j.mu.Unlock()
	}
	return n
}

// spiderPlan turns a decoded request into engine options, plus the list of
// overrides the result must report. Shared by the blocking and the job
// endpoints so a limit can never apply to one and not the other.
func spiderPlan(body spiderRequest, seeds []string, socksAddr string) (spider.Options, []string) {
	var notes []string

	maxPages := spiderMaxPagesStatic
	fullRate := spiderFullRateStatic
	defPages, defSecs := 300, 120
	if body.Headless {
		maxPages, fullRate = spiderMaxPagesHeadless, spiderFullRateHeadless
		defPages, defSecs = 60, 180
	}

	pages, secs := body.MaxPages, body.MaxSeconds
	if pages <= 0 {
		pages = defPages
	}
	if secs <= 0 {
		secs = defSecs
	}
	pages = clampInt(pages, maxPages, "pages", &notes)
	secs = clampInt(secs, spiderMaxSeconds, "seconds", &notes)

	children := body.MaxChildren
	if children > 0 {
		children = clampInt(children, spiderMaxChildren, "links per page", &notes)
	}
	conc := body.Concurrency
	if conc > 0 {
		conc = clampInt(conc, spiderMaxConcurrency, "parallel fetches", &notes)
	}

	// Pacing. An explicit rate wins over the percentage, and the percentage is
	// resolved HERE so the result can state the requests/second that was
	// actually applied rather than a percentage of something unstated.
	rate := body.RateLimit
	switch {
	case body.NoThrottle:
		rate = 0
		notes = append(notes, "pacing was switched OFF explicitly: requests left as fast as "+
			"the workers and the target allowed")
	case rate > 0:
		// taken as given
	case body.ThrottlePercent > 0:
		pct := body.ThrottlePercent
		if pct > 100 {
			pct = clampInt(pct, 100, "throttle percent", &notes)
		}
		rate = fullRate * float64(pct) / 100
		notes = append(notes, "throttle "+strconv.Itoa(pct)+"% of this mode's full rate ("+
			strconv.FormatFloat(fullRate, 'f', -1, 64)+" req/s) = "+
			strconv.FormatFloat(rate, 'f', 2, 64)+" req/s")
	}

	adapt := true
	if body.AdaptRateLimit != nil {
		adapt = *body.AdaptRateLimit
	}

	opts := spider.Options{
		Seeds:             seeds,
		MaxDepth:          body.Depth,
		MaxPages:          pages,
		MaxDuration:       time.Duration(secs) * time.Second,
		MaxChildren:       children,
		Concurrency:       conc,
		Delay:             time.Duration(body.DelayMs) * time.Millisecond,
		RateLimit:         rate,
		AdaptRateLimit:    adapt,
		Unbounded:         body.Unbounded,
		ParamValuesMatter: body.ParamValues,
		ScopeMode:         spider.ScopeMode(strings.TrimSpace(body.ScopeMode)),
		Suffixes:          body.Suffixes,
		HostPattern:       strings.TrimSpace(body.HostPattern),
		Excludes:          body.Excludes,
		IncludeOnly:       body.IncludeOnly,
		SeedFromRobots:    body.Robots,
		SubmitForms:       body.SubmitForms,
		ObeyNoFollow:      body.NoFollow,
		InsecureTLS:       body.Insecure,
		Headless:          body.Headless,
		HeadlessSettle:    time.Duration(body.HeadlessSettle) * time.Millisecond,
		ParseJS:           body.ParseJS && !body.Headless,
		Cookie:            strings.TrimSpace(body.Cookie),
		UserAgent:         strings.TrimSpace(body.UserAgent),
		SocksAddr:         socksAddr,
	}
	if body.Unbounded {
		// The engine ignores both when Unbounded is set; saying so beats having
		// an operator wonder why their 500-page cap did nothing.
		notes = append(notes, fmt.Sprintf("NO BUDGET was requested, so the page cap (%d) "+
			"and the time budget (%ds) do not apply — only Stop ends this crawl",
			pages, secs))
	}
	return opts, notes
}
