package main

// HTTP surface for the crawl/discovery tools under Recon ▸ Attack Surface and
// Recon ▸ Crawl. Everything here runs IN THIS PROCESS — no external binary is
// resolved, spawned or required.
//
//	GET  /api/recon/crawl/tools  → capabilities + egress state
//	POST /api/recon/subdomains   → passive subdomain sweep (pkg/osint)
//	POST /api/recon/spider       → crawl, optionally rendering (pkg/spider)
//
// WHAT USED TO BE HERE, AND WHY IT IS NOT. The first version shelled out to
// subfinder and katana. Taking their functionality over natively was measured
// rather than assumed:
//
//	subfinder  its value is a SOURCE LIST, so the eight sources that measurably
//	           answer without a key are implemented in pkg/osint. Live against
//	           the same domain: 25,527 unique names against subfinder's 25,542,
//	           with every source matching or exceeding subfinder's own count.
//	           The ~30 keyed sources it also has are NAMED in every result
//	           (notCovered) instead of being quietly dropped.
//	katana     its only irreplaceable feature was headless rendering, and the
//	           console already had a CDP client (pkg/tunnel). pkg/spider renders
//	           now, so katana adds nothing — importing it as a library would have
//	           cost +339 modules, measured, in a tree that vendors everything and
//	           ships vendor/ inside kitgen's source archive.
//
// THREE COSTS, never collapsed into one button:
//
//	subdomains  passive w.r.t. the TARGET (nothing reaches it) and ACTIVE w.r.t.
//	            YOU — eight third-party services learn which domain interests you.
//	spider      ACTIVE: every page is a request in the target's log.
//	+headless   ACTIVE and a different TRUST position: the target's JavaScript
//	            runs on this machine, in a browser this console started.
//
// EGRESS: direct by default, attributable to this host. `viaMesh` routes through
// an ACTIVE mesh SOCKS proxy and REFUSES when none is running — a switch that
// quietly falls back is worse than no switch.

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/osint"
	"internal/sync-mesh/pkg/spider"
)

func registerCrawlHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/recon/crawl/tools", handleCrawlTools)
	mux.HandleFunc("/api/recon/subdomains", handleReconSubdomains)
	mux.HandleFunc("/api/recon/spider", handleReconSpider)
	// The same crawl, followed instead of waited for. Three verbs, because a
	// long crawl needs all three: begin it, see where it is, and end it.
	mux.HandleFunc("/api/recon/spider/start", handleReconSpiderStart)
	mux.HandleFunc("/api/recon/spider/status", handleReconSpiderStatus)
	mux.HandleFunc("/api/recon/spider/stop", handleReconSpiderStop)
}

// POST /api/recon/spider/start → {id}. Returns as soon as the crawl is running.
func handleReconSpiderStart(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body spiderRequest
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	seeds, perr := spiderSeeds(body.Seeds)
	if perr != "" {
		writeErr(w, http.StatusBadRequest, perr)
		return
	}
	if body.Headless {
		if _, _, ok := spider.HeadlessAvailable(); !ok {
			writeErr(w, http.StatusBadRequest, headlessMissingMsg)
			return
		}
	}
	addr, via, egErr := resolveEgress(body.ViaMesh)
	if egErr != "" {
		writeErr(w, http.StatusBadRequest, egErr)
		return
	}
	if n := runningCrawlJobs(); n >= crawlJobMax {
		writeErr(w, http.StatusTooManyRequests, "there are already "+strconv.Itoa(n)+
			" crawls running on this console (the limit is "+strconv.Itoa(crawlJobMax)+
			"). Stop one first — a crawl is the heaviest thing here and queueing them "+
			"silently would make the console the thing that falls over")
		return
	}

	opts, overrides := spiderPlan(body, seeds, addr)
	mode := "static"
	if body.Headless {
		mode = "headless"
	}
	job := startCrawlJob(opts, overrides, via, mode)
	writeJSON(w, job.view(false))
}

// GET|POST /api/recon/spider/status?id=… → progress, and the result once done.
func handleReconSpiderStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	j, ok := lookupCrawlJob(id)
	if !ok {
		// Say which of the two it is: a job that never existed and one this
		// console forgot are different problems with different answers.
		writeErr(w, http.StatusNotFound, "no crawl job "+id+" on this console. Jobs live "+
			"in MEMORY only: a finished one is kept for "+crawlJobTTL.String()+
			" and a controller restart loses all of them")
		return
	}
	writeJSON(w, j.view(true))
}

// POST /api/recon/spider/stop?id=… — stops the crawl and keeps what it has.
func handleReconSpiderStop(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	j, ok := lookupCrawlJob(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no crawl job "+id+" on this console")
		return
	}
	j.stop()
	// Wait briefly for the engine to unwind, so the response can already carry
	// the partial result instead of making the caller poll for it.
	select {
	case <-j.done:
	case <-time.After(3 * time.Second):
	}
	writeJSON(w, j.view(true))
}

// headlessMissingMsg is shared so the blocking and job endpoints refuse for the
// same stated reason.
const headlessMissingMsg = "headless rendering needs a Chromium-based browser on this " +
	"host and none was found. Install Google Chrome or Chromium, or untick Headless to " +
	"crawl the HTML the server sends"

// spiderSeeds normalises and validates the seed list, returning a message
// rather than an error so both endpoints phrase the refusal identically.
func spiderSeeds(in []string) ([]string, string) {
	seeds := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
			s = "http://" + s
		}
		if _, err := url.Parse(s); err != nil {
			return nil, "not a URL: " + s
		}
		seeds = append(seeds, s)
	}
	if len(seeds) == 0 {
		return nil, "no seeds — enter one or more URLs (one per line)"
	}
	return seeds, ""
}

// meshSocksAddr returns the active mesh SOCKS listener as host:port, or "" when
// none is running. Deliberately NOT a silent fallback.
func meshSocksAddr() string {
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port == "" {
		return ""
	}
	return "127.0.0.1:" + port
}

// resolveEgress turns the request's viaMesh flag into a SOCKS address plus the
// human label that travels back in the result.
func resolveEgress(viaMesh bool) (addr, via string, errMsg string) {
	if !viaMesh {
		return "", "direct", ""
	}
	a := meshSocksAddr()
	if a == "" {
		return "", "", "viaMesh was requested but no mesh SOCKS proxy is running. " +
			"Start one first (socks start <exitPeer>) — this endpoint will not quietly " +
			"egress directly instead, because that would attribute the scan to this host " +
			"while the UI said otherwise"
	}
	return a, "socks5 " + a, ""
}

// socksClient builds an HTTP client whose connections (and therefore DNS) go
// through a SOCKS5 proxy. addr == "" yields a plain client.
func socksClient(addr string, timeout time.Duration) (*http.Client, error) {
	if addr == "" {
		return &http.Client{Timeout: timeout}, nil
	}
	d, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			if cd, ok := d.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, a)
			}
			return d.Dial(network, a)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// GET /api/recon/crawl/tools → what this console can do, and where it egresses.
// Not engagement-gated: it reports capability and touches nothing.
func handleCrawlTools(w http.ResponseWriter, r *http.Request) {
	socks := meshSocksAddr()
	browserPath, browserName, haveBrowser := spider.HeadlessAvailable()
	writeJSON(w, map[string]interface{}{
		// Native, always present. No binary to install — that is the point of
		// having taken these over.
		"subdomains": map[string]interface{}{
			"name":       "subdomains",
			"present":    true,
			"role":       "passive subdomain discovery — eight keyless sources, in-process",
			"sources":    osint.SubSourceNames(),
			"notCovered": osint.KeyedSourcesNotCovered(),
			"restGaps":   osint.SubRestGaps(),
		},
		"spider": map[string]interface{}{
			"name":     "spider",
			"present":  true,
			"role":     "in-process crawler — static HTML parsing, or real rendering with Headless",
			"restGaps": spider.RestGaps(false),
		},
		// The one capability that depends on the host: rendering needs a browser.
		"headless": map[string]interface{}{
			"name":     "headless",
			"present":  haveBrowser,
			"browser":  browserName,
			"path":     browserPath,
			"role":     "render pages in a real Chromium over CDP — reaches JavaScript-built URLs",
			"install":  "install Google Chrome or Chromium; nothing else is needed",
			"restGaps": spider.RestGaps(true),
		},
		"meshSocks":     socks,
		"meshSocksUp":   socks != "",
		"defaultEgress": "direct from this host",
	})
}

// POST /api/recon/subdomains {domain, viaMesh?, only?, skip?}
func handleReconSubdomains(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body struct {
		Domain  string   `json:"domain"`
		ViaMesh bool     `json:"viaMesh"`
		Only    []string `json:"only"`
		Skip    []string `json:"skip"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		writeErr(w, http.StatusBadRequest, "domain required")
		return
	}
	addr, via, egErr := resolveEgress(body.ViaMesh)
	if egErr != "" {
		writeErr(w, http.StatusBadRequest, egErr)
		return
	}
	client, cerr := socksClient(addr, 25*time.Second)
	if cerr != nil {
		writeErr(w, http.StatusBadRequest, "socks5 "+addr+": "+cerr.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	res, err := osint.Subdomains(ctx, domain, osint.SubOptions{
		Timeout:    25 * time.Second,
		HTTPClient: client,
		Only:       body.Only,
		Skip:       body.Skip,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res.Via = via

	// Audit: the action and the host COUNT. The result list is not logged.
	if auditLog != nil {
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		auditLog.Log(audit.EventExternalTool, peer,
			"subdomains ("+strconv.Itoa(len(res.Hosts))+" hosts)", "via="+via)
	}
	writeJSON(w, res)
}

// Ceilings the server imposes on top of whatever the UI asked for. A crawl is
// the one Recon action that keeps making requests for as long as it is allowed
// to, so the limit lives here rather than in the form.
//
// THEY CLAMP, THEY DO NOT RESET. The previous version read
// `if secs <= 0 || secs > 900 { secs = 180 }`, so asking for 901 seconds gave
// 180 — less than asking for the maximum, and nothing in the result said the
// request had been overridden. Asking for too much now yields the ceiling, and
// the ceiling is reported.
const (
	spiderMaxPagesStatic   = 50000
	spiderMaxPagesHeadless = 5000
	spiderMaxSeconds       = 6 * 3600 // both modes: the wall clock is the wall clock
	spiderMaxChildren      = 5000
	spiderMaxConcurrency   = 32
	// Default rate for the throttle slider's 100%: a ceiling for the percentage
	// to be a percentage OF. Rendering is serialised and settle-dominated, so
	// its scale is pages per second and the limit usually never binds.
	spiderFullRateStatic   = 10.0
	spiderFullRateHeadless = 2.0
)

// clampInt limits v to [0, max], recording an override so the result can say it
// happened instead of quietly handing back something smaller than was asked for.
func clampInt(v, max int, what string, notes *[]string) int {
	if v > max {
		*notes = append(*notes, "asked for "+strconv.Itoa(v)+" "+what+
			", capped at the server's ceiling of "+strconv.Itoa(max))
		return max
	}
	return v
}

// POST /api/recon/spider {seeds:[], depth?, headless?, viaMesh?, …}
// spiderRequest is the crawl request, named rather than inline because the
// blocking endpoint and the job endpoints must not drift apart: both decode
// THIS, and both go through spiderPlan below.
type spiderRequest struct {
	Seeds          []string `json:"seeds"`
	Depth          int      `json:"depth"`
	MaxPages       int      `json:"maxPages"`
	MaxSeconds     int      `json:"maxSeconds"`
	MaxChildren    int      `json:"maxChildren"`
	Concurrency    int      `json:"concurrency"`
	DelayMs        int      `json:"delayMs"`
	ScopeMode      string   `json:"scopeMode"`
	Suffixes       []string `json:"suffixes"`
	HostPattern    string   `json:"hostPattern"`
	Excludes       []string `json:"excludes"`
	IncludeOnly    []string `json:"includeOnly"`
	ParamValues    bool     `json:"paramValuesMatter"`
	Robots         bool     `json:"seedFromRobots"`
	SubmitForms    bool     `json:"submitForms"`
	NoFollow       bool     `json:"obeyNoFollow"`
	Insecure       bool     `json:"insecureTLS"`
	Headless       bool     `json:"headless"`
	HeadlessSettle int      `json:"headlessSettleMs"`
	ParseJS        bool     `json:"parseJS"`
	Cookie         string   `json:"cookie"`
	UserAgent      string   `json:"userAgent"`
	ViaMesh        bool     `json:"viaMesh"`

	// RateLimit in requests/second across the whole crawl, or
	// ThrottlePercent (1..100) as a share of this mode's full rate — the
	// form offers the percentage, the API accepts either, and an explicit
	// rate wins. NoThrottle is the deliberate "as fast as it goes", which
	// has to be asked for rather than being what an empty field means.
	RateLimit       float64 `json:"rateLimit"`
	ThrottlePercent int     `json:"throttlePercent"`
	NoThrottle      bool    `json:"noThrottle"`
	// AdaptRateLimit defaults to TRUE when the field is absent: a crawler
	// that keeps hammering a 429 collects the target's defences instead of
	// its content. A pointer so an explicit false is still honoured.
	AdaptRateLimit *bool `json:"adaptRateLimit"`
	// Unbounded lifts the page and time budgets. Honoured only for a JOB,
	// because a crawl with no end over a single blocking POST is a result
	// that any dropped connection throws away.
	Unbounded bool `json:"unbounded"`
}

func handleReconSpider(w http.ResponseWriter, r *http.Request) {
	if _, ok := storeOr409(w); !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST")
		return
	}
	var body spiderRequest

	if err := decodeBody(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	seeds, perr := spiderSeeds(body.Seeds)
	if perr != "" {
		writeErr(w, http.StatusBadRequest, perr)
		return
	}
	if body.Headless {
		if _, _, ok := spider.HeadlessAvailable(); !ok {
			writeErr(w, http.StatusBadRequest, headlessMissingMsg)
			return
		}
	}
	addr, via, egErr := resolveEgress(body.ViaMesh)
	if egErr != "" {
		writeErr(w, http.StatusBadRequest, egErr)
		return
	}

	opts, overrides := spiderPlan(body, seeds, addr)

	// The blocking endpoint runs the SAME job the async endpoints run, and waits
	// for it. One engine path, so the two cannot drift; the only difference is
	// who waits. A budget is required here — "unbounded" over a single POST is a
	// result that any dropped connection throws away, so it is refused with the
	// alternative named.
	if body.Unbounded {
		writeErr(w, http.StatusBadRequest, "a crawl with NO BUDGET cannot run on this "+
			"endpoint: it would hold one HTTP response open for hours and lose everything "+
			"if the connection dropped. Start it as a job instead "+
			"(POST /api/recon/spider/start), which reports progress and can be stopped")
		return
	}

	mode := "static"
	if body.Headless {
		mode = "headless"
	}
	job := startCrawlJob(opts, overrides, via, mode)
	select {
	case <-job.done:
	case <-r.Context().Done():
		// The caller went away: stop the crawl rather than letting it keep
		// making requests at a target for a response nobody will read.
		job.stop()
		return
	}
	res, err := job.result()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, res)
}
