package spider

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// Options tunes a crawl. The zero value is usable; every default is stated.
type Options struct {
	Seeds []string // start URLs (required)

	MaxDepth    int           // link hops from a seed; default 3
	MaxPages    int           // pages FETCHED; default 200
	MaxDuration time.Duration // wall clock; default 60s
	MaxChildren int           // links queued from ONE page; default 50
	Concurrency int           // parallel fetches; default 4
	Delay       time.Duration // per worker, between requests; default 0
	MaxBody     int64         // bytes parsed per page; default 2 MiB
	MaxJSBytes  int           // inline-script bytes scanned for URLs; default 64 KiB

	// RateLimit paces the WHOLE crawl to this many requests a second — pages,
	// bundle fetches and rendered navigations alike, because each of those is a
	// request in the target's log. Unlike Delay, which waits inside EACH worker
	// and is therefore multiplied by Concurrency, this is the number the target
	// actually sees. Zero means unpaced: a choice, not a default to stumble
	// into, and the result says which one applied.
	RateLimit float64

	// RequestTimeout bounds ONE request, start to finish. Without it the only
	// bound is the crawl's own deadline, so a single tarpit holds a worker for
	// the remainder of the crawl — and with an unbounded budget, for as long as
	// the target cares to keep the socket open. Default 20s.
	RequestTimeout time.Duration

	// AdaptRateLimit lets the crawl react when the target says it is being hit
	// too hard: honour Retry-After, halve the rate, retry the refused URL once.
	// DETECTION is unconditional and always reported; only the reaction is a
	// choice, because it changes how long the crawl takes and what it covers —
	// and an operator reading "42 pages" has to know whether the crawler slowed
	// itself down to get them.
	AdaptRateLimit bool

	// Unbounded lifts the page and time budgets completely: no page cap, and no
	// deadline of this crawl's own, so only the CALLER's context can end it.
	// Deliberately a separate flag rather than "0 means unlimited", because a 0
	// typed into a form must not be the thing that starts an endless crawl
	// against somebody else's site.
	Unbounded bool

	// Progress, when set, is called with a snapshot while the crawl RUNS — the
	// only way a caller can show anything before the end, and the reason a long
	// crawl can be followed instead of waited out. Guarantees it makes, because
	// a callback is otherwise a concurrency trap:
	//
	//	– calls are SERIALISED (one at a time, from the crawl's own goroutine),
	//	  so the callback needs no locking of its own;
	//	– it receives a VALUE, so keeping it keeps a copy and not a view into
	//	  live crawl state;
	//	– it is throttled to about once a second, plus one final call;
	//	– it must not block: the crawl waits for it.
	Progress func(Snapshot)

	// ParseJS fetches each linked JavaScript bundle and scans its TEXT for
	// endpoints — gospider's linkfinder idea, applied to the static path. It is
	// STATIC analysis: the bundle is READ, never executed, so it reaches an
	// endpoint a bundle hard-codes but not one it assembles from state at
	// runtime. Off by default (a crawl should not fetch more than it was asked
	// to); the console turns it on. Rendering does not need it — it observes what
	// the page actually requested.
	ParseJS bool
	// MaxJSFiles caps how many bundles one crawl fetches, and MaxJSFileBytes how
	// much of each is read. Both matter because a bundle is a file the operator
	// did not name, and an unbounded read of one is how a crawl becomes a
	// download.
	MaxJSFiles     int
	MaxJSFileBytes int64

	// ParamValuesMatter switches duplicate detection from "same parameter names"
	// to "same names AND values". Off by default: a crawl of ?page=1…5000 would
	// otherwise never end. On for a site where the value selects the content.
	ParamValuesMatter bool

	ScopeMode   ScopeMode
	Suffixes    []string // ScopeSuffix
	HostPattern string   // ScopeRegex
	Excludes    []string // nil ⇒ DefaultExcludes; empty non-nil ⇒ none
	IncludeOnly []string

	// SeedFromRobots reads /robots.txt and /sitemap.xml FOR PATHS. Note what that
	// is and is not: the file is used as a source of DISCOVERY, not as a rule to
	// obey — a Disallow entry names a path the owner would rather not have
	// crawled, which in an authorised assessment is a reason to look at it. This
	// is an explicit choice, stated in the result's Notes.
	SeedFromRobots bool

	ObeyNoFollow bool // skip rel=nofollow links; default false

	// SubmitForms queues discovered GET forms with their default values. POST
	// forms are NEVER submitted: a GET is a navigation, a POST changes somebody's
	// data, and a spider that does the second one is a different kind of tool.
	SubmitForms bool

	UserAgent string
	Headers   map[string]string
	Cookie    string // raw Cookie header, for an authenticated crawl

	// SocksAddr routes every request (and its DNS) through a SOCKS5 proxy — the
	// mesh's own exit via `socks start`, or Tor. Empty means DIRECT, from this
	// host, attributable to this address. Nothing is proxied by default, because
	// a default that silently routes traffic somewhere is worse than one that
	// does not.
	SocksAddr string

	InsecureTLS bool // accept any certificate; for lab targets with self-signed certs

	// Headless drives a real Chromium over CDP instead of parsing the HTML the
	// server sent, so JavaScript-built links and computed fetch() URLs become
	// visible. It is the slower, heavier and LOUDER path, and it runs the
	// target's own scripts on this machine — see headless.go.
	Headless       bool
	HeadlessSettle time.Duration // per page, after navigation; default 1500ms

	HTTPClient *http.Client // override (tests)
}

// Page is one fetched resource.
type Page struct {
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"contentType,omitempty"`
	Title       string `json:"title,omitempty"`
	Depth       int    `json:"depth"`
	From        string `json:"from,omitempty"`
	Bytes       int64  `json:"bytes"`
	Links       int    `json:"links"`
	Redirect    string `json:"redirect,omitempty"`

	// ContentHash is a short SHA-256 of the bytes that were READ — which is at
	// most MaxBody, so two pages identical up to that cap are reported as
	// identical. Computed from the stream the parser consumes anyway: no second
	// request, no extra copy.
	ContentHash string `json:"contentHash,omitempty"`
	// SameAs names the first URL that returned this exact body. It is set
	// instead of dropping the page, because a byte-identical mirror under
	// another hostname is a finding, not noise.
	SameAs string `json:"sameAs,omitempty"`
	// Variants counts the URLs that were collapsed into this one page before
	// fetching (same path, same parameter names), and VariantSample shows a few
	// so it is visible WHAT varied.
	Variants      int      `json:"variants,omitempty"`
	VariantSample []string `json:"variantSample,omitempty"`

	// Version signals, captured from THIS response so version recovery needs no
	// second request. All three are frequently absent (a proxy rewrites Server,
	// a site strips the generator meta); absent is absent, not "unknown version".
	Server    string `json:"server,omitempty"`    // Server header
	PoweredBy string `json:"poweredBy,omitempty"` // X-Powered-By header
	Generator string `json:"generator,omitempty"` // meta generator / X-Generator header
}

// Stats is the crawl's own account of itself.
type Stats struct {
	Fetched    int            `json:"fetched"`
	Queued     int            `json:"queued"`
	Duplicates int            `json:"duplicates"`
	Skipped    map[string]int `json:"skipped,omitempty"` // reason → count
	Duration   string         `json:"duration"`
	// StoppedBy is one of: complete | max-pages | time-budget | caller-deadline |
	// cancelled | all-requests-failed | all-requests-rate-limited. Anything but
	// "complete" means what you are looking at is a SAMPLE of the site.
	StoppedBy   string `json:"stoppedBy"`
	Errors      int    `json:"errors"`
	FormsFound  int    `json:"formsFound"`
	AssetsFound int    `json:"assetsFound"`
	// JSFilesParsed counts the linked bundles the static path fetched and scanned
	// for endpoints. Zero in rendering mode (which observes instead) and when
	// ParseJS is off.
	JSFilesParsed int `json:"jsFilesParsed,omitempty"`

	// Requests counts EVERY request the crawl made — pages, JavaScript bundles
	// and rendered navigations alike — because "42 pages" understates what the
	// target's access log will show. EffectiveRate is that count over the
	// elapsed time: the rate ACHIEVED, not the one configured, which is the
	// only one worth reporting after adaptation may have moved it.
	Requests      int     `json:"requests,omitempty"`
	EffectiveRate float64 `json:"effectiveRate,omitempty"`
	// PacedRate is the permitted rate at the END of the crawl (0 = unpaced), and
	// Slowdowns how often adaptation reduced it.
	PacedRate float64 `json:"pacedRate,omitempty"`
	Slowdowns int     `json:"slowdowns,omitempty"`
	// RateLimited counts the responses in which the target said it was being hit
	// too hard. See Result.RateEvents for which, and what was done.
	RateLimited int `json:"rateLimited,omitempty"`

	// DistinctBodies counts unique response bodies among the fetched pages. When
	// it is well below Fetched, the crawl found the same content under several
	// URLs (mirrored hosts, a catch-all route, soft-404s) and the page count
	// overstates how much of the site was actually seen.
	DistinctBodies int `json:"distinctBodies,omitempty"`
	// AssetsUnique counts distinct FILES among the assets, after grouping the
	// cachebuster variants of one file together.
	AssetsUnique int `json:"assetsUnique,omitempty"`
	// DuplicateTop names the biggest groups of URLs that were collapsed before
	// fetching, largest first — the account behind the Duplicates total.
	DuplicateTop []DupGroup `json:"duplicateTop,omitempty"`
}

// Result is what a crawl produced.
type Result struct {
	Seeds  []string `json:"seeds"`
	Pages  []Page   `json:"pages,omitempty"`
	Forms  []Form   `json:"forms,omitempty"`
	Assets []string `json:"assets,omitempty"`
	// AssetSource maps each asset to the resource that carried it (the page for
	// markup, the JavaScript bundle for an endpoint scraped out of one). Parallel
	// to Assets rather than replacing it so an asset stays a plain string to
	// everything that already consumes this type.
	AssetSource map[string]string `json:"assetSources,omitempty"`
	Errors      []string          `json:"errors,omitempty"`
	Stats       Stats             `json:"stats"`
	// Notes record choices the operator should know were made on their behalf.
	Notes []string `json:"notes,omitempty"`
	// AssetKinds classifies each asset URL (script, style, bucket, repo,
	// endpoint, …) so the console can group surface by what it is rather than by
	// where it was found. Parallel to Assets, not a replacement.
	AssetKinds map[string]string `json:"assetKinds,omitempty"`
	// Techs are product versions recovered from response headers, the generator
	// meta and asset filenames — the input to the VersionChecker (EOL) lookup.
	// Recovered from data the crawl already fetched; nothing here made a request.
	Techs []TechVersion `json:"techs,omitempty"`
	// Graph is a Maltego-style entity/edge view of the same result, ready to
	// render or to merge into the OSINT graph. Derived, never fetched.
	Graph *CrawlGraph `json:"graph,omitempty"`
	// RateEvents record every moment the TARGET said it was being hit too hard,
	// and what this crawl did about it. Empty means nothing said so — NOT that
	// the crawl was within the limit, because a silent limit is undetectable
	// from here (see RestGaps).
	RateEvents []RateEvent `json:"rateEvents,omitempty"`
	// AssetGroups maps one asset to the other URLs that are the SAME FILE behind
	// a different cachebuster (app.js?v=7 and app.js?v=8). Parallel to Assets,
	// which keeps every URL exactly as the markup gave it — the console shows
	// one row with a count and can expand it.
	AssetGroups map[string][]string `json:"assetGroups,omitempty"`
	// RestGaps is what this crawler does NOT do. Shipped with the result rather
	// than left in documentation, because an empty crawl of a single-page app
	// otherwise looks like a finished one.
	RestGaps []string `json:"restGaps,omitempty"`
}

// RestGaps is the honest boundary of this crawler, as data. headless selects the
// variant that applies: the JavaScript gap closes in headless mode and is
// replaced by a different, larger cost, so one fixed list would be wrong in both
// directions.
func RestGaps(headless ...bool) []string {
	hl := len(headless) > 0 && headless[0]
	first := "NO JavaScript is executed in this mode. The HTML the server sent is " +
		"parsed, and (when Parse linked JavaScript is on) each linked bundle is " +
		"fetched and scanned as TEXT for URLs — which reaches an endpoint a bundle " +
		"hard-codes, but NOT one a framework assembles at runtime from state, so a " +
		"single-page application can still yield its shell and little else. Tick " +
		"Headless to render instead."
	if hl {
		first = "HEADLESS: the target's own JavaScript RAN on this machine, inside a " +
			"browser this console started. Every script on every page executed with " +
			"whatever it wanted to do — a materially different trust position from " +
			"parsing HTML, and the reason this is not the default."
	}
	out := []string{first}
	if hl {
		out = append(out,
			"HTTP status codes come from the browser's OWN network events, correlated to "+
				"each navigation's Document response. A status of 0 means no such response "+
				"was observed — a navigation served from cache, or one that produced none — "+
				"not that the request failed.",
			"Rendering is SERIALISED — one browser, one tab. A headless crawl of 300 "+
				"pages takes roughly 300 × (load + settle), so budget the time or lower "+
				"the page count.",
			"A rate limit paces NAVIGATIONS here, not requests. One navigation drags "+
				"every subresource of the page with it, so the target's access log shows "+
				"many more requests than the configured rate.",
			"The settle delay is a guess, not a signal. A page still loading when the "+
				"delay expires is extracted half-rendered, and nothing says so.")
	}
	return append(out,
		"POST forms are never submitted. Their action, method and fields are "+
			"reported; submitting them would change data.",
		"Duplicate detection ignores query-parameter VALUES by default, so a site "+
			"where the value selects the content is under-crawled. ParamValuesMatter "+
			"turns that off and makes the crawl much larger.",
		"No authentication flow. A Cookie header can be supplied, but nothing logs "+
			"in, refreshes a token, or re-authenticates when the session expires "+
			"mid-crawl — the remaining pages are then crawled anonymously.",
		"robots.txt and sitemap.xml are read for PATHS, not obeyed. In an "+
			"authorised assessment that is the point; outside one it is not — and a "+
			"politely paced crawl that ignores Disallow is still not a polite one.",
		"A SILENT rate limit is invisible here. Only what the server states is read: "+
			"429, a 503 that carries Retry-After, and RateLimit-* headers. A tarpit, a "+
			"shadowban or slowly poisoned responses look like a slow site, so an EMPTY "+
			"rate-limit list means nothing said so — not that the crawl stayed within "+
			"the limit.",
		"Identical pages are found by an EXACT hash of the bytes that were read (at "+
			"most MaxBody). A near-duplicate — same template, different content — is "+
			"not found, and a page carrying a timestamp, CSRF token or rotating advert "+
			"differs on every request, so a mirror that is not byte-identical is "+
			"missed. In rendering mode the hash covers the rendered DOM, which varies "+
			"far more.",
		"No WebSocket, gRPC or GraphQL introspection. A GraphQL endpoint is "+
			"recorded as one URL, not explored.",
	)
}

func (o *Options) applyDefaults() {
	if o.MaxDepth <= 0 {
		o.MaxDepth = 3
	}
	if o.Unbounded {
		// No page cap. MaxInt rather than a flag threaded through the wave loop:
		// the comparison is the same one, and the budget line reports Unbounded
		// separately so nothing shows "2147483647 pages" to an operator.
		o.MaxPages = math.MaxInt
	}
	if o.MaxPages <= 0 {
		o.MaxPages = 200
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = 60 * time.Second
	}
	if o.MaxChildren <= 0 {
		o.MaxChildren = 50
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 2 << 20
	}
	if o.MaxJSBytes <= 0 {
		o.MaxJSBytes = 64 << 10
	}
	if o.MaxJSFiles <= 0 {
		o.MaxJSFiles = 25
	}
	if o.MaxJSFileBytes <= 0 {
		o.MaxJSFileBytes = 1 << 20
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = 20 * time.Second
	}
	if o.UserAgent == "" {
		// Neutral and common. No framework attribution (OPSEC) — and not a
		// scanner's default string either, which is the first thing a WAF rule
		// keys on.
		o.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	}
}

// buildClient returns an HTTP client that does NOT follow redirects — a redirect
// is recorded as an edge and its target is queued like any other link, so the
// crawl graph shows the hop instead of hiding it.
func buildClient(o *Options) (*http.Client, error) {
	if o.HTTPClient != nil {
		return o.HTTPClient, nil
	}
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConnsPerHost: o.Concurrency,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.InsecureTLS}, // #nosec G402 — operator choice, lab targets
		DisableCompression:  false,
	}
	if o.SocksAddr != "" {
		d, err := proxy.SOCKS5("tcp", o.SocksAddr, nil, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("socks5 %s: %w", o.SocksAddr, err)
		}
		// DialContext through the proxy, so DNS is resolved at the EXIT and the
		// crawl does not leak the target name to this host's resolver.
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cd, ok := d.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return d.Dial(network, addr)
		}
	}
	return &http.Client{
		Transport: tr,
		// One request, not the whole crawl: see Options.RequestTimeout.
		Timeout: o.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// stopReason turns a finished context into the reason the crawl stopped. The
// three cases were all reported as "budget" before, which left an operator
// unable to tell a crawl they cancelled from one that ran out of time — and
// `cancelled` was documented in Stats but never actually set.
func stopReason(ctx context.Context, elapsed, budget time.Duration) string {
	switch {
	case ctx.Err() == nil:
		return ""
	case errors.Is(ctx.Err(), context.Canceled):
		return "cancelled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		// Ours, or the caller's? The engine imposes MaxDuration on top of
		// whatever the caller gave it, so a deadline that fires before the
		// budget is spent belongs to the caller and says something different.
		if elapsed+100*time.Millisecond >= budget {
			return "time-budget"
		}
		return "caller-deadline"
	}
	return "cancelled"
}

// Snapshot is a crawl IN PROGRESS: enough to show what it is doing, and
// deliberately not the result. It carries counters rather than pages, because a
// progress callback that hands out the growing page slice hands out a race.
type Snapshot struct {
	Fetched     int     `json:"fetched"`
	Queued      int     `json:"queued"`
	Errors      int     `json:"errors"`
	Duplicates  int     `json:"duplicates"`
	Requests    int     `json:"requests"`
	RateLimited int     `json:"rateLimited,omitempty"`
	PacedRate   float64 `json:"pacedRate,omitempty"`
	Elapsed     string  `json:"elapsed"`
	// LastURL is the most recently fetched page, so a UI can show movement even
	// while the counters sit still (a slow page, or a honoured Retry-After).
	LastURL string `json:"lastUrl,omitempty"`
	// Done marks the final call, after the crawl has stopped.
	Done bool `json:"done,omitempty"`
}

type item struct {
	url   string
	depth int
	from  string
	// retried marks the one extra attempt a rate-limited URL gets, so a target
	// that refuses everything cannot turn the frontier into a loop.
	retried bool
}

// errRateLimited means the request was REFUSED by a rate limit: it is neither a
// page (its body is not content) nor a crawl error (nothing is broken), so it
// travels as its own signal and the URL gets one more attempt.
var errRateLimited = errors.New("refused by a rate limit")

// Crawl walks the seeds breadth-first within the configured budgets and returns
// what it saw plus an account of what it refused to do.
func Crawl(ctx context.Context, o Options) (*Result, error) {
	o.applyDefaults()
	if len(o.Seeds) == 0 {
		return nil, fmt.Errorf("no seeds")
	}
	seeds := make([]string, 0, len(o.Seeds))
	for _, s := range o.Seeds {
		c, err := Canonical(s)
		if err != nil {
			return nil, fmt.Errorf("seed %q: %w", s, err)
		}
		seeds = append(seeds, c)
	}
	scope, err := NewScope(o.ScopeMode, seeds, o.Suffixes, o.Excludes, o.IncludeOnly, o.HostPattern)
	if err != nil {
		return nil, err
	}
	client, err := buildClient(&o)
	if err != nil {
		return nil, err
	}

	res := &Result{Seeds: seeds, Stats: Stats{Skipped: map[string]int{}}, RestGaps: RestGaps(o.Headless)}
	if o.SocksAddr != "" {
		res.Notes = append(res.Notes, "every request and its DNS went through SOCKS5 "+o.SocksAddr+
			" — the target saw the exit's address, not this host's")
	} else {
		res.Notes = append(res.Notes, "DIRECT from this host: the target's logs carry THIS machine's "+
			"address. Route through the mesh (socks start) to change that")
	}
	if !o.ParamValuesMatter {
		res.Notes = append(res.Notes, "duplicate detection ignored query-parameter VALUES, so "+
			"?id=1 and ?id=2 counted as one page")
	}
	if o.SubmitForms {
		res.Notes = append(res.Notes, "GET forms were submitted with their default values; POST forms were not")
	}
	if o.ParseJS && !o.Headless {
		res.Notes = append(res.Notes, "linked JavaScript bundles are fetched and scanned as TEXT for "+
			"endpoints (static analysis, nothing executed): at most "+strconv.Itoa(o.MaxJSFiles)+
			" files, "+strconv.FormatInt(o.MaxJSFileBytes, 10)+" bytes each")
	}

	// Headless: one browser for the whole crawl. Launching one per page would
	// cost a process start each time and throw away every cookie the site set.
	var hs *headlessSession
	if o.Headless {
		var herr error
		hs, herr = startHeadless(ctx, &o)
		if herr != nil {
			return nil, herr
		}
		defer hs.Close()
		res.Notes = append(res.Notes, "HEADLESS: a real Chromium rendered every page, so the "+
			"target's own JavaScript RAN on this machine \u2014 a different trust position from "+
			"parsing HTML. Links the scripts built are included, as are the URLs the pages "+
			"actually requested (observed, not parsed)")
		// Serialised: one browser, one tab. A concurrent crawl would need a
		// target per page and would multiply the memory a rendering browser uses.
		o.Concurrency = 1
	}

	start := time.Now()
	// Unbounded means NO deadline of our own: the caller's context is then the
	// only thing that can end this crawl, which is why the API only honours it
	// for a job that has a stop button. Wrapping with a 100-year deadline would
	// have been the lazy version and would have printed one in every result.
	if !o.Unbounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, start.Add(o.MaxDuration))
		defer cancel()
	}

	var (
		mu       sync.Mutex
		seen     = map[string]*dupGroup{} // by fingerprint; the group counts what collapsed into it
		frontier []item
		assets   = map[string]bool{}
		fetched  int
		stopped  string
	)

	// One bundle parser for the whole crawl: shared across pages so a bundle
	// referenced everywhere is fetched once. Only the static path uses it —
	// rendering observes what the page actually requested instead.
	var jp *jsParser
	if o.ParseJS && !o.Headless {
		jp = &jsParser{seen: map[string]bool{}}
	}

	// One gate for the whole crawl, shared by every worker and every fetch
	// path. nil when the operator asked for no pacing, which the result states
	// rather than leaving to be inferred from a missing number.
	pc := newPacer(o.RateLimit, o.AdaptRateLimit)

	// Progress, throttled. Called from THIS goroutine only (the merge phase runs
	// after every worker in a wave has finished), so the callback is serialised
	// by construction rather than by a promise.
	var (
		lastEmit time.Time
		lastURL  string
	)
	emit := func(done bool) {
		if o.Progress == nil {
			return
		}
		now := time.Now()
		if !done && now.Sub(lastEmit) < time.Second {
			return
		}
		lastEmit = now
		granted, _, _, _ := pc.th.stats()
		o.Progress(Snapshot{
			Fetched:     fetched,
			Queued:      res.Stats.Queued,
			Errors:      res.Stats.Errors,
			Duplicates:  res.Stats.Duplicates,
			Requests:    granted,
			RateLimited: pc.hitCount(),
			PacedRate:   math.Round(pc.th.rate()*100) / 100,
			Elapsed:     time.Since(start).Round(time.Millisecond).String(),
			LastURL:     lastURL,
			Done:        done,
		})
	}

	enqueue := func(raw string, depth int, from string) {
		if depth > o.MaxDepth {
			res.Stats.Skipped["deeper than max-depth"]++
			return
		}
		v := scope.Check(raw)
		if !v.Allowed {
			res.Stats.Skipped[v.Reason]++
			// A published link the crawl may not FOLLOW is still surface: a
			// source repository or an object-storage bucket named in the markup
			// is precisely what this crawl exists to surface. Record those (and
			// only those) as assets, so they are classified and reach the graph
			// instead of vanishing into a skipped count. Guarded by the same
			// assets set as page assets, so a URL is recorded once.
			if from != "" {
				if k := ClassifyURL(raw); k == ClassRepo || k == ClassBucket {
					if !assets[raw] {
						assets[raw] = true
						res.Assets = append(res.Assets, raw)
						if res.AssetSource == nil {
							res.AssetSource = map[string]string{}
						}
						res.AssetSource[raw] = from
					}
				}
			}
			return
		}
		fp := Fingerprint(raw, o.ParamValuesMatter)
		if g := seen[fp]; g != nil {
			// Not fetched, and now attributable: the group records WHICH page
			// absorbed this URL, so the total stops being a mystery number.
			g.add(raw)
			res.Stats.Duplicates++
			return
		}
		seen[fp] = &dupGroup{canonical: raw}
		frontier = append(frontier, item{url: raw, depth: depth, from: from})
		res.Stats.Queued++
	}

	for _, s := range seeds {
		enqueue(s, 0, "")
	}
	if o.SeedFromRobots {
		res.Notes = append(res.Notes, "robots.txt and sitemap.xml were read as a source of PATHS, not obeyed")
		for _, s := range seeds {
			for _, p := range discoverFromRobots(ctx, client, &o, s) {
				enqueue(p, 1, "robots/sitemap")
			}
		}
	}

	// Breadth-first in waves: each wave is the current frontier, fetched with
	// Concurrency workers, and everything it finds becomes the next wave. A plain
	// shared queue would let one deep branch exhaust the page budget before the
	// rest of the site is seen at depth 1.
	for len(frontier) > 0 {
		if ctx.Err() != nil {
			stopped = stopReason(ctx, time.Since(start), o.MaxDuration)
			break
		}
		if fetched >= o.MaxPages {
			stopped = "max-pages"
			break
		}
		wave := frontier
		frontier = nil
		if n := o.MaxPages - fetched; len(wave) > n {
			// Keep the budget exact rather than overshooting by a wave.
			for _, it := range wave[n:] {
				_ = it
				res.Stats.Skipped["over max-pages"]++
			}
			wave = wave[:n]
		}

		type found struct {
			page Page
			ex   *extracted
			err  string
			// requeue carries a URL whose request was refused by a rate limit
			// and which has not had its second chance yet; limitedDrop marks the
			// one that has.
			requeue     *item
			limitedDrop string
		}
		results := make([]found, len(wave))
		sem := make(chan struct{}, o.Concurrency)
		var wg sync.WaitGroup
		for i, it := range wave {
			wg.Add(1)
			go func(i int, it item) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if o.Delay > 0 {
					select {
					case <-time.After(o.Delay):
					case <-ctx.Done():
						return
					}
				}
				var (
					p    Page
					ex   *extracted
					ferr error
				)
				if hs != nil {
					p, ex, ferr = hs.fetchHeadless(ctx, &o, it, pc)
				} else {
					p, ex, ferr = fetchOne(ctx, client, &o, it, jp, pc)
				}
				if ferr != nil {
					if errors.Is(ferr, errRateLimited) {
						// The pacer already waited and reduced the rate. One
						// more attempt, then the URL is reported as not
						// fetched rather than retried forever.
						if it.retried {
							results[i] = found{limitedDrop: it.url}
						} else {
							next := it
							next.retried = true
							results[i] = found{requeue: &next}
						}
						return
					}
					results[i] = found{err: it.url + ": " + ferr.Error()}
					return
				}
				results[i] = found{page: p, ex: ex}
			}(i, it)
		}
		wg.Wait()

		mu.Lock()
		for _, f := range results {
			if f.requeue != nil {
				// Back onto the frontier, bypassing the duplicate set on
				// purpose: this URL was never fetched, so it is not a duplicate
				// of anything.
				frontier = append(frontier, *f.requeue)
				continue
			}
			if f.limitedDrop != "" {
				res.Stats.Skipped["refused twice by a rate limit"]++
				continue
			}
			if f.err != "" {
				res.Errors = append(res.Errors, f.err)
				res.Stats.Errors++
				continue
			}
			if f.page.URL == "" {
				continue // cancelled before it ran
			}
			fetched++
			res.Pages = append(res.Pages, f.page)
			lastURL = f.page.URL
			emit(false)
			if f.ex == nil {
				continue
			}
			for _, a := range f.ex.Assets {
				if !assets[a] {
					assets[a] = true
					res.Assets = append(res.Assets, a)
					if src := f.ex.AssetSource[a]; src != "" {
						if res.AssetSource == nil {
							res.AssetSource = map[string]string{}
						}
						res.AssetSource[a] = src
					}
				}
			}
			res.Forms = append(res.Forms, f.ex.Forms...)
			// Cap the fan-out from ONE page: a listing with 4000 links must not
			// be able to consume the whole remaining budget by itself.
			links := f.ex.Links
			if len(links) > o.MaxChildren {
				res.Stats.Skipped["over max-children on one page"] += len(links) - o.MaxChildren
				links = links[:o.MaxChildren]
			}
			for _, l := range links {
				if o.ObeyNoFollow && f.ex.NoFollow[l] {
					res.Stats.Skipped["rel=nofollow"]++
					continue
				}
				enqueue(l, f.page.Depth+1, f.page.URL)
			}
			if f.page.Redirect != "" {
				enqueue(f.page.Redirect, f.page.Depth+1, f.page.URL)
			}
			if o.SubmitForms {
				for _, fm := range f.ex.Forms {
					if u := getFormURL(fm); u != "" {
						enqueue(u, f.page.Depth+1, f.page.URL)
					}
				}
			}
		}
		mu.Unlock()
	}

	if stopped == "" {
		if stopped = stopReason(ctx, time.Since(start), o.MaxDuration); stopped == "" {
			stopped = "complete"
		}
	}
	// Taken before the zero-page checks below, because one of them asks whether
	// everything was refused.
	rateEvents, rateHits := pc.snapshot()
	// A crawl that fetched NOTHING because every request failed is not a crawl
	// that completed — reporting "complete" beside "0 pages" is exactly the
	// cryptic result that makes an operator think the site is empty when in fact
	// the target was never reached. Say which it was.
	if fetched == 0 && res.Stats.Errors > 0 {
		stopped = "all-requests-failed"
		res.Notes = append(res.Notes, "NOTHING was fetched: every one of the "+
			strconv.Itoa(res.Stats.Errors)+" request(s) failed (unreachable host, refused "+
			"connection, or a scope/seed problem). \"0 pages\" here means the crawl never "+
			"started, not that the target is empty.")
	}
	// The same rule for the other way of fetching nothing: every request was
	// REFUSED rather than failed. "complete" beside "0 pages" would read as an
	// empty site when the truth is that the target would not serve this crawl.
	if fetched == 0 && res.Stats.Errors == 0 && rateHits > 0 {
		stopped = "all-requests-rate-limited"
		res.Notes = append(res.Notes, "NOTHING was fetched: every request was REFUSED by the "+
			"target's rate limiting (429/503), including the one retry each URL was given. "+
			"\"0 pages\" here means the target declined to serve this crawl, not that it is "+
			"empty — lower the rate and try again.")
	}
	res.Stats.Fetched = fetched
	res.Stats.FormsFound = len(res.Forms)
	res.Stats.AssetsFound = len(res.Assets)
	res.Stats.JSFilesParsed = jp.count()
	elapsed := time.Since(start)
	res.Stats.Duration = elapsed.Round(time.Millisecond).String()
	res.Stats.StoppedBy = stopped
	// What the gate actually did. The rate is reported as MEASURED because the
	// configured one says nothing once adaptation has moved it — and because a
	// target that answers slowly holds the crawl below its limit anyway.
	granted, waited, slowdowns, adapted := pc.th.stats()
	res.Stats.Requests = granted
	// A rate needs a window to be a rate. Two requests in 1.6 ms is
	// arithmetically 1223/s and tells nobody anything, so below a second the
	// figure is withheld rather than printed as something that looks measured.
	measurable := elapsed >= time.Second
	if measurable {
		res.Stats.EffectiveRate = math.Round(float64(granted)/elapsed.Seconds()*100) / 100
	}
	res.Stats.PacedRate = math.Round(pc.th.rate()*100) / 100
	res.Stats.Slowdowns = slowdowns
	res.RateEvents, res.Stats.RateLimited = rateEvents, rateHits
	if res.Stats.RateLimited > 0 {
		if o.AdaptRateLimit {
			res.Notes = append(res.Notes, "RATE LIMITED "+strconv.Itoa(res.Stats.RateLimited)+
				" time(s) by the target, and this crawl ADAPTED: it honoured Retry-After, "+
				"reduced its rate and retried each refused URL once. What you see was "+
				"therefore collected at a rate the crawler chose, not the one configured — "+
				"see the rate-limit events for each decision")
		} else {
			res.Notes = append(res.Notes, "RATE LIMITED "+strconv.Itoa(res.Stats.RateLimited)+
				" time(s) by the target and adaptation was OFF: the crawl kept its rate and "+
				"retried nothing. Those refusals are recorded below AS PAGES, with status 429 "+
				"or 503 — they are the target's defences, not its content, so treat their "+
				"titles and bodies as such")
		}
	}
	achieved := "too short to measure a rate"
	if measurable {
		achieved = strconv.FormatFloat(res.Stats.EffectiveRate, 'f', -1, 64) + "/s achieved"
	}
	if o.Unbounded {
		res.Notes = append(res.Notes, "NO BUDGET: this crawl had no page cap and no deadline "+
			"of its own. It ran until the site was exhausted, until it was stopped, or until "+
			"the caller went away — and every page of it was a request in the target's log")
	}
	switch {
	case res.Stats.PacedRate > 0:
		n := "paced to " + strconv.FormatFloat(res.Stats.PacedRate, 'f', -1, 64) +
			" request(s)/second across the whole crawl (not per worker); " +
			strconv.Itoa(granted) + " request(s) made, " + achieved +
			", " + waited.Round(time.Millisecond).String() + " spent waiting at the gate"
		if adapted {
			n += " — the RATE WAS CHANGED during this crawl by rate-limit adaptation"
		}
		res.Notes = append(res.Notes, n)
	default:
		res.Notes = append(res.Notes, "NO pacing: requests left as fast as "+
			strconv.Itoa(o.Concurrency)+" worker(s) and the target's own latency allowed ("+
			strconv.Itoa(granted)+" request(s), "+achieved+")")
	}
	sort.Strings(res.Assets)
	if len(res.Stats.Skipped) == 0 {
		res.Stats.Skipped = nil
	}
	// Derived views over what was fetched: classification and recovered product
	// versions, then the graph they compose. Pure work — no request is made
	// here, so this adds no surface and no delay beyond a few regex passes.
	if len(res.Assets) > 0 {
		res.AssetKinds = make(map[string]string, len(res.Assets))
		for _, a := range res.Assets {
			res.AssetKinds[a] = string(ClassifyURL(a))
		}
	}

	// ── Duplicates: counted and grouped, never discarded (see dedup.go) ──────
	//
	// URL variants collapsed before fetching, attached to the page that
	// absorbed them so the total is attributable.
	for i := range res.Pages {
		if g := seen[Fingerprint(res.Pages[i].URL, o.ParamValuesMatter)]; g != nil && g.count > 0 {
			res.Pages[i].Variants = g.count
			res.Pages[i].VariantSample = g.sample
		}
	}
	res.Stats.DuplicateTop = topDupGroups(seen, 10)
	// Identical bodies under different URLs. The FIRST page with a given body
	// keeps no marker; every later one points at it, so the mirror is visible
	// as a relationship rather than removed as noise.
	bodies := make(map[string]string, len(res.Pages))
	for i := range res.Pages {
		h := res.Pages[i].ContentHash
		if h == "" {
			continue
		}
		if first, ok := bodies[h]; ok {
			res.Pages[i].SameAs = first
			continue
		}
		bodies[h] = res.Pages[i].URL
	}
	res.Stats.DistinctBodies = len(bodies)
	res.AssetGroups, res.Stats.AssetsUnique = groupAssets(res.Assets)
	if n := res.Stats.Fetched - res.Stats.DistinctBodies; n > 0 && res.Stats.DistinctBodies > 0 {
		res.Notes = append(res.Notes, strconv.Itoa(n)+" of the "+strconv.Itoa(res.Stats.Fetched)+
			" page(s) returned a body IDENTICAL to another URL's (see sameAs) — mirrored "+
			"hosts, a catch-all route, or soft-404s. They are kept, not dropped: a "+
			"byte-identical copy under another URL is a finding")
	}

	res.Techs = extractTech(res.Pages, res.Assets)
	res.Graph = BuildGraph(res)
	// One last call, so a follower sees the final counters and knows it is over
	// rather than inferring it from a poll that stops changing.
	emit(true)
	return res, nil
}

// jsParser fetches each linked JavaScript bundle at MOST ONCE across a whole
// crawl and scans its text for URLs. A bundle is commonly referenced by every
// page (a framework's app.js), so the seen-set — not the per-page calls — is what
// keeps the cost proportional to the number of distinct bundles rather than to
// the number of pages.
type jsParser struct {
	mu      sync.Mutex
	seen    map[string]bool
	fetched int
}

func (jp *jsParser) count() int {
	if jp == nil {
		return 0
	}
	jp.mu.Lock()
	defer jp.mu.Unlock()
	return jp.fetched
}

// staticAssetExts are extensions that name a FILE rather than a navigable
// resource. Used to decide whether a URL recovered from a bundle (or observed in
// headless mode) is queued as a page or merely recorded. It exists because the
// alternative — treating every URL found in script text as a page — would fetch
// fonts and source maps as documents and would make the "no asset is fetched as
// a page" guarantee in the tests false.
var staticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".ogg": true, ".mp3": true, ".wav": true,
}

// looksLikeStaticAsset reports whether a URL's path ends in a file extension
// that names an asset. It reads the PATH, not the whole URL, so a query string
// like ?v=2 does not hide the extension.
func looksLikeStaticAsset(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	for ext := range staticAssetExts {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// parseJSBundles fetches the JavaScript bundles a page linked and scans their
// text for URLs, adding what it finds to ex.Links (navigable) or ex.Assets
// (files). It is STATIC analysis — the bundle is read, not executed — and it is
// bounded by MaxJSFiles and MaxJSFileBytes. It must never make a bundle look like
// a page: a .js URL is recorded as an asset and skipped, never queued.
func parseJSBundles(ctx context.Context, c *http.Client, o *Options, jp *jsParser, ex *extracted, pc *pacer) {
	if jp == nil || !o.ParseJS || ex == nil {
		return
	}
	// Snapshot first: addExtractedAsset below appends to ex.Assets.
	scripts := make([]string, 0, 4)
	for _, a := range ex.Assets {
		if looksLikeStaticAsset(a) && strings.Contains(strings.ToLower(a), ".js") {
			scripts = append(scripts, a)
		}
	}
	for _, js := range scripts {
		jp.mu.Lock()
		if jp.fetched >= o.MaxJSFiles || jp.seen[js] {
			jp.mu.Unlock()
			continue
		}
		jp.seen[js] = true
		jp.fetched++
		jp.mu.Unlock()

		text, err := fetchJS(ctx, c, o, js, pc)
		if err != nil || text == "" {
			continue
		}
		jsBase, perr := url.Parse(js)
		if perr != nil {
			continue
		}
		for _, m := range jsURL.FindAllStringSubmatch(text, 500) {
			u := Resolve(jsBase, m[1])
			if u == "" || u == js {
				continue
			}
			if looksLikeStaticAsset(u) {
				addExtractedAsset(ex, u, js)
			} else {
				addExtractedLink(ex, u)
			}
		}
	}
}

// fetchJS retrieves one bundle's text, capped at MaxJSFileBytes. An error status
// is not an error to report: a missing bundle is a fact about the site, not a
// crawl failure, and returning "" makes the caller skip it.
func fetchJS(ctx context.Context, c *http.Client, o *Options, js string, pc *pacer) (string, error) {
	// A bundle is a request in the target's log like any other, so it is paced.
	if err := pc.wait(ctx); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, js, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", o.UserAgent)
	req.Header.Set("Accept", "application/javascript,text/javascript,*/*;q=0.8")
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	if o.Cookie != "" {
		req.Header.Set("Cookie", o.Cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, o.MaxJSFileBytes))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// fetchOne retrieves one URL and, for HTML, extracts its links and forms.
func fetchOne(ctx context.Context, c *http.Client, o *Options, it item, jp *jsParser, pc *pacer) (Page, *extracted, error) {
	// The gate is here rather than in the caller so no request path can skip
	// it: pages, bundles and navigations all pass through their own fetch.
	if err := pc.wait(ctx); err != nil {
		return Page{}, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, it.url, nil)
	if err != nil {
		return Page{}, nil, err
	}
	req.Header.Set("User-Agent", o.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	if o.Cookie != "" {
		req.Header.Set("Cookie", o.Cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		return Page{}, nil, err
	}
	defer resp.Body.Close()

	// Ask about this response BEFORE deciding what the page is. A refusal is not
	// content — recording a 429's body as the page is how a crawl reports the
	// target's defences as if they were the site — and a warning header is worth
	// keeping even when the response itself succeeded.
	if pc.observe(it.url, resp.StatusCode, resp.Header) {
		return Page{}, nil, errRateLimited
	}

	p := Page{
		URL:         it.url,
		Status:      resp.StatusCode,
		ContentType: strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]),
		Depth:       it.depth,
		From:        it.from,
		Server:      strings.TrimSpace(resp.Header.Get("Server")),
		PoweredBy:   strings.TrimSpace(resp.Header.Get("X-Powered-By")),
		Generator:   strings.TrimSpace(resp.Header.Get("X-Generator")),
	}
	// The client does not follow redirects, so record the hop and let the normal
	// scope/duplicate rules decide about the target.
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if base, perr := url.Parse(it.url); perr == nil {
			p.Redirect = Resolve(base, loc)
		}
	}

	limited := io.LimitReader(resp.Body, o.MaxBody)
	// Hash what is read, on the way past. The parser streams the body already,
	// so this costs a hash state and nothing else — and it is what turns "two
	// pages" into "one page served under two URLs".
	sum := sha256.New()
	if !strings.Contains(p.ContentType, "html") && !strings.Contains(p.ContentType, "xml") {
		// Not markup: count the bytes, parse nothing. Fetching a 400 MB video to
		// look for links in it is how a crawl becomes a denial of service.
		n, _ := io.Copy(sum, limited)
		p.Bytes = n
		p.ContentHash = shortHash(sum)
		return p, &extracted{}, nil
	}
	counted := &countingReader{r: io.TeeReader(limited, sum)}
	base, _ := url.Parse(it.url)
	ex, perr := extractHTML(base, counted, o.MaxJSBytes)
	p.Bytes = counted.n
	p.ContentHash = shortHash(sum)
	if perr != nil {
		return p, &extracted{}, nil // a broken document is a page, not an error
	}
	p.Title = ex.Title
	// A meta generator is a stronger signal than the X-Generator header and is
	// where WordPress/Drupal actually leak a version, so it wins when present.
	if ex.Generator != "" {
		p.Generator = ex.Generator
	}
	// gospider-style: read the linked bundles as TEXT and treat what they name
	// as discovered surface. Done before the link count so the number the UI
	// shows includes what the bundles yielded.
	parseJSBundles(ctx, c, o, jp, ex, pc)
	p.Links = len(ex.Links)
	return p, ex, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

// shortHash renders a body digest at 16 hex characters: long enough that a
// collision is not a practical concern for one crawl's pages, short enough to
// read in a table and to carry in a graph node.
func shortHash(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

// getFormURL turns a GET form into the URL a browser would request. Returns ""
// for anything else — POST forms are never submitted.
func getFormURL(f Form) string {
	if !strings.EqualFold(f.Method, "GET") || f.Action == "" {
		return ""
	}
	u, err := url.Parse(f.Action)
	if err != nil {
		return ""
	}
	q := u.Query()
	for _, fl := range f.Fields {
		if fl.Name == "" || fl.Type == "submit" || fl.Type == "button" || fl.Type == "password" {
			continue
		}
		q.Set(fl.Name, fl.Value)
	}
	u.RawQuery = q.Encode()
	c, err := Canonical(u.String())
	if err != nil {
		return ""
	}
	return c
}
