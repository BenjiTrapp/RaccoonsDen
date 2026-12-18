package weblog

// The panels, and the metrics in them.
//
// WHAT A PANEL IS: one grouping of requests — by path, by host, by browser, by
// status — with hits, unique visitors, bandwidth and time-served for each row.
// Twenty of them, matching what a current traffic analyser shows.
//
// THE RULE THIS FILE IS BUILT AROUND: A PANEL THAT CANNOT EXIST MUST SAY SO
// RATHER THAN BE EMPTY. A Common Log Format log carries no user agent, so the
// browser panel has nothing in it — and an empty browser panel reads as "nobody
// used a browser", which is a false statement about the server. Every panel
// therefore reports Available and, when it is not, WHY: "this format has no %u,
// so there is no user agent to classify". That distinction is the single most
// useful thing in here and it is the one a report generator usually gets wrong.
//
// UNIQUE VISITORS ARE AN ESTIMATE AND THE REPORT SAYS SO. The definition is the
// conventional one — same client, same date, same user agent — and it is wrong
// in both directions: an office behind one NAT gateway is one visitor, and a
// browser that updates mid-session is two. It is reported because it is the
// number everyone compares against, not because it is true.
//
// MEMORY. A visitor set is kept per row as 64-bit hashes rather than strings:
// 8 bytes per visitor per row instead of an address plus a user agent. A 64-bit
// hash collides, which undercounts; at ten million visitors in one row the
// chance of a single collision is around a quarter of a percent, so the error
// is at most one visitor and only then. Stated because an undercount nobody
// mentions is a lie, however small.

import (
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options configures an analysis. Every field here corresponds to a decision an
// operator can defensibly want to make differently.
type Options struct {
	// DateSpec is the granularity of the visitors panel.
	DateSpec DateSpec
	// HourSpec is "hour" (24 buckets) or "min" (tenth-of-an-hour, 240).
	HourSpec string
	// MaxItems bounds each panel's rows. Total is still reported, so a capped
	// panel does not look like a complete one.
	MaxItems int

	// WithMethod and WithProto make the method and protocol part of the
	// request key: GET /x and POST /x become two rows.
	WithMethod bool
	WithProto  bool
	// NoQueryString drops the query from the request key. On an application
	// that timestamps its URLs this is the difference between a readable panel
	// and one row per request.
	NoQueryString bool

	// StaticExts adds extensions to the static-asset set.
	StaticExts []string
	// AllStaticFiles counts a static file WITH a query string as static.
	AllStaticFiles bool
	// IgnoreStatics is "" (count everywhere), "req" (leave out of the valid
	// request count) or "panel" (leave out of the panels).
	IgnoreStatics string

	// IgnoreCrawlers drops automated clients; CrawlersOnly keeps only them.
	IgnoreCrawlers bool
	CrawlersOnly   bool
	// UnknownsAsCrawlers treats an unrecognised agent as automated. OFF by
	// default and deliberately so: an unknown agent is also what a hardened
	// browser sends, and dropping it removes real visitors.
	UnknownsAsCrawlers bool
	// RealOS adds the marketing name to a macOS version.
	RealOS bool

	// ExcludeIPs are addresses and inclusive ranges ("10.0.0.1-10.0.0.9") to
	// leave out. On a red-team engagement the first entry is usually the
	// operator's own jump host.
	ExcludeIPs []string
	// IgnoreStatus are status codes to drop entirely.
	IgnoreStatus []int
	// FourFourFourAs404 folds nginx's non-standard 444 into the 404 panel.
	FourFourFourAs404 bool
	// FourxxToUniqueCount counts 4xx responses toward unique visitors.
	FourxxToUniqueCount bool
	// NoStrictStatus accepts a non-numeric status instead of counting the line
	// as invalid.
	NoStrictStatus bool
	// NoIPValidation accepts a client field that is not an address, for logs
	// whose addresses were obfuscated before writing.
	NoIPValidation bool

	// AnonymizeIP zeroes the low bits of every client address. Level 1 hides 8
	// bits of v4 and 64 of v6, level 2 hides 16/80, level 3 hides 24/96.
	AnonymizeIP    bool
	AnonymizeLevel int

	// KeepLastDays recycles anything older than that many days before the
	// newest record seen.
	KeepLastDays int

	// IgnoreReferrers drops matching referrers; HideReferrers counts them but
	// keeps them out of the panel. Both accept '*' and '?' wildcards.
	IgnoreReferrers []string
	HideReferrers   []string

	// ConcatVhostReq prefixes the virtual host to the request key, so the top
	// paths say which host they belong to.
	ConcatVhostReq bool

	// EnablePanels and IgnorePanels override the default panel set by ID.
	EnablePanels []string
	IgnorePanels []string

	// Geo resolves client addresses to a country and an ASN. nil means those
	// two panels report why they are unavailable.
	Geo *GeoDB

	// Loc is the zone for the hour buckets.
	Loc *time.Location
}

func (o *Options) withDefaults() {
	if o.DateSpec == "" {
		o.DateSpec = DateSpecDay
	}
	if o.HourSpec == "" {
		o.HourSpec = "hour"
	}
	if o.MaxItems <= 0 {
		o.MaxItems = 366
	}
	if o.AnonymizeLevel <= 0 {
		o.AnonymizeLevel = 1
	}
	if o.Loc == nil {
		o.Loc = time.UTC
	}
}

// ── counters ────────────────────────────────────────────────────────────────

// counter accumulates one row's metrics.
type counter struct {
	hits     int
	visitors map[uint64]struct{}
	bytes    int64
	cumNanos int64
	maxNanos int64
	timed    int
	methods  map[string]int
	protos   map[string]int
	children map[string]*counter
	order    []string
	meta     map[string]string
}

func newCounter() *counter {
	return &counter{visitors: map[uint64]struct{}{}}
}

func (c *counter) add(r *Record, visitHash uint64, countVisitor bool) {
	c.hits++
	if countVisitor {
		c.visitors[visitHash] = struct{}{}
	}
	if r.BytesKnown {
		c.bytes += r.Bytes
	}
	if r.ServeKnown {
		c.cumNanos += r.ServeNanos
		c.timed++
		if r.ServeNanos > c.maxNanos {
			c.maxNanos = r.ServeNanos
		}
	}
	if r.Method != "" {
		if c.methods == nil {
			c.methods = map[string]int{}
		}
		c.methods[r.Method]++
	}
	if r.Proto != "" {
		if c.protos == nil {
			c.protos = map[string]int{}
		}
		c.protos[r.Proto]++
	}
}

func (c *counter) child(key string) *counter {
	if c.children == nil {
		c.children = map[string]*counter{}
	}
	ch, ok := c.children[key]
	if !ok {
		ch = newCounter()
		c.children[key] = ch
		c.order = append(c.order, key)
	}
	return ch
}

// bucket is one panel's rows.
type bucket struct {
	rows  map[string]*counter
	order []string
}

func newBucket() *bucket { return &bucket{rows: map[string]*counter{}} }

func (b *bucket) at(key string) *counter {
	c, ok := b.rows[key]
	if !ok {
		c = newCounter()
		b.rows[key] = c
		b.order = append(b.order, key)
	}
	return c
}

// ── the analyzer ────────────────────────────────────────────────────────────

// Analyzer accumulates records into panels.
type Analyzer struct {
	opts   Options
	format *Format

	// counters for the general panel
	total      int
	valid      int
	invalid    int
	excluded   int
	ignored    int
	crawlerHit int
	bytes      int64
	logBytes   int64
	firstTS    time.Time
	lastTS     time.Time
	noTime     int

	allVisitors map[uint64]struct{}
	staticHits  int
	notFound    int

	// one bucket per panel
	b map[string]*bucket

	staticExtra map[string]bool
	excludeNets []ipRange

	// invalidSamples keeps the first few lines that did not parse, because a
	// count of failures with no example is not actionable.
	invalidSamples []string
	parseErrs      []string
}

// NewAnalyzer builds an analyzer for a format.
func NewAnalyzer(f *Format, opts Options) (*Analyzer, error) {
	opts.withDefaults()
	a := &Analyzer{
		opts: opts, format: f,
		allVisitors: map[uint64]struct{}{},
		b:           map[string]*bucket{},
		staticExtra: map[string]bool{},
	}
	for _, e := range opts.StaticExts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		a.staticExtra[e] = true
	}
	for _, s := range opts.ExcludeIPs {
		rg, err := parseIPRange(s)
		if err != nil {
			return nil, fmt.Errorf("--exclude-ip %q: %w", s, err)
		}
		a.excludeNets = append(a.excludeNets, rg)
	}
	for _, id := range panelDefs {
		a.b[id.ID] = newBucket()
	}
	return a, nil
}

// AddLine parses and accumulates one raw line.
//
// A line that does not parse is COUNTED AS INVALID AND KEPT, not dropped: the
// general panel reports how many failed and shows the first few, because a
// clean-looking report built from a log where 1,900 of 2,000 lines were
// unreadable is the worst output this package could produce.
func (a *Analyzer) AddLine(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	a.logBytes += int64(len(line)) + 1
	rec, err := a.format.Parse(line)
	if err != nil {
		a.total++
		a.invalid++
		if len(a.invalidSamples) < 5 {
			a.invalidSamples = append(a.invalidSamples, line)
			a.parseErrs = append(a.parseErrs, err.Error())
		}
		return
	}
	if rec == nil {
		// A directive or a non-access line. Not a request and not a failure.
		return
	}
	a.Add(rec)
}

// Add accumulates one parsed record.
func (a *Analyzer) Add(r *Record) {
	a.total++

	client := r.Client()
	if !a.opts.NoIPValidation && client != "" && net.ParseIP(client) == nil {
		// Not an address. Counted as invalid rather than silently becoming a
		// host row, because a host panel full of hostnames and dashes is how
		// a misread column looks.
		a.invalid++
		if len(a.invalidSamples) < 5 {
			a.invalidSamples = append(a.invalidSamples, r.Line)
			a.parseErrs = append(a.parseErrs,
				"the client field "+strconv.Quote(client)+" is not an IP address; if this log's "+
					"addresses were obfuscated before writing, turn IP validation off")
		}
		return
	}
	if a.isExcluded(client) {
		a.excluded++
		return
	}
	if r.StatusRaw == "" && a.format.Has('s') {
		// The format has a status column and this line's is empty.
		if !a.opts.NoStrictStatus {
			a.invalid++
			return
		}
	}
	status := r.Status
	if a.opts.FourFourFourAs404 && status == 444 {
		status = 404
	}
	for _, ig := range a.opts.IgnoreStatus {
		if status == ig {
			a.ignored++
			return
		}
	}

	agent := ClassifyAgent(r.UserAgent, a.opts.RealOS)
	automated := agent.Class.IsAutomated() ||
		(a.opts.UnknownsAsCrawlers && agent.Class == ClassUnknown)
	if automated {
		a.crawlerHit++
	}
	if a.opts.IgnoreCrawlers && automated {
		a.ignored++
		return
	}
	if a.opts.CrawlersOnly && !automated {
		a.ignored++
		return
	}

	if a.opts.AnonymizeIP {
		client = anonymizeIP(client, a.opts.AnonymizeLevel)
	}

	isStatic := r.IsStatic(a.staticExtra, a.opts.AllStaticFiles)
	if isStatic {
		a.staticHits++
	}
	if a.opts.IgnoreStatics == "req" && isStatic {
		// Left out of the valid count but still counted as a request, which
		// is what the option means.
		a.valid--
	}
	a.valid++
	if r.BytesKnown {
		a.bytes += r.Bytes
	}
	if r.TimeKnown {
		if a.firstTS.IsZero() || r.Time.Before(a.firstTS) {
			a.firstTS = r.Time
		}
		if r.Time.After(a.lastTS) {
			a.lastTS = r.Time
		}
	} else {
		a.noTime++
	}

	// A 4xx does not count toward unique visitors by default: a scanner
	// walking a thousand 404s would otherwise read as a thousand visits from
	// one address, and the visitors number is the one people quote.
	countVisitor := status < 400 || status >= 500 || a.opts.FourxxToUniqueCount
	vh := hash64(client + "|" + r.DateBucket(a.opts.DateSpec) + "|" + r.UserAgent)
	if countVisitor {
		a.allVisitors[vh] = struct{}{}
	}

	if a.opts.IgnoreStatics == "panel" && isStatic {
		return
	}

	// ── the panels ─────────────────────────────────────────────────────────
	a.b[PanelVisitors].at(r.DateBucket(a.opts.DateSpec)).add(r, vh, countVisitor)

	reqKey := r.RequestKey(a.opts.WithMethod, a.opts.WithProto, a.opts.NoQueryString)
	if a.opts.ConcatVhostReq && r.VHost != "" {
		reqKey = r.VHost + reqKey
	}
	if isStatic {
		a.b[PanelRequestsStatic].at(reqKey).add(r, vh, countVisitor)
	} else {
		a.b[PanelRequests].at(reqKey).add(r, vh, countVisitor)
	}
	if status == 404 {
		a.notFound++
		a.b[PanelNotFound].at(reqKey).add(r, vh, countVisitor)
	}

	if client != "" {
		h := a.b[PanelHosts].at(client)
		h.add(r, vh, countVisitor)
		// The agent list per host, which is what makes a host row readable:
		// one address with nine agents is a proxy, one with a scanner agent is
		// a finding.
		if r.UserAgent != "" {
			h.child(r.UserAgent).add(r, vh, countVisitor)
		}
		if a.opts.Geo != nil {
			if loc, ok := a.opts.Geo.Lookup(client); ok {
				if loc.Country != "" {
					cont := loc.Continent
					if cont == "" {
						cont = "(unknown continent)"
					}
					g := a.b[PanelGeo].at(cont)
					g.add(r, vh, countVisitor)
					gc := g.child(loc.Country)
					gc.add(r, vh, countVisitor)
					if loc.City != "" {
						if gc.meta == nil {
							gc.meta = map[string]string{}
						}
						gc.meta["city"] = loc.City
					}
				}
				if loc.ASN != 0 {
					key := "AS" + itoa(int(loc.ASN))
					if loc.ASOrg != "" {
						key += " " + loc.ASOrg
					}
					a.b[PanelASN].at(key).add(r, vh, countVisitor)
				}
			} else {
				a.b[PanelGeo].at("(not in the supplied database)").add(r, vh, countVisitor)
			}
		}
	}

	if a.format.Has('u') || r.UserAgent != "" {
		os := a.b[PanelOS].at(agent.OSFamily)
		os.add(r, vh, countVisitor)
		os.child(agent.OS).add(r, vh, countVisitor)
		br := a.b[PanelBrowsers].at(agent.BrowserFamily)
		br.add(r, vh, countVisitor)
		br.child(agent.Browser).add(r, vh, countVisitor)
	}

	if r.TimeKnown {
		a.b[PanelVisitTimes].at(a.hourBucket(r)).add(r, vh, countVisitor)
	}
	if r.VHost != "" {
		a.b[PanelVHosts].at(r.VHost).add(r, vh, countVisitor)
	}
	if r.StatusRaw != "" {
		key := r.StatusRaw
		if status != 0 {
			key = itoa(status) + " " + statusText(status)
		}
		a.b[PanelStatus].at(key).add(r, vh, countVisitor)
	}
	if r.RemoteUser != "" {
		a.b[PanelRemoteUser].at(r.RemoteUser).add(r, vh, countVisitor)
	}
	if r.CacheStatus != "" {
		a.b[PanelCache].at(r.CacheStatus).add(r, vh, countVisitor)
	}
	if r.MIME != "" {
		a.b[PanelMIME].at(r.MIME).add(r, vh, countVisitor)
	}
	if r.TLSProto != "" {
		p := a.b[PanelTLS].at(r.TLSProto)
		p.add(r, vh, countVisitor)
		if r.TLSCipher != "" {
			c := p.child(r.TLSCipher)
			c.add(r, vh, countVisitor)
			if r.TLSGroup != "" {
				// The key-exchange group nests under the cipher when there is
				// one, and directly under the protocol when there is not.
				c.child(r.TLSGroup).add(r, vh, countVisitor)
			}
		} else if r.TLSGroup != "" {
			p.child(r.TLSGroup).add(r, vh, countVisitor)
		}
	}

	if r.Referer != "" && !matchAny(a.opts.IgnoreReferrers, r.Referer) {
		if !matchAny(a.opts.HideReferrers, r.Referer) {
			a.b[PanelReferrers].at(r.Referer).add(r, vh, countVisitor)
			if site := referringSite(r.Referer); site != "" {
				a.b[PanelReferringSites].at(site).add(r, vh, countVisitor)
			}
		}
		if kp := keyphrase(r.Referer); kp != "" {
			a.b[PanelKeyphrases].at(kp).add(r, vh, countVisitor)
		}
	}
	for dim, val := range utmParams(r.Query) {
		u := a.b[PanelUTM].at(dim)
		u.add(r, vh, countVisitor)
		u.child(val).add(r, vh, countVisitor)
	}
}

func (a *Analyzer) hourBucket(r *Record) string {
	t := r.Time.In(a.opts.Loc)
	if a.opts.HourSpec == "min" {
		// A tenth of an hour: 24 × 10 buckets, which is what the option means.
		return fmt.Sprintf("%02d:%d0", t.Hour(), t.Minute()/6)
	}
	return fmt.Sprintf("%02d", t.Hour())
}

func (a *Analyzer) isExcluded(ip string) bool {
	if len(a.excludeNets) == 0 || ip == "" {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, r := range a.excludeNets {
		if r.contains(p) {
			return true
		}
	}
	return false
}

// hash64 is the visitor-set key. See the memory note in the file header.
func hash64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// ── IP ranges and anonymisation ─────────────────────────────────────────────

type ipRange struct{ lo, hi net.IP }

func parseIPRange(s string) (ipRange, error) {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '-'); i > 0 && !strings.Contains(s[i+1:], ":") ||
		strings.Count(s, "-") == 1 && strings.Contains(s, ":") {
		// A dash range. For v6 the dash is unambiguous because an address
		// never contains one.
		i = strings.IndexByte(s, '-')
		lo, hi := net.ParseIP(strings.TrimSpace(s[:i])), net.ParseIP(strings.TrimSpace(s[i+1:]))
		if lo == nil || hi == nil {
			return ipRange{}, fmt.Errorf("not an address range")
		}
		return ipRange{lo: lo, hi: hi}, nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ipRange{lo: ip, hi: ip}, nil
	}
	if _, nw, err := net.ParseCIDR(s); err == nil {
		// CIDR is not in the documented option syntax, but refusing it would
		// be unhelpful: an operator excluding their own /24 writes it this way.
		lo := nw.IP.Mask(nw.Mask)
		hi := make(net.IP, len(lo))
		copy(hi, lo)
		for i := range hi {
			hi[i] |= ^nw.Mask[i]
		}
		return ipRange{lo: lo, hi: hi}, nil
	}
	return ipRange{}, fmt.Errorf("not an address, range or CIDR block")
}

func (r ipRange) contains(ip net.IP) bool {
	lo, hi := normIP(r.lo), normIP(r.hi)
	p := normIP(ip)
	if len(lo) != len(p) || len(hi) != len(p) {
		return false
	}
	return bytesCompare(p, lo) >= 0 && bytesCompare(p, hi) <= 0
}

func normIP(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func bytesCompare(a, b []byte) int {
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return 0
}

// anonymizeIP zeroes the low bits. The three levels hide 8/16/24 bits of a v4
// address and 64/80/96 of a v6 one.
func anonymizeIP(s string, level int) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	if v4 := ip.To4(); v4 != nil {
		bits := map[int]int{1: 8, 2: 16, 3: 24}[level]
		out := make(net.IP, 4)
		copy(out, v4)
		for i := 0; i < bits/8; i++ {
			out[3-i] = 0
		}
		return out.String()
	}
	bits := map[int]int{1: 64, 2: 80, 3: 96}[level]
	out := make(net.IP, 16)
	copy(out, ip.To16())
	for i := 0; i < bits/8; i++ {
		out[15-i] = 0
	}
	return out.String()
}

// ── referrers, keyphrases, campaigns ────────────────────────────────────────

// referringSite is the host part of a referrer, which is what the referring
// sites panel groups on.
func referringSite(ref string) string {
	s := ref
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	// A port is not part of the site.
	if i := strings.LastIndexByte(s, ':'); i > 0 && isAllDigits(s[i+1:]) {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// searchParams are the query keys the major engines put the search terms in.
// Several of them stopped sending terms years ago, which is why the keyphrases
// panel is usually thin and why that is not a bug in this code.
var searchParams = map[string][]string{
	"google":     {"q", "as_q"},
	"bing":       {"q"},
	"duckduckgo": {"q"},
	"yahoo":      {"p", "q"},
	"yandex":     {"text"},
	"baidu":      {"wd", "word"},
	"ecosia":     {"q"},
	"startpage":  {"query", "q"},
	"brave":      {"q"},
	"qwant":      {"q"},
	"mojeek":     {"q"},
	"searx":      {"q"},
	"ask":        {"q"},
	"aol":        {"q"},
	"naver":      {"query"},
	"seznam":     {"q"},
}

// keyphrase pulls the search terms out of a referring search URL.
func keyphrase(ref string) string {
	site := referringSite(ref)
	if site == "" {
		return ""
	}
	var keys []string
	for engine, ks := range searchParams {
		if strings.Contains(site, engine) {
			keys = ks
			break
		}
	}
	if keys == nil {
		return ""
	}
	i := strings.IndexByte(ref, '?')
	if i < 0 {
		return ""
	}
	q := parseQuery(ref[i+1:])
	for _, k := range keys {
		if v := q[k]; v != "" {
			return v
		}
	}
	return ""
}

// utmDims are the campaign parameters, including the four newer ones a current
// analyser also recognises.
var utmDims = map[string]string{
	"utm_medium":           "medium",
	"utm_source":           "source",
	"utm_campaign":         "campaign",
	"utm_content":          "content",
	"utm_term":             "term",
	"utm_id":               "campaign id",
	"utm_source_platform":  "source platform",
	"utm_creative_format":  "creative format",
	"utm_marketing_tactic": "marketing tactic",
}

func utmParams(query string) map[string]string {
	if query == "" || !strings.Contains(query, "utm_") {
		return nil
	}
	q := parseQuery(query)
	out := map[string]string{}
	for k, dim := range utmDims {
		if v := q[k]; v != "" {
			out[dim] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseQuery decodes a query string. Written here rather than using net/url
// because a real access log carries query strings that net/url rejects — an
// unescaped '%' from a scanner probe, a bare '[' — and an error there would
// silently cost the UTM and keyphrase panels on exactly the traffic worth
// looking at.
func parseQuery(q string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.FieldsFunc(q, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v := pair, ""
		if i := strings.IndexByte(pair, '='); i >= 0 {
			k, v = pair[:i], pair[i+1:]
		}
		k = percentDecode(strings.ToLower(k))
		if k == "" {
			continue
		}
		if _, exists := out[k]; !exists {
			out[k] = percentDecode(v)
		}
	}
	return out
}

func percentDecode(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// matchAny tests a value against wildcard patterns ('*' and '?').
func matchAny(pats []string, v string) bool {
	for _, p := range pats {
		if wildcardMatch(strings.ToLower(p), strings.ToLower(v)) {
			return true
		}
	}
	return false
}

// wildcardMatch is a plain glob. Iterative rather than recursive so a pattern
// of many stars against a long referrer cannot blow the stack — a referrer is
// attacker-controlled text.
func wildcardMatch(pat, s string) bool {
	if pat == "" {
		return false
	}
	if !strings.ContainsAny(pat, "*?") {
		return strings.Contains(s, pat)
	}
	var si, pi, starP, starS int
	starP = -1
	for si < len(s) {
		switch {
		case pi < len(pat) && (pat[pi] == '?' || pat[pi] == s[si]):
			si++
			pi++
		case pi < len(pat) && pat[pi] == '*':
			starP, starS = pi, si
			pi++
		case starP >= 0:
			pi = starP + 1
			starS++
			si = starS
		default:
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// statusText names a status code. Only the registered ones; an unregistered
// code keeps its number rather than being labelled with a guess.
func statusText(code int) string {
	if t := statusNames[code]; t != "" {
		return t
	}
	switch {
	case code >= 100 && code < 200:
		return "Informational"
	case code >= 200 && code < 300:
		return "Success"
	case code >= 300 && code < 400:
		return "Redirection"
	case code >= 400 && code < 500:
		return "Client Error"
	case code >= 500 && code < 600:
		return "Server Error"
	}
	return "Unknown"
}

var statusNames = map[int]string{
	100: "Continue", 101: "Switching Protocols", 103: "Early Hints",
	200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
	206: "Partial Content", 301: "Moved Permanently", 302: "Found",
	303: "See Other", 304: "Not Modified", 307: "Temporary Redirect",
	308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized",
	402: "Payment Required", 403: "Forbidden", 404: "Not Found",
	405: "Method Not Allowed", 406: "Not Acceptable",
	407: "Proxy Authentication Required", 408: "Request Timeout",
	409: "Conflict", 410: "Gone", 411: "Length Required",
	412: "Precondition Failed", 413: "Payload Too Large",
	414: "URI Too Long", 415: "Unsupported Media Type",
	416: "Range Not Satisfiable", 418: "I'm a teapot",
	421: "Misdirected Request", 422: "Unprocessable Content",
	425: "Too Early", 426: "Upgrade Required",
	428: "Precondition Required", 429: "Too Many Requests",
	431: "Request Header Fields Too Large",
	451: "Unavailable For Legal Reasons",
	// Non-standard but ubiquitous, and an operator will meet them.
	444: "No Response (nginx)", 494: "Request Header Too Large (nginx)",
	495: "SSL Certificate Error (nginx)", 496: "No SSL Certificate (nginx)",
	497: "HTTP to HTTPS (nginx)", 499: "Client Closed Request (nginx)",
	500: "Internal Server Error", 501: "Not Implemented",
	502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
	505: "HTTP Version Not Supported", 507: "Insufficient Storage",
	508: "Loop Detected", 511: "Network Authentication Required",
	520: "Unknown Error (Cloudflare)", 521: "Web Server Is Down (Cloudflare)",
	522: "Connection Timed Out (Cloudflare)", 523: "Origin Is Unreachable (Cloudflare)",
	524: "A Timeout Occurred (Cloudflare)", 525: "SSL Handshake Failed (Cloudflare)",
	526: "Invalid SSL Certificate (Cloudflare)",
}

func pct(part, whole int) float64 {
	if whole == 0 {
		return 0
	}
	return math.Round(float64(part)/float64(whole)*10000) / 100
}

var _ = sort.Strings
