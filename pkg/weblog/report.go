package weblog

// Turning the accumulated counters into a report.
//
// THE PANEL CONTRACT, which is the whole reason this file is separate from the
// counting: every panel reports whether it CAN exist for the format in hand,
// and when it cannot, why. A Common Log Format log has no user agent, so the
// browser panel is not empty — it is unavailable, and it says "this format has
// no %u". An empty browser panel asserts that nobody used a browser, which is
// a false statement about the server, and it is the mistake a report generator
// makes by default.

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// Panel IDs. These are the names the enable/ignore options take.
const (
	PanelVisitors       = "VISITORS"
	PanelRequests       = "REQUESTS"
	PanelRequestsStatic = "REQUESTS_STATIC"
	PanelNotFound       = "NOT_FOUND"
	PanelHosts          = "HOSTS"
	PanelOS             = "OS"
	PanelBrowsers       = "BROWSERS"
	PanelVisitTimes     = "VISIT_TIMES"
	PanelVHosts         = "VIRTUAL_HOSTS"
	PanelReferrers      = "REFERRERS"
	PanelReferringSites = "REFERRING_SITES"
	PanelKeyphrases     = "KEYPHRASES"
	PanelUTM            = "UTM_CAMPAIGNS"
	PanelGeo            = "GEO_LOCATION"
	PanelASN            = "ASN"
	PanelStatus         = "STATUS_CODES"
	PanelRemoteUser     = "REMOTE_USER"
	PanelCache          = "CACHE_STATUS"
	PanelMIME           = "MIME_TYPE"
	PanelTLS            = "TLS_TYPE"
)

// panelDef describes a panel and what it needs in order to exist.
type panelDef struct {
	ID    string
	Title string
	Desc  string
	// needsAny lists the specifiers that can fill this panel; ANY of them is
	// enough. A set rather than one byte, because a field can arrive by more
	// than one route: the query string comes from %q, but it also comes from
	// %r and from %U, since a request line carries it. Testing only for %q
	// reported the UTM panel unavailable on a log whose campaign parameters
	// were sitting in the requested-files panel one screen above — the exact
	// false negative this whole contract exists to prevent, in my own code.
	needsAny []byte
	// needsGeo marks the two panels that require a supplied database.
	needsGeo bool
	// offByDefault matches the panels a current analyser ships disabled,
	// because they are enormous and rarely read.
	offByDefault bool
}

var panelDefs = []panelDef{
	{ID: PanelVisitors, Title: "Unique visitors per date", needsAny: []byte{'d', 'x', 't'},
		Desc: "Hits, visitors and bandwidth per date. A visitor is the same client on the " +
			"same date with the same user agent — an estimate, wrong in both directions: an " +
			"office behind one NAT gateway is one visitor, a browser that updates mid-session " +
			"is two."},
	{ID: PanelRequests, Title: "Requested files",
		Desc: "The non-static paths, by hits. On a compromised target this is the cheapest " +
			"inventory of the application there is."},
	{ID: PanelRequestsStatic, Title: "Static requests",
		Desc: "Assets, split out so the panel above shows pages rather than sprite images. " +
			"Decided by the path's extension, and a query string disqualifies a file unless " +
			"all-static-files is set."},
	{ID: PanelNotFound, Title: "Not found (404)", needsAny: []byte{'s'},
		Desc: "Paths that answered 404. Read as a list of what the application does NOT have, " +
			"it is also the clearest signature of a scanner — and of what somebody else " +
			"already looked for."},
	{ID: PanelHosts, Title: "Hosts", needsAny: []byte{'h'},
		Desc: "Clients, with their user agents nested beneath. One address with nine agents " +
			"is a proxy; one with a scanner agent is a finding."},
	{ID: PanelOS, Title: "Operating systems", needsAny: []byte{'u'},
		Desc: "Taken from the user agent, which clients choose, so this is a heuristic. " +
			"Unrecognised strings are reported as unknown rather than guessed — the client " +
			"that does not look like a browser is the point of the panel."},
	{ID: PanelBrowsers, Title: "Browsers", needsAny: []byte{'u'},
		Desc: "Also from the user agent. Every mainstream browser claims to be Chrome and " +
			"Safari as well, so the classification runs most-specific first."},
	{ID: PanelVisitTimes, Title: "Time distribution", needsAny: []byte{'d', 'x', 't'},
		Desc: "Hits per hour of the day, in the configured zone. A flat 24-hour profile is " +
			"automation; a human audience has a shape."},
	{ID: PanelVHosts, Title: "Virtual hosts", needsAny: []byte{'v'},
		Desc: "Which server name served the request."},
	{ID: PanelReferrers, Title: "Referrer URLs", needsAny: []byte{'R'}, offByDefault: true,
		Desc: "Full referring URLs. Off by default because on any real site this is the " +
			"largest panel by far and almost all of it is one's own pages."},
	{ID: PanelReferringSites, Title: "Referring sites", needsAny: []byte{'R'},
		Desc: "The host part of the referrer only."},
	{ID: PanelKeyphrases, Title: "Keyphrases", needsAny: []byte{'R'},
		Desc: "Search terms extracted from referring search URLs. Usually thin, and that is " +
			"not a defect here: the major engines stopped sending terms years ago."},
	{ID: PanelUTM, Title: "UTM campaigns", needsAny: []byte{'q', 'r', 'U'},
		Desc: "Campaign traffic by medium, source, campaign, content and term, plus the " +
			"campaign id, source platform, creative format and marketing tactic parameters " +
			"when present. Taken from the request's query string."},
	{ID: PanelGeo, Title: "Geo location", needsAny: []byte{'h'}, needsGeo: true,
		Desc: "Continent and country of the client, from an operator-supplied MaxMind-format " +
			"database. No database is downloaded and none is bundled."},
	{ID: PanelASN, Title: "Autonomous systems", needsAny: []byte{'h'}, needsGeo: true,
		Desc: "The network the client's address belongs to. On a redirector log this is the " +
			"panel that tells a cloud sandbox apart from a residential visitor."},
	{ID: PanelStatus, Title: "HTTP status codes", needsAny: []byte{'s'},
		Desc: "Response codes, with their registered names. Unregistered codes keep their " +
			"number rather than being labelled with a guess."},
	{ID: PanelRemoteUser, Title: "Remote user (HTTP auth)", needsAny: []byte{'e'},
		Desc: "The authenticated userid. On a compromised target this is a list of accounts " +
			"with working credentials for the application — the most valuable column in the " +
			"file, and the stock combined format discards it."},
	{ID: PanelCache, Title: "Cache status", needsAny: []byte{'C'},
		Desc: "Whether the response came from cache: MISS, HIT, BYPASS, EXPIRED, STALE, " +
			"UPDATING, REVALIDATED."},
	{ID: PanelMIME, Title: "MIME types", needsAny: []byte{'M'},
		Desc: "Media type of the response, with any parameters after ';' dropped."},
	{ID: PanelTLS, Title: "Encryption settings", needsAny: []byte{'K', 'k', 'g'},
		Desc: "Negotiated protocol, with the cipher suite beneath it and the key-exchange " +
			"group beneath that. A sharper client fingerprint than the user agent, because a " +
			"scanner rarely bothers to match it."},
}

// Item is one row of a panel.
type Item struct {
	Key      string  `json:"key"`
	Hits     int     `json:"hits"`
	HitsPct  float64 `json:"hitsPct"`
	Visitors int     `json:"visitors"`
	// VisitorsPct is against the report's total visitors.
	VisitorsPct float64 `json:"visitorsPct"`
	Bytes       int64   `json:"bytes"`
	// AvgNanos is the mean time served over the hits that CARRIED a time, not
	// over all hits — a format where only some lines are timed would otherwise
	// show an average diluted toward zero. TimedHits says how many that was.
	AvgNanos  int64             `json:"avgNanos,omitempty"`
	CumNanos  int64             `json:"cumNanos,omitempty"`
	MaxNanos  int64             `json:"maxNanos,omitempty"`
	TimedHits int               `json:"timedHits,omitempty"`
	Methods   []string          `json:"methods,omitempty"`
	Protocols []string          `json:"protocols,omitempty"`
	Children  []Item            `json:"children,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
}

// Panel is one grouping of requests.
type Panel struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Desc  string `json:"desc"`
	// Available is false when the format cannot fill this panel. Why says what
	// is missing. An unavailable panel is NOT an empty one, and conflating the
	// two makes the report assert things about the server that are not true.
	Available bool   `json:"available"`
	Why       string `json:"why,omitempty"`
	Items     []Item `json:"items,omitempty"`
	// Total is the number of distinct rows; Items may be capped by MaxItems.
	Total int `json:"total"`
	// Hits and Visitors are the panel's own totals.
	Hits     int   `json:"hits"`
	Visitors int   `json:"visitors"`
	Bytes    int64 `json:"bytes"`
}

// General is the summary panel.
type General struct {
	TotalRequests int `json:"totalRequests"`
	ValidRequests int `json:"validRequests"`
	// InvalidRequests are lines that did not parse or whose client was not an
	// address. Reported prominently: a clean-looking report built from a log
	// that was mostly unreadable is the worst output available.
	InvalidRequests int      `json:"invalidRequests"`
	InvalidSamples  []string `json:"invalidSamples,omitempty"`
	InvalidReasons  []string `json:"invalidReasons,omitempty"`
	ExcludedByIP    int      `json:"excludedByIp"`
	IgnoredRequests int      `json:"ignoredRequests"`
	CrawlerHits     int      `json:"crawlerHits"`
	UniqueVisitors  int      `json:"uniqueVisitors"`
	RequestedFiles  int      `json:"requestedFiles"`
	StaticFiles     int      `json:"staticFiles"`
	NotFound        int      `json:"notFound"`
	ReferringSites  int      `json:"referringSites"`
	UniqueHosts     int      `json:"uniqueHosts"`
	Bandwidth       int64    `json:"bandwidth"`
	LogBytes        int64    `json:"logBytes"`
	// First and Last are the timestamp range actually seen.
	First time.Time `json:"first,omitempty"`
	Last  time.Time `json:"last,omitempty"`
	// WithoutTimestamp is how many valid records carried no readable time, so
	// the date panels are built from fewer records than the total.
	WithoutTimestamp int    `json:"withoutTimestamp"`
	Format           string `json:"format"`
	FormatVerified   bool   `json:"formatVerified"`
}

// Report is the whole analysis.
type Report struct {
	General General  `json:"general"`
	Panels  []Panel  `json:"panels"`
	Notes   []string `json:"notes,omitempty"`
}

// Report builds the output.
func (a *Analyzer) Report() *Report {
	rep := &Report{}
	g := General{
		TotalRequests:    a.total,
		ValidRequests:    a.valid,
		InvalidRequests:  a.invalid,
		InvalidSamples:   a.invalidSamples,
		InvalidReasons:   a.parseErrs,
		ExcludedByIP:     a.excluded,
		IgnoredRequests:  a.ignored,
		CrawlerHits:      a.crawlerHit,
		UniqueVisitors:   len(a.allVisitors),
		RequestedFiles:   len(a.b[PanelRequests].rows),
		StaticFiles:      len(a.b[PanelRequestsStatic].rows),
		NotFound:         len(a.b[PanelNotFound].rows),
		ReferringSites:   len(a.b[PanelReferringSites].rows),
		UniqueHosts:      len(a.b[PanelHosts].rows),
		Bandwidth:        a.bytes,
		LogBytes:         a.logBytes,
		First:            a.firstTS,
		Last:             a.lastTS,
		WithoutTimestamp: a.noTime,
		Format:           a.format.Name,
		FormatVerified:   a.format.Verified(),
	}
	rep.General = g

	enabled := map[string]bool{}
	for _, id := range a.opts.EnablePanels {
		enabled[strings.ToUpper(id)] = true
	}
	ignored := map[string]bool{}
	for _, id := range a.opts.IgnorePanels {
		ignored[strings.ToUpper(id)] = true
	}

	for _, def := range panelDefs {
		if ignored[def.ID] {
			continue
		}
		if def.offByDefault && !enabled[def.ID] {
			continue
		}
		p := Panel{ID: def.ID, Title: def.Title, Desc: def.Desc, Available: true}

		// The contract: say why, do not show an empty box.
		switch {
		case def.needsGeo && a.opts.Geo == nil:
			p.Available = false
			p.Why = "no geolocation database was supplied. This panel needs a MaxMind-format " +
				"file, which is licensed and must be downloaded by whoever uses it — none is " +
				"bundled here and none is fetched. Point the analysis at a local " +
				"GeoLite2-Country/City or ASN file to fill it."
		case len(def.needsAny) > 0 && !a.hasAny(def.needsAny):
			p.Available = false
			p.Why = "the " + a.format.Name + " format carries no " + specList(def.needsAny) +
				" field, so there is nothing to group on. This panel is UNAVAILABLE, not " +
				"empty: an empty one would read as a statement about the server."
		}
		if p.Available {
			b := a.b[def.ID]
			p.Items, p.Total, p.Hits, p.Visitors, p.Bytes = a.rows(b, g.UniqueVisitors, def.ID)
		}
		rep.Panels = append(rep.Panels, p)
	}

	rep.Notes = a.notes(&g)
	return rep
}

// rows turns a bucket into sorted, capped items.
func (a *Analyzer) rows(b *bucket, totalVisitors int, panelID string) (
	items []Item, total, hits, visitors int, bytes int64) {

	total = len(b.rows)
	allVis := map[uint64]struct{}{}
	for _, key := range b.order {
		c := b.rows[key]
		hits += c.hits
		bytes += c.bytes
		for v := range c.visitors {
			allVis[v] = struct{}{}
		}
	}
	visitors = len(allVis)

	for _, key := range b.order {
		items = append(items, a.item(key, b.rows[key], hits, totalVisitors))
	}

	// Chronological panels read in order; everything else reads by hits.
	// Sorting the visitors panel by hits would produce a graph that is not a
	// time series, which is the one thing that panel is for.
	switch panelID {
	case PanelVisitors, PanelVisitTimes:
		sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	case PanelStatus:
		sort.Slice(items, func(i, j int) bool {
			if items[i].Hits != items[j].Hits {
				return items[i].Hits > items[j].Hits
			}
			return items[i].Key < items[j].Key
		})
	default:
		sort.Slice(items, func(i, j int) bool {
			if items[i].Hits != items[j].Hits {
				return items[i].Hits > items[j].Hits
			}
			if items[i].Visitors != items[j].Visitors {
				return items[i].Visitors > items[j].Visitors
			}
			return items[i].Key < items[j].Key
		})
	}
	if len(items) > a.opts.MaxItems {
		items = items[:a.opts.MaxItems]
	}
	return items, total, hits, visitors, bytes
}

func (a *Analyzer) item(key string, c *counter, panelHits, totalVisitors int) Item {
	it := Item{
		Key: key, Hits: c.hits, Visitors: len(c.visitors), Bytes: c.bytes,
		HitsPct:     pct(c.hits, panelHits),
		VisitorsPct: pct(len(c.visitors), totalVisitors),
		CumNanos:    c.cumNanos, MaxNanos: c.maxNanos, TimedHits: c.timed,
		Meta: c.meta,
	}
	if c.timed > 0 {
		it.AvgNanos = c.cumNanos / int64(c.timed)
	}
	it.Methods = topKeys(c.methods, 4)
	it.Protocols = topKeys(c.protos, 3)
	for _, ck := range c.order {
		it.Children = append(it.Children, a.item(ck, c.children[ck], c.hits, totalVisitors))
	}
	sort.Slice(it.Children, func(i, j int) bool {
		if it.Children[i].Hits != it.Children[j].Hits {
			return it.Children[i].Hits > it.Children[j].Hits
		}
		return it.Children[i].Key < it.Children[j].Key
	})
	// A host's agent list is unbounded in principle; a proxy can present
	// hundreds. Capping the children keeps one row from becoming a page.
	if len(it.Children) > 12 {
		it.Children = it.Children[:12]
	}
	return it
}

func topKeys(m map[string]int, n int) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

// notes are the caveats that apply to THIS report.
func (a *Analyzer) notes(g *General) []string {
	var n []string
	if g.TotalRequests == 0 {
		return []string{"no requests were read at all"}
	}
	if g.InvalidRequests > 0 {
		share := pct(g.InvalidRequests, g.TotalRequests)
		msg := itoa(g.InvalidRequests) + " of " + itoa(g.TotalRequests) + " lines (" +
			ftoa(share) + "%) did not parse as " + a.format.Name + ", so every number here " +
			"is about the rest."
		if share > 10 {
			msg += " THAT IS MORE THAN A TENTH: the format is probably wrong for this file, " +
				"and a report from the minority of lines that happened to fit is misleading " +
				"rather than incomplete. The first failing lines are listed above."
		}
		n = append(n, msg)
	}
	if !a.format.Verified() {
		n = append(n, "the "+a.format.Name+" format is derived from vendor documentation and "+
			"has NOT been run against a real log from that service. Check a few rows against "+
			"the raw lines before trusting a panel built from it.")
	}
	n = append(n, "a unique visitor is the same client, date and user agent. It is an "+
		"estimate: an office behind one NAT gateway counts as one visitor, and a browser that "+
		"updates mid-session counts as two.")
	if !a.opts.FourxxToUniqueCount {
		n = append(n, "4xx responses do not count toward unique visitors, so a scanner "+
			"walking a thousand 404s does not read as a thousand visits.")
	}
	if g.WithoutTimestamp > 0 {
		n = append(n, itoa(g.WithoutTimestamp)+" valid records carried no readable timestamp, "+
			"so the per-date and per-hour panels are built from fewer records than the total.")
	}
	if g.CrawlerHits > 0 {
		verb := "included"
		if a.opts.IgnoreCrawlers {
			verb = "EXCLUDED"
		}
		n = append(n, itoa(g.CrawlerHits)+" hits came from automated clients (search and AI "+
			"crawlers, Fediverse fetchers, tools and scanners) and are "+verb+". Classification "+
			"is by user agent, which clients choose, so a crawler that does not say so is "+
			"counted as a visitor.")
	}
	if a.opts.UnknownsAsCrawlers {
		n = append(n, "unrecognised user agents are being treated as crawlers. That removes "+
			"real visitors too: an unknown agent is also what a privacy-hardened browser and "+
			"a broken proxy send.")
	}
	if a.opts.AnonymizeIP {
		n = append(n, "client addresses were anonymised at level "+itoa(a.opts.AnonymizeLevel)+
			", so the host panel groups whole subnets and cannot identify a client.")
	}
	if g.ExcludedByIP > 0 {
		n = append(n, itoa(g.ExcludedByIP)+" requests were excluded by address.")
	}
	if a.opts.Geo == nil {
		n = append(n, "no geolocation database was supplied, so the geo and ASN panels are "+
			"unavailable. Nothing is downloaded and nothing is bundled: a MaxMind-format "+
			"database is licensed and is the user's to obtain.")
	}
	if len(a.b[PanelKeyphrases].rows) == 0 && a.format.Has('R') {
		n = append(n, "no keyphrases were found. That is the normal result today — the major "+
			"search engines stopped putting search terms in the referrer years ago.")
	}
	for _, p := range panelDefs {
		if len(p.needsAny) > 0 && !a.hasAny(p.needsAny) && !p.needsGeo {
			n = append(n, "the "+p.Title+" panel is unavailable because "+a.format.Name+
				" has no "+specList(p.needsAny)+" column — which is a property of the log, "+
				"not a finding about the server.")
		}
	}
	return n
}

// hasAny reports whether the format carries at least one of the specifiers.
func (a *Analyzer) hasAny(specs []byte) bool {
	for _, s := range specs {
		if a.format.Has(s) {
			return true
		}
	}
	return false
}

func specList(specs []byte) string {
	parts := make([]string, 0, len(specs))
	for _, s := range specs {
		parts = append(parts, "%"+string(s))
	}
	return strings.Join(parts, " or ")
}

func ftoa(f float64) string {
	return strconv.FormatFloat(f, 'f', 2, 64)
}
