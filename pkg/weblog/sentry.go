package weblog

// The redirector sentry: reading YOUR OWN C2 log to find out who is poking at
// it.
//
// THIS IS THE OTHER JOB, and it is not the one the panels do. The panels answer
// "what does this web server serve and to whom", which is what you want from a
// compromised target's log. This answers a different question about a different
// log: somebody fetched the beacon URI — was it the implant?
//
// WHY A LOG CAN ANSWER THAT AT ALL. A beacon is a very specific HTTP client. It
// is configured with one user agent, one set of cover headers, a fixed endpoint
// list and a bounded inter-poll fence, and it never sends a Referer because
// nothing linked to it. Anything touching those URIs that does not match that
// shape is something else: a sandbox replaying a captured request, a scanner
// that found the domain, a proxy pre-fetching a link, or an analyst who pulled
// the implant's configuration apart and typed the URL in. Each of those leaves
// a different mark and the marks are in the access log.
//
// WHAT THIS CANNOT DO, said plainly because the gaps are what make the findings
// trustworthy:
//
//	NO TLS FINGERPRINT.  JA3/JA4 is the strongest signal available for this and
//	                     an access log does not carry it. If the format logs the
//	                     negotiated protocol and cipher (%K/%k/%g) that is a
//	                     weaker proxy for it and is used; a full fingerprint
//	                     needs the TLS terminator's own log.
//	NO CHECK-IN CORRELATION. The decisive evidence is "this request arrived and
//	                     no implant reported in" — that needs the mesh's own
//	                     records, not the web log, and this package deliberately
//	                     does not reach for them.
//	NO SANDBOX ATTRIBUTION. "That address belongs to a cloud provider" needs an
//	                     ASN database, which is licensed and not bundled. With
//	                     one supplied, the ASN panel answers it; without one the
//	                     sentry says so rather than guessing from the address.
//	NO ARBITRARY HEADERS. A standard access log carries the user agent and the
//	                     referrer and nothing else. A cover profile's custom
//	                     headers cannot be checked unless the redirector was
//	                     configured to log them, and the report says which
//	                     checks were skipped for that reason.
//
// EVERY FINDING CARRIES WHAT WOULD CONFIRM IT. A sentry that emits "suspicious"
// with no next step is a sentry that gets ignored.

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// BeaconProfile is what the implant was configured to look like.
//
// A small explicit struct rather than evasion.NetworkConfig, so this package
// stays independent of the profile system and so the sentry is usable with a
// hand-written profile or with none at all. The controller maps one onto the
// other.
type BeaconProfile struct {
	// Endpoints are the callback URI paths. Matching is by prefix, because a
	// beacon's URI often carries a per-poll suffix.
	Endpoints []string
	// UserAgent is the beacon's configured agent.
	UserAgent string
	// Headers are the cover headers it sends. Only those an access log can
	// actually show are checkable; the rest are reported as skipped.
	Headers map[string]string
	// PollMinMs and PollMaxMs are the inter-poll fence.
	PollMinMs, PollMaxMs int
	// JitterPct widens the fence on both sides.
	JitterPct int
	// TLSHello is the uTLS profile name, for the weak TLS cross-check.
	TLSHello string
	// Host is the redirector's own name, used to tell traffic aimed at the C2
	// from traffic aimed at the cover site.
	Host string
}

// fence returns the interval band a real beacon can produce, in seconds.
//
// Both edges are widened by the jitter percentage, because that is what the
// jitter does — the documented behaviour is that a jittered delay can fall
// OUTSIDE the fence, which is the entire point of having it. A sentry that
// used the raw fence would flag the implant's own smearing.
func (p *BeaconProfile) fence() (lo, hi float64, ok bool) {
	if p == nil || p.PollMinMs <= 0 || p.PollMaxMs <= 0 {
		return 0, 0, false
	}
	j := float64(p.JitterPct) / 100
	if j < 0 {
		j = 0
	}
	lo = float64(p.PollMinMs) / 1000 * (1 - j)
	hi = float64(p.PollMaxMs) / 1000 * (1 + j)
	// The human-jitter shaping multiplies the delay by a log-normal draw
	// capped at 15x by default, so the upper edge is far wider than the fence
	// suggests. Using the fence alone would flag every long tail.
	hi *= 15
	if lo < 0.1 {
		lo = 0.1 // the implant floors a jittered delay at 100 ms
	}
	return lo, hi, true
}

func (p *BeaconProfile) isBeaconURI(uri string) bool {
	if p == nil {
		return false
	}
	for _, e := range p.Endpoints {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if uri == e || strings.HasPrefix(uri, e) {
			return true
		}
	}
	return false
}

// Severity ranks a finding.
type Severity string

const (
	SevHigh   Severity = "high"
	SevMedium Severity = "medium"
	SevLow    Severity = "low"
	SevInfo   Severity = "info"
)

// SentryFinding is one observation about the C2's own traffic.
type SentryFinding struct {
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	// What happened, in a sentence an operator can act on.
	What string `json:"what"`
	// Why this shape is not what a beacon produces. The reasoning, not a
	// score: a finding whose logic is invisible cannot be argued with and
	// will be either believed blindly or ignored.
	Why string `json:"why"`
	// Confirm is what would turn this into certainty. A finding with no next
	// step gets ignored.
	Confirm []string  `json:"confirm,omitempty"`
	Client  string    `json:"client,omitempty"`
	URI     string    `json:"uri,omitempty"`
	Hits    int       `json:"hits,omitempty"`
	First   time.Time `json:"first,omitempty"`
	Last    time.Time `json:"last,omitempty"`
	// Samples are raw log lines, so the operator reads the evidence rather
	// than this package's summary of it.
	Samples []string `json:"samples,omitempty"`
}

// SentryReport is the whole redirector analysis.
type SentryReport struct {
	Findings []SentryFinding `json:"findings"`
	// BeaconHits and OtherHits split the traffic that touched a callback URI.
	BeaconHits int `json:"beaconHits"`
	OtherHits  int `json:"otherHits"`
	// Clients is how many distinct addresses touched a callback URI. More than
	// a handful is itself the headline.
	Clients int `json:"clients"`
	// SkippedChecks are the checks this log cannot support, and why. Listed so
	// an empty result is not read as "all clear".
	SkippedChecks []string `json:"skippedChecks,omitempty"`
	Notes         []string `json:"notes,omitempty"`
}

// clientTrack is per-client state the sentry accumulates.
type clientTrack struct {
	hits      int
	beaconHit int
	paths     map[string]int
	notFound  int
	agents    map[string]int
	times     []time.Time
	methods   map[string]int
	referers  int
	tls       map[string]int
	samples   []string
	first     time.Time
	last      time.Time
}

// Sentry accumulates redirector traffic.
type Sentry struct {
	profile *BeaconProfile
	format  *Format
	clients map[string]*clientTrack
	// agentOnBeacon maps a user agent seen on a callback URI to the addresses
	// that presented it — the replay check.
	agentOnBeacon map[string]map[string]bool
	beaconHits    int
	otherHits     int
	total         int
}

// NewSentry builds a sentry for a profile. A nil profile is allowed and reduces
// the sentry to the checks that need no configuration — which is honest rather
// than useless: an enumeration sweep and a scanner agent are visible without
// knowing anything about the beacon.
func NewSentry(f *Format, p *BeaconProfile) *Sentry {
	return &Sentry{
		profile: p, format: f,
		clients:       map[string]*clientTrack{},
		agentOnBeacon: map[string]map[string]bool{},
	}
}

// Add accumulates one record.
func (s *Sentry) Add(r *Record) {
	s.total++
	c := r.Client()
	if c == "" {
		c = "(no client)"
	}
	t, ok := s.clients[c]
	if !ok {
		t = &clientTrack{
			paths: map[string]int{}, agents: map[string]int{},
			methods: map[string]int{}, tls: map[string]int{},
		}
		s.clients[c] = t
	}
	t.hits++
	t.paths[r.URI]++
	if r.Status == 404 {
		t.notFound++
	}
	t.agents[r.UserAgent]++
	t.methods[r.Method]++
	if r.Referer != "" {
		t.referers++
	}
	if r.TLSProto != "" {
		t.tls[r.TLSProto+" "+r.TLSCipher]++
	}
	if r.TimeKnown {
		t.times = append(t.times, r.Time)
		if t.first.IsZero() || r.Time.Before(t.first) {
			t.first = r.Time
		}
		if r.Time.After(t.last) {
			t.last = r.Time
		}
	}
	if len(t.samples) < 3 {
		t.samples = append(t.samples, r.Line)
	}

	if s.profile.isBeaconURI(r.URI) {
		t.beaconHit++
		s.beaconHits++
		if s.agentOnBeacon[r.UserAgent] == nil {
			s.agentOnBeacon[r.UserAgent] = map[string]bool{}
		}
		s.agentOnBeacon[r.UserAgent][c] = true
	} else {
		s.otherHits++
	}
}

// AddLine parses and accumulates.
func (s *Sentry) AddLine(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	rec, err := s.format.Parse(line)
	if err != nil || rec == nil {
		return
	}
	s.Add(rec)
}

// Report produces the findings.
func (s *Sentry) Report() *SentryReport {
	rep := &SentryReport{BeaconHits: s.beaconHits, OtherHits: s.otherHits}

	var beaconClients int
	for _, t := range s.clients {
		if t.beaconHit > 0 {
			beaconClients++
		}
	}
	rep.Clients = beaconClients

	rep.SkippedChecks = s.skipped()

	// Deterministic order, so two runs of the same log are diffable.
	addrs := make([]string, 0, len(s.clients))
	for a := range s.clients {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)

	for _, addr := range addrs {
		t := s.clients[addr]
		rep.Findings = append(rep.Findings, s.checkClient(addr, t)...)
	}
	rep.Findings = append(rep.Findings, s.checkReplay()...)

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return sevRank(rep.Findings[i].Severity) < sevRank(rep.Findings[j].Severity)
	})
	rep.Notes = s.notes(rep)
	return rep
}

func sevRank(s Severity) int {
	switch s {
	case SevHigh:
		return 0
	case SevMedium:
		return 1
	case SevLow:
		return 2
	}
	return 3
}

func (s *Sentry) checkClient(addr string, t *clientTrack) []SentryFinding {
	var out []SentryFinding
	p := s.profile

	// ── 1. A REFERER ON A CALLBACK URI. A beacon never sends one: nothing
	// linked to the URI. A browser that followed a link does, and so does a
	// proxy that pre-fetched it.
	if t.beaconHit > 0 && t.referers > 0 {
		out = append(out, SentryFinding{
			Kind: "referer-on-callback", Severity: SevHigh, Client: addr,
			Hits: t.referers, First: t.first, Last: t.last, Samples: t.samples,
			What: fmt.Sprintf("%s sent a Referer while fetching a callback URI, %d time(s)",
				addr, t.referers),
			Why: "a beacon has no referrer because nothing links to its endpoint. A Referer " +
				"means a client followed a link or a tool was pointed at the URL — a browser, " +
				"a proxy pre-fetching, a link-preview service, or an analyst who read the " +
				"implant's configuration.",
			Confirm: []string{
				"look at the Referer value: a chat or ticketing system means the URL has been " +
					"shared, which is a different and worse problem than a sandbox",
				"check whether an implant checked in from that address at that time",
			},
		})
	}

	// ── 2. A USER AGENT ON A CALLBACK URI THAT IS NOT THE CONFIGURED ONE.
	if t.beaconHit > 0 && p != nil && p.UserAgent != "" {
		for ua, n := range t.agents {
			if ua == p.UserAgent || ua == "" {
				continue
			}
			out = append(out, SentryFinding{
				Kind: "agent-mismatch", Severity: SevHigh, Client: addr, Hits: n,
				First: t.first, Last: t.last, Samples: t.samples,
				What: fmt.Sprintf("%s fetched a callback URI with %q, which is not the "+
					"beacon's configured agent", addr, truncate(ua, 60)),
				Why: "the implant sends exactly one user agent. Any other agent on that URI " +
					"is a different client — and if it is a scanner's or a library's default, " +
					"the endpoint has been found by something that is not looking for it " +
					"specifically.",
				Confirm: []string{
					"classify the agent: a security scanner means the domain is being swept, " +
						"a headless-browser agent means a sandbox opened the URL",
					"compare with the TLS protocol and cipher if the log carries them",
				},
			})
		}
	}

	// ── 3. AN AUTOMATED CLIENT ON A CALLBACK URI.
	if t.beaconHit > 0 {
		for ua, n := range t.agents {
			cls := ClassifyAgent(ua, false).Class
			if cls != ClassScanner && cls != ClassCrawler && cls != ClassAICrawler {
				continue
			}
			sev := SevMedium
			if cls == ClassScanner {
				sev = SevHigh
			}
			out = append(out, SentryFinding{
				Kind: "automated-on-callback", Severity: sev, Client: addr, Hits: n,
				First: t.first, Last: t.last, Samples: t.samples,
				What: fmt.Sprintf("%s fetched a callback URI with a %s agent (%s)",
					addr, cls, truncate(ua, 50)),
				Why: "a crawler reaching the callback URI means the endpoint is linked from " +
					"somewhere public or the domain is being enumerated; a security scanner " +
					"reaching it means somebody is actively looking at this host.",
				Confirm: []string{
					"a search crawler usually means the domain or a page on it is indexed — " +
						"check what links to it",
					"a scanner means the infrastructure is being probed and the whole " +
						"redirector should be considered compromised for planning purposes",
				},
			})
		}
	}

	// ── 4. A METHOD THE BEACON DOES NOT USE.
	if t.beaconHit > 0 {
		for m, n := range t.methods {
			switch strings.ToUpper(m) {
			case "GET", "POST", "":
				continue
			}
			out = append(out, SentryFinding{
				Kind: "unexpected-method", Severity: SevMedium, Client: addr, Hits: n,
				First: t.first, Last: t.last, Samples: t.samples,
				What: fmt.Sprintf("%s used %s against a callback URI", addr, m),
				Why: "the beacon polls with GET and posts results. A HEAD or OPTIONS is a " +
					"probe — a scanner, a proxy checking a link, or a content-inspection " +
					"appliance — and a PROPFIND or TRACE is a scanner with no doubt about it.",
				Confirm: []string{"check whether the same address also sent a normal poll"},
			})
		}
	}

	// ── 5. ENUMERATION. One client walking many distinct paths, mostly
	// missing. Visible without any profile at all.
	if len(t.paths) >= 8 && t.notFound*2 >= t.hits {
		out = append(out, SentryFinding{
			Kind: "enumeration", Severity: SevHigh, Client: addr, Hits: t.hits,
			First: t.first, Last: t.last, Samples: t.samples,
			What: fmt.Sprintf("%s requested %d distinct paths and %d of %d answered 404",
				addr, len(t.paths), t.notFound, t.hits),
			Why: "that is a directory sweep, not a visitor. On a redirector it means the host " +
				"has been found and is being characterised — and whatever the cover story is, " +
				"it is now being tested.",
			Confirm: []string{
				"look at WHICH paths: a generic wordlist is background internet noise, while " +
					"paths specific to the pretext application mean the cover was recognised",
				"check whether any request reached a callback URI",
			},
		})
	}

	// ── 6. INTER-ARRIVAL INTERVALS THAT THE BEACON CANNOT PRODUCE.
	if t.beaconHit >= 4 && p != nil {
		if lo, hi, ok := p.fence(); ok {
			if f := s.checkIntervals(addr, t, lo, hi); f != nil {
				out = append(out, *f)
			}
		}
	}
	return out
}

// checkIntervals looks at the gaps between a client's requests.
func (s *Sentry) checkIntervals(addr string, t *clientTrack, lo, hi float64) *SentryFinding {
	if len(t.times) < 4 {
		return nil
	}
	ts := make([]time.Time, len(t.times))
	copy(ts, t.times)
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })

	var gaps []float64
	for i := 1; i < len(ts); i++ {
		gaps = append(gaps, ts[i].Sub(ts[i-1]).Seconds())
	}
	var outside int
	var mean float64
	for _, g := range gaps {
		mean += g
		if g < lo || g > hi {
			outside++
		}
	}
	mean /= float64(len(gaps))
	var sd float64
	for _, g := range gaps {
		sd += (g - mean) * (g - mean)
	}
	sd = math.Sqrt(sd / float64(len(gaps)))

	// A BURST — every request in the same second — is its own conclusion and
	// has to be separated from "outside the fence", which is what it would
	// otherwise be reported as. A replayed request arrives as fast as the
	// replaying thing can issue it, and "4 requests in one second" says that
	// much more clearly than "the gaps are below the lower bound".
	if mean < 0.5 {
		return &SentryFinding{
			Kind: "burst-on-callback", Severity: SevHigh, Client: addr, Hits: len(ts),
			First: ts[0], Last: ts[len(ts)-1], Samples: t.samples,
			What: fmt.Sprintf("%s issued %d callback requests with almost no gap between "+
				"them (mean %.2fs over %.0fs total)", addr, len(ts), mean,
				ts[len(ts)-1].Sub(ts[0]).Seconds()),
			Why: "the implant sleeps between polls — its lower bound here is " +
				fmt.Sprintf("%.1fs", lo) + " even before jitter. A burst is something " +
				"issuing the request as fast as it can: a replay, a retry loop, or a tool " +
				"being run by hand.",
			Confirm: []string{
				"if the agent matches the beacon's, this is a captured request being replayed " +
					"rather than a new client",
				"check whether the responses were consumed — a replay usually ignores them",
			},
		}
	}

	// COEFFICIENT OF VARIATION, NOT A RAW STANDARD DEVIATION. A machine on a
	// timer has a near-zero spread RELATIVE to its interval, and that holds
	// whether it polls every second or every five minutes; an absolute
	// threshold does not. My first version compared sd against 0.5s and
	// required mean > 1, which excluded the exact case it was written for — a
	// monitor polling at exactly 1.0s, caught in the captured redirector log
	// with sd 0.00 and mean 1.00.
	cv := sd / mean
	if cv < 0.15 {
		return &SentryFinding{
			Kind: "metronomic-polling", Severity: SevHigh, Client: addr, Hits: len(ts),
			First: ts[0], Last: ts[len(ts)-1], Samples: t.samples,
			What: fmt.Sprintf("%s hit a callback URI %d times at a near-constant %.2fs "+
				"interval (standard deviation %.2fs, %.1f%% of the interval)",
				addr, len(ts), mean, sd, cv*100),
			Why: "the implant's delay is drawn inside a fence, smeared by a jitter " +
				"percentage, and then shaped by a log-normal human-browsing model — it " +
				"CANNOT produce a flat interval. Something else is on a timer against this " +
				"URI: an uptime monitor, a sandbox's periodic replay, or a defender's own " +
				"polling.",
			Confirm: []string{
				"check the agent and the TLS parameters on those requests",
				"a round number (30s, 60s, 300s) is a monitoring configuration rather than " +
					"an analysis tool",
			},
		}
	}
	if outside*2 > len(gaps) {
		return &SentryFinding{
			Kind: "intervals-outside-fence", Severity: SevMedium, Client: addr, Hits: len(ts),
			First: ts[0], Last: ts[len(ts)-1], Samples: t.samples,
			What: fmt.Sprintf("%d of %d gaps between %s's callback requests fall outside the "+
				"%.1f–%.1fs band this beacon can produce (mean %.1fs)",
				outside, len(gaps), addr, lo, hi, mean),
			Why: "the band already allows for the jitter percentage and for the log-normal " +
				"shaping's 15× tail, so a majority outside it is not the implant's own " +
				"smearing. Either this is a different client, or the profile in hand is not " +
				"the one the implant was built with.",
			Confirm: []string{
				"confirm the profile matches the deployed implant before treating this as a " +
					"finding — a stale profile produces exactly this",
				"check whether an implant checked in at those times",
			},
		}
	}
	return nil
}

// checkReplay looks for the same agent on a callback URI from several
// addresses.
func (s *Sentry) checkReplay() []SentryFinding {
	var out []SentryFinding
	agents := make([]string, 0, len(s.agentOnBeacon))
	for ua := range s.agentOnBeacon {
		agents = append(agents, ua)
	}
	sort.Strings(agents)
	for _, ua := range agents {
		addrs := s.agentOnBeacon[ua]
		if len(addrs) < 2 {
			continue
		}
		list := make([]string, 0, len(addrs))
		for a := range addrs {
			list = append(list, a)
		}
		sort.Strings(list)
		if len(list) > 8 {
			list = append(list[:8], "…")
		}
		// One implant usually means one address, but not always: a laptop on
		// Wi-Fi then on a VPN is two, and a NAT pool can be many. So this is
		// MEDIUM and the note says what would distinguish the two cases.
		out = append(out, SentryFinding{
			Kind: "same-agent-many-addresses", Severity: SevMedium, Hits: len(addrs),
			What: fmt.Sprintf("the agent %q fetched a callback URI from %d distinct "+
				"addresses: %s", truncate(ua, 48), len(addrs), strings.Join(list, ", ")),
			Why: "a captured request replayed by a sandbox carries the agent it was captured " +
				"with, so the same agent arriving from an unrelated address is the classic " +
				"replay shape. It is also what one implant behind a changing egress looks " +
				"like, which is why this is not conclusive on its own.",
			Confirm: []string{
				"if the addresses are in unrelated networks, that is a replay rather than a " +
					"roaming host — an ASN database would settle it, and none is bundled here",
				"compare the request timing: a replay is a burst, a roaming implant keeps its " +
					"poll rhythm across the change",
			},
		})
	}
	return out
}

// skipped lists the checks this log cannot support. An empty finding list has
// to be readable as "these checks ran" and not as "all clear".
func (s *Sentry) skipped() []string {
	var out []string
	if !s.format.Has('u') {
		out = append(out, "AGENT CHECKS: this format carries no user agent, so the agent "+
			"mismatch, automated-client and replay checks did not run at all. That is most of "+
			"the sentry — log the agent on the redirector.")
	}
	if !s.format.Has('R') {
		out = append(out, "REFERER CHECK: this format carries no referrer. A Referer on a "+
			"callback URI is the single clearest sign that a human or a link-preview service "+
			"reached it, and it cannot be seen here.")
	}
	if !s.format.Has('d') && !s.format.Has('x') {
		out = append(out, "TIMING CHECKS: no timestamp, so the interval analysis did not run.")
	}
	if lo, _, ok := s.profile.fence(); ok && lo < 2 {
		out = append(out, fmt.Sprintf("TIMING PRECISION: this beacon's lower bound is %.1fs "+
			"but an access log timestamps to the SECOND. Gaps that short cannot be measured "+
			"from this file — a 0.4s and a 1.4s interval both record as one second or none, "+
			"so the interval findings for this profile are coarse. They are reliable for a "+
			"beacon whose fence is tens of seconds.", lo))
	}
	if !s.format.Has('K') {
		out = append(out, "TLS CROSS-CHECK: the format logs no TLS protocol or cipher. Even "+
			"a full JA3/JA4 fingerprint is not available in an access log — it has to come "+
			"from the TLS terminator — but the negotiated protocol and cipher are a usable "+
			"weaker proxy and are not here either.")
	}
	if s.profile == nil {
		out = append(out, "ALL PROFILE-DEPENDENT CHECKS: no beacon profile was supplied, so "+
			"nothing could be compared against what the implant was configured to look like. "+
			"Only the enumeration and scanner checks ran.")
	} else if len(s.profile.Endpoints) == 0 {
		out = append(out, "CALLBACK-URI CHECKS: the profile lists no endpoints, so no request "+
			"could be identified as touching a callback URI.")
	}
	if s.profile != nil && len(s.profile.Headers) > 0 {
		var names []string
		for k := range s.profile.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		out = append(out, "COVER HEADERS ("+strings.Join(names, ", ")+"): a standard access "+
			"log records the user agent and the referrer and nothing else, so a missing cover "+
			"header cannot be detected. Configure the redirector to log those header names if "+
			"this check matters.")
	}
	return out
}

func (s *Sentry) notes(rep *SentryReport) []string {
	var n []string
	if s.total == 0 {
		return []string{"no requests were read"}
	}
	n = append(n, fmt.Sprintf("%d requests read: %d touched a callback URI, %d did not. %d "+
		"distinct addresses reached a callback URI.",
		s.total, rep.BeaconHits, rep.OtherHits, rep.Clients))
	if rep.BeaconHits == 0 && s.profile != nil && len(s.profile.Endpoints) > 0 {
		n = append(n, "NOTHING in this log touched a configured callback URI. Either the "+
			"profile's endpoint list does not match what is deployed, or this is the cover "+
			"site's log and not the redirector's.")
	}
	if rep.Clients > 3 {
		n = append(n, fmt.Sprintf("%d addresses reached a callback URI. One deployed implant "+
			"is normally one address at a time; this many is the headline of the report "+
			"regardless of what the individual findings say.", rep.Clients))
	}
	n = append(n, "this reads ONE log. The decisive evidence — a request arrived and no "+
		"implant reported in — needs the mesh's own records, and this analysis deliberately "+
		"does not reach for them.")
	if len(rep.Findings) == 0 {
		n = append(n, "NO FINDINGS IS NOT THE SAME AS ALL CLEAR. Read the skipped-checks list: "+
			"the strongest signals here depend on fields a log may not carry.")
	}
	return n
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
