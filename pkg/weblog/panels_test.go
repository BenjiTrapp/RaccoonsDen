package weblog

// Tests for the panels and the metrics in them.
//
// Against the same real corpus as the parser tests. The numbers here were read
// off genuine Apache and nginx output and then checked by hand against the
// traffic the generator actually produced — eight repetitions of one page view
// plus its two assets, three of each campaign request, ten scanner paths, and
// so on — so a change in an aggregation rule shows up as a number that no
// longer matches the traffic rather than as a number that merely changed.

import (
	"strings"
	"testing"
	"time"
)

func analyse(t *testing.T, file string, opts Options) (*Report, *Format) {
	t.Helper()
	lines := readLines(t, file)
	d, err := Detect(lines, time.UTC)
	if err != nil {
		t.Fatalf("detect %s: %v", file, err)
	}
	if opts.Loc == nil {
		opts.Loc = time.UTC
	}
	a, err := NewAnalyzer(d.Format, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		a.AddLine(l)
	}
	return a.Report(), d.Format
}

func panelOf(t *testing.T, rep *Report, id string) *Panel {
	t.Helper()
	for i := range rep.Panels {
		if rep.Panels[i].ID == id {
			return &rep.Panels[i]
		}
	}
	t.Fatalf("no panel %s in the report", id)
	return nil
}

// THE CONTRACT. A panel that cannot exist for this format must say why. An
// empty one asserts something false about the server.
func TestAPanelThatCannotExistSaysWhyInsteadOfBeingEmpty(t *testing.T) {
	// COMMON has no user agent, no referrer, no vhost, no MIME, no TLS.
	rep, _ := analyse(t, "common.log", Options{})
	for _, id := range []string{PanelBrowsers, PanelOS, PanelReferringSites,
		PanelKeyphrases, PanelVHosts, PanelMIME, PanelTLS, PanelRemoteUser, PanelCache} {
		p := panelOf(t, rep, id)
		if p.Available {
			t.Errorf("%s is reported available for COMMON, which carries none of the fields "+
				"it needs", id)
			continue
		}
		if p.Why == "" {
			t.Errorf("%s is unavailable with no reason given", id)
		}
		if len(p.Items) != 0 {
			t.Errorf("%s is unavailable and still has %d rows", id, len(p.Items))
		}
		if !strings.Contains(p.Why, "UNAVAILABLE, not") {
			t.Errorf("%s does not draw the distinction that matters: %q", id, p.Why)
		}
	}
	// And the ones it CAN fill must be available and populated.
	for _, id := range []string{PanelRequests, PanelHosts, PanelStatus, PanelVisitors,
		PanelVisitTimes, PanelNotFound} {
		p := panelOf(t, rep, id)
		if !p.Available {
			t.Errorf("%s is unavailable for COMMON: %s", id, p.Why)
		}
		if p.Total == 0 {
			t.Errorf("%s is available and empty", id)
		}
	}
}

// The specific false negative this contract was written for, found in this
// package's own code: the query string arrives through %r, not only through %q.
func TestTheUTMPanelExistsWhenTheQueryArrivesThroughTheRequestLine(t *testing.T) {
	rep, f := analyse(t, "nginx-rich.log", Options{})
	if f.Has('q') {
		t.Skip("the format now carries the query specifier directly, so this no longer covers the request-line route")
	}
	p := panelOf(t, rep, PanelUTM)
	if !p.Available {
		t.Fatalf("the UTM panel is unavailable although the campaign parameters are in the "+
			"log: %s", p.Why)
	}
	// The generator sent one campaign request three times, with five
	// parameters.
	if p.Total != 5 {
		t.Errorf("%d campaign dimensions, want 5 (medium, source, campaign, content, term): %v",
			p.Total, keysOf(p.Items))
	}
	var found bool
	for _, it := range p.Items {
		if it.Key == "campaign" {
			for _, c := range it.Children {
				if c.Key == "autumn" && c.Hits == 3 {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("the campaign value was not grouped as expected: %+v", p.Items)
	}
}

// Static assets are separated from pages, or the requests panel is a list of
// sprite images.
func TestStaticAssetsAreSplitOutFromPages(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	reqs := panelOf(t, rep, PanelRequests)
	stat := panelOf(t, rep, PanelRequestsStatic)
	if reqs.Hits+stat.Hits != rep.General.ValidRequests {
		t.Errorf("%d page hits + %d static hits != %d valid requests; every request belongs "+
			"to exactly one of the two", reqs.Hits, stat.Hits, rep.General.ValidRequests)
	}
	for _, it := range stat.Items {
		if !strings.ContainsAny(it.Key, ".") {
			t.Errorf("%q is in the static panel with no extension", it.Key)
		}
	}
	for _, it := range reqs.Items {
		base := it.Key
		if i := strings.IndexByte(base, '?'); i >= 0 {
			base = base[:i]
		}
		for _, ext := range []string{".css", ".js", ".png"} {
			if strings.HasSuffix(base, ext) {
				t.Errorf("%q is a static asset and is in the pages panel", it.Key)
			}
		}
	}
	// A query string disqualifies a file from being static by default, because
	// /render.php?f=x.css is not an asset.
	withQ, _ := analyse(t, "nginx-rich.log", Options{AllStaticFiles: true})
	if panelOf(t, withQ, PanelRequestsStatic).Hits < stat.Hits {
		t.Error("all-static-files reduced the static count")
	}
}

// A scanner walking a thousand 404s must not read as a thousand visits.
func TestFourxxDoesNotCountTowardUniqueVisitorsByDefault(t *testing.T) {
	base, _ := analyse(t, "nginx-rich.log", Options{})
	with, _ := analyse(t, "nginx-rich.log", Options{FourxxToUniqueCount: true})
	if with.General.UniqueVisitors <= base.General.UniqueVisitors {
		t.Errorf("counting 4xx toward visitors did not raise the number (%d → %d); the "+
			"corpus contains 28 four-hundred-and-four responses from a scanner",
			base.General.UniqueVisitors, with.General.UniqueVisitors)
	}
	var said bool
	for _, n := range base.Notes {
		if strings.Contains(n, "4xx responses do not count") {
			said = true
		}
	}
	if !said {
		t.Error("the default is not stated in the report's notes")
	}
}

// The three kinds of automated client are kept apart, because collapsing them
// hides the one worth seeing.
func TestAutomatedClientsAreClassifiedAndSeparable(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	if rep.General.CrawlerHits == 0 {
		t.Fatal("the corpus contains Googlebot, bingbot, GPTBot, a Mastodon fetcher, curl, " +
			"wget, Nikto and sqlmap, and none was classified as automated")
	}
	br := panelOf(t, rep, PanelBrowsers)
	have := map[string]bool{}
	for _, it := range br.Items {
		have[it.Key] = true
	}
	for _, want := range []string{"Googlebot", "GPTBot", "Nikto", "sqlmap", "curl", "Mastodon"} {
		if !have[want] {
			t.Errorf("%s is not its own row in the browsers panel: %v", want, keysOf(br.Items))
		}
	}
	// Edge must not be reported as Chrome: its agent claims both, and the
	// classifier runs most-specific first precisely for this.
	if !have["Edge"] {
		t.Errorf("Edge was not recognised; its user agent also contains Chrome/130 and "+
			"Safari/537.36, so a Chrome-first classifier reports it as Chrome: %v",
			keysOf(br.Items))
	}

	// Filtering must work in both directions and the removal must be visible.
	noBots, _ := analyse(t, "nginx-rich.log", Options{IgnoreCrawlers: true})
	if noBots.General.ValidRequests >= rep.General.ValidRequests {
		t.Error("--ignore-crawlers removed nothing")
	}
	if noBots.General.IgnoredRequests == 0 {
		t.Error("the requests that were dropped are not counted anywhere")
	}
	onlyBots, _ := analyse(t, "nginx-rich.log", Options{CrawlersOnly: true})
	if onlyBots.General.ValidRequests == 0 ||
		onlyBots.General.ValidRequests+noBots.General.ValidRequests != rep.General.ValidRequests {
		t.Errorf("crawlers-only (%d) and ignore-crawlers (%d) do not partition the %d valid "+
			"requests", onlyBots.General.ValidRequests, noBots.General.ValidRequests,
			rep.General.ValidRequests)
	}
}

// An unrecognised agent must NOT be dropped as a crawler by default.
func TestAnUnknownAgentIsNotTreatedAsACrawlerUnlessAsked(t *testing.T) {
	a := ClassifyAgent("SomeThing/1.0 nobody has ever seen", false)
	if a.Class != ClassUnknown {
		t.Errorf("class = %s, want unknown", a.Class)
	}
	if a.Class.IsAutomated() {
		t.Error("an unknown agent counts as automated by default; that also removes a " +
			"privacy-hardened browser and a broken proxy, which are real visitors")
	}
	// Nor must an empty one.
	e := ClassifyAgent("", false)
	if e.Class.IsAutomated() {
		t.Error("an empty user agent counts as automated by default")
	}
	if !strings.Contains(e.Browser, "no user agent") {
		t.Errorf("an empty agent should say so, not be blank: %q", e.Browser)
	}
}

// Time-served metrics are averaged over the hits that CARRIED a time, not over
// all of them.
func TestTimeServedIsAveragedOverTimedHitsOnly(t *testing.T) {
	rep, _ := analyse(t, "timed.log", Options{})
	reqs := panelOf(t, rep, PanelRequests)
	var checked bool
	for _, it := range reqs.Items {
		if it.TimedHits == 0 {
			continue
		}
		checked = true
		if it.AvgNanos != it.CumNanos/int64(it.TimedHits) {
			t.Errorf("%q: avg %d != cum %d / timed %d", it.Key, it.AvgNanos, it.CumNanos,
				it.TimedHits)
		}
		if it.MaxNanos < it.AvgNanos {
			t.Errorf("%q: max %d below avg %d", it.Key, it.MaxNanos, it.AvgNanos)
		}
		// Apache's %D is microseconds: a page served in under a second.
		if time.Duration(it.MaxNanos) > time.Minute {
			t.Errorf("%q: max %v — a value over a minute means the unit was misread by a "+
				"factor of a million", it.Key, time.Duration(it.MaxNanos))
		}
	}
	if !checked {
		t.Fatal("no timed rows in a log that carries Apache's %D")
	}
}

// Squid's result code IS the cache status, and discarding it was a real gap.
func TestSquidsResultCodeFillsTheCacheStatusPanel(t *testing.T) {
	rep, _ := analyse(t, "squid.log", Options{})
	p := panelOf(t, rep, PanelCache)
	if !p.Available {
		t.Fatalf("Squid's TCP_MISS/TCP_HIT is exactly what the cache panel is for: %s", p.Why)
	}
	have := map[string]bool{}
	for _, it := range p.Items {
		have[it.Key] = true
	}
	if !have["TCP_MISS"] {
		t.Errorf("TCP_MISS is not a row: %v", keysOf(p.Items))
	}
}

// The TLS panel nests cipher under protocol and group under cipher.
func TestTheEncryptionPanelNestsGroupUnderCipherUnderProtocol(t *testing.T) {
	rep, _ := analyse(t, "nginx-tls.log", Options{})
	p := panelOf(t, rep, PanelTLS)
	if !p.Available || p.Total != 2 {
		t.Fatalf("available=%v total=%d, want both the 1.2 and the 1.3 handshake",
			p.Available, p.Total)
	}
	var sawGroup bool
	for _, proto := range p.Items {
		if !strings.HasPrefix(proto.Key, "TLSv1.") {
			t.Errorf("top level is %q, want a protocol", proto.Key)
		}
		for _, cipher := range proto.Children {
			for _, group := range cipher.Children {
				if strings.Contains(group.Key, "MLKEM") || strings.Contains(group.Key, "X25519") {
					sawGroup = true
				}
			}
		}
	}
	if !sawGroup {
		t.Errorf("the key-exchange group is not nested under the cipher: %+v", p.Items)
	}
}

// Hosts carry their agents, which is what makes a host row readable.
func TestAHostRowCarriesTheAgentsThatUsedIt(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	p := panelOf(t, rep, PanelHosts)
	if p.Total == 0 {
		t.Fatal("no hosts")
	}
	if len(p.Items[0].Children) < 2 {
		t.Errorf("the busiest host lists %d agents; one address with many agents is a proxy "+
			"and one with a scanner agent is a finding, which is the point of the nesting",
			len(p.Items[0].Children))
	}
}

// Chronological panels must be in chronological order, not by hits.
func TestTheDateAndHourPanelsAreOrderedChronologically(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	for _, id := range []string{PanelVisitors, PanelVisitTimes} {
		p := panelOf(t, rep, id)
		for i := 1; i < len(p.Items); i++ {
			if p.Items[i-1].Key > p.Items[i].Key {
				t.Errorf("%s is not in order: %q before %q. Sorted by hits it is not a time "+
					"series, which is the only thing this panel is for",
					id, p.Items[i-1].Key, p.Items[i].Key)
			}
		}
	}
}

// Lines that do not parse are counted and shown, not dropped.
func TestUnparsableLinesAreCountedAndSampledNotDiscarded(t *testing.T) {
	f, err := ByName("COMBINED", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAnalyzer(f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	good := `1.2.3.4 - - [11/Oct/2026:11:21:12 +0000] "GET /x HTTP/1.1" 200 10 "-" "curl/8"`
	a.AddLine(good)
	for i := 0; i < 9; i++ {
		a.AddLine("this is not a log line")
	}
	rep := a.Report()
	if rep.General.InvalidRequests != 9 {
		t.Errorf("invalid = %d, want 9", rep.General.InvalidRequests)
	}
	if len(rep.General.InvalidSamples) == 0 {
		t.Error("no failing line was kept; a count with no example is not actionable")
	}
	if len(rep.General.InvalidReasons) == 0 {
		t.Error("no reason was kept")
	}
	var shouted bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "MORE THAN A TENTH") {
			shouted = true
		}
	}
	if !shouted {
		t.Errorf("9 of 10 lines failed and the report does not say the format is probably "+
			"wrong: %v", rep.Notes)
	}
}

// A client field that is not an address means the wrong column was read, and
// a host panel full of dashes is how that looks if it is accepted.
func TestANonAddressClientIsInvalidUnlessValidationIsTurnedOff(t *testing.T) {
	f, _ := ByName("COMBINED", time.UTC)
	line := `not-an-ip - - [11/Oct/2026:11:21:12 +0000] "GET /x HTTP/1.1" 200 10 "-" "curl/8"`

	strict, _ := NewAnalyzer(f, Options{})
	strict.AddLine(line)
	if strict.Report().General.InvalidRequests != 1 {
		t.Error("a non-address client was accepted")
	}
	if !strings.Contains(strings.Join(strict.Report().General.InvalidReasons, " "),
		"obfuscated") {
		t.Error("the reason does not mention the legitimate case for turning validation off")
	}

	loose, _ := NewAnalyzer(f, Options{NoIPValidation: true})
	loose.AddLine(line)
	if loose.Report().General.ValidRequests != 1 {
		t.Error("no-ip-validation did not accept it")
	}
}

// Address exclusion, including the range form, because the first thing an
// operator excludes is their own jump host.
func TestAddressExclusionAcceptsSingleRangeAndCIDR(t *testing.T) {
	f, _ := ByName("COMBINED", time.UTC)
	mk := func(ip string) string {
		return ip + ` - - [11/Oct/2026:11:21:12 +0000] "GET /x HTTP/1.1" 200 10 "-" "curl/8"`
	}
	for _, tc := range []struct {
		rule      string
		hit, miss string
	}{
		{"10.0.0.5", "10.0.0.5", "10.0.0.6"},
		{"10.0.0.1-10.0.0.9", "10.0.0.5", "10.0.0.20"},
		{"10.0.0.0/24", "10.0.0.200", "10.0.1.1"},
		{"2001:db8::1", "2001:db8::1", "2001:db8::2"},
	} {
		a, err := NewAnalyzer(f, Options{ExcludeIPs: []string{tc.rule}})
		if err != nil {
			t.Fatalf("%q: %v", tc.rule, err)
		}
		a.AddLine(mk(tc.hit))
		a.AddLine(mk(tc.miss))
		rep := a.Report()
		if rep.General.ExcludedByIP != 1 {
			t.Errorf("%q excluded %d of 2 (hit=%s miss=%s)", tc.rule, rep.General.ExcludedByIP,
				tc.hit, tc.miss)
		}
	}
	if _, err := NewAnalyzer(f, Options{ExcludeIPs: []string{"nonsense"}}); err == nil {
		t.Error("a malformed exclusion was accepted")
	}
}

// Anonymisation at its three levels, and the report has to say it happened or
// the host panel looks like a list of clients when it is a list of subnets.
func TestAnonymisationZeroesTheDocumentedNumberOfBits(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		level    int
	}{
		{"192.168.20.100", "192.168.20.0", 1},
		{"192.168.20.100", "192.168.0.0", 2},
		{"192.168.20.100", "192.0.0.0", 3},
		{"2a03:2880:2110:df07:face:b00c:0:1", "2a03:2880:2110:df07::", 1},
	} {
		if got := anonymizeIP(tc.in, tc.level); got != tc.want {
			t.Errorf("level %d: %s → %s, want %s", tc.level, tc.in, got, tc.want)
		}
	}
	rep, _ := analyse(t, "nginx-rich.log", Options{AnonymizeIP: true, AnonymizeLevel: 2})
	var said bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "anonymised at level 2") {
			said = true
		}
	}
	if !said {
		t.Errorf("anonymisation is not declared: %v", rep.Notes)
	}
}

// Referrer filtering, with wildcards, and the difference between hiding and
// ignoring.
func TestReferrerFilteringDistinguishesHidingFromIgnoring(t *testing.T) {
	base, _ := analyse(t, "nginx-rich.log", Options{})
	sites := panelOf(t, base, PanelReferringSites)
	if sites.Total < 3 {
		t.Fatalf("only %d referring sites in the corpus", sites.Total)
	}
	hidden, _ := analyse(t, "nginx-rich.log", Options{HideReferrers: []string{"*google.com*"}})
	hs := panelOf(t, hidden, PanelReferringSites)
	for _, it := range hs.Items {
		if strings.Contains(it.Key, "google") {
			t.Errorf("a hidden referrer is still in the panel: %q", it.Key)
		}
	}
	// Hidden means counted but not shown: the keyphrase from that referrer
	// survives.
	if panelOf(t, hidden, PanelKeyphrases).Total == 0 {
		t.Error("hiding a referrer also removed its keyphrase; hidden means out of the " +
			"panel, not out of the data")
	}
	ignored, _ := analyse(t, "nginx-rich.log", Options{IgnoreReferrers: []string{"*google.com*"}})
	ip := panelOf(t, ignored, PanelKeyphrases)
	for _, it := range ip.Items {
		if it.Key == "raccoon shop" {
			t.Error("an ignored referrer's keyphrase survived; ignored means out of the data")
		}
	}
}

func TestWildcardMatchingHandlesTheDocumentedForms(t *testing.T) {
	for _, tc := range []struct {
		pat, s string
		want   bool
	}{
		{"*.bing.com", "www.bing.com", true},
		{"*.bing.com", "bing.com", false},
		{"ww?.domain.*", "www.domain.com", true},
		{"ww?.domain.*", "wwww.domain.com", false},
		{"google", "www.google.com", true}, // no wildcard: substring
		{"*", "anything", true},
		{"***a***", "xxaxx", true},
	} {
		if got := wildcardMatch(tc.pat, tc.s); got != tc.want {
			t.Errorf("match(%q, %q) = %v", tc.pat, tc.s, got)
		}
	}
}

// Keyphrases come out of referring search URLs, and a query string an operator
// will actually meet must not break the extraction.
func TestKeyphrasesSurviveQueryStringsThatNetURLWouldReject(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	p := panelOf(t, rep, PanelKeyphrases)
	have := map[string]bool{}
	for _, it := range p.Items {
		have[it.Key] = true
	}
	if !have["raccoon shop"] {
		t.Errorf("the Google search phrase was not extracted (the '+' is a space): %v",
			keysOf(p.Items))
	}
	// A scanner's unescaped '%' is the case net/url errors on, which would
	// cost the panel on exactly the traffic worth looking at.
	q := parseQuery("q=100%+of+it&id=1%27+OR+1%3D1--")
	if q["q"] != "100% of it" {
		t.Errorf("an unescaped %% broke the decode: %q", q["q"])
	}
	if !strings.Contains(q["id"], "OR 1=1") {
		t.Errorf("an injection probe did not decode: %q", q["id"])
	}
}

// MaxItems caps the rows but the total must still be reported, or a capped
// panel looks complete.
func TestCappingRowsStillReportsTheRealTotal(t *testing.T) {
	full, _ := analyse(t, "nginx-rich.log", Options{})
	capped, _ := analyse(t, "nginx-rich.log", Options{MaxItems: 2})
	fp, cp := panelOf(t, full, PanelRequests), panelOf(t, capped, PanelRequests)
	if len(cp.Items) != 2 {
		t.Errorf("%d rows, want 2", len(cp.Items))
	}
	if cp.Total != fp.Total {
		t.Errorf("capped total %d != real total %d; a capped panel must not look complete",
			cp.Total, fp.Total)
	}
	if cp.Hits != fp.Hits {
		t.Errorf("capping changed the hit total: %d vs %d", cp.Hits, fp.Hits)
	}
}

// Panels can be turned on and off by name, and the off-by-default one stays off.
func TestPanelsCanBeEnabledAndIgnoredByName(t *testing.T) {
	base, _ := analyse(t, "nginx-rich.log", Options{})
	for _, p := range base.Panels {
		if p.ID == PanelReferrers {
			t.Error("the full referrer-URL panel is on by default; on a real site it is the " +
				"largest panel by far and almost all of it is one's own pages")
		}
	}
	on, _ := analyse(t, "nginx-rich.log", Options{EnablePanels: []string{PanelReferrers}})
	if panelOf(t, on, PanelReferrers).Total == 0 {
		t.Error("enabling the referrer panel produced nothing")
	}
	off, _ := analyse(t, "nginx-rich.log", Options{IgnorePanels: []string{PanelHosts}})
	for _, p := range off.Panels {
		if p.ID == PanelHosts {
			t.Error("an ignored panel is still in the report")
		}
	}
}

// Percentages are against the panel's own hits, and visitors against the
// report's total — mixing those denominators is how a panel adds up to 300%.
func TestPercentagesUseTheRightDenominators(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{MaxItems: 1000})
	for _, p := range rep.Panels {
		if !p.Available || p.Total == 0 {
			continue
		}
		var sum float64
		for _, it := range p.Items {
			sum += it.HitsPct
			if it.VisitorsPct > 100.5 {
				t.Errorf("%s/%q: visitors %.2f%% of the report total", p.ID, it.Key,
					it.VisitorsPct)
			}
		}
		// Nested panels distribute hits over parents only, so the parents sum
		// to 100; rounding allows a little slack.
		if sum < 99 || sum > 101 {
			t.Errorf("%s: hit percentages sum to %.2f, not 100 — the denominator is wrong",
				p.ID, sum)
		}
	}
}

// Status names come from the registry; an unregistered code keeps its number
// rather than being labelled with a guess.
func TestStatusNamesAreRegisteredOnes(t *testing.T) {
	for code, want := range map[int]string{
		200: "OK", 404: "Not Found", 418: "I'm a teapot",
		499: "Client Closed Request (nginx)", 525: "SSL Handshake Failed (Cloudflare)",
	} {
		if got := statusText(code); got != want {
			t.Errorf("%d → %q, want %q", code, got, want)
		}
	}
	// A code nobody registered falls back to its class, not to a name.
	if got := statusText(287); got != "Success" {
		t.Errorf("287 → %q, want the class name", got)
	}
}

// The geo panels must explain the licence situation rather than show an empty
// box or a guessed country.
func TestTheGeoPanelsExplainThatNoDatabaseIsBundled(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{})
	for _, id := range []string{PanelGeo, PanelASN} {
		p := panelOf(t, rep, id)
		if p.Available {
			t.Errorf("%s is available with no database supplied", id)
		}
		for _, want := range []string{"licensed", "none is bundled"} {
			if !strings.Contains(p.Why, want) {
				t.Errorf("%s does not explain itself (missing %q): %q", id, want, p.Why)
			}
		}
	}
	if _, err := OpenGeo(); err == nil {
		t.Error("OpenGeo with no path succeeded")
	}
}

// Every panel has a title and a description: a panel an operator cannot
// interpret is a panel they will misinterpret.
func TestEveryPanelIsDescribed(t *testing.T) {
	rep, _ := analyse(t, "nginx-rich.log", Options{EnablePanels: []string{PanelReferrers}})
	seen := map[string]bool{}
	for _, p := range rep.Panels {
		if p.Title == "" || p.Desc == "" {
			t.Errorf("%s has no title or description", p.ID)
		}
		if seen[p.ID] {
			t.Errorf("%s appears twice", p.ID)
		}
		seen[p.ID] = true
	}
	for _, def := range panelDefs {
		if !seen[def.ID] {
			t.Errorf("%s is defined and never reported", def.ID)
		}
	}
}

func keysOf(items []Item) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Key)
	}
	return out
}
