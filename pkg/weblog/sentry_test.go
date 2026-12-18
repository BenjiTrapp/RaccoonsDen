package weblog

// Tests for the redirector sentry.
//
// Against a CAPTURED REDIRECTOR LOG, not a synthetic one. testdata/
// redirector.log is 60 lines of real nginx output produced by six clients
// driven at the same time against a callback endpoint:
//
//	198.51.100.10    the beacon: 30 polls, the configured agent, no referrer,
//	                 gaps drawn in a 0.3–1.5s fence with an occasional 4x tail
//	198.51.100.200   a person who got the URL in a chat: a browser agent AND a
//	                 Referer pointing at Teams
//	192.0.2.77       a sandbox replaying the captured request: the BEACON'S
//	                 agent, a different address, four requests in one second
//	203.0.113.50     an uptime monitor: exactly 1.0s apart, a library agent
//	203.0.113.99     a scanner: twelve wordlist paths, then the callback, then
//	                 a HEAD against it
//	66.249.66.1      Googlebot, which found the callback somehow
//
// THE TEST THAT MATTERS MOST IS THE NEGATIVE ONE. The beacon's own 30 polls
// must produce ZERO findings. A sentry that flags the implant it was configured
// for is worse than no sentry: it trains the operator to ignore it, and then
// the sandbox replay goes unread too.
//
// One finding here is a correction to my own threshold. The metronomic check
// originally required a mean interval above one second, which excluded the
// monitor polling at exactly 1.0s — the single clearest case in the capture,
// with a standard deviation of 0.00. It now compares the coefficient of
// variation, which holds whether a timer fires every second or every five
// minutes.

import (
	"strings"
	"testing"
	"time"
)

// redirFormat is the captured log's format: X-Forwarded-For first (so one
// container could present six clients), then the socket peer, the referrer and
// the agent.
const redirFormat = `~h{, } %h %^ %^ [%d:%t %^] "%r" %s %b "%R" "%u"`

func redirBeaconUA() string {
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
		"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
}

func runSentry(t *testing.T, prof *BeaconProfile) *SentryReport {
	t.Helper()
	f, err := Compile(redirFormat, clfDate, clfTime, "", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSentry(f, prof)
	for _, l := range readLines(t, "redirector.log") {
		s.AddLine(l)
	}
	return s.Report()
}

func defaultProfile() *BeaconProfile {
	return &BeaconProfile{
		Endpoints: []string{"/api/v2/telemetry"},
		UserAgent: redirBeaconUA(),
		PollMinMs: 300, PollMaxMs: 1500,
		Host: "wl-nginx",
	}
}

// THE NEGATIVE CONTROL. The implant must not be a finding.
func TestTheBeaconsOwnPollsProduceNoFindings(t *testing.T) {
	rep := runSentry(t, defaultProfile())
	for _, f := range rep.Findings {
		if f.Client == "198.51.100.10" {
			t.Errorf("the beacon's own traffic was flagged as %s: %s\nwhy: %s",
				f.Kind, f.What, f.Why)
		}
	}
	// And it must have been SEEN — a sentry that found nothing because it read
	// nothing passes the above trivially.
	if rep.BeaconHits < 30 {
		t.Errorf("only %d callback hits were recognised; the capture contains 30 beacon polls "+
			"plus the other clients' attempts", rep.BeaconHits)
	}
}

// Each planted client must be found, by the right check.
func TestEveryPlantedClientIsFoundByTheRightCheck(t *testing.T) {
	rep := runSentry(t, defaultProfile())
	byClient := map[string]map[string]bool{}
	for _, f := range rep.Findings {
		if byClient[f.Client] == nil {
			byClient[f.Client] = map[string]bool{}
		}
		byClient[f.Client][f.Kind] = true
	}
	for _, tc := range []struct {
		client, kind, because string
	}{
		{"198.51.100.200", "referer-on-callback",
			"a beacon has no referrer; a person who followed a chat link does"},
		{"192.0.2.77", "burst-on-callback",
			"four requests inside one second is a replay, not an implant that sleeps"},
		{"203.0.113.50", "metronomic-polling",
			"exactly 1.0s apart with zero deviation is a timer, and the implant's " +
				"log-normal shaping cannot produce one"},
		{"203.0.113.99", "enumeration",
			"twelve wordlist paths, almost all 404, is a sweep"},
		{"203.0.113.99", "unexpected-method",
			"a HEAD against the callback is a probe"},
		{"66.249.66.1", "automated-on-callback",
			"a crawler reaching the callback means it is linked from somewhere"},
	} {
		if !byClient[tc.client][tc.kind] {
			t.Errorf("%s was not reported as %s — %s. Found instead: %v",
				tc.client, tc.kind, tc.because, keysOfSet(byClient[tc.client]))
		}
	}
	// The replay also has to show up as the agent appearing from two
	// addresses, which is the check that works even without timestamps.
	var sawReplay bool
	for _, f := range rep.Findings {
		if f.Kind == "same-agent-many-addresses" && strings.Contains(f.What, "192.0.2.77") {
			sawReplay = true
		}
	}
	if !sawReplay {
		t.Error("the beacon's agent arriving from a second address was not reported")
	}
}

// The metronomic check must be scale-free: a timer is a timer at one second
// and at five minutes.
func TestTheMetronomicCheckIsScaleFree(t *testing.T) {
	f, err := Compile(redirFormat, clfDate, clfTime, "", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(ip string, sec int) string {
		return ip + ` 10.0.0.1 - - [11/Oct/2026:12:` +
			pad2(sec/60) + `:` + pad2(sec%60) +
			` +0000] "GET /api/v2/telemetry HTTP/1.1" 200 8 "-" "probe/1.0"`
	}
	for _, step := range []int{1, 30, 300} {
		prof := defaultProfile()
		// A fence far away from the step, so the finding cannot come from the
		// fence check instead.
		prof.PollMinMs, prof.PollMaxMs = 5000, 9000
		s := NewSentry(f, prof)
		for i := 0; i < 8; i++ {
			s.AddLine(mk("203.0.113.7", i*step))
		}
		var found bool
		for _, fd := range s.Report().Findings {
			if fd.Kind == "metronomic-polling" {
				found = true
			}
		}
		if !found {
			t.Errorf("a timer firing every %ds was not reported as metronomic; the check must "+
				"compare the spread RELATIVE to the interval, or it only works at one scale",
				step)
		}
	}
	// And a jittered client at the same scale must NOT be flagged.
	prof := defaultProfile()
	prof.PollMinMs, prof.PollMaxMs = 10000, 60000
	s := NewSentry(f, prof)
	for i, at := range []int{0, 37, 51, 95, 160, 182, 240, 305} {
		_ = i
		s.AddLine(mk("203.0.113.8", at))
	}
	for _, fd := range s.Report().Findings {
		if fd.Kind == "metronomic-polling" {
			t.Errorf("a jittered client was called metronomic: %s", fd.What)
		}
	}
}

// The interval band has to allow for the implant's own smearing, or the sentry
// flags the beacon.
func TestTheIntervalBandAllowsForJitterAndTheLogNormalTail(t *testing.T) {
	p := &BeaconProfile{PollMinMs: 5000, PollMaxMs: 30000, JitterPct: 20}
	lo, hi, ok := p.fence()
	if !ok {
		t.Fatal("no fence from a configured profile")
	}
	if lo > 4.0 {
		t.Errorf("lower bound %.2fs: the jitter percentage widens the fence DOWNWARD too, "+
			"and the documented behaviour is that a jittered delay can fall outside it", lo)
	}
	if hi < 300 {
		t.Errorf("upper bound %.0fs: the human-jitter shaping multiplies the delay by a "+
			"log-normal draw capped at 15x, so a band that stops near the fence flags every "+
			"long tail the implant produces on purpose", hi)
	}
	// No fence configured means no interval claim at all.
	if _, _, ok := (&BeaconProfile{}).fence(); ok {
		t.Error("a profile with no fence produced one")
	}
}

// Without a profile the sentry still runs the checks that need no
// configuration, and says which ones it skipped.
func TestWithoutAProfileTheProfileFreeChecksStillRun(t *testing.T) {
	rep := runSentry(t, nil)
	var sawEnum bool
	for _, f := range rep.Findings {
		if f.Kind == "enumeration" {
			sawEnum = true
		}
		// Nothing can be identified as a callback URI, so no callback-specific
		// finding may be emitted.
		for _, k := range []string{"referer-on-callback", "agent-mismatch",
			"burst-on-callback", "metronomic-polling"} {
			if f.Kind == k {
				t.Errorf("%s was reported with no profile, so nothing was known to be a "+
					"callback URI", k)
			}
		}
	}
	if !sawEnum {
		t.Error("the enumeration sweep needs no profile and was not found")
	}
	var said bool
	for _, s := range rep.SkippedChecks {
		if strings.Contains(s, "ALL PROFILE-DEPENDENT CHECKS") {
			said = true
		}
	}
	if !said {
		t.Errorf("the report does not say that the profile-dependent checks did not run: %v",
			rep.SkippedChecks)
	}
}

// A log missing the fields the sentry needs must say which checks could not
// run. An empty finding list is otherwise read as "all clear".
func TestTheChecksALogCannotSupportAreListed(t *testing.T) {
	// COMMON has no agent and no referrer — which is most of the sentry.
	f, err := ByName("COMMON", time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	s := NewSentry(f, defaultProfile())
	s.AddLine(`198.51.100.10 - - [11/Oct/2026:11:55:53 +0000] ` +
		`"GET /api/v2/telemetry HTTP/1.1" 200 8`)
	rep := s.Report()
	joined := strings.Join(rep.SkippedChecks, " | ")
	for _, want := range []string{"AGENT CHECKS", "REFERER CHECK", "TLS CROSS-CHECK"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in the skipped list: %v", want, rep.SkippedChecks)
		}
	}
	// And the empty result must not read as a clean bill of health.
	var warned bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "NOT THE SAME AS ALL CLEAR") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("a report with no findings does not warn that it is not an all-clear: %v",
			rep.Notes)
	}
}

// The timing-precision limit is real and has to be declared: an access log
// timestamps to the second, so a sub-second fence cannot be measured.
func TestASubSecondFenceIsDeclaredUnmeasurable(t *testing.T) {
	rep := runSentry(t, defaultProfile()) // fence 0.3–1.5s
	var said bool
	for _, s := range rep.SkippedChecks {
		if strings.Contains(s, "TIMING PRECISION") {
			said = true
		}
	}
	if !said {
		t.Errorf("a 0.3s lower bound against a one-second log resolution is not declared: %v",
			rep.SkippedChecks)
	}
	// A beacon with a sane fence must not trigger the warning.
	slow := defaultProfile()
	slow.PollMinMs, slow.PollMaxMs = 30000, 120000
	for _, s := range runSentry(t, slow).SkippedChecks {
		if strings.Contains(s, "TIMING PRECISION") {
			t.Error("a 30s fence was declared unmeasurable against a one-second resolution")
		}
	}
}

// Every finding has to carry its reasoning and a way to confirm it. A finding
// that cannot be argued with is either believed blindly or ignored.
func TestEveryFindingExplainsItselfAndOffersANextStep(t *testing.T) {
	rep := runSentry(t, defaultProfile())
	if len(rep.Findings) == 0 {
		t.Fatal("no findings from the captured log")
	}
	for _, f := range rep.Findings {
		if f.What == "" || f.Why == "" {
			t.Errorf("%s has no what/why", f.Kind)
		}
		if len(f.Confirm) == 0 {
			t.Errorf("%s offers no way to confirm it, which makes it a dead end", f.Kind)
		}
		switch f.Severity {
		case SevHigh, SevMedium, SevLow, SevInfo:
		default:
			t.Errorf("%s has severity %q", f.Kind, f.Severity)
		}
	}
	// Findings are ordered by severity so the first screen is the worst news.
	for i := 1; i < len(rep.Findings); i++ {
		if sevRank(rep.Findings[i-1].Severity) > sevRank(rep.Findings[i].Severity) {
			t.Error("findings are not ordered by severity")
			break
		}
	}
}

// Endpoint matching is by prefix, because a beacon's URI carries a per-poll
// suffix — the capture's polls are /api/v2/telemetry?id=N.
func TestCallbackMatchingIsByPrefixSoAPerPollSuffixStillMatches(t *testing.T) {
	p := defaultProfile()
	for _, uri := range []string{"/api/v2/telemetry", "/api/v2/telemetry/x"} {
		if !p.isBeaconURI(uri) {
			t.Errorf("%q was not recognised as a callback URI", uri)
		}
	}
	for _, uri := range []string{"/api/v2", "/other", "/", "/api/v3/telemetry"} {
		if p.isBeaconURI(uri) {
			t.Errorf("%q was recognised as a callback URI", uri)
		}
	}
	if (&BeaconProfile{}).isBeaconURI("/anything") {
		t.Error("a profile with no endpoints matched a URI")
	}
}

func keysOfSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func pad2(n int) string {
	if n < 10 {
		return "0" + itoa(n)
	}
	return itoa(n)
}
