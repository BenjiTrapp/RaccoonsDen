package browserhook

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A targeting gate is a safety control, and its failure modes are asymmetric: refusing the
// real victim costs an operation, while accidentally matching everything burns the payload
// into a sandbox that keeps it. These tests cover both directions.

func req(remote, ua, lang, referer string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/h.js", nil)
	r.RemoteAddr = remote
	r.Header.Set("User-Agent", ua)
	if lang != "" {
		r.Header.Set("Accept-Language", lang)
	}
	if referer != "" {
		r.Header.Set("Referer", referer)
	}
	return r
}

func TestTargetMatchesAddressUserAgentLanguageAndReferer(t *testing.T) {
	tg, err := ParseTarget([]string{
		"--ip", "10.10.0.0/16,192.168.5.7",
		"--ua", "Windows NT 10",
		"--lang", "de",
		"--referer", `^https://intranet\.corp\.example/`,
	})
	if err != nil {
		t.Fatal(err)
	}

	ok, why := tg.Match(req("10.10.4.9:5555", "Mozilla/5.0 (Windows NT 10.0) Chrome/131",
		"de-DE,de;q=0.9", "https://intranet.corp.example/news"), 0)
	if !ok {
		t.Errorf("the intended victim was refused: %s", why)
	}

	for _, c := range []struct{ name, remote, ua, lang, ref, want string }{
		{"wrong network", "203.0.113.9:1", "Mozilla/5.0 (Windows NT 10.0)", "de", "https://intranet.corp.example/", "source address"},
		{"wrong browser", "10.10.4.9:1", "Mozilla/5.0 (X11; Linux x86_64)", "de", "https://intranet.corp.example/", "user agent"},
		{"wrong language", "10.10.4.9:1", "Mozilla/5.0 (Windows NT 10.0)", "fr-FR", "https://intranet.corp.example/", "language"},
		{"direct fetch, no referer", "10.10.4.9:1", "Mozilla/5.0 (Windows NT 10.0)", "de", "", "referer"},
		{"scanner referer", "10.10.4.9:1", "Mozilla/5.0 (Windows NT 10.0)", "de", "https://urlscan.io/", "referer"},
	} {
		ok, why := tg.Match(req(c.remote, c.ua, c.lang, c.ref), 0)
		if ok {
			t.Errorf("%s was armed", c.name)
			continue
		}
		if !strings.Contains(why, c.want) {
			t.Errorf("%s: reason %q does not mention %q", c.name, why, c.want)
		}
	}

	// A bare address must have become a host route, not a match-everything.
	if len(tg.CIDRs) != 2 {
		t.Fatalf("got %d CIDRs, want 2", len(tg.CIDRs))
	}
	if ones, _ := tg.CIDRs[1].Mask.Size(); ones != 32 {
		t.Errorf("a bare IPv4 address became /%d, not /32 — a mistyped filter that matches "+
			"a whole network is the worst failure this code can have", ones)
	}
}

func TestTargetBlastRadiusAndWindow(t *testing.T) {
	tg, err := ParseTarget([]string{"--max", "2"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := tg.Match(req("1.2.3.4:1", "x", "", ""), 1); !ok {
		t.Error("the second hook was refused by --max 2")
	}
	ok, why := tg.Match(req("1.2.3.4:1", "x", "", ""), 2)
	if ok || !strings.Contains(why, "max hooks") {
		t.Errorf("--max did not stop at the limit: ok=%v why=%q", ok, why)
	}

	tg2 := Target{Until: time.Now().Add(-time.Minute)}
	if ok, why := tg2.Match(req("1.2.3.4:1", "x", "", ""), 0); ok || !strings.Contains(why, "window") {
		t.Errorf("an expired window still armed: ok=%v why=%q", ok, why)
	}
}

func TestEmptyTargetMatchesEverythingAndKnowsIt(t *testing.T) {
	var tg Target
	if ok, _ := tg.Match(req("203.0.113.1:1", "curl/8", "", ""), 0); !ok {
		t.Error("a zero Target refused a request; the no-gate default must match everything, " +
			"because that is correct for a single-victim XSS")
	}
	if !tg.empty() {
		t.Error("a zero Target does not report itself as empty, so the console cannot warn " +
			"that a watering hole has no gate")
	}
	if len(tg.Describe()) != 0 {
		t.Error("an empty gate described itself as having rules")
	}
}

func TestEveryRuleDescribesItsOwnWeakness(t *testing.T) {
	tg, err := ParseTarget([]string{
		"--ip", "10.0.0.0/8", "--ua", "Chrome", "--lang", "de",
		"--referer", "corp", "--max", "3", "--for", "1h",
	})
	if err != nil {
		t.Fatal(err)
	}
	d := tg.Describe()
	if len(d) != 6 {
		t.Fatalf("described %d of 6 rules: %v", len(d), d)
	}
	// Each line must carry the caveat, because a filter whose weakness is not in front of
	// the operator is a filter they will over-trust.
	for i, line := range d {
		if !strings.Contains(line, "(") {
			t.Errorf("rule %d (%s) has no caveat", i+1, line)
		}
	}
	joined := strings.ToLower(strings.Join(d, " "))
	for _, want := range []string{"client cannot choose", "client chooses", "nat", "no-referrer"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the description never mentions %q", want)
		}
	}
}

func TestParseTargetRefusesNonsenseRatherThanMatchingEverything(t *testing.T) {
	for _, args := range [][]string{
		{"--ip", "10.0.0.0/33"},
		{"--ip"},
		{"--ua", "("},
		{"--max", "0"},
		{"--max", "lots"},
		{"--for", "soon"},
		{"--nope", "x"},
	} {
		if _, err := ParseTarget(args); err == nil {
			t.Errorf("ParseTarget(%v) accepted nonsense — a mistyped filter must refuse, never "+
				"silently become match-everything", args)
		}
	}
	if tg, err := ParseTarget([]string{"--clear"}); err != nil || !tg.empty() {
		t.Errorf("--clear did not clear: %+v %v", tg, err)
	}
}

// The gate must be invisible to the person it refuses: same status, same content type, and
// a body that looks like any feature-flagged asset.
func TestGatedVisitorSeesNothingUnusual(t *testing.T) {
	l, err := NewListener("targeting-test-psk-0123456789", Options{IntervalMS: 500})
	if err != nil {
		t.Fatal(err)
	}
	l.hookJS = "/* the real payload */"
	l.SetTarget(Target{Langs: []string{"de"}})

	armed := httptest.NewRecorder()
	l.handleHook(armed, req("10.0.0.1:1", "x", "de-DE", ""))
	gated := httptest.NewRecorder()
	l.handleHook(gated, req("10.0.0.1:1", "x", "fr-FR", ""))

	if armed.Code != gated.Code {
		t.Errorf("armed status %d vs gated %d — a different status code tells a researcher "+
			"they were filtered, which is the one thing the gate must not reveal",
			armed.Code, gated.Code)
	}
	if armed.Header().Get("Content-Type") != gated.Header().Get("Content-Type") {
		t.Error("the gated response has a different content type")
	}
	if gated.Body.Len() != 0 {
		t.Errorf("the gated response carries a body (%q); it must be empty, not a marker",
			gated.Body.String())
	}
	if !strings.Contains(armed.Body.String(), "the real payload") {
		t.Error("the armed response did not carry the payload")
	}

	_, set, st := l.TargetOf()
	if !set {
		t.Error("the listener does not report that a gate is set")
	}
	if st.Served != 1 || st.Gated != 1 {
		t.Errorf("funnel = %d served / %d gated, want 1/1 — without it an operator cannot "+
			"tell 'nobody visited' from 'everybody was filtered'", st.Served, st.Gated)
	}
	if st.Why["language did not match"] != 1 {
		t.Errorf("the funnel does not record WHY: %+v", st.Why)
	}
}

func TestTargetIPPrefersThePeerOverTheForwardedHeader(t *testing.T) {
	r := req("203.0.113.5:4444", "x", "", "")
	r.Header.Set("X-Forwarded-For", "10.0.0.9")
	if got := targetIP(r); got != "203.0.113.5" {
		t.Errorf("targetIP = %q; a client-settable header must not outrank the real peer, or "+
			"an address filter is bypassed with one header", got)
	}
	// Behind a local redirector the peer IS loopback, and then the header is all there is.
	r2 := req("127.0.0.1:4444", "x", "", "")
	r2.Header.Set("X-Forwarded-For", "10.0.0.9, 70.1.1.1")
	if got := targetIP(r2); got != "10.0.0.9" {
		t.Errorf("behind a loopback redirector targetIP = %q, want the first forwarded hop", got)
	}
}
