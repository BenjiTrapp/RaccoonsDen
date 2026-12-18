package main

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/tunnel"
)

// peerRideSession is a verified peer ride whose re-measurement keeps answering
// the address it was verified at.
func peerRideSession(t *testing.T, id string, f *setCookieCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "peer-nav", ProxyAddr: "127.0.0.1:1080"},
			"198.51.100.7", nil, "203.0.113.9", nil),
		verify: func(context.Context, *tunnel.CDPClient) (string, error) { return "198.51.100.7", nil }})
}

func navLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "rider-navigate") {
			out = append(out, l)
		}
	}
	return out
}

func (f *setCookieCDP) navigated() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.navURLs...)
}

func TestNavigateOpensTheURLAndAuditsWhereTheRideWent(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	peerRideSession(t, "nv1", f)
	out := riderServe(t, http.MethodPost, "/api/rider/navigate",
		`{"session":"nv1","url":"https://app.x.test/login?code=SECRETCODE#frag"}`)
	if e, has := out["error"]; has {
		t.Fatalf("a valid navigation was refused: %v", e)
	}
	if out["navigated"] != true {
		t.Errorf("the response does not say the page was opened: %v", out)
	}
	if got := f.navigated(); len(got) != 1 || got[0] != "https://app.x.test/login?code=SECRETCODE#frag" {
		t.Errorf("Chrome was asked to open %v", got)
	}
	lines := navLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("%d navigate audit entries; want one:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	for _, w := range []string{"session=nv1", "https://app.x.test/login", "query omitted", "result=loaded", "peer-nav", "mode=peer"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("the navigate entry does not contain %q: %s", w, lines[0])
		}
	}
	if strings.Contains(lines[0], "SECRETCODE") || strings.Contains(lines[0], "frag") {
		t.Errorf("the audit entry holds the query or fragment: %s", lines[0])
	}
}

func TestNavigateRefusesAURLItWouldHaveToGuessAt(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "nv2", f)
	cases := map[string][]string{
		"x.test":              {"no scheme", "x.test", "https://x.test"},
		"x.test/login":        {"no scheme", "x.test/login"},
		"localhost:8080":      {`scheme "localhost"`, "localhost:8080"},
		"ftp://x.test/":       {`scheme "ftp"`},
		"javascript:alert(1)": {`scheme "javascript"`},
		"":                    {"url is empty"},
		"https:///nohost":     {"no host"},
	}
	for raw, want := range cases {
		out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv2","url":"`+raw+`"}`)
		msg, _ := out["error"].(string)
		for _, w := range want {
			if !strings.Contains(msg, w) {
				t.Errorf("url %q: refusal %q does not name %q", raw, msg, w)
			}
		}
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("refused URLs reached Chrome: %v", got)
	}
	if lines := navLines(t, path); len(lines) != 0 {
		t.Errorf("a refused URL was audited as a navigation:\n%s", strings.Join(lines, "\n"))
	}
}

func TestANavigationChromeReportsAsFailedIsAnErrorAndIsAudited(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	f.navReply = `{"frameId":"F1","errorText":"net::ERR_NAME_NOT_RESOLVED"}`
	verifiedJarSession(t, "nv3", f)
	out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv3","url":"https://nosuch.x.test/?t=SECRETTOKEN"}`)
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "ERR_NAME_NOT_RESOLVED") {
		t.Errorf("a failed load was not reported with Chrome's reason: %v", out)
	}
	if _, has := out["navigated"]; has {
		t.Errorf("a failed load still says navigated: %v", out)
	}
	lines := navLines(t, path)
	if len(lines) != 1 || !strings.Contains(lines[0], "result=failed") || !strings.Contains(lines[0], "ERR_NAME_NOT_RESOLVED") {
		t.Errorf("the failed navigation was not audited as failed:\n%s", strings.Join(lines, "\n"))
	}
	if len(lines) == 1 && strings.Contains(lines[0], "SECRETTOKEN") {
		t.Errorf("the failure entry repeats the query: %s", lines[0])
	}
}

func TestNavigateIsRefusedByTheLeakGateBeforeAnythingIsSent(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	leakingRideSession(t, "nv4", f)
	out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv4","url":"https://x.test/"}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("a leaking ride was not refused by its address: %v", out)
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("a leaking ride was navigated to %v", got)
	}
}

func TestNavigateRefusesAnUnknownOrEndedSessionAndAWrongMethod(t *testing.T) {
	registerForTest(t, &riderSession{ID: "nv5",
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
	if msg, _ := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nope","url":"https://x.test/"}`)["error"].(string); !strings.Contains(msg, `no ride session "nope"`) {
		t.Errorf("an unknown session was not refused by name: %q", msg)
	}
	if msg, _ := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv5","url":"https://x.test/"}`)["error"].(string); !strings.Contains(msg, "has ended") {
		t.Errorf("an ended session was not refused as ended: %q", msg)
	}
	if msg, _ := riderServe(t, http.MethodGet, "/api/rider/navigate", "")["error"].(string); msg != "POST only" {
		t.Errorf("a GET was not refused: %q", msg)
	}
}

// http through the proxy was measured to work (see ridernav.go); loopback was
// measured to bypass it.
func TestPlainHTTPIsAllowedThroughAPeerButLoopbackIsNot(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	peerRideSession(t, "nv6", f)
	if out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv6","url":"http://intranet.x.test/"}`); out["navigated"] != true {
		t.Errorf("an http:// URL was refused in a peer ride: %v", out)
	}
	for _, u := range []string{"http://localhost:8080/", "https://127.0.0.1/", "http://[::1]/", "http://app.localhost/"} {
		out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv6","url":"`+u+`"}`)
		if msg, _ := out["error"].(string); !strings.Contains(msg, "loopback") {
			t.Errorf("%s was not refused as loopback in a peer ride: %v", u, out)
		}
	}
	if got := f.navigated(); len(got) != 1 {
		t.Errorf("Chrome was asked to open %v; want only the http:// page", got)
	}

	g := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "nv7", g)
	if out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv7","url":"http://localhost:8080/"}`); out["navigated"] != true {
		t.Errorf("loopback was refused in a direct ride, where it is the operator's own machine by intent: %v", out)
	}
}

// riderLoopbackSpellings is every host spelling whose fate in a peer ride is
// pinned: true means refused, false means admitted. A spelling someone finds is
// one more line, here and in riderNavHosts (ridernav_browser_test.go), which
// loads each one in a real browser behind a proxy.
var riderLoopbackSpellings = []struct {
	host    string
	refused bool
}{
	{"127.0.0.1", true}, {"localhost", true}, {"[::1]", true}, {"app.localhost", true},
	// the four the review measured; the first three loaded the console's own
	// server in headless Chrome behind a dead proxy
	{"127.1", true}, {"2130706433", true}, {"localhost.", true}, {"0x7f000001", true},
	// the rest of 127.0.0.0/8 and its other spellings
	// Added by a coordinator probe after the fix: forms the suite did not carry,
	// each of which the implementation already handled. Recorded so a rewrite
	// cannot quietly lose them.
	{"127.000.000.001", true}, {"sub.sub.localhost", true},
	{"169.253.0.1", false}, {"localhost.example.com", false},
	{"0177.0.0.1", true}, {"0x7f.0.0.1", true}, {"0X7F.0.0.1", true}, {"127.0.1", true}, {"0x7f.1", true},
	{"017700000001", true}, {"127.0.0.1.", true}, {"127.255.255.254", true}, {"127.0x0.0.01", true},
	{"0x7f.0x.0x.1", true},
	// UTS #46 mapping: full-width digits and letters, the ideographic full stop,
	// a soft hyphen (ignored), upper case
	{"\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11", true}, {"127\u30020\u30020\u30021", true},
	{"\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54", true}, {"local\u00adhost", true},
	{"LOCALHOST", true}, {"LocalHost.", true}, {"app.localhost.", true}, {"localhost..", true},
	// IPv6 spellings, mapped and zoned
	{"[0:0:0:0:0:0:0:1]", true}, {"[::ffff:127.0.0.1]", true}, {"[::ffff:7f00:1]", true}, {"[::1%25lo0]", true},
	// link-local, which Chrome exempts from the proxy too; 169.254.169.254 is
	// cloud instance metadata
	{"169.254.169.254", true}, {"169.254.1.1", true}, {"2851995648", true}, {"[fe80::1]", true},
	{"[::ffff:169.254.169.254]", true},
	// admitted: these go to the proxy (measured), so they reach the peer
	{"0.0.0.0", false}, {"0", false}, {"[::]", false},
	{"localtest.me", false}, {"127.0.0.1.nip.io", false}, {"localhost.localdomain", false}, {"localhost6", false},
	{"notlocalhost", false}, {"localhost.x.test", false}, {"128.0.0.1", false}, {"126.255.255.255", false},
	{"169.255.0.1", false}, {"[fe00::1]", false}, {"intranet.x.test", false}, {"10.0.0.1", false},
	// not an address at all: a part out of range, or a non-number after a
	// number, is not read as IPv4 (Chrome rejects such a URL outright)
	{"127.0.0.256", false}, {"08.0.0.1", false},
}

func TestEverySpellingOfTheBypassedAddressesIsRefusedInAPeerRide(t *testing.T) {
	for _, tc := range riderLoopbackSpellings {
		raw := "http://" + tc.host + ":8080/"
		_, err := riderNavigateURL(raw, "peer")
		if tc.refused && (err == nil || !strings.Contains(err.Error(), "exempts from a proxy")) {
			t.Errorf("%q was not refused in a peer ride: %v", tc.host, err)
		}
		if !tc.refused && err != nil {
			t.Errorf("%q was refused in a peer ride, though it goes to the proxy: %v", tc.host, err)
		}
		if _, err := riderNavigateURL(raw, "direct"); err != nil && tc.refused {
			t.Errorf("%q was refused in a direct ride, where the operator's own machine is meant: %v", tc.host, err)
		}
	}
}

// The refusal says what the address is, so "127.1" is not a mystery.
func TestTheRefusalNamesTheAddressTheSpellingStandsFor(t *testing.T) {
	for host, want := range map[string]string{
		"127.1": "127.0.0.1, a loopback address", "2130706433": "127.0.0.1, a loopback address",
		"0x7f000001": "127.0.0.1, a loopback address", "localhost.": "localhost, which the browser treats as loopback",
		"169.254.169.254": "cloud instance metadata", "[::ffff:127.0.0.1]": "127.0.0.1, a loopback address",
	} {
		_, err := riderNavigateURL("http://"+host+"/", "peer")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: refusal %v does not say %q", host, err, want)
		}
	}
}

// The four the review measured, through the route: nothing reaches Chrome.
func TestTheReviewedSpellingsAreRefusedByTheRoute(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	peerRideSession(t, "nv9", f)
	for _, h := range []string{"127.1", "2130706433", "localhost.", "0x7f000001"} {
		out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv9","url":"http://`+h+`:8080/"}`)
		if msg, _ := out["error"].(string); !strings.Contains(msg, "loopback") {
			t.Errorf("%s was not refused as loopback in a peer ride: %v", h, out)
		}
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("Chrome was asked to open %v", got)
	}
}

func TestNavigatingKeepsTheJar(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "nv8", f)
	f.mu.Lock()
	before := len(f.methods)
	f.mu.Unlock()
	riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"nv8","url":"https://x.test/"}`)
	f.mu.Lock()
	called := append([]string(nil), f.methods[before:]...)
	f.mu.Unlock()
	if len(called) != 1 || called[0] != "Page.navigate" {
		t.Errorf("navigating called %v; want Page.navigate alone, so cookies set before it survive", called)
	}
}
