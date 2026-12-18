package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/tunnel"
)

func TestEgressThroughAPeerRefusesWhenNoProxyIsListening(t *testing.T) {
	_, err := riderProxyArgs(Egress{Mode: "peer", Peer: "12D3KooWx", ProxyAddr: ""})
	if err == nil {
		t.Fatal("egress through a peer was accepted with no proxy address; the " +
			"browser would have gone direct while the card said otherwise")
	}
	if !strings.Contains(err.Error(), "socks start") {
		t.Errorf("the refusal does not say how to start one: %v", err)
	}
}

func TestEgressArgsResolveDNSAtTheProxyNotLocally(t *testing.T) {
	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "socks5://127.0.0.1:1080") {
		t.Errorf("the proxy is not configured: %v", args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--proxy-bypass-list=") && a != riderNoBypass {
			t.Errorf("a peer ride carries a bypass list other than %s: %q. A page can reach whatever the "+
				"browser exempts from the proxy, and that includes the console's own loopback", riderNoBypass, a)
		}
	}
	found := false
	for _, a := range args {
		found = found || a == "--proxy-bypass-list=<-loopback>"
	}
	if !found {
		t.Errorf("a peer ride keeps Chrome's implicit bypass rules, which send loopback and link-local "+
			"around the proxy; want --proxy-bypass-list=<-loopback>: %v", args)
	}
	if strings.Contains(joined, "socks4") {
		t.Error("socks4 cannot carry a hostname, so DNS would resolve locally and " +
			"the operator's resolver would see the target domains")
	}
}

func TestDirectEgressTakesNoProxyArgs(t *testing.T) {
	args, err := riderProxyArgs(Egress{Mode: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range args {
		if strings.Contains(a, "proxy") {
			t.Errorf("direct egress configured a proxy: %v", args)
		}
	}
}

func TestTheProfileIsThrowawayAndUnderTheEngagement(t *testing.T) {
	b, err := os.ReadFile("riderapi.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, "user-data-dir") {
		t.Error("the browser does not get its own profile, so sessions from " +
			"different engagements accumulate in one jar")
	}
	if !strings.Contains(src, "os.RemoveAll") {
		t.Error("the profile is never deleted")
	}
}

func TestAnUnknownEgressModeIsRefusedNotTreatedAsDirect(t *testing.T) {
	// Non-empty on purpose: strings.Contains(msg, "") is always true, so an empty
	// mode would make the "names it" assertion vacuous.
	for _, mode := range []string{"Direct", "tor", "peer "} {
		args, err := riderProxyArgs(Egress{Mode: mode, ProxyAddr: "127.0.0.1:1080"})
		if err == nil {
			t.Errorf("mode %q was accepted with args %v", mode, args)
			continue
		}
		if !strings.Contains(err.Error(), strconv.Quote(mode)) {
			t.Errorf("the refusal for %q does not name it: %v", mode, err)
		}
	}
	if args, err := riderProxyArgs(Egress{}); err == nil {
		t.Errorf("an absent mode was accepted with args %v", args)
	}
}

func TestPeerEgressStopsWebRTCLeakingTheOperatorsAddress(t *testing.T) {
	args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range args {
		if a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" {
			found = true
		}
	}
	if !found {
		t.Errorf("WebRTC UDP bypasses SOCKS and would reveal the operator's address: %v", args)
	}
}

func TestTheRideBrowserOpensAtARealWindowSizeNotByEmulation(t *testing.T) {
	for name, extra := range map[string][]string{
		"direct": nil,
		"peer":   {"--proxy-server=socks5://127.0.0.1:1"},
	} {
		script, argvFile := fakeBrowserScript(t, 9222)
		profile := filepath.Join(t.TempDir(), "rider", "w")
		_, proc, exited, err := riderLaunch(script, profile, extra)
		if err != nil {
			t.Fatal(err)
		}
		proc.Kill()
		<-exited
		b, _ := os.ReadFile(argvFile)
		argv := strings.Fields(string(b))
		found := false
		for _, a := range argv {
			if a == "--window-size=1280,800" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the ride browser was launched without --window-size=1280,800, so it opens "+
				"at headless Chrome's 756x413 page: %v", name, argv)
		}
	}
	src, err := os.ReadFile("riderstream.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "Emulation.setDeviceMetricsOverride") {
		t.Error("the stream overrides device metrics: innerWidth would exceed outerWidth, " +
			"which a page can read")
	}
}

func TestAProxyAddressThatCouldInjectAnotherFlagValueIsRefused(t *testing.T) {
	for _, addr := range []string{"nocolon", "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:99999",
		":1080", "a b:1080", "h,evil:1080", "h;evil:1080"} {
		if args, err := riderProxyArgs(Egress{Mode: "peer", Peer: "p", ProxyAddr: addr}); err == nil {
			t.Errorf("proxy address %q was accepted: %v", addr, args)
		}
	}
}

func TestPeerEgressArgsAreDeterministic(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "[::1]:1080"}
	a, err := riderProxyArgs(e)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		b, _ := riderProxyArgs(e)
		if strings.Join(a, "\x00") != strings.Join(b, "\x00") {
			t.Fatalf("same input, different args: %v vs %v", a, b)
		}
	}
}

func TestWithoutABrowserTheEgressIsUnverifiedNotGuessed(t *testing.T) {
	got, err := riderVerifyEgress(context.Background(), nil)
	if got != "" {
		t.Errorf("an address %q came back with no browser to ask", got)
	}
	if !errors.Is(err, errEgressUnchecked) {
		t.Errorf("a skipped check is not marked unverified: %v", err)
	}
}

func TestEndingASessionDeletesItsProfileAndForgetsIt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rider", "abc")
	if err := os.MkdirAll(filepath.Join(dir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	riderMu.Lock()
	riderSessions["abc"] = &riderSession{ID: "abc", ProfileDir: dir}
	riderMu.Unlock()

	if s, ok := riderLookup("abc"); !ok || s.ProfileDir != dir {
		t.Fatalf("a registered session cannot be found: %v %v", s, ok)
	}
	if !riderEnd("abc") {
		t.Fatal("ending a live session reported nothing to end")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the profile survived the session: %v", err)
	}
	if _, ok := riderLookup("abc"); ok {
		t.Error("an ended session can still be looked up")
	}
	if riderEnd("abc") {
		t.Error("ending the same session twice reported success twice")
	}
}

// ---- the egress check: every way it can fail must come back unchecked --------

type fakeBrowser struct {
	navErr   error
	href     string // what location.href reports; "" means about:blank
	fetchOut string
	fetchErr error
	asked    []string
}

func (f *fakeBrowser) NavigateTo(ctx context.Context, url string) error { return f.navErr }

func (f *fakeBrowser) Execute(ctx context.Context, expr string) (string, error) {
	f.asked = append(f.asked, expr)
	if expr == "location.href" {
		if f.href != "" {
			return f.href, nil
		}
		return "about:blank", nil
	}
	return f.fetchOut, f.fetchErr
}

func TestAskingTheBrowserReturnsWhatItSawAndOnlyThat(t *testing.T) {
	got, err := riderAskBrowser(context.Background(), &fakeBrowser{fetchOut: " 203.0.113.9\n"})
	if err != nil || got != "203.0.113.9" {
		t.Fatalf("a good answer was not returned: %q %v", got, err)
	}
}

func TestAnExecuteFailureIsUncheckedNotAnAddress(t *testing.T) {
	got, err := riderAskBrowser(context.Background(),
		&fakeBrowser{fetchOut: "203.0.113.9", fetchErr: errors.New("Failed to fetch")})
	if got != "" {
		t.Errorf("an address %q came back although the fetch failed", got)
	}
	if !errors.Is(err, errEgressUnchecked) {
		t.Errorf("a failed fetch is not marked unchecked: %v", err)
	}
}

func TestANavigateFailureIsUncheckedNotAnAddress(t *testing.T) {
	got, err := riderAskBrowser(context.Background(),
		&fakeBrowser{navErr: errors.New("target closed"), fetchOut: "203.0.113.9"})
	if got != "" {
		t.Errorf("an address %q came back although the browser could not be pointed at a page", got)
	}
	if !errors.Is(err, errEgressUnchecked) {
		t.Errorf("a failed navigation is not marked unchecked: %v", err)
	}
}

func TestAnAnswerThatIsNotAnAddressIsNotAMeasurement(t *testing.T) {
	// "" and "null" are what an in-page failure looks like through CDP; the HTML
	// is what a captive portal answers.
	for _, body := range []string{"", "null", "<html>blocked by policy</html>", `{"error":"x"}`, "203.0.113.999"} {
		got, err := riderAskBrowser(context.Background(), &fakeBrowser{fetchOut: body})
		if got != "" || !errors.Is(err, errEgressUnchecked) {
			t.Errorf("body %q was accepted as a measurement: %q %v", body, got, err)
		}
	}
}

func TestABrowserThatNeverReachesTheBlankPageIsUnchecked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	f := &fakeBrowser{href: "chrome://new-tab-page/", fetchOut: "203.0.113.9"}
	got, err := riderAskBrowser(ctx, f)
	if got != "" || !errors.Is(err, errEgressUnchecked) {
		t.Errorf("asked from a page that cannot fetch, and got %q %v", got, err)
	}
	for _, e := range f.asked {
		if strings.HasPrefix(e, "fetch(") {
			t.Error("the fetch was issued from a page whose CSP refuses it")
		}
	}
}

// ---- the three outcomes of comparing with the operator's own address ---------

func TestDifferingAddressesAreVerifiedAndNoLeak(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	r := newRiderEgressReport(e, "203.0.113.9", nil, "198.51.100.1", nil)
	if !r.Verified || r.Leak || r.Comparison != riderCompareDiffers || r.Unchecked != "" || r.LeakWarning != "" {
		t.Errorf("a proxy that is carrying the traffic is not reported as verified: %+v", r)
	}
	if r.Measured != "203.0.113.9" || r.Direct != "198.51.100.1" {
		t.Errorf("the two addresses are not both reported: %+v", r)
	}
}

func TestEqualAddressesAreALeakNotAVerification(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	r := newRiderEgressReport(e, "198.51.100.1", nil, "198.51.100.1", nil)
	if r.Verified {
		t.Error("the browser exits at the operator's own address and it is labelled verified")
	}
	if !r.Leak || r.Comparison != riderCompareSame || r.LeakWarning == "" {
		t.Errorf("the leak is not stated in the report's own fields: %+v", r)
	}
	if !strings.Contains(r.LeakWarning, "198.51.100.1") {
		t.Errorf("the warning does not say which address: %q", r.LeakWarning)
	}
}

func TestEqualAddressesInDifferentNotationsAreStillEqual(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	r := newRiderEgressReport(e, "::ffff:198.51.100.1", nil, "198.51.100.1", nil)
	if !r.Leak || r.Verified {
		t.Errorf("a v4-mapped spelling of the operator's address passed as different: %+v", r)
	}
}

func TestAnUnavailableComparisonIsNeitherAPassNorALeak(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	r := newRiderEgressReport(e, "203.0.113.9", nil, "", errors.New("no route to host"))
	if r.Verified {
		t.Error("an unavailable comparison was treated as a pass")
	}
	if r.Leak {
		t.Error("an unavailable comparison was reported as a leak; it is unknown")
	}
	if r.Comparison != riderCompareUnknown || r.Unchecked == "" {
		t.Errorf("the comparison's unavailability is not stated: %+v", r)
	}
	if r.Measured != "203.0.113.9" {
		t.Errorf("the browser's measured address was thrown away: %+v", r)
	}
}

func TestAnUncheckedBrowserMeasurementNeverCarriesAnAddress(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	r := newRiderEgressReport(e, "10.9.8.7", errEgressUnchecked, "198.51.100.1", nil)
	if r.Verified || r.Measured != "" || r.Leak {
		t.Errorf("an unmeasured egress is presented as measured: %+v", r)
	}
	if r.Unchecked == "" || r.Endpoint == "" {
		t.Errorf("the report does not say why or which third party: %+v", r)
	}
}

func TestADirectEgressIsVerifiedByMeasurementAlone(t *testing.T) {
	r := newRiderEgressReport(Egress{Mode: "direct"}, "198.51.100.1", nil, "", nil)
	if !r.Verified || r.Comparison != "" || r.Leak {
		t.Errorf("%+v", r)
	}
}

func TestTheLeakIsInTheJSONTheCardReceives(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	b, _ := json.Marshal(newRiderEgressReport(e, "198.51.100.1", nil, "198.51.100.1", nil))
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["leak"] != true || m["verified"] != false || m["comparison"] != "same" || m["leak_warning"] == "" || m["leak_warning"] == nil {
		t.Errorf("the panel cannot tell this is a leak from %s", b)
	}
}

func TestTheDirectAskGoesOutWithoutAProxy(t *testing.T) {
	tr, ok := riderDirectClient().Transport.(*http.Transport)
	if !ok {
		t.Fatal("the direct client does not use an *http.Transport")
	}
	if tr.Proxy != nil {
		t.Error("the operator's own address is asked for through a proxy, so the comparison means nothing")
	}
}

func TestFetchingTheDirectAddress(t *testing.T) {
	var body string
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	ask := func() (string, error) {
		return riderFetchAddress(context.Background(), riderDirectClient(), srv.URL)
	}
	status, body = 200, "198.51.100.1\n"
	if got, err := ask(); err != nil || got != "198.51.100.1" {
		t.Errorf("a good answer: %q %v", got, err)
	}
	status, body = 200, "<html>captive portal</html>"
	if got, err := ask(); err == nil || got != "" {
		t.Errorf("a non-address was accepted: %q %v", got, err)
	}
	status, body = 503, "198.51.100.1"
	if got, err := ask(); err == nil || got != "" {
		t.Errorf("an error status was accepted: %q %v", got, err)
	}
}

// ---- launching and starting, with the outside world replaced -----------------

// fakeBrowserScript is a browser that records argv, answers the
// DevToolsActivePort handshake in whatever --user-data-dir it was given, and
// stays alive until killed.
func fakeBrowserScript(t *testing.T, port int) (script, argvFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake browser is a shell script")
	}
	dir := t.TempDir()
	argvFile = filepath.Join(dir, "argv")
	script = filepath.Join(dir, "fakebrowser")
	body := "#!/bin/sh\n" +
		"for a in \"$@\"; do printf '%s\\n' \"$a\" >> '" + argvFile + "'; " +
		"case \"$a\" in --user-data-dir=*) p=\"${a#--user-data-dir=}\";; esac; done\n" +
		"printf '" + strconv.Itoa(port) + "\\n/devtools/browser/x\\n' > \"$p/DevToolsActivePort\"\n" +
		"exec sleep 60\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return script, argvFile
}

func TestLaunchPutsTheProfileWhereItWasToldAndUsesTheSharedFlagList(t *testing.T) {
	script, argvFile := fakeBrowserScript(t, 9222)
	profile := filepath.Join(t.TempDir(), "rider", "abc")
	port, proc, exited, err := riderLaunch(script, profile, []string{"--proxy-server=socks5://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { proc.Kill(); <-exited }()
	if port != 9222 {
		t.Errorf("port = %d", port)
	}
	if _, err := os.Stat(filepath.Join(profile, "DevToolsActivePort")); err != nil {
		t.Errorf("the browser did not use the profile it was given: %v", err)
	}
	var argv []string
	for i := 0; i < 50 && len(argv) < 11; i++ {
		b, _ := os.ReadFile(argvFile)
		argv = strings.Fields(string(b))
		time.Sleep(20 * time.Millisecond)
	}
	want := append(tunnel.HeadlessArgs(profile), riderWindowSize, "--proxy-server=socks5://127.0.0.1:1")
	if strings.Join(argv, "\n") != strings.Join(want, "\n") {
		t.Errorf("argv\n got %q\nwant %q", argv, want)
	}
	select {
	case <-exited:
		t.Error("the exit channel is closed for a browser that is still running")
	default:
	}
	proc.Kill()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Error("the exit channel never closed after the browser was killed")
	}
}

type startProbe struct {
	deps        riderDeps
	eng         string
	launchedAt  string
	launchedBin string
	launchExtra []string
	proc        *os.Process
	exited      <-chan struct{}
	directCalls atomic.Int32
}

// newStartProbe supplies every dependency. The "browser" is a real `sleep` so
// the watcher, kill and wait behave as they do in production.
func newStartProbe(t *testing.T) *startProbe {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses sleep")
	}
	t.Setenv(engagement.EnvRoot, t.TempDir())
	p := &startProbe{eng: "acme"}
	p.deps = riderDeps{
		engagement:  func() string { return p.eng },
		findBrowser: func() (string, string, error) { return "/opt/fake/chrome", "chrome", nil },
		launch: func(browser, profileDir string, extra []string) (int, *os.Process, <-chan struct{}, error) {
			p.launchedBin, p.launchedAt, p.launchExtra = browser, profileDir, extra
			if err := os.MkdirAll(profileDir, 0o700); err != nil {
				return 0, nil, nil, err
			}
			cmd := exec.Command("sleep", "60")
			if err := cmd.Start(); err != nil {
				return 0, nil, nil, err
			}
			exited := make(chan struct{})
			go func() { cmd.Wait(); close(exited) }()
			p.proc, p.exited = cmd.Process, exited
			return 9222, cmd.Process, exited, nil
		},
		connect: func(ctx context.Context, port int) (*tunnel.CDPClient, error) {
			return tunnel.NewCDPClient(port), nil
		},
		verify: func(ctx context.Context, c *tunnel.CDPClient) (string, error) {
			return "203.0.113.9", nil
		},
		direct: func(ctx context.Context) (string, error) {
			p.directCalls.Add(1)
			return "198.51.100.1", nil
		},
	}
	return p
}

func (p *startProbe) cleanup(t *testing.T, s *riderSession) {
	t.Helper()
	if s != nil {
		riderEnd(s.ID)
	}
	if p.proc != nil {
		p.proc.Kill()
	}
}

var peerEgress = Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}

func TestTheProfileIsUnderTheEngagementAndTheProxyArgsReachTheLauncher(t *testing.T) {
	p := newStartProbe(t)
	s, err := riderStartWith(peerEgress, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	engDir, err := engagement.Dir("acme")
	if err != nil {
		t.Fatal(err)
	}
	riderRoot := filepath.Join(engDir, "rider") + string(filepath.Separator)
	if !strings.HasPrefix(p.launchedAt, riderRoot) || s.ProfileDir != p.launchedAt {
		t.Errorf("the profile %q (session says %q) is not under %q", p.launchedAt, s.ProfileDir, riderRoot)
	}
	if !strings.Contains(strings.Join(p.launchExtra, " "), "socks5://10.9.8.7:1080") {
		t.Errorf("the proxy decision never reached the browser: %v", p.launchExtra)
	}
	if got, ok := riderLookup(s.ID); !ok || got != s {
		t.Error("a started session cannot be found by its id")
	}
}

func TestStartingWithNoEngagementIsRefusedBeforeAnythingLaunches(t *testing.T) {
	p := newStartProbe(t)
	p.eng = ""
	if s, err := riderStartWith(peerEgress, p.deps); err == nil {
		riderEnd(s.ID)
		t.Fatal("a ride started with no engagement to hold its profile")
	}
	if p.launchedAt != "" {
		t.Error("the browser was launched before the refusal")
	}
}

func TestAnEdgeOnlyConsoleCanRide(t *testing.T) {
	p := newStartProbe(t)
	p.deps.findBrowser = func() (string, string, error) { return "/opt/fake/msedge", "edge", nil }
	s, err := riderStartWith(Egress{Mode: "direct"}, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if p.launchedBin != "/opt/fake/msedge" || s.BrowserKind != "edge" {
		t.Errorf("launched %q as %q", p.launchedBin, s.BrowserKind)
	}
}

func TestNoBrowserAtAllNamesBothThatWereLookedFor(t *testing.T) {
	p := newStartProbe(t)
	p.deps.findBrowser = func() (string, string, error) { return "", "", errors.New("no Chromium-based browser found") }
	_, err := riderStartWith(Egress{Mode: "direct"}, p.deps)
	if err == nil || !strings.Contains(err.Error(), "Chrome") || !strings.Contains(err.Error(), "Edge") {
		t.Errorf("the refusal does not say both browsers were tried: %v", err)
	}
	if p.launchedAt != "" {
		t.Error("something launched anyway")
	}
}

func TestProductionFindsABrowserTheWayTheTunnelLauncherDoes(t *testing.T) {
	// FindChrome alone cannot find Edge, so a console with Edge and no Chrome could not ride.
	if reflect.ValueOf(riderProd.findBrowser).Pointer() != reflect.ValueOf(tunnel.FindBrowser).Pointer() {
		t.Error("riderProd.findBrowser is not tunnel.FindBrowser")
	}
}

func TestAFailedConnectLeavesNoProfileNoProcessAndNoSession(t *testing.T) {
	p := newStartProbe(t)
	p.deps.connect = func(ctx context.Context, port int) (*tunnel.CDPClient, error) {
		return nil, errors.New("bad status")
	}
	s, err := riderStartWith(peerEgress, p.deps)
	if err == nil {
		riderEnd(s.ID)
		t.Fatal("a failed connect was reported as a started session")
	}
	if _, serr := os.Stat(p.launchedAt); !os.IsNotExist(serr) {
		t.Errorf("the profile survived a failed start: %v", serr)
	}
	// Wait on the launcher's own exit channel: a second os.Process.Wait on the
	// same process returns at once and would pass whether or not it was killed.
	select {
	case <-p.exited:
	case <-time.After(3 * time.Second):
		t.Error("the browser was left running after a failed start")
	}
	riderMu.Lock()
	n := len(riderSessions)
	riderMu.Unlock()
	if n != 0 {
		t.Errorf("%d session(s) registered after a failed start", n)
	}
}

func TestABrowserThatDiesOnItsOwnTakesItsSessionAndProfileWithIt(t *testing.T) {
	p := newStartProbe(t)
	s, err := riderStartWith(Egress{Mode: "direct"}, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if _, ok := riderLookup(s.ID); !ok {
		t.Fatal("not registered")
	}
	p.proc.Kill()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, ok := riderLookup(s.ID)
		_, serr := os.Stat(s.ProfileDir)
		if !ok && os.IsNotExist(serr) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Error("the browser exited and its session or profile is still there")
}

func TestStartReportsWhatWasMeasuredNotWhatWasConfigured(t *testing.T) {
	p := newStartProbe(t)
	s, err := riderStartWith(peerEgress, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if s.Egress.Measured != "203.0.113.9" || s.Egress.Direct != "198.51.100.1" || !s.Egress.Verified {
		t.Errorf("%+v", s.Egress)
	}
	if strings.Contains(s.Egress.Measured, "10.9.8.7") {
		t.Error("the configured proxy address was reported as the measurement")
	}
}

func TestStartKeepsAFailedCheckUnverified(t *testing.T) {
	p := newStartProbe(t)
	p.deps.verify = func(ctx context.Context, c *tunnel.CDPClient) (string, error) {
		return "", fmt.Errorf("%w: asking failed", errEgressUnchecked)
	}
	s, err := riderStartWith(peerEgress, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if s.Egress.Verified || s.Egress.Measured != "" || s.Egress.Unchecked == "" || s.Egress.Leak {
		t.Errorf("a failed check was reported as something else: %+v", s.Egress)
	}
	if p.directCalls.Load() != 0 {
		t.Error("the operator's address was fetched although the browser's was never measured")
	}
}

func TestStartSurfacesALeakInPeerMode(t *testing.T) {
	p := newStartProbe(t)
	p.deps.direct = func(ctx context.Context) (string, error) { return "203.0.113.9", nil }
	s, err := riderStartWith(peerEgress, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if s.Egress.Verified || !s.Egress.Leak || s.Egress.LeakWarning == "" {
		t.Errorf("the proxy is not carrying the traffic and start did not say so: %+v", s.Egress)
	}
}

func TestStartTreatsAnUnavailableComparisonAsUnchecked(t *testing.T) {
	p := newStartProbe(t)
	p.deps.direct = func(ctx context.Context) (string, error) { return "", errors.New("offline") }
	s, err := riderStartWith(peerEgress, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if s.Egress.Verified || s.Egress.Leak || s.Egress.Comparison != riderCompareUnknown || s.Egress.Unchecked == "" {
		t.Errorf("%+v", s.Egress)
	}
}

func TestDirectModeAsksTheThirdPartyOnceNotTwice(t *testing.T) {
	p := newStartProbe(t)
	s, err := riderStartWith(Egress{Mode: "direct"}, p.deps)
	if err != nil {
		t.Fatal(err)
	}
	defer p.cleanup(t, s)
	if p.directCalls.Load() != 0 {
		t.Error("a direct ride made a second request to the egress endpoint for no comparison")
	}
	if !s.Egress.Verified {
		t.Errorf("%+v", s.Egress)
	}
}
