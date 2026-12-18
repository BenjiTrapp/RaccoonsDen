package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/tunnel"
)

// The tests in riderapi_test.go replace every dependency of riderStartWith with
// a fake, which proves the logic around the seams and nothing about what is
// plugged into them. These pin riderProd itself and run the real glue — the
// real CDP client, the real launcher, the real direct fetch — against a fake
// browser process and a fake DevTools server, so a stand-in left in the
// production path cannot pass.

// ---- riderProd, field by field -----------------------------------------------

func TestEveryProductionDependencyIsTheRealOne(t *testing.T) {
	// A canned stand-in in any of these is not a cosmetic change: what it would
	// mean to an operator is spelled out beside each.
	want := map[string]struct {
		fn   any
		cost string
	}{
		"engagement": {getActiveEngagement, "the profile would be filed under the wrong engagement, or none"},
		"findBrowser": {tunnel.FindBrowser,
			"the ride would launch a browser that is not the one on this machine, or fail on Edge-only consoles"},
		"launch":  {riderLaunch, "the proxy arguments would never reach the browser, so a ride shown as going through a peer would exit at the operator's address"},
		"connect": {riderConnect, "the console would drive nothing while reporting a connected session"},
		"verify": {riderVerifyEgress,
			"the browser measurement would never be made, and every ride would display an address as measured that nothing measured"},
		"direct": {riderDirectEgress,
			"leak detection would be dead: the operator's own address would never be compared with the browser's"},
	}
	v := reflect.ValueOf(riderProd)
	for i := 0; i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		w, ok := want[name]
		if !ok {
			t.Errorf("riderProd gained a field %q this table does not pin; decide what a canned stand-in would mean and add it", name)
			continue
		}
		if v.Field(i).IsNil() {
			t.Errorf("riderProd.%s is nil", name)
			continue
		}
		if v.Field(i).Pointer() != reflect.ValueOf(w.fn).Pointer() {
			t.Errorf("riderProd.%s is not the real implementation: %s", name, w.cost)
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("riderProd has no field %q any more", name)
	}
}

func TestTheDirectAskStartsOutAimedAtTheSameServiceAsTheBrowsersAsk(t *testing.T) {
	if riderDirectURL != riderEgressEndpoint {
		t.Errorf("the controller asks %s while the browser asks %s; the comparison is between two different services", riderDirectURL, riderEgressEndpoint)
	}
	u, err := url.Parse(riderEgressEndpoint)
	if err != nil || u.Scheme != "https" || u.Host != "api.ipify.org" {
		t.Errorf("the egress endpoint changed to %q; it is a third party and should be changed on purpose", riderEgressEndpoint)
	}
}

// riderTeardownGap is a test seam inside the stream's tear-down. Left set in
// production it would run arbitrary code with a ride's claim held on every
// view that closes, so it must start nil and nothing but a test may set it.
func TestTheTeardownSeamIsUnsetInProduction(t *testing.T) {
	if riderTeardownGap.Load() != nil {
		t.Error("riderTeardownGap is set before any test touched it: production code installed the seam")
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, set := range []string{"riderTeardownGap.Store(", "riderTeardownGap.Swap(", "riderTeardownGap.CompareAndSwap("} {
			if strings.Contains(string(b), set) {
				t.Errorf("%s calls %s: only a test may install the tear-down seam", f, set)
			}
		}
	}
}

// ---- riderDirectEgress against a local server --------------------------------

func TestTheDirectEgressAsksTheConfiguredEndpointAndValidatesTheBody(t *testing.T) {
	var hits atomic.Int32
	var body atomic.Value
	body.Store("198.51.100.1\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
	old := riderDirectURL
	riderDirectURL = srv.URL
	defer func() { riderDirectURL = old }()

	got, err := riderDirectEgress(context.Background())
	if err != nil || got != "198.51.100.1" {
		t.Fatalf("got %q %v", got, err)
	}
	if hits.Load() != 1 {
		t.Errorf("the configured endpoint was asked %d times, want 1", hits.Load())
	}
	body.Store("<html>blocked</html>")
	if got, err := riderDirectEgress(context.Background()); err == nil || got != "" {
		t.Errorf("a non-address body was accepted: %q %v", got, err)
	}
}

// ---- a fake DevTools server --------------------------------------------------

type fakeCDP struct {
	srv    *httptest.Server
	mu     sync.Mutex
	exprs  []string
	answer string
}

func newFakeCDP(t *testing.T, answer string) *fakeCDP {
	t.Helper()
	f := &fakeCDP{answer: answer}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "chrome://new-tab-page/",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/ws",
		}})
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		for {
			var data []byte
			if err := websocket.Message.Receive(ws, &data); err != nil {
				return
			}
			var m struct {
				ID     int64
				Method string
				Params struct{ Expression string }
			}
			json.Unmarshal(data, &m)
			result := map[string]any{}
			if m.Method == "Runtime.evaluate" {
				value := ""
				if m.Params.Expression == "location.href" {
					value = "about:blank"
				} else {
					f.mu.Lock()
					f.exprs = append(f.exprs, m.Params.Expression)
					value = f.answer
					f.mu.Unlock()
				}
				result = map[string]any{"result": map[string]any{"type": "string", "value": value}}
			}
			out, _ := json.Marshal(map[string]any{"id": m.ID, "result": result})
			websocket.Message.Send(ws, string(out))
		}
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCDP) port() int {
	_, p, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func (f *fakeCDP) fetches() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.exprs...)
}

func TestTheInBrowserExpressionAsksTheEndpointFreshAndReturnsTheResponseBody(t *testing.T) {
	f := newFakeCDP(t, "192.0.2.77")
	c, err := riderConnect(context.Background(), f.port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := riderVerifyEgress(context.Background(), c)
	if err != nil || got != "192.0.2.77" {
		t.Fatalf("what the browser answered did not come back as the measurement: %q %v", got, err)
	}
	ex := f.fetches()
	if len(ex) != 1 {
		t.Fatalf("%d expressions were evaluated, want exactly the one fetch: %q", len(ex), ex)
	}
	e := ex[0]
	if !strings.Contains(e, strconv.Quote(riderEgressEndpoint)) {
		t.Errorf("the browser is not asked the endpoint the operator is told about (%s): %s", riderEgressEndpoint, e)
	}
	if !strings.Contains(e, `no-store`) {
		t.Errorf("a cached answer could be reported as the current egress: %s", e)
	}
	if !strings.Contains(e, `r.text()`) {
		t.Errorf("the expression does not return the response body, so what it yields is not a measurement: %s", e)
	}
	if !strings.HasPrefix(e, "fetch(") {
		t.Errorf("the expression is not a fetch: %s", e)
	}
	for _, canned := range []string{"192.0.2.77", "return \"", "Promise.resolve"} {
		if strings.Contains(e, canned) {
			t.Errorf("the expression carries a literal (%q) instead of reading the response: %s", canned, e)
		}
	}
}

// ---- the real glue, end to end ----------------------------------------------

// rideStack points riderProd at a fake browser process and a fake DevTools
// server while keeping connect, verify, direct, launch and engagement real.
type rideStack struct {
	cdp    *fakeCDP
	argv   string
	direct *httptest.Server
}

func newRideStack(t *testing.T, browserAnswer, directAnswer string) *rideStack {
	t.Helper()
	t.Setenv(engagement.EnvRoot, t.TempDir())
	setActiveEngagement("acme")
	t.Cleanup(func() { setActiveEngagement("") })

	st := &rideStack{cdp: newFakeCDP(t, browserAnswer)}
	script, argv := fakeBrowserScript(t, st.cdp.port())
	st.argv = argv
	st.direct = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(directAnswer))
	}))
	t.Cleanup(st.direct.Close)

	oldProd, oldURL := riderProd, riderDirectURL
	riderProd.findBrowser = func() (string, string, error) { return script, "chrome", nil }
	riderDirectURL = st.direct.URL
	t.Cleanup(func() { riderProd, riderDirectURL = oldProd, oldURL })
	return st
}

func TestARideThroughTheRealGlueReportsWhatTheBrowserAnsweredAndPassesTheProxyOn(t *testing.T) {
	st := newRideStack(t, "192.0.2.77", "198.51.100.1")
	s, err := riderStart(Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"})
	if err != nil {
		t.Fatal(err)
	}
	defer riderEnd(s.ID)

	if s.Egress.Measured != "192.0.2.77" || s.Egress.Direct != "198.51.100.1" || !s.Egress.Verified || s.Egress.Leak {
		t.Errorf("the report is not what the two servers answered: %+v", s.Egress)
	}
	if len(st.cdp.fetches()) != 1 {
		t.Errorf("the browser was asked %d times, want 1", len(st.cdp.fetches()))
	}
	if s.Client == nil || s.Port != st.cdp.port() {
		t.Errorf("the session is not connected to the browser's debug port: %+v", s)
	}
	var argv []string
	for i := 0; i < 50 && len(argv) < 12; i++ {
		b, _ := os.ReadFile(st.argv)
		argv = strings.Fields(string(b))
		time.Sleep(20 * time.Millisecond)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--proxy-server=socks5://10.9.8.7:1080") {
		t.Errorf("the proxy decision never reached the real launcher's argv: %v", argv)
	}
	engDir, _ := engagement.Dir("acme")
	if !strings.HasPrefix(s.ProfileDir, filepath.Join(engDir, "rider")+string(filepath.Separator)) ||
		!strings.Contains(joined, "--user-data-dir="+s.ProfileDir) {
		t.Errorf("the browser's profile %q is not the session's, under the engagement: %v", s.ProfileDir, argv)
	}
}

func TestARideThroughTheRealGlueDetectsALeak(t *testing.T) {
	newRideStack(t, "198.51.100.1", "198.51.100.1")
	s, err := riderStart(Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"})
	if err != nil {
		t.Fatal(err)
	}
	defer riderEnd(s.ID)
	if !s.Egress.Leak || s.Egress.Verified {
		t.Errorf("the real direct comparison did not run or did not compare: %+v", s.Egress)
	}
}

// ---- the handler's JSON ------------------------------------------------------

func riderPostJSON(t *testing.T, h http.Handler, path string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("%s did not answer JSON: %v: %s", path, err, rec.Body.String())
	}
	return m
}

func TestTheStartResponseCarriesWhatAnOperatorReads(t *testing.T) {
	st := newRideStack(t, "198.51.100.1", "198.51.100.1") // browser == operator: a leak
	mux := http.NewServeMux()
	registerRiderHandlers(mux)

	m := riderPostJSON(t, mux, "/api/rider/start",
		Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"})
	if m["error"] != nil {
		t.Fatalf("start failed: %v", m["error"])
	}
	id, _ := m["session"].(string)
	if id == "" {
		t.Fatalf("no session id: %v", m)
	}
	defer riderEnd(id)
	if p, _ := m["port"].(float64); int(p) != st.cdp.port() {
		t.Errorf("port = %v", m["port"])
	}
	if m["browser"] != "chrome" {
		t.Errorf("browser = %v", m["browser"])
	}
	if w, _ := m["warning"].(string); w == "" || !strings.Contains(w, "198.51.100.1") {
		t.Errorf("a leak was detected and the start response carries no warning naming the address: %v", m["warning"])
	}
	eg, _ := m["egress"].(map[string]any)
	if eg["leak"] != true || eg["verified"] != false || eg["measured"] != "198.51.100.1" ||
		eg["direct"] != "198.51.100.1" || eg["comparison"] != "same" || eg["endpoint"] != riderEgressEndpoint {
		t.Errorf("the egress object is missing what the panel renders: %v", eg)
	}

	s, _ := riderLookup(id)
	dir := s.ProfileDir
	end := riderPostJSON(t, mux, "/api/rider/end", map[string]string{"session": id})
	if end["ended"] != id {
		t.Errorf("end: %v", end)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("ending through the API left the profile: %v", err)
	}
	if again := riderPostJSON(t, mux, "/api/rider/end", map[string]string{"session": id}); again["error"] == nil {
		t.Error("ending the same session twice raised no error")
	}
}

func TestTheStartResponseHasNoWarningWhenNothingLeaks(t *testing.T) {
	newRideStack(t, "192.0.2.77", "198.51.100.1")
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	m := riderPostJSON(t, mux, "/api/rider/start", Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"})
	if id, _ := m["session"].(string); id != "" {
		defer riderEnd(id)
	}
	if w, ok := m["warning"]; !ok || w != "" {
		t.Errorf("warning = %v (present %v); want present and empty", w, ok)
	}
	eg, _ := m["egress"].(map[string]any)
	if eg["verified"] != true || eg["leak"] != false {
		t.Errorf("%v", eg)
	}
}

func TestStartRefusesAnEgressItCannotHonourThroughTheAPI(t *testing.T) {
	newRideStack(t, "192.0.2.77", "198.51.100.1")
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	m := riderPostJSON(t, mux, "/api/rider/start", Egress{Mode: "peer", Peer: "12D3KooWx"})
	if e, _ := m["error"].(string); !strings.Contains(e, "socks start") || m["session"] != nil {
		t.Errorf("%v", m)
	}
}

// ---- refusing to put anything into a leaking or unverified ride --------------

func TestARideThatLeaksIsRefusedAndTheRefusalNamesTheAddress(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	s := &riderSession{ID: "abc", Egress: newRiderEgressReport(e, "198.51.100.1", nil, "198.51.100.1", nil)}
	err := riderRefuseOnLeak(s)
	if err == nil {
		t.Fatal("a session exiting at the operator's own address was allowed to proceed")
	}
	if !strings.Contains(err.Error(), "198.51.100.1") {
		t.Errorf("the refusal does not name the leaking address: %v", err)
	}
}

func TestARideWhoseEgressWasNeverVerifiedIsRefusedToo(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	cases := map[string]*riderSession{
		"browser could not be measured": {ID: "a", Egress: newRiderEgressReport(e, "", errEgressUnchecked, "", nil)},
		"comparison unavailable":        {ID: "b", Egress: newRiderEgressReport(e, "203.0.113.9", nil, "", errors.New("offline"))},
		"no check recorded at all":      {ID: "c"},
	}
	for name, s := range cases {
		err := riderRefuseOnLeak(s)
		if err == nil {
			t.Errorf("%s: an unverified egress was allowed to proceed", name)
			continue
		}
		if !strings.Contains(err.Error(), "unverified") {
			t.Errorf("%s: the refusal does not say the egress is unverified: %v", name, err)
		}
	}
	if riderRefuseOnLeak(nil) == nil {
		t.Error("a missing session was allowed to proceed")
	}
}

func TestAVerifiedRideIsNotRefused(t *testing.T) {
	e := Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"}
	peer := &riderSession{ID: "a", Egress: newRiderEgressReport(e, "203.0.113.9", nil, "198.51.100.1", nil)}
	direct := &riderSession{ID: "b", Egress: newRiderEgressReport(Egress{Mode: "direct"}, "198.51.100.1", nil, "", nil)}
	for name, s := range map[string]*riderSession{"peer": peer, "direct": direct} {
		if err := riderRefuseOnLeak(s); err != nil {
			t.Errorf("%s: a verified ride was refused: %v", name, err)
		}
	}
}
