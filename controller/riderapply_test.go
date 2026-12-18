package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/ridersession"
	"internal/sync-mesh/pkg/tunnel"
)

func TestAnAlreadyExpiredCookieIsReportedRatherThanApplied(t *testing.T) {
	past := time.Now().Add(-48 * time.Hour).Unix()
	res := riderApply(context.Background(), nil, "https://x.test/",
		[]ridersession.Cookie{{Name: "SID", Value: "v", Domain: ".x.test", Expires: past}},
		time.Now())
	if len(res) != 1 {
		t.Fatalf("%d results for one cookie", len(res))
	}
	if res[0].Applied {
		t.Error("an expired cookie was applied; the page would show a login form and " +
			"nothing would say the cookie was already dead")
	}
	if !strings.Contains(res[0].Why, "expired") {
		t.Errorf("the result does not say it expired: %q", res[0].Why)
	}
}

func TestEveryCookieGetsItsOwnResultIncludingTheRefusals(t *testing.T) {
	res := riderApply(context.Background(), nil, "https://x.test/",
		[]ridersession.Cookie{
			{Name: "ok", Value: "v", Domain: ".x.test"},
			{Name: "wrongdomain", Value: "v", Domain: ".other.test"},
			{Name: "", Value: "v", Domain: ".x.test"},
		}, time.Now())
	if len(res) != 3 {
		t.Fatalf("%d results for three cookies — a partial application with no "+
			"per-cookie answer is what produces a login page and no explanation",
			len(res))
	}
	for _, r := range res {
		if !r.Applied && strings.TrimSpace(r.Why) == "" {
			t.Errorf("%q was not applied and gives no reason", r.Name)
		}
	}
}

func TestApplyingACookieGoesThroughTheAuditedRevealPath(t *testing.T) {
	b, err := os.ReadFile("riderapi.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "auditLog.Log") {
		t.Error("applying cookies does not audit; pkg/loot exists so that secrets " +
			"leave only by an audited reveal, and a bulk unaudited read for the " +
			"rider's convenience contradicts the one property it is for")
	}
}

// ---- a fake DevTools server that answers Network.setCookie -------------------

type setCookieCDP struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []map[string]any
	// reply is the result body returned for every Network.setCookie.
	reply string
	// hang makes the fake read Network.setCookie and never answer it.
	hang bool
	// protoErr, when set, answers Network.setCookie with a CDP error frame.
	protoErr string
	// jar is the result body returned for Network.getAllCookies; jarCalls
	// counts those calls.
	jar      string
	jarCalls int
	// navReply is the result body for Page.navigate ({} when empty); navURLs
	// records each URL it was asked to open, methods every method called.
	navReply string
	navURLs  []string
	methods  []string
}

func newSetCookieCDP(t *testing.T, reply string) *setCookieCDP {
	t.Helper()
	f := &setCookieCDP{reply: reply}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "about:blank",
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
				Params map[string]any
			}
			json.Unmarshal(data, &m)
			result := json.RawMessage(`{}`)
			var frame map[string]any
			f.mu.Lock()
			f.methods = append(f.methods, m.Method)
			if m.Method == "Page.navigate" {
				u, _ := m.Params["url"].(string)
				f.navURLs = append(f.navURLs, u)
				if f.navReply != "" {
					result = json.RawMessage(f.navReply)
				}
			}
			f.mu.Unlock()
			if m.Method == "Network.getAllCookies" {
				f.mu.Lock()
				f.jarCalls++
				if f.jar != "" {
					result = json.RawMessage(f.jar)
				}
				f.mu.Unlock()
			}
			if m.Method == "Network.setCookie" {
				f.mu.Lock()
				f.calls = append(f.calls, m.Params)
				result = json.RawMessage(f.reply)
				hang, protoErr := f.hang, f.protoErr
				f.mu.Unlock()
				if hang {
					continue
				}
				if protoErr != "" {
					frame = map[string]any{"id": m.ID, "error": map[string]any{"code": -32000, "message": protoErr}}
				}
			}
			if frame == nil {
				frame = map[string]any{"id": m.ID, "result": result}
			}
			out, _ := json.Marshal(frame)
			websocket.Message.Send(ws, string(out))
		}
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *setCookieCDP) client(t *testing.T) *tunnel.CDPClient {
	t.Helper()
	_, p, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c, err := riderConnect(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (f *setCookieCDP) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c["name"].(string))
	}
	return out
}

func (f *setCookieCDP) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestAnExpiredCookieNeverReachesChromeWhileItsNeighboursDo(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	past := time.Now().Add(-time.Hour).Unix()
	future := time.Now().Add(time.Hour).Unix()
	res := riderApply(context.Background(), f.client(t), "https://x.test/", []ridersession.Cookie{
		{Name: "dead", Value: "v", Domain: ".x.test", Expires: past},
		{Name: "live", Value: "v", Domain: ".x.test", Expires: future},
	}, time.Now())
	if len(res) != 2 || res[0].Name != "dead" || res[1].Name != "live" {
		t.Fatalf("results are not one per cookie in input order: %+v", res)
	}
	if res[0].Applied {
		t.Error("the expired cookie was reported applied")
	}
	if !res[1].Applied {
		t.Errorf("the live cookie was not applied: %q", res[1].Why)
	}
	got := f.names()
	if len(got) != 1 || got[0] != "live" {
		t.Errorf("Network.setCookie was called for %v; for the expired cookie Chrome "+
			"reads a past expiry as a deletion, so sending it reports success and removes the cookie", got)
	}
}

func TestACookieExpiringExactlyNowIsExpired(t *testing.T) {
	now := time.Now()
	res := riderApply(context.Background(), nil, "https://x.test/",
		[]ridersession.Cookie{{Name: "edge", Value: "v", Domain: ".x.test", Expires: now.Unix()}}, now)
	if res[0].Applied || !strings.Contains(res[0].Why, "expired") {
		t.Errorf("a cookie expiring at this very second was not refused as expired: %+v", res[0])
	}
}

func TestASessionCookieIsNotJudgedByAnExpiryItWillNotBeSentWith(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	past := time.Now().Add(-72 * time.Hour).Unix()
	res := riderApply(context.Background(), f.client(t), "https://x.test/", []ridersession.Cookie{
		{Name: "sess", Value: "v", Domain: ".x.test", Session: true, Expires: past},
	}, time.Now())
	if !res[0].Applied {
		t.Fatalf("a session cookie was refused over an expiry that is never sent: %q", res[0].Why)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, has := f.calls[0]["expires"]; has {
		t.Error("the stale expiry was sent, which would make Chrome treat the cookie as persistent and delete it")
	}
}

func TestACookieThatPassesValidationButHasNoBrowserIsNotReportedApplied(t *testing.T) {
	res := riderApply(context.Background(), nil, "https://x.test/",
		[]ridersession.Cookie{{Name: "ok", Value: "v", Domain: ".x.test"}}, time.Now())
	if res[0].Applied {
		t.Error("a cookie was reported applied with no browser to apply it to")
	}
	if strings.TrimSpace(res[0].Why) == "" {
		t.Error("a validation-only result does not say that nothing was set")
	}
}

func TestSetCookieThatDoesNotConfirmStorageIsNotReportedApplied(t *testing.T) {
	for name, reply := range map[string]string{
		"success false":   `{"success":false}`,
		"success missing": `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newSetCookieCDP(t, reply)
			res := riderApply(context.Background(), f.client(t), "https://x.test/",
				[]ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test"}}, time.Now())
			if res[0].Applied {
				t.Error("Chrome did not confirm the cookie was stored and it was reported applied")
			}
			if strings.TrimSpace(res[0].Why) == "" {
				t.Error("an unconfirmed cookie gives no reason")
			}
		})
	}
}

func TestACallThatFailsReportsTheCookieNotAppliedWithTheFailureNamed(t *testing.T) {
	ck := []ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test"}}
	cases := map[string]func(t *testing.T) (*tunnel.CDPClient, context.Context){
		"transport closed": func(t *testing.T) (*tunnel.CDPClient, context.Context) {
			f := newSetCookieCDP(t, `{"success":true}`)
			c := f.client(t)
			c.Close()
			return c, context.Background()
		},
		"no answer before the deadline": func(t *testing.T) (*tunnel.CDPClient, context.Context) {
			f := newSetCookieCDP(t, `{}`)
			f.hang = true
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			t.Cleanup(cancel)
			return f.client(t), ctx
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			c, ctx := mk(t)
			res := riderApply(ctx, c, "https://x.test/", ck, time.Now())
			if len(res) != 1 {
				t.Fatalf("%d results for one cookie", len(res))
			}
			if res[0].Applied {
				t.Error("a cookie was reported applied though the call failed")
			}
			if !strings.Contains(res[0].Why, "Network.setCookie") {
				t.Errorf("the reason does not name the failed call: %q", res[0].Why)
			}
		})
	}
}

func TestAReplyChromeCannotBeReadOrRejectedIsNotReportedApplied(t *testing.T) {
	cases := map[string]struct {
		reply, protoErr string
		wantInWhy       string
	}{
		"not an object":  {reply: `"junk"`, wantInWhy: "could not be read"},
		"protocol error": {reply: `{}`, protoErr: "Invalid cookie fields", wantInWhy: "Invalid cookie fields"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSetCookieCDP(t, tc.reply)
			f.protoErr = tc.protoErr
			res := riderApply(context.Background(), f.client(t), "https://x.test/",
				[]ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test"}}, time.Now())
			if res[0].Applied {
				t.Error("an unusable reply was reported as applied")
			}
			if !strings.Contains(res[0].Why, tc.wantInWhy) {
				t.Errorf("the reason does not carry the cause (%q): %q", tc.wantInWhy, res[0].Why)
			}
			if n := strings.Count(res[0].Why, "Network.setCookie"); tc.protoErr != "" && n != 1 {
				t.Errorf("the reason names the method %d times, want once: %q", n, res[0].Why)
			}
		})
	}
}

func TestAMissingSuccessFieldIsNotReportedLikeASuccessFalse(t *testing.T) {
	why := func(reply string) string {
		f := newSetCookieCDP(t, reply)
		return riderApply(context.Background(), f.client(t), "https://x.test/",
			[]ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test"}}, time.Now())[0].Why
	}
	absent, no := why(`{}`), why(`{"success":false}`)
	if absent == "" || no == "" || absent == no {
		t.Errorf("an absent success and success=false read the same, so a protocol change looks like a "+
			"cookie rule:\n absent: %q\n false:  %q", absent, no)
	}
	if strings.Contains(absent, "success=false") {
		t.Errorf("an absent success field is described as false: %q", absent)
	}
}

func TestACookieSentToChromeButNotConfirmedIsAuditedAsSentNotSet(t *testing.T) {
	ck := []ridersession.Cookie{{Name: "c", Value: "TOPSECRETVALUE", Domain: ".x.test"}}
	cases := map[string]func(t *testing.T) (*tunnel.CDPClient, context.Context){
		"success false": func(t *testing.T) (*tunnel.CDPClient, context.Context) {
			return newSetCookieCDP(t, `{"success":false}`).client(t), context.Background()
		},
		"success absent": func(t *testing.T) (*tunnel.CDPClient, context.Context) {
			return newSetCookieCDP(t, `{}`).client(t), context.Background()
		},
		"timeout": func(t *testing.T) (*tunnel.CDPClient, context.Context) {
			f := newSetCookieCDP(t, `{}`)
			f.hang = true
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			t.Cleanup(cancel)
			return f.client(t), ctx
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			path := withAuditFile(t)
			c, ctx := mk(t)
			res := riderApplyToRide(ctx, c, "sess9", "https://x.test/", ck, []string{"peer-z"}, time.Now())
			if res[0].Applied {
				t.Fatal("setup: the cookie was confirmed")
			}
			lines := applyAuditLines(t, path)
			if len(lines) != 2 {
				t.Fatalf("%d audit entries; want the sent cookie plus the summary:\n%s", len(lines), strings.Join(lines, "\n"))
			}
			cookieLine := lines[0]
			if !strings.Contains(cookieLine, "sent, unconfirmed") || !strings.Contains(cookieLine, "peer-z") {
				t.Errorf("the value left the store and the entry does not say sent-unconfirmed and for which peer: %s", cookieLine)
			}
			if strings.Contains(cookieLine, " set in session") {
				t.Errorf("an unconfirmed cookie was audited as set: %s", cookieLine)
			}
			if !strings.Contains(lines[1], "0 of 1 cookies set") || !strings.Contains(lines[1], "1 sent unconfirmed") {
				t.Errorf("the summary does not separate set from sent-unconfirmed: %s", lines[1])
			}
			if strings.Contains(strings.Join(lines, "\n"), "TOPSECRETVALUE") {
				t.Error("a cookie value reached the audit log")
			}
		})
	}
}

func TestACookieRefusedBeforeSendingIsNotAudited(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	past := time.Now().Add(-time.Hour).Unix()
	riderApplyToRide(context.Background(), f.client(t), "s", "https://x.test/", []ridersession.Cookie{
		{Name: "dead", Value: "v", Domain: ".x.test", Expires: past},
		{Name: "elsewhere", Value: "v", Domain: ".other.test"},
	}, nil, time.Now())
	lines := applyAuditLines(t, path)
	if len(lines) != 1 || !strings.Contains(lines[0], "0 of 2 cookies set, 0 sent unconfirmed") {
		t.Errorf("a cookie that never left the store was audited as sent:\n%s", strings.Join(lines, "\n"))
	}
}

// A ride that ended between Browser() and the call: the client refuses to send,
// so the cookie never reached Chrome and is not audited as sent.
func TestACookieTheClientNeverSentIsNotAuditedAsSent(t *testing.T) {
	path := withAuditFile(t)
	c := newSetCookieCDP(t, `{"success":true}`).client(t)
	c.CloseWithCause(errors.New("ride session s ended"))
	res := riderApplyToRide(context.Background(), c, "s", "https://x.test/", []ridersession.Cookie{
		{Name: "c", Value: "v", Domain: ".x.test"},
	}, nil, time.Now())
	if res[0].Applied || !strings.Contains(res[0].Why, "ride session s ended") {
		t.Errorf("a cookie on an ended ride: %+v", res[0])
	}
	lines := applyAuditLines(t, path)
	if len(lines) != 1 || !strings.Contains(lines[0], "0 of 1 cookies set, 0 sent unconfirmed") {
		t.Errorf("a cookie that never reached Chrome was audited as sent:\n%s", strings.Join(lines, "\n"))
	}
}

// ---- the audit trail ---------------------------------------------------------

func withAuditFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	lg, err := audit.New(path)
	if err != nil {
		t.Fatal(err)
	}
	prev := auditLog
	auditLog = lg
	t.Cleanup(func() { auditLog = prev })
	return path
}

func applyAuditLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "rider apply") {
			out = append(out, l)
		}
	}
	return out
}

func TestEachAppliedCookieAndTheRideAreAuditedAndNoValueIsLogged(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	past := time.Now().Add(-time.Hour).Unix()
	res := riderApplyToRide(context.Background(), f.client(t), "abc123", "https://x.test/", []ridersession.Cookie{
		{Name: "one", Value: "TOPSECRETVALUE", Domain: ".x.test"},
		{Name: "two", Value: "TOPSECRETVALUE", Domain: ".x.test"},
		{Name: "dead", Value: "TOPSECRETVALUE", Domain: ".x.test", Expires: past},
		{Name: "elsewhere", Value: "TOPSECRETVALUE", Domain: ".other.test"},
	}, []string{"peer-a", "peer-b", "peer-c", "peer-d"}, time.Now())
	if len(res) != 4 {
		t.Fatalf("%d results for four cookies", len(res))
	}
	lines := applyAuditLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("%d audit entries; want one per applied cookie (2) plus one for the ride:\n%s",
			len(lines), strings.Join(lines, "\n"))
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "abc123") {
		t.Error("the ride's audit entry does not name the session")
	}
	for _, name := range []string{"one", "two"} {
		if !strings.Contains(joined, name) {
			t.Errorf("no audit entry names the applied cookie %q", name)
		}
	}
	for _, want := range []string{"cookie one for .x.test set", "cookie two for .x.test set"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no audit entry says %q; the domain on the entry must be the cookie's own", want)
		}
	}
	if strings.Contains(joined, ".other.test") {
		t.Error("the domain of a cookie that was not applied reached the audit log")
	}
	if !strings.Contains(joined, "peer-a") || !strings.Contains(joined, "peer-b") {
		t.Error("an applied cookie's audit entry does not name the peer it was looted from")
	}
	for _, name := range []string{"dead", "elsewhere"} {
		if strings.Contains(joined, "cookie "+name) {
			t.Errorf("a cookie that was not applied (%q) was audited as applied", name)
		}
	}
	if strings.Contains(joined, "TOPSECRETVALUE") {
		t.Error("a cookie value reached the audit log")
	}
}

func TestEachAuditEntryCarriesItsOwnCookiesDomain(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	riderApplyToRide(context.Background(), f.client(t), "s", "https://a.x.test/", []ridersession.Cookie{
		{Name: "wide", Value: "v", Domain: ".x.test"},
		{Name: "narrow", Value: "v", Domain: "a.x.test", HostOnly: true},
	}, nil, time.Now())
	joined := strings.Join(applyAuditLines(t, path), "\n")
	for _, w := range []string{"cookie wide for .x.test set", "cookie narrow for a.x.test set"} {
		if !strings.Contains(joined, w) {
			t.Errorf("the audit trail does not say %q:\n%s", w, joined)
		}
	}
}

func TestApplyingWithAnAbsentAuditLogStillWorks(t *testing.T) {
	prev := auditLog
	auditLog = nil
	t.Cleanup(func() { auditLog = prev })
	f := newSetCookieCDP(t, `{"success":true}`)
	res := riderApplyToRide(context.Background(), f.client(t), "s", "https://x.test/",
		[]ridersession.Cookie{{Name: "c", Value: "v", Domain: ".x.test"}}, nil, time.Now())
	if !res[0].Applied {
		t.Errorf("a nil audit log stopped the apply: %q", res[0].Why)
	}
}

// ---- the leak gate -----------------------------------------------------------

func TestBrowserRefusesASessionWhoseTwoMeasurementsMatched(t *testing.T) {
	s := &riderSession{ID: "leaky", Client: &tunnel.CDPClient{},
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)}
	c, err := s.Browser()
	if err == nil || c != nil {
		t.Fatalf("a leaking session handed out its browser: %v %v", c, err)
	}
	if !strings.Contains(err.Error(), "203.0.113.9") {
		t.Errorf("the refusal does not name the measured address: %v", err)
	}
}

func TestBrowserRefusesASessionWhoseEgressWasNeverMeasured(t *testing.T) {
	for name, g := range map[string]riderEgressReport{
		"never recorded": {},
		"check failed":   newRiderEgressReport(Egress{Mode: "direct"}, "", errEgressUnchecked, "", nil),
	} {
		s := &riderSession{ID: "blind", Client: &tunnel.CDPClient{}, Egress: g}
		if c, err := s.Browser(); err == nil || c != nil {
			t.Errorf("%s: an unmeasured session handed out its browser: %v %v", name, c, err)
		}
	}
}

func TestBrowserHandsOutTheClientOfAVerifiedSession(t *testing.T) {
	cl := &tunnel.CDPClient{}
	s := &riderSession{ID: "good", Client: cl,
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"198.51.100.2", nil, "203.0.113.9", nil)}
	c, err := s.Browser()
	if err != nil || c != cl {
		t.Fatalf("a verified session was refused or returned the wrong client: %v %v", c, err)
	}
	direct := &riderSession{ID: "d", Client: cl,
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)}
	if _, err := direct.Browser(); err != nil {
		t.Errorf("a measured direct session was refused: %v", err)
	}
}

func TestBrowserOfNoSessionIsARefusalNotAPanic(t *testing.T) {
	var s *riderSession
	if c, err := s.Browser(); err == nil || c != nil {
		t.Errorf("a nil session produced a browser: %v %v", c, err)
	}
}

func registerForTest(t *testing.T, s *riderSession) {
	t.Helper()
	riderMu.Lock()
	riderSessions[s.ID] = s
	riderMu.Unlock()
	t.Cleanup(func() { riderEnd(s.ID) })
}

func postApply(t *testing.T, body string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rider/apply", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	handleRiderApply(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, rec.Body.String())
	}
	return out
}

func TestApplyRefusesALeakingSessionBeforeAnyCookieIsTouched(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	registerForTest(t, &riderSession{ID: "leak1", Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)})
	out := postApply(t, `{"session":"leak1","url":"https://x.test/","indices":[0]}`)
	msg, _ := out["error"].(string)
	if msg == "" {
		t.Fatalf("a leaking session was not refused: %v", out)
	}
	if !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("the refusal does not name the measured address: %s", msg)
	}
	if f.count() != 0 {
		t.Errorf("%d cookies were sent to a browser that leaks", f.count())
	}
	if _, has := out["results"]; has {
		t.Error("a refused apply still returned per-cookie results")
	}
}

func TestApplyRefusesAnUnknownSession(t *testing.T) {
	out := postApply(t, `{"session":"nope","url":"https://x.test/","indices":[0]}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "nope") {
		t.Errorf("an unknown session is not named in the refusal: %v", out)
	}
}

func TestEndingASessionTakesItsBrowserOutOfReach(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	s := &riderSession{ID: "ending", Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)}
	registerForTest(t, s)
	if c, err := s.Browser(); err != nil || c == nil {
		t.Fatalf("a live verified session gave no browser: %v %v", c, err)
	}
	riderEnd("ending")
	if c, _ := s.Browser(); c != nil {
		t.Error("an ended session still hands out its (closed) browser")
	}
}

// Run with -race: handlers reach a session through Browser while the process
// watcher or an explicit end tears it down on another goroutine.
func TestAnEndRacingWithTheGateIsSafe(t *testing.T) {
	for i := 0; i < 20; i++ {
		s := &riderSession{ID: "race" + strconv.Itoa(i), Client: &tunnel.CDPClient{},
			Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)}
		riderMu.Lock()
		riderSessions[s.ID] = s
		riderMu.Unlock()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); s.Browser() }()
		go func() { defer wg.Done(); riderEnd(s.ID) }()
		wg.Wait()
	}
}

// ---- loot items become cookies -----------------------------------------------

func TestALootCookieBecomesACookieWithTheFlagsTheLootRecorded(t *testing.T) {
	c := riderCookieFromLoot(loot.Item{Kind: loot.KindCookie, User: "SID", Secret: "v",
		Domain: ".x.test", Path: "/a", Secure: true, HTTPOnly: true, Expires: 1900000000})
	if c.Name != "SID" || c.Value != "v" || c.Domain != ".x.test" || c.Path != "/a" ||
		!c.Secure || !c.HTTPOnly || c.Expires != 1900000000 {
		t.Errorf("a recorded attribute was lost: %+v", c)
	}
	if c.Session || c.HostOnly {
		t.Errorf("a persistent, dotted-domain cookie came out session=%v hostOnly=%v", c.Session, c.HostOnly)
	}
	for _, e := range []int64{0, -1} {
		if !riderCookieFromLoot(loot.Item{Kind: loot.KindCookie, User: "S", Domain: "x.test", Expires: e}).Session {
			t.Errorf("Expires %d is not a date; ExportCookies treats it as no expiry and so must this, "+
				"or a -1 sentinel makes a usable cookie 'expired'", e)
		}
	}
	s := riderCookieFromLoot(loot.Item{Kind: loot.KindCookie, User: "S", Domain: "x.test"})
	if !s.Session {
		t.Error("a cookie with no recorded expiry was not treated as a session cookie")
	}
	if !s.HostOnly {
		t.Error("a domain without a leading dot was not treated as host-only")
	}
}

// riderApply and SetCookieParams must read a non-positive Expires the same way
// as the loot path (riderCookieFromLoot, loot.ExportCookies): as "none
// recorded". If they disagreed, a cookie built elsewhere with Session false and
// Expires -1 would be refused as expired by one and sent with expires=-1, a
// deletion, by the other.
func TestAllThreeLayersReadANonPositiveExpiresAsNoExpiry(t *testing.T) {
	for _, e := range []int64{0, -1} {
		f := newSetCookieCDP(t, `{"success":true}`)
		res := riderApply(context.Background(), f.client(t), "https://x.test/", []ridersession.Cookie{
			{Name: "n", Value: "v", Domain: ".x.test", Expires: e},
		}, time.Now())
		if !res[0].Applied {
			t.Errorf("Expires %d: refused (%q), but loot treats it as no expiry", e, res[0].Why)
			continue
		}
		f.mu.Lock()
		if v, has := f.calls[0]["expires"]; has {
			t.Errorf("Expires %d was sent to Chrome as expires=%v", e, v)
		}
		f.mu.Unlock()
		if !riderCookieFromLoot(loot.Item{Kind: loot.KindCookie, User: "n", Domain: ".x.test", Expires: e}).Session {
			t.Errorf("Expires %d: the loot path does not treat it as a session cookie", e)
		}
	}
}

func TestTheApplyRouteIsRegisteredAndReachesTheGate(t *testing.T) {
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	f := newSetCookieCDP(t, `{"success":true}`)
	registerForTest(t, &riderSession{ID: "mux1", Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rider/apply",
		strings.NewReader(`{"session":"mux1","url":"https://x.test/","indices":[0]}`))
	req.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatal("/api/rider/apply is not registered by registerRiderHandlers")
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("the route did not answer JSON: %v: %s", err, rec.Body.String())
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("the route is not served by the apply handler (it should refuse the leaking session by address): %v", out)
	}
	if f.count() != 0 {
		t.Errorf("%d cookies were sent through a route to a leaking browser", f.count())
	}
}
