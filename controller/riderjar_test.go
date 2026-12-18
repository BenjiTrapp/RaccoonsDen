package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A jar as Chrome reports it: one cookie with a fractional expiry, one session
// cookie with the -1 CDP sends for "no expiry", and two that look like nothing.
const riderTestJar = `{"cookies":[
 {"name":"zzsess","value":"V1","domain":"app.x.test","path":"/","expires":-1,"httpOnly":true,"secure":true,"session":true,"sameSite":"Lax"},
 {"name":"_ga","value":"V2","domain":".x.test","path":"/","expires":1893456000.734,"httpOnly":false,"secure":false,"session":false},
 {"name":"consent","value":"V3","domain":".x.test","path":"/","expires":1893456000.25,"httpOnly":false,"secure":true,"session":false}
]}`

// verifiedJarSession is verifiedRideSession, repeated here because that one sits
// in a file built only with sqlite and nothing in this file needs a store.
func verifiedJarSession(t *testing.T, id string, f *setCookieCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
}

func leakingRideSession(t *testing.T, id string, f *setCookieCDP) {
	t.Helper()
	registerForTest(t, &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)})
}

// riderServe sends one request through the real mux, so each test also proves
// the route is registered, and decodes with UseNumber so an integer and a float
// on the wire can be told apart.
func riderServe(t *testing.T, method, target, body string) map[string]any {
	t.Helper()
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		// As the card sends every body; the routes refuse anything else.
		req.Header.Set("Content-Type", "application/json")
	}
	mux.ServeHTTP(rec, req)
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("%s %s did not answer JSON (status %d): %v: %.200s", method, target, rec.Code, err, rec.Body.String())
	}
	return out
}

func TestTheCookiesRouteReturnsTheJarUnderTheNamesTheCardReads(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	f.jar = riderTestJar
	verifiedJarSession(t, "jar1", f)
	out := riderServe(t, http.MethodGet, "/api/rider/cookies?session=jar1", "")
	if e, has := out["error"]; has {
		t.Fatalf("a verified session's jar was refused: %v", e)
	}
	rows, _ := out["cookies"].([]any)
	if len(rows) != 3 {
		t.Fatalf("%d rows for a jar of three: %v", len(rows), out)
	}
	for _, k := range []string{"name", "value", "domain", "path", "httpOnly", "secure", "session", "sameSite", "expires"} {
		if _, has := rows[0].(map[string]any)[k]; !has {
			t.Errorf("a cookie row has no %q field, which the card reads: %v", k, rows[0])
		}
	}
	first := rows[0].(map[string]any)
	if first["name"] != "zzsess" || first["session"] != true || first["httpOnly"] != true || first["sameSite"] != "Lax" {
		t.Errorf("the first row does not carry the browser's values: %v", first)
	}
	ga := rows[1].(map[string]any)
	n, ok := ga["expires"].(json.Number)
	if !ok || n.String() != "1893456000" {
		t.Errorf("expires = %v (%T); want the integer Unix seconds 1893456000, not CDP's float", ga["expires"], ga["expires"])
	}
	if n, _ := first["expires"].(json.Number); n.String() != "-1" {
		t.Errorf("a session cookie's -1 expiry became %v", first["expires"])
	}
}

func TestTheCookiesRouteIsRefusedByTheLeakGateBeforeTheJarIsRead(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	f.jar = riderTestJar
	leakingRideSession(t, "jar2", f)
	for _, target := range []string{"/api/rider/cookies?session=jar2", "/api/rider/finder?session=jar2"} {
		out := riderServe(t, http.MethodGet, target, "")
		if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
			t.Errorf("%s did not refuse the leaking session by its address: %v", target, out)
		}
		if _, has := out["cookies"]; has {
			t.Errorf("%s returned a jar for a leaking session", target)
		}
	}
	f.mu.Lock()
	n := f.jarCalls
	f.mu.Unlock()
	if n != 0 {
		t.Errorf("the jar of a leaking session was read %d time(s)", n)
	}
}

func TestTheJarRoutesRefuseAnUnknownOrEndedSessionAndAWrongMethod(t *testing.T) {
	registerForTest(t, &riderSession{ID: "jar3",
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)})
	for _, p := range []string{"/api/rider/cookies", "/api/rider/finder"} {
		if msg, _ := riderServe(t, http.MethodGet, p+"?session=nope", "")["error"].(string); !strings.Contains(msg, `no ride session "nope"`) {
			t.Errorf("%s: an unknown session was not refused by name: %q", p, msg)
		}
		if msg, _ := riderServe(t, http.MethodGet, p+"?session=jar3", "")["error"].(string); !strings.Contains(msg, "has ended") {
			t.Errorf("%s: an ended session was not refused as ended: %q", p, msg)
		}
		if msg, _ := riderServe(t, http.MethodPost, p+"?session=jar3", "")["error"].(string); msg != "GET only" {
			t.Errorf("%s: a POST was not refused: %q", p, msg)
		}
	}
}

func TestAJarReplyWithNoCookiesFieldIsAnErrorNotAnEmptyJar(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	f.jar = `{"other":[]}`
	verifiedJarSession(t, "jar4", f)
	out := riderServe(t, http.MethodGet, "/api/rider/cookies?session=jar4", "")
	if msg, _ := out["error"].(string); !strings.Contains(msg, "no cookies field") {
		t.Errorf("a reply without cookies was not reported as unreadable: %v", out)
	}
}

func TestTheFinderReturnsCandidatesSkippedAndHonestyTogether(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	f.jar = riderTestJar
	verifiedJarSession(t, "fd1", f)
	out := riderServe(t, http.MethodGet, "/api/rider/finder?session=fd1", "")
	if e, has := out["error"]; has {
		t.Fatalf("the finder was refused for a verified session: %v", e)
	}
	cands, _ := out["candidates"].([]any)
	if len(cands) != 1 {
		t.Fatalf("%d candidates; want the one session-shaped cookie: %v", len(cands), out)
	}
	c := cands[0].(map[string]any)
	ck, _ := c["cookie"].(map[string]any)
	if ck["name"] != "zzsess" || ck["domain"] != "app.x.test" || strings.TrimSpace(c["why"].(string)) == "" {
		t.Errorf("the candidate does not carry cookie.name, cookie.domain and why: %v", c)
	}
	skipped, has := out["skipped"]
	if !has {
		t.Fatal("the finder response has no skipped count; a number of candidates without the number " +
			"not proposed reads as a confident answer")
	}
	if n, _ := skipped.(json.Number); n.String() != "2" {
		t.Errorf("skipped = %v; two of three cookies were not proposed", skipped)
	}
	honesty, _ := out["honesty"].([]any)
	if len(honesty) == 0 {
		t.Error("the finder response dropped FindSession's honesty lines")
	}
}

// ---- apply with cookies written out --------------------------------------

func TestApplyAcceptsCookiesWrittenOutAndAuditsThem(t *testing.T) {
	path := withAuditFile(t)
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "ap1", f)
	out := postApply(t, `{"session":"ap1","url":"https://x.test/","cookies":[`+
		`{"name":"SID","value":"HANDTYPED","domain":".x.test","path":"/","same_site":"Lax"},`+
		`{"name":"OLD","value":"v","domain":".x.test","expires":1000}]}`)
	if e, has := out["error"]; has {
		t.Fatalf("cookies written out were refused: %v", e)
	}
	rows, _ := out["results"].([]any)
	if len(rows) != 2 {
		t.Fatalf("%d result rows for two cookies: %v", len(rows), out)
	}
	if r := rows[0].(map[string]any); r["name"] != "SID" || r["applied"] != true {
		t.Errorf("the written-out cookie was not applied: %v", r)
	}
	if r := rows[1].(map[string]any); r["applied"] != false || !strings.Contains(r["why"].(string), "expired") {
		t.Errorf("an expired written-out cookie was not refused as expired: %v", r)
	}
	if got := f.names(); len(got) != 1 || got[0] != "SID" {
		t.Errorf("Chrome was sent %v; the expired cookie must not reach it", got)
	}
	f.mu.Lock()
	ss := f.calls[0]["sameSite"]
	f.mu.Unlock()
	if ss != "Lax" {
		t.Errorf("same_site was not passed on: sameSite=%v", ss)
	}
	joined := strings.Join(applyAuditLines(t, path), "\n")
	if !strings.Contains(joined, "cookie SID for .x.test set") || !strings.Contains(joined, "1 of 2 cookies set") {
		t.Errorf("applying written-out cookies was not audited like a loot apply:\n%s", joined)
	}
	if strings.Contains(joined, "HANDTYPED") {
		t.Errorf("the audit trail holds a cookie value:\n%s", joined)
	}
}

func TestApplyRefusesBothIndicesAndCookiesAndNeither(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "ap2", f)
	cases := map[string]struct {
		body string
		want []string
	}{
		"both": {`{"session":"ap2","url":"https://x.test/","indices":[0],` +
			`"cookies":[{"name":"SID","value":"v","domain":".x.test"}]}`, []string{"both", "indices", "cookies"}},
		"neither": {`{"session":"ap2","url":"https://x.test/"}`, []string{"indices", "cookies"}},
		"both empty": {`{"session":"ap2","url":"https://x.test/","indices":[],"cookies":[]}`,
			[]string{"both", "indices", "cookies"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := postApply(t, tc.body)
			msg, _ := out["error"].(string)
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("refusal %q does not name %q", msg, w)
				}
			}
			if _, has := out["results"]; has {
				t.Error("a refused request returned results")
			}
		})
	}
	if f.count() != 0 {
		t.Errorf("%d cookies were sent by requests that should have been refused", f.count())
	}
}

func TestApplyWithCookiesIsStillRefusedByTheLeakGate(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	leakingRideSession(t, "ap3", f)
	out := postApply(t, `{"session":"ap3","url":"https://x.test/","cookies":[{"name":"SID","value":"v","domain":".x.test"}]}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("written-out cookies reached a leaking session: %v", out)
	}
	if f.count() != 0 {
		t.Errorf("%d cookies were sent to a leaking browser", f.count())
	}
}
