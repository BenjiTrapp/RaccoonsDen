package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Finding 6 of the final review: only /api/rider/input refused a body that was
// not JSON. Every rider route that reads a body is driven here through
// registerRiderHandlers with each content type a cross-site page can send
// without a preflight, and must refuse it before doing anything.
var riderBodyRoutes = map[string]string{
	"/api/rider/start":      `{"mode":"direct"}`,
	"/api/rider/end":        `{"session":"ct1"}`,
	"/api/rider/apply":      `{"session":"ct1","url":"https://x.test/","cookies":[{"name":"a","value":"b","domain":"x.test"}]}`,
	"/api/rider/navigate":   `{"session":"ct1","url":"https://x.test/"}`,
	"/api/rider/storage":    `{"session":"ct1","kind":"local","origin":"https://x.test","key":"k","value":"v"}`,
	"/api/rider/authtokens": `{"session":"ct1","indices":[0]}`,
	"/api/rider/input":      `{"session":"ct1","type":"key","event":"down","key":"a","code":65}`,
}

const riderNotJSON = "the body must be sent as application/json"

func TestEveryRiderRouteWithABodyRefusesWhatACrossSitePageCanSend(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	verifiedJarSession(t, "ct1", f)
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	send := func(route, body, ct string) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		mux.ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		msg, _ := out["error"].(string)
		return msg
	}
	for route, body := range riderBodyRoutes {
		for _, ct := range []string{"text/plain", "text/plain;charset=UTF-8", "application/x-www-form-urlencoded",
			"multipart/form-data; boundary=x", ""} {
			if msg := send(route, body, ct); msg != riderNotJSON {
				t.Errorf("%s with Content-Type %q was not refused as not JSON: %q", route, ct, msg)
			}
		}
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("a refused request navigated the ride: %v", got)
	}
	if f.count() != 0 {
		t.Errorf("a refused request set %d cookie(s)", f.count())
	}
	if _, ok := riderLookup("ct1"); !ok {
		t.Error("a refused request ended the ride")
	}
	// The control: JSON passes the check, so each refusal above is the check's
	// and not some later failure's.
	for route, body := range riderBodyRoutes {
		switch route {
		case "/api/rider/start":
			body = `{"mode":"none such"}` // refused by mode, before any browser
		case "/api/rider/end":
			body = `{"session":"none such"}`
		}
		if msg := send(route, body, "application/json; charset=utf-8"); msg == riderNotJSON {
			t.Errorf("%s refused application/json", route)
		}
	}
}
