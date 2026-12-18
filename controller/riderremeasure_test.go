package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/tunnel"
)

// Finding 3 of the final review: a SOCKS listener replaced on the same port
// carried the traffic while the session still reported itself verified. Every
// navigation of a peer ride now measures again first.

func TestNavigateReMeasuresThroughTheRealGlueAndRefusesWhenTheRideNowExitsAtTheOperator(t *testing.T) {
	st := newRideStack(t, "192.0.2.77", "198.51.100.1")
	s, err := riderStart(Egress{Mode: "peer", Peer: "p", ProxyAddr: "10.9.8.7:1080"})
	if err != nil {
		t.Fatal(err)
	}
	defer riderEnd(s.ID)
	mux := http.NewServeMux()
	registerRiderHandlers(mux)

	m := riderPostJSON(t, mux, "/api/rider/navigate", map[string]string{"session": s.ID, "url": "https://x.test/"})
	if m["navigated"] != true {
		t.Fatalf("an unchanged egress was refused: %v", m)
	}
	if n := len(st.cdp.fetches()); n != 2 {
		t.Errorf("the browser was asked %d times (start + one navigation); want 2: the navigation did not re-measure", n)
	}

	// Another listener on the same port, exiting at the operator's own address.
	st.cdp.mu.Lock()
	st.cdp.answer = "198.51.100.1"
	st.cdp.mu.Unlock()
	m = riderPostJSON(t, mux, "/api/rider/navigate", map[string]string{"session": s.ID, "url": "https://x.test/"})
	msg, _ := m["error"].(string)
	for _, w := range []string{"198.51.100.1", "192.0.2.77", "operator's own address"} {
		if !strings.Contains(msg, w) {
			t.Errorf("the refusal does not name %q: %v", w, m)
		}
	}
	if _, err := s.Browser(); err == nil {
		t.Error("after a re-measurement found the operator's own address, the gate still hands out the browser")
	}
	s.mu.Lock()
	eg := s.Egress
	s.mu.Unlock()
	if !eg.Leak || eg.Verified || eg.Measured != "198.51.100.1" {
		t.Errorf("the session still reports its start-up egress: %+v", eg)
	}
}

func remeasuredSession(t *testing.T, id string, f *setCookieCDP, now string, err error) *riderSession {
	t.Helper()
	s := &riderSession{ID: id, Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"198.51.100.7", nil, "203.0.113.9", nil),
		verify: func(context.Context, *tunnel.CDPClient) (string, error) { return now, err }}
	registerForTest(t, s)
	return s
}

func TestNavigateRefusesAPeerRideWhoseExitChangedAndNamesTheChange(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	s := remeasuredSession(t, "rm1", f, "192.0.2.200", nil)
	out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"rm1","url":"https://x.test/"}`)
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "198.51.100.7") || !strings.Contains(msg, "192.0.2.200") {
		t.Errorf("a changed exit was not refused with both addresses: %v", out)
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("the ride was navigated to %v after its exit changed", got)
	}
	if _, err := s.Browser(); err == nil {
		t.Error("a ride whose exit changed is still verified for the steps after navigation")
	}
}

func TestNavigateRefusesWhenTheReMeasurementCannotBeMadeAndLeavesTheSessionAlone(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	s := remeasuredSession(t, "rm2", f, "", errors.New("egress unchecked: asking failed"))
	out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"rm2","url":"https://x.test/"}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "could not be") || !strings.Contains(msg, "asking failed") {
		t.Errorf("an unmeasurable egress was not refused with the reason: %v", out)
	}
	if got := f.navigated(); len(got) != 0 {
		t.Errorf("navigated without a measurement: %v", got)
	}
	if _, err := s.Browser(); err != nil {
		t.Errorf("a re-measurement that could not be made marked the session: %v", err)
	}
}

func TestADirectRideIsNotReMeasured(t *testing.T) {
	f := newSetCookieCDP(t, `{"success":true}`)
	asked := false
	registerForTest(t, &riderSession{ID: "rm3", Client: f.client(t),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil),
		verify: func(context.Context, *tunnel.CDPClient) (string, error) { asked = true; return "", errors.New("x") }})
	if out := riderServe(t, http.MethodPost, "/api/rider/navigate", `{"session":"rm3","url":"https://x.test/"}`); out["navigated"] != true {
		t.Errorf("a direct ride was refused: %v", out)
	}
	if asked {
		t.Error("a direct ride was re-measured")
	}
}
