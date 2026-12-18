package osint

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type lkReply struct {
	status int
	ctype  string
	body   string
}

// lkServer answers per path and records the order of the paths it was asked for.
type lkServer struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
}

func (s *lkServer) hits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.paths)
}

func (s *lkServer) order() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

func newLKServer(t *testing.T, replies map[string]lkReply) *lkServer {
	t.Helper()
	s := &lkServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.Path)
		s.mu.Unlock()
		rp, ok := replies[r.URL.Path]
		if !ok {
			rp = lkReply{200, "application/json", `{"unmodelled":true}`}
		}
		if rp.ctype != "" {
			w.Header().Set("Content-Type", rp.ctype)
		}
		w.WriteHeader(rp.status)
		_, _ = io.WriteString(w, rp.body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *lkServer) opts(eps ...string) PhoneOptions {
	return PhoneOptions{HTTPClient: s.Client(), WhatsAppKey: waTestKey, BaseURL: s.URL, Timeout: 5 * time.Second, Endpoints: eps}
}

const (
	lkNumber = "+49 151 2345678"
	lkDigits = "491512345678"
)

var lkAllSelected = []string{"about", "photo", "business", "devices", "privacy"}

func jsonReply(body string) lkReply { return lkReply{200, "application/json", body} }

func lkHappy() map[string]lkReply {
	return map[string]lkReply{
		"/wspic/dck": jsonReply(`{"registered":true,"profile_info":{"about":"hello"}}`),
		"/about":     jsonReply(`{"about":"hi there"}`),
		"/wspic/b64": {200, "text/plain", "no picture"},
		"/bizos":     jsonReply(`{"unmodelled":1}`),
		"/devices":   jsonReply(`{"unmodelled":2}`),
		"/privacy":   jsonReply(`{"profile_visibility":"everyone"}`),
	}
}

func TestLookupPhoneNoKeyMakesNoRequest(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	o := srv.opts(lkAllSelected...)
	o.WhatsAppKey = "  "
	rep := LookupPhone(context.Background(), lkNumber, o)
	if rep.Requests != 0 || srv.hits() != 0 {
		t.Fatalf("requests = %d, server hits = %d, want 0", rep.Requests, srv.hits())
	}
	if !rep.Local.Valid || rep.Local.E164 != "+491512345678" || rep.Local.WaMeURL == "" {
		t.Errorf("Local not filled: %+v", rep.Local)
	}
	if len(rep.Claims) != 0 || len(rep.Sources) != 0 || len(rep.Errors) == 0 {
		t.Errorf("claims %d sources %v errors %v", len(rep.Claims), rep.Sources, rep.Errors)
	}
}

func TestLookupPhoneNoEndpointMakesNoRequest(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	for _, eps := range [][]string{nil, {}, {"bogus"}} {
		rep := LookupPhone(context.Background(), lkNumber, srv.opts(eps...))
		if rep.Requests != 0 || srv.hits() != 0 {
			t.Fatalf("endpoints %v: requests = %d, hits = %d, want 0", eps, rep.Requests, srv.hits())
		}
		if !rep.Local.Valid {
			t.Errorf("endpoints %v: Local missing", eps)
		}
	}
}

func TestLookupPhoneInvalidNumberMakesNoRequest(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	for _, raw := range []string{"0151 2345678", "+49 12", "", "+1 555 0100", "+49 151 ABC"} {
		rep := LookupPhone(context.Background(), raw, srv.opts(lkAllSelected...))
		if rep.Local.Valid || rep.Local.Reason == "" {
			t.Errorf("%q: want an invalid parse with a reason, got %+v", raw, rep.Local)
		}
		if rep.Requests != 0 || srv.hits() != 0 {
			t.Fatalf("%q: requests = %d, hits = %d, want 0", raw, rep.Requests, srv.hits())
		}
	}
}

func TestLookupPhoneUsesRegion(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	o := srv.opts("about")
	o.Region, o.RegionSource = "DE", "client"
	rep := LookupPhone(context.Background(), "0151 2345678", o)
	if !rep.Local.Valid || rep.Local.RegionSource != "client" || !rep.Local.Assumed {
		t.Fatalf("Local = %+v", rep.Local)
	}
	if rep.Requests != 2 {
		t.Errorf("requests = %d, want 2", rep.Requests)
	}
}

func TestLookupPhoneAbsentStopsAfterOneRequest(t *testing.T) {
	m := lkHappy()
	m["/wspic/dck"] = jsonReply(`{"registered":false}`)
	srv := newLKServer(t, m)
	rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
	if rep.Requests != 1 || srv.hits() != 1 {
		t.Fatalf("requests = %d, hits = %d, want exactly 1", rep.Requests, srv.hits())
	}
	if !strings.Contains(rep.Note, "not on WhatsApp") || !strings.Contains(rep.Note, "skipped") {
		t.Errorf("Note = %q", rep.Note)
	}
	if len(rep.Claims) != 1 || rep.Claims[0].Endpoint != "doublecheck" {
		t.Errorf("claims = %+v", rep.Claims)
	}
	if len(rep.Sources) != 1 || rep.Sources[0] != "whatsapp-osint" {
		t.Errorf("sources = %v", rep.Sources)
	}
}

func TestLookupPhonePresenceRunsFirstAndAlone(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	rep := LookupPhone(context.Background(), lkNumber, srv.opts("privacy", "about", "devices", "business", "photo", "about"))
	want := []string{"/wspic/dck", "/about", "/wspic/b64", "/bizos", "/devices", "/privacy"}
	got := srv.order()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order = %v, want %v", got, want)
	}
	if rep.Requests != 6 || len(rep.Errors) != 0 {
		t.Errorf("requests = %d errors = %v", rep.Requests, rep.Errors)
	}
	if rep.Photo == nil || rep.Photo.Present {
		t.Errorf("photo = %+v, want a not-present photo", rep.Photo)
	}
}

func TestLookupPhoneOnlyPresenceSelected(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	rep := LookupPhone(context.Background(), lkNumber, srv.opts("doublecheck"))
	if rep.Requests != 1 || srv.hits() != 1 || len(rep.Claims) != 1 {
		t.Fatalf("requests %d hits %d claims %d", rep.Requests, srv.hits(), len(rep.Claims))
	}
}

func TestLookupPhoneIndeterminateRunsTheRest(t *testing.T) {
	for name, body := range map[string]string{
		"verified is unmeasured": `{"verification_status":"verified"}`,
		"unmodelled json":        `{"foo":1}`,
		"contradiction":          `{"registered":true,"exists":false}`,
	} {
		t.Run(name, func(t *testing.T) {
			m := lkHappy()
			m["/wspic/dck"] = jsonReply(body)
			srv := newLKServer(t, m)
			rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
			if rep.Requests != 1+len(lkAllSelected) || srv.hits() != rep.Requests {
				t.Fatalf("requests = %d, hits = %d, want %d", rep.Requests, srv.hits(), 1+len(lkAllSelected))
			}
			if !strings.Contains(rep.Claims[0].Summary, "indeterminate") {
				t.Errorf("presence summary = %q", rep.Claims[0].Summary)
			}
			if strings.Contains(rep.Note, "not on WhatsApp") {
				t.Errorf("Note claims absence: %q", rep.Note)
			}
		})
	}
}

func TestLookupPhonePresenceFailureStatuses(t *testing.T) {
	t.Run("429 and 401 stop everything", func(t *testing.T) {
		for _, code := range []int{429, 401} {
			m := lkHappy()
			m["/wspic/dck"] = lkReply{code, "application/json", `{"message":"nope"}`}
			srv := newLKServer(t, m)
			rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
			if rep.Requests != 1 || srv.hits() != 1 {
				t.Fatalf("%d: requests = %d, hits = %d, want 1", code, rep.Requests, srv.hits())
			}
			if len(rep.Errors) != 2 || !strings.Contains(rep.Errors[0], "whatsapp-osint") || !strings.Contains(rep.Errors[1], "skipped") {
				t.Errorf("%d: errors = %v", code, rep.Errors)
			}
			if len(rep.Claims) != 0 || len(rep.Sources) != 0 {
				t.Errorf("%d: claims %v sources %v", code, rep.Claims, rep.Sources)
			}
			if !rep.Local.Valid {
				t.Errorf("%d: Local lost", code)
			}
		}
	})
	t.Run("404 and 500 and non-JSON are indeterminate", func(t *testing.T) {
		for _, r := range []lkReply{{404, "", ""}, {500, "", "boom"}, {200, "text/html", "<html>"}} {
			m := lkHappy()
			m["/wspic/dck"] = r
			srv := newLKServer(t, m)
			rep := LookupPhone(context.Background(), lkNumber, srv.opts("about", "privacy"))
			if rep.Requests != 3 || srv.hits() != 3 {
				t.Fatalf("%d: requests = %d, hits = %d, want 3", r.status, rep.Requests, srv.hits())
			}
			if len(rep.Errors) != 1 || len(rep.Claims) != 2 {
				t.Errorf("%d: errors %v claims %d", r.status, rep.Errors, len(rep.Claims))
			}
		}
	})
}

func TestLookupPhoneFailingEndpointDoesNotStopTheRest(t *testing.T) {
	m := lkHappy()
	m["/about"] = lkReply{500, "", "down"}
	m["/bizos"] = lkReply{200, "application/json", "not json at all"}
	m["/devices"] = lkReply{429, "", ""}
	srv := newLKServer(t, m)
	rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
	if rep.Requests != 6 || srv.hits() != 6 {
		t.Fatalf("requests = %d, hits = %d, want 6", rep.Requests, srv.hits())
	}
	if len(rep.Errors) != 3 {
		t.Errorf("errors = %v, want 3", rep.Errors)
	}
	var eps []string
	for _, c := range rep.Claims {
		eps = append(eps, c.Endpoint)
	}
	if strings.Join(eps, ",") != "doublecheck,photo,privacy" {
		t.Errorf("claim endpoints = %v", eps)
	}
}

func TestLookupPhoneUnknownEndpointIsAnErrorNotARequest(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	rep := LookupPhone(context.Background(), lkNumber, srv.opts("about", "wipe-everything"))
	if rep.Requests != 2 || srv.hits() != 2 {
		t.Fatalf("requests = %d, hits = %d, want 2 (presence + about)", rep.Requests, srv.hits())
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "wipe-everything") {
		t.Errorf("errors = %v", rep.Errors)
	}
}

func TestLookupPhoneClaimsAreUnverifiedAndAttributed(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
	if len(rep.Claims) == 0 {
		t.Fatal("no claims")
	}
	for _, c := range rep.Claims {
		if c.Verified || c.Source != "whatsapp-osint" {
			t.Errorf("claim %+v", c)
		}
	}
	if len(rep.Sources) != 1 || rep.Sources[0] != "whatsapp-osint" {
		t.Errorf("sources = %v", rep.Sources)
	}
	if rep.Note == "" {
		t.Error("the standing caveat is missing")
	}
	if _, err := json.Marshal(rep); err != nil {
		t.Fatal(err)
	}
}

func TestLookupPhoneLocalNeverCarriesVendorData(t *testing.T) {
	m := lkHappy()
	m["/wspic/dck"] = jsonReply(`{"registered":true,"verification_status":"VENDOR-STATUS-ZQ","profile_info":{"about":"VENDOR-ABOUT-ZQ","name":"VENDOR-NAME-ZQ"}}`)
	m["/about"] = jsonReply(`{"about":"VENDOR-ABOUT-ZQ"}`)
	srv := newLKServer(t, m)
	rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
	vendor, _ := json.Marshal(rep.Claims)
	if !strings.Contains(string(vendor), "VENDOR-ABOUT-ZQ") {
		t.Fatalf("test premise: vendor text missing from claims: %s", vendor)
	}
	local, err := json.Marshal(rep.Local)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(local), "VENDOR-") || strings.Contains(string(local), "hello") {
		t.Errorf("Local carries vendor data: %s", local)
	}
	if rep.Local.ContactHit != nil {
		t.Errorf("a provider answer produced a contact hit")
	}
}

func TestLookupPhoneKeyStaysOutOfTheReport(t *testing.T) {
	m := lkHappy()
	m["/about"] = lkReply{500, "", "boom"}
	srv := newLKServer(t, m)
	rep := LookupPhone(context.Background(), lkNumber, srv.opts(lkAllSelected...))
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), waTestKey) {
		t.Errorf("key leaked into the report: %s", b)
	}
}

func TestLookupPhoneDefaultsClientAndTimeout(t *testing.T) {
	// A nil client must not panic and, with a key but nothing listening, must
	// fail as an error, not a claim.
	srv := newLKServer(t, lkHappy())
	url := srv.URL
	srv.Close()
	rep := LookupPhone(context.Background(), lkNumber, PhoneOptions{WhatsAppKey: waTestKey, BaseURL: url, Endpoints: []string{"about"}})
	if rep.Requests != 2 || len(rep.Errors) != 2 || len(rep.Claims) != 0 {
		t.Errorf("requests %d errors %v claims %d", rep.Requests, rep.Errors, len(rep.Claims))
	}
}

func TestLookupPhoneCancelledContextStopsFollowUps(t *testing.T) {
	srv := newLKServer(t, lkHappy())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := LookupPhone(ctx, lkNumber, srv.opts(lkAllSelected...))
	if srv.hits() != 0 {
		t.Errorf("hits = %d after cancel", srv.hits())
	}
	if rep.Requests != 0 {
		t.Errorf("Requests = %d for a context cancelled before the lookup", rep.Requests)
	}
	if len(rep.Errors) == 0 {
		t.Error("cancellation left no trace in Errors")
	}
}
