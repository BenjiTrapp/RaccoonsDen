//go:build !nosqlite

package main

// POST /api/recon/phone against a real encrypted store. Every test swaps
// phoneHTTPClient for a transport that counts its uses and answers from memory,
// so nothing can reach the real service and "zero requests" is observed at the
// wire rather than read off the report.

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/osint"
	"internal/sync-mesh/pkg/store"
)

const phoneTestKey = "phone-test-KEY-9d41c7e2"

type phoneTripper struct {
	t     *testing.T
	calls atomic.Int32
	allow bool
}

func (p *phoneTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	p.calls.Add(1)
	if !p.allow {
		p.t.Errorf("outbound request to %s although none was expected", r.URL)
	}
	body := `{"unmodelled":true}`
	if r.URL.Path == "/wspic/dck" {
		body = `{"registered":true}`
	}
	return &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

// withPhoneTransport installs the guard. allow=false makes any use a test error.
func withPhoneTransport(t *testing.T, allow bool) *phoneTripper {
	t.Helper()
	tr := &phoneTripper{t: t, allow: allow}
	prev := phoneHTTPClient
	phoneHTTPClient = func(time.Duration) (*http.Client, string) {
		return &http.Client{Transport: tr}, "test"
	}
	t.Cleanup(func() { phoneHTTPClient = prev })
	return tr
}

func postPhone(t *testing.T, body string) (osint.PhoneReport, int) {
	t.Helper()
	rec := doReq(t, handleReconPhone, http.MethodPost, "/api/recon/phone", body)
	var rep osint.PhoneReport
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
			t.Fatalf("decode: %v\n%s", err, rec.Body.String())
		}
	}
	return rep, rec.Code
}

func seedPhoneEngagement(t *testing.T) *store.Store {
	t.Helper()
	t.Setenv("RD_WHATSAPP_KEY", "")
	s := withReportEngagement(t)
	if err := s.UpsertClient(store.Client{ID: "c1", Company: "Acme GmbH", Phone: "+49 (0)40 555 0100"}); err != nil {
		t.Fatalf("UpsertClient: %v", err)
	}
	if err := s.UpsertContact(store.Contact{ID: "k1", ClientID: "c1", Name: "Dr. Katrin Vogel", Title: "CISO", Role: "primary", Phone: "+49 40 555 0111"}); err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	if err := s.UpsertContact(store.Contact{ID: "k2", ClientID: "c1", Name: "No Phone"}); err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	if err := s.UpsertContact(store.Contact{ID: "k3", ClientID: "c1", Name: "Garbled", Phone: "ask reception"}); err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	return s
}

func TestPhoneNoKeyIsLocalOnlyAndSendsNothing(t *testing.T) {
	seedPhoneEngagement(t)
	tr := withPhoneTransport(t, false)
	rep, code := postPhone(t, `{"phone":"+49 151 2345678","endpoints":["about","privacy"]}`)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if !rep.Local.Valid || rep.Local.E164 != "+491512345678" || rep.Local.WaMeURL == "" {
		t.Errorf("local layer missing: %+v", rep.Local)
	}
	if rep.Requests != 0 || tr.calls.Load() != 0 {
		t.Errorf("requests %d, wire calls %d", rep.Requests, tr.calls.Load())
	}
	if len(rep.Claims) != 0 {
		t.Errorf("claims without a key: %+v", rep.Claims)
	}
}

func TestPhoneEmptyEndpointsSendNothingEvenWithAKey(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	for _, body := range []string{
		`{"phone":"+49 151 2345678","endpoints":[]}`,
		`{"phone":"+49 151 2345678","endpoints":null}`,
		`{"phone":"+49 151 2345678"}`,
	} {
		rep, code := postPhone(t, body)
		if code != http.StatusOK || rep.Requests != 0 || !rep.Local.Valid {
			t.Errorf("%s: code %d requests %d valid %v", body, code, rep.Requests, rep.Local.Valid)
		}
	}
	if tr.calls.Load() != 0 {
		t.Errorf("wire calls %d", tr.calls.Load())
	}
}

func TestPhoneContactHitStopsTheVendorRequests(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	for _, body := range []string{
		`{"phone":"040 5550111","region":"DE","endpoints":["about"]}`,
		`{"phone":"+49 40 555 0111","endpoints":["about"]}`,
		`{"phone":"040 555 0111","endpoints":["about"]}`, // region derived from the client's number
		`{"phone":"+49 40 555 0111","endpoints":[]}`,     // the confirmation path still shows the stop
	} {
		rep, code := postPhone(t, body)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d", body, code)
		}
		h := rep.Local.ContactHit
		if h == nil || h.Name != "Dr. Katrin Vogel" || h.Title != "CISO" || h.Role != "primary" {
			t.Errorf("%s: contact hit %+v", body, h)
		}
		if rep.Requests != 0 || rep.Override {
			t.Errorf("%s: requests %d override %v", body, rep.Requests, rep.Override)
		}
		if rep.Local.ContactsChecked == 0 || rep.Local.ContactsUnparsed != 1 {
			t.Errorf("%s: checked %d unparsed %d", body, rep.Local.ContactsChecked, rep.Local.ContactsUnparsed)
		}
	}
	if tr.calls.Load() != 0 {
		t.Errorf("wire calls %d", tr.calls.Load())
	}
}

func TestPhoneClientSwitchboardIsAStopToo(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	rep, _ := postPhone(t, `{"phone":"+4940 5550100","endpoints":["about"]}`)
	if h := rep.Local.ContactHit; h == nil || h.Name != "Acme GmbH" || h.Role != "client switchboard" {
		t.Errorf("client hit %+v", h)
	}
	if rep.Requests != 0 || tr.calls.Load() != 0 {
		t.Errorf("requests %d wire %d", rep.Requests, tr.calls.Load())
	}
}

func TestPhoneOverrideRunsTheEndpointsAndIsJournalled(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, true)
	rep, code := postPhone(t, `{"phone":"+49 40 555 0111","endpoints":["about"],"override":true}`)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if !rep.Override || rep.Local.ContactHit == nil || rep.Requests == 0 || int(tr.calls.Load()) != rep.Requests {
		t.Errorf("override %v hit %+v requests %d wire %d", rep.Override, rep.Local.ContactHit, rep.Requests, tr.calls.Load())
	}
	notes, err := engagement.ListNotes("test-eng")
	if err != nil {
		t.Fatalf("ListNotes: %v", err)
	}
	if len(notes) != 1 {
		t.Fatalf("journal notes = %d, want 1", len(notes))
	}
	n := notes[0]
	if strings.Join(n.Tags, ",") != "override,phone,recon" && strings.Join(n.Tags, ",") != "recon,phone,override" {
		t.Errorf("tags %v", n.Tags)
	}
	if !strings.Contains(n.Text, "+49405550111") || !strings.Contains(n.Text, "Dr. Katrin Vogel") {
		t.Errorf("note text %q", n.Text)
	}
	if strings.Contains(n.Text, phoneTestKey) {
		t.Error("the key is in the journal note")
	}
	if strings.Contains(mustJSON(t, rep), phoneTestKey) {
		t.Error("the key is in the report")
	}
}

func TestPhoneOverrideWithoutAHitIsNotAnOverride(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	withPhoneTransport(t, true)
	rep, _ := postPhone(t, `{"phone":"+49 151 2345678","endpoints":["about"],"override":true}`)
	if rep.Override || rep.Requests == 0 {
		t.Errorf("override %v requests %d", rep.Override, rep.Requests)
	}
	if notes, _ := engagement.ListNotes("test-eng"); len(notes) != 0 {
		t.Errorf("a journal note was written without a hit: %v", notes)
	}
}

func TestPhoneConfirmationPathNeverJournals(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	withPhoneTransport(t, false)
	rep, _ := postPhone(t, `{"phone":"+49 40 555 0111","endpoints":[],"override":true}`)
	if rep.Override || rep.Local.ContactHit == nil || rep.Requests != 0 {
		t.Errorf("override %v hit %+v requests %d", rep.Override, rep.Local.ContactHit, rep.Requests)
	}
	if notes, _ := engagement.ListNotes("test-eng"); len(notes) != 0 {
		t.Errorf("a journal note was written on the confirmation path: %v", notes)
	}
}

func TestPhoneRegionSources(t *testing.T) {
	seedPhoneEngagement(t)
	withPhoneTransport(t, false)

	rep, _ := postPhone(t, `{"phone":"0151 2345678"}`)
	if !rep.Local.Valid || rep.Local.RegionSource != "client" || rep.Local.Region != "DE" || !rep.Local.Assumed {
		t.Errorf("client-derived region: %+v", rep.Local)
	}
	rep, _ = postPhone(t, `{"phone":"0151 2345678","region":"AT"}`)
	if rep.Local.RegionSource != "picker" || rep.Local.CountryCode != "43" {
		t.Errorf("picker region: %+v", rep.Local)
	}
	rep, _ = postPhone(t, `{"phone":"+49 151 2345678","region":"AT"}`)
	if rep.Local.CountryCode != "49" || rep.Local.Assumed {
		t.Errorf("a + prefix must win over the region: %+v", rep.Local)
	}
}

func TestPhoneNoRegionNationalNumberIsRefused(t *testing.T) {
	withReportEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	rep, code := postPhone(t, `{"phone":"0151 2345678","endpoints":["about"]}`)
	if code != http.StatusOK || rep.Local.Valid || rep.Local.RegionSource != "none" || rep.Requests != 0 || tr.calls.Load() != 0 {
		t.Errorf("code %d local %+v requests %d wire %d", code, rep.Local, rep.Requests, tr.calls.Load())
	}
}

func TestPhoneRejectsEmptyPhoneAndWrongMethod(t *testing.T) {
	withReportEngagement(t)
	if _, code := postPhone(t, `{"phone":"  "}`); code != http.StatusBadRequest {
		t.Errorf("empty phone: %d", code)
	}
	if rec := doReq(t, handleReconPhone, http.MethodGet, "/api/recon/phone", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", rec.Code)
	}
}

func TestPhoneNeeds409WithoutStore(t *testing.T) {
	mu.Lock()
	engStore = nil
	activeEngagement = ""
	mu.Unlock()
	if rec := doReq(t, handleReconPhone, http.MethodPost, "/api/recon/phone", `{"phone":"+49 151 2345678"}`); rec.Code != http.StatusConflict {
		t.Errorf("status %d", rec.Code)
	}
}

func TestReconProvidersHasThePhoneBlockAndNeverTheKey(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	rec := doReq(t, handleReconProviders, http.MethodGet, "/api/recon/providers", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), phoneTestKey) {
		t.Fatal("the key value is in the providers response")
	}
	var got struct {
		Phone struct {
			Sources            []osint.PhoneSourceInfo `json:"sources"`
			KeySource          string                  `json:"keySource"`
			Regions            []osint.PhoneRegion     `json:"regions"`
			ClientRegion       string                  `json:"clientRegion"`
			ClientRegionSource string                  `json:"clientRegionSource"`
		} `json:"phone"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	p := got.Phone
	if p.KeySource != "env" || len(p.Regions) < 100 || p.ClientRegion != "DE" || p.ClientRegionSource != "client" {
		t.Errorf("phone block: keySource %q regions %d client %q/%q", p.KeySource, len(p.Regions), p.ClientRegion, p.ClientRegionSource)
	}
	var waEnabled bool
	for _, src := range p.Sources {
		if src.ID == "whatsapp-osint" {
			waEnabled = src.Enabled
		}
	}
	if !waEnabled {
		t.Errorf("whatsapp source not enabled: %+v", p.Sources)
	}
}

func TestPhoneKeyEnvBeatsStore(t *testing.T) {
	s := seedPhoneEngagement(t)
	if err := s.SetAPIKey("whatsapp_key", "stored-value-123"); err != nil {
		t.Fatalf("SetAPIKey: %v", err)
	}
	k := reconKeyByName("whatsapp_key")
	if v, src := resolveReconKey(s, k); v != "stored-value-123" || src != "store" {
		t.Errorf("store only: %q %q", v, src)
	}
	t.Setenv("RD_WHATSAPP_KEY", "env-value-456")
	if v, src := resolveReconKey(s, k); v != "env-value-456" || src != "env" {
		t.Errorf("env + store: %q %q", v, src)
	}
	if k.Env != "RD_WHATSAPP_KEY" {
		t.Errorf("env name %q", k.Env)
	}
}

// A contact stored in the client's own national format must still stop a
// lookup whose picker region is another country: the stored number is read
// under the client's region as well as the picked one.
func TestPhoneContactStoredNationallyStopsUnderAForeignPicker(t *testing.T) {
	s := seedPhoneEngagement(t)
	if err := s.UpsertContact(store.Contact{ID: "k4", ClientID: "c1", Name: "Jonas Brandt", Title: "IT lead", Role: "white cell", Phone: "040 5550222"}); err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	rep, code := postPhone(t, `{"phone":"+49 40 555 0222","region":"AT","endpoints":["doublecheck","about"]}`)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if h := rep.Local.ContactHit; h == nil || h.Name != "Jonas Brandt" || h.Role != "white cell" {
		t.Errorf("contact hit %+v", h)
	}
	if rep.Requests != 0 || tr.calls.Load() != 0 {
		t.Errorf("requests %d, wire calls %d", rep.Requests, tr.calls.Load())
	}
	if !rep.Stopped || rep.Override {
		t.Errorf("stopped %v override %v", rep.Stopped, rep.Override)
	}
}

func TestPhoneStoppedOnlyWhenTheStopHeldRequestsBack(t *testing.T) {
	seedPhoneEngagement(t)
	tr := withPhoneTransport(t, false)

	rep, _ := postPhone(t, `{"phone":"+49 40 555 0111","endpoints":["about"]}`)
	if rep.Local.ContactHit == nil || rep.Stopped {
		t.Errorf("no key: hit %+v stopped %v, want a hit and stopped=false", rep.Local.ContactHit, rep.Stopped)
	}

	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	rep, _ = postPhone(t, `{"phone":"+49 40 555 0111","endpoints":["about"]}`)
	if rep.Local.ContactHit == nil || !rep.Stopped || rep.Requests != 0 {
		t.Errorf("key+endpoints+hit: hit %+v stopped %v requests %d", rep.Local.ContactHit, rep.Stopped, rep.Requests)
	}
	if !strings.Contains(mustJSON(t, rep), `"stopped":true`) {
		t.Error(`the report JSON does not carry "stopped":true`)
	}
	rep, _ = postPhone(t, `{"phone":"+49 40 555 0111","endpoints":[]}`)
	if rep.Local.ContactHit == nil || rep.Stopped {
		t.Errorf("endpoints []: hit %+v stopped %v, want a hit and stopped=false", rep.Local.ContactHit, rep.Stopped)
	}
	rep, _ = postPhone(t, `{"phone":"+49 151 2345678","endpoints":[]}`)
	if rep.Stopped {
		t.Error("stopped without a hit")
	}
	if tr.calls.Load() != 0 {
		t.Errorf("wire calls %d", tr.calls.Load())
	}
}

// Unknown endpoint names are never sent, so they neither make an override nor
// appear in its journal note.
func TestPhoneOverrideIgnoresUnknownEndpoints(t *testing.T) {
	seedPhoneEngagement(t)
	t.Setenv("RD_WHATSAPP_KEY", phoneTestKey)
	tr := withPhoneTransport(t, false)
	rep, _ := postPhone(t, `{"phone":"+49 40 555 0111","endpoints":["bogus"," nope "],"override":true}`)
	if rep.Override || rep.Stopped || rep.Requests != 0 || tr.calls.Load() != 0 {
		t.Errorf("override %v stopped %v requests %d wire %d", rep.Override, rep.Stopped, rep.Requests, tr.calls.Load())
	}
	if notes, _ := engagement.ListNotes("test-eng"); len(notes) != 0 {
		t.Errorf("a journal note was written for endpoints that are never sent: %v", notes)
	}

	tr.allow = true
	rep, _ = postPhone(t, `{"phone":"+49 40 555 0111","endpoints":["bogus","About"],"override":true}`)
	if !rep.Override || rep.Requests == 0 {
		t.Errorf("override %v requests %d", rep.Override, rep.Requests)
	}
	notes, err := engagement.ListNotes("test-eng")
	if err != nil || len(notes) != 1 {
		t.Fatalf("notes %v err %v, want one", notes, err)
	}
	if strings.Contains(notes[0].Text, "bogus") || !strings.Contains(notes[0].Text, "endpoints: about)") {
		t.Errorf("note text %q", notes[0].Text)
	}
}
