package main

// Wiring tests for the crawl endpoints. They exercise the HANDLERS, which
// is where the mistakes live that the package tests cannot see: a route that was
// never registered, a body field that does not decode, a budget the server
// forgets to cap, and — the one that matters most — an egress switch that
// quietly falls back to direct.
//
// The engagement gate is checked first and on purpose: every handler here is
// behind storeOr409, so without a store they must answer 409 and not run a
// scan. That makes the rest of this file honest about what it does NOT prove —
// the success paths of subfinder and katana need the external binaries and a
// target, and those live in pkg/pdtools' own tests.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postJSON(t *testing.T, h http.HandlerFunc, path, body string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestCrawlEndpointsAreRegistered(t *testing.T) {
	mux := http.NewServeMux()
	registerCrawlHandlers(mux)
	for _, path := range []string{
		"/api/recon/crawl/tools",
		"/api/recon/subdomains",
		"/api/recon/spider",
	} {
		h, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, path, nil))
		if h == nil || pattern == "" {
			t.Errorf("%s is not routed — the UI would get a 404 and show nothing", path)
		}
	}
}

// The tools endpoint must work WITHOUT an engagement (it touches nothing) and
// must say how to install what is missing. A console that shows a dead button
// with no explanation is the failure mode this replaces.
func TestCrawlToolsReportsStateAndInstallLinesWithoutAnEngagement(t *testing.T) {
	rec := httptest.NewRecorder()
	handleCrawlTools(rec, httptest.NewRequest(http.MethodGet, "/api/recon/crawl/tools", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d; this endpoint must not be engagement-gated", rec.Code)
	}
	var out struct {
		Subdomains struct {
			Present    bool     `json:"present"`
			Sources    []string `json:"sources"`
			NotCovered []string `json:"notCovered"`
			RestGaps   []string `json:"restGaps"`
		} `json:"subdomains"`
		Spider struct {
			Present  bool     `json:"present"`
			RestGaps []string `json:"restGaps"`
		} `json:"spider"`
		Headless struct {
			Present  bool     `json:"present"`
			Install  string   `json:"install"`
			RestGaps []string `json:"restGaps"`
		} `json:"headless"`
		MeshSocksUp   bool   `json:"meshSocksUp"`
		DefaultEgress string `json:"defaultEgress"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	// Both native capabilities are ALWAYS present: no binary to install is the
	// whole point of having taken these over.
	if !out.Subdomains.Present || !out.Spider.Present {
		t.Error("a native capability reports itself as absent; nothing here needs installing")
	}
	if len(out.Subdomains.Sources) < 8 {
		t.Errorf("only %d passive sources reported; the sweep implements eight",
			len(out.Subdomains.Sources))
	}
	// The keyed sources this console does NOT have must be named, or it silently
	// covers less than the tool it replaced.
	if len(out.Subdomains.NotCovered) < 20 {
		t.Errorf("notCovered lists %d keyed sources; the gap has to be visible",
			len(out.Subdomains.NotCovered))
	}
	for _, c := range [][]string{out.Subdomains.RestGaps, out.Spider.RestGaps, out.Headless.RestGaps} {
		if len(c) == 0 {
			t.Error("a capability reports no rest-gaps")
		}
	}
	// Headless is the one capability that depends on the host, so it must carry
	// an install line whether or not a browser was found.
	if out.Headless.Install == "" {
		t.Error("the headless capability reports no install hint")
	}
	if !strings.Contains(strings.ToLower(out.DefaultEgress), "direct") {
		t.Errorf("the default egress is not described as direct: %q", out.DefaultEgress)
	}
}

// Every scanning endpoint is engagement-gated. Without a store they must refuse
// rather than scan — a scan with nowhere to record it is an unattributed action.
func TestScanningEndpointsRefuseWithoutAnEngagement(t *testing.T) {
	if getStore() != nil {
		t.Skip("this process has an engagement store open; the gate cannot be observed")
	}
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		path string
		body string
	}{
		{"subdomains", handleReconSubdomains, "/api/recon/subdomains", `{"domain":"example.com"}`},
		{"spider", handleReconSpider, "/api/recon/spider", `{"seeds":["http://127.0.0.1:1/"]}`},
		// The job endpoints are the ones the console now uses, so the gate has
		// to hold on all three of them too — a crawl that can be STARTED
		// without an engagement is a crawl whose findings have nowhere to go.
		{"spider/start", handleReconSpiderStart, "/api/recon/spider/start",
			`{"seeds":["http://127.0.0.1:1/"]}`},
		{"spider/status", handleReconSpiderStatus, "/api/recon/spider/status?id=x", `{}`},
		{"spider/stop", handleReconSpiderStop, "/api/recon/spider/stop?id=x", `{}`},
	} {
		rec, out := postJSON(t, tc.h, tc.path, tc.body)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: status %d, want 409 without an engagement", tc.name, rec.Code)
		}
		if out["error"] == nil {
			t.Errorf("%s: a refusal with no reason", tc.name)
		}
	}
}

// The egress switch must REFUSE when it cannot honour itself. A switch that
// quietly egresses directly while the UI says "via mesh" is worse than no
// switch: it attributes the scan to the operator's own address silently.
func TestViaMeshRefusesWhenNoMeshProxyIsRunning(t *testing.T) {
	mu.RLock()
	port := socksActivePort
	mu.RUnlock()
	if port != "" {
		t.Skip("a mesh SOCKS proxy is active in this process; the refusal cannot be observed")
	}

	addr, via, errMsg := resolveEgress(true)
	if errMsg == "" {
		t.Fatal("viaMesh was accepted with no proxy running — the scan would have gone direct")
	}
	if addr != "" || via != "" {
		t.Errorf("a refused egress still returned addr=%q via=%q", addr, via)
	}
	for _, want := range []string{"socks start", "will not quietly"} {
		if !strings.Contains(errMsg, want) {
			t.Errorf("the refusal does not mention %q: %s", want, errMsg)
		}
	}

	// And the default must be direct, labelled as such.
	addr, via, errMsg = resolveEgress(false)
	if errMsg != "" || addr != "" || via != "direct" {
		t.Errorf("default egress = (%q, %q, %q), want ('', 'direct', '')", addr, via, errMsg)
	}
}

// Input validation happens before anything is spawned or dialled.
func TestEmptyTargetsAreRejectedWithAUsableMessage(t *testing.T) {
	withStore(t) // a real encrypted store, so the 409 gate is passed and the
	// validation below is actually reached rather than skipped.
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		path string
		body string
		want string
	}{
		{"subdomains", handleReconSubdomains, "/api/recon/subdomains", `{"domain":"   "}`, "domain required"},
		{"spider", handleReconSpider, "/api/recon/spider", `{"seeds":["  ",""]}`, "no seeds"},
	} {
		rec, out := postJSON(t, tc.h, tc.path, tc.body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", tc.name, rec.Code)
		}
		if msg, _ := out["error"].(string); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: error %q does not contain %q", tc.name, msg, tc.want)
		}
	}
}

func TestOnlyPostIsAcceptedForScans(t *testing.T) {
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
	}{
		{"subdomains", handleReconSubdomains},
		{"spider", handleReconSpider},
		// Starting and stopping a crawl are both changes; only reading its
		// status is a GET, and that one is absent from this list on purpose.
		{"spider/start", handleReconSpiderStart},
		{"spider/stop", handleReconSpiderStop},
	} {
		rec := httptest.NewRecorder()
		tc.h(rec, httptest.NewRequest(http.MethodGet, "/api/recon/x", nil))
		// Either the engagement gate (409) or the method check (405) — never a
		// 200, which would mean a GET could start a scan from a link.
		if rec.Code == http.StatusOK {
			t.Errorf("%s answered 200 to a GET; a scan must not be startable by navigation", tc.name)
		}
	}
}
