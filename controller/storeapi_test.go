//go:build !nosqlite

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/store"
)

// withStore installs a fresh encrypted store into the engStore global for the
// duration of a test (temp dir → leave-no-trace) and resets it after.
func withStore(t *testing.T) *store.Store {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "store.db"), key)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	mu.Lock()
	engStore = s
	activeEngagement = "test-eng"
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore = nil
		activeEngagement = ""
		mu.Unlock()
		s.Close(false)
	})
	return s
}

func doReq(t *testing.T, h http.HandlerFunc, method, url, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, url, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, url, nil)
	}
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

func TestStoreAPI_409WhenNoStore(t *testing.T) {
	mu.Lock()
	engStore = nil
	activeEngagement = ""
	mu.Unlock()
	rec := doReq(t, handlePlan, http.MethodGet, "/api/plan", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("want 409, got %d", rec.Code)
	}
}

func TestStoreAPI_PlanRoundTrip(t *testing.T) {
	withStore(t)
	if rec := doReq(t, handlePlan, http.MethodPost, "/api/plan", `{"key":"phase","value":"testing"}`); rec.Code != http.StatusOK {
		t.Fatalf("set plan: %d %s", rec.Code, rec.Body.String())
	}
	rec := doReq(t, handlePlan, http.MethodGet, "/api/plan", "")
	var resp struct {
		Plan map[string]string `json:"plan"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Plan["phase"] != "testing" {
		t.Fatalf("plan: %+v", resp.Plan)
	}
}

func TestStoreAPI_ClientAndContacts(t *testing.T) {
	withStore(t)
	doReq(t, handleClient, http.MethodPost, "/api/client", `{"action":"client","client":{"id":"c1","company":"Acme"}}`)
	doReq(t, handleClient, http.MethodPost, "/api/client", `{"action":"contact","contact":{"id":"k1","client_id":"c1","name":"Jo"}}`)
	rec := doReq(t, handleClients, http.MethodGet, "/api/clients", "")
	var resp struct {
		Clients []struct {
			ID       string `json:"id"`
			Contacts []struct {
				Name string `json:"name"`
			} `json:"contacts"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Clients) != 1 || len(resp.Clients[0].Contacts) != 1 || resp.Clients[0].Contacts[0].Name != "Jo" {
		t.Fatalf("clients: %+v", resp.Clients)
	}
}

func TestStoreAPI_FindingsRedactedByDefault(t *testing.T) {
	s := withStore(t)
	s.SetPersistFull(true)
	s.AddFinding(store.Finding{Collector: "ssh", Type: "key", Preview: "AAA", Value: "SECRET"})

	// Default: value redacted.
	rec := doReq(t, handleFindings, http.MethodGet, "/api/findings", "")
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("cleartext leaked in default response: %s", rec.Body.String())
	}
	// reveal=1: value present.
	rec = doReq(t, handleFindings, http.MethodGet, "/api/findings?reveal=1", "")
	if !strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("reveal=1 did not return value: %s", rec.Body.String())
	}
}

func TestStoreAPI_ReportFindingLifecycle(t *testing.T) {
	withStore(t)
	rec := doReq(t, handleReportFinding, http.MethodPost, "/api/report-finding", `{"finding":{"title":"SMB signing","severity":"high"}}`)
	var add struct {
		ID int64 `json:"id"`
	}
	json.Unmarshal(rec.Body.Bytes(), &add)
	if add.ID == 0 {
		t.Fatalf("no id returned: %s", rec.Body.String())
	}
	rec = doReq(t, handleReportFindings, http.MethodGet, "/api/report-findings", "")
	if !strings.Contains(rec.Body.String(), "SMB signing") {
		t.Fatalf("list missing finding: %s", rec.Body.String())
	}
}

func TestStoreAPI_FindingImport(t *testing.T) {
	withStore(t)
	body := `{"format":"nuclei","data":"{\"template-id\":\"x\",\"host\":\"h\",\"info\":{\"name\":\"Bad\",\"severity\":\"high\"}}"}`
	rec := doReq(t, handleFindingImport, http.MethodPost, "/api/finding/import", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "\"findings\":1") {
		t.Fatalf("expected 1 finding: %s", rec.Body.String())
	}
}
