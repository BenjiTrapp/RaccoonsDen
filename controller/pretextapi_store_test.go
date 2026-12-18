//go:build !nosqlite

package main

// The Pretext Designer's API against a REAL encrypted engagement store, through
// the real handlers. pretextapi_test.go reads the source to prove what the
// handlers do NOT do; this file drives them to prove what they do.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/pretext"
)

func TestPretextStateHandsTheCardEverythingItNeeds(t *testing.T) {
	withStore(t)
	rec := doReq(t, handlePretextState, http.MethodGet, "/api/pretext/state", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Library        []pretext.Pretext `json:"library"`
		Doc            string            `json:"doc"`
		Active         string            `json:"active"`
		StoreNote      string            `json:"store_note"`
		Methods        []string          `json:"methods"`
		Goals          []string          `json:"goals"`
		Payloads       []string          `json:"payloads"`
		Levers         []string          `json:"levers"`
		TechniqueNames map[string]string `json:"technique_names"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Library) != len(pretext.Library()) {
		t.Errorf("served %d library entries, the package has %d", len(got.Library), len(pretext.Library()))
	}
	if got.Active != "test-eng" {
		t.Errorf("active engagement is %q", got.Active)
	}
	if got.StoreNote != "" {
		t.Errorf("a store IS open but the payload still carries a note: %q", got.StoreNote)
	}
	if got.Doc != "" {
		t.Errorf("a fresh engagement should have an empty workbook, got %q", got.Doc)
	}
	// The vocabularies must travel, or the card's filters cannot match a draft
	// against a library entry.
	if len(got.Methods) == 0 || len(got.Goals) == 0 || len(got.Payloads) == 0 || len(got.Levers) == 0 {
		t.Error("the controlled vocabularies are not in the payload, so the card would have to " +
			"invent its own and the filters would silently miss hand-authored drafts")
	}
	// Every technique the library references must come back with a NAME, or the
	// card renders an id it cannot explain.
	for _, id := range pretext.TechniqueIDs() {
		if got.TechniqueNames[id] == "" {
			t.Errorf("technique %q came back without a name", id)
		}
	}
	// Live per-engagement state must never be served from the browser cache.
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("Cache-Control is %q; a cached workbook goes stale between edits", cc)
	}
}

// With an engagement but no store — no $MESH_PSK, or a nosqlite build — the
// library must still be served, with the reason saving is impossible stated.
func TestPretextStateStillServesTheLibraryWithNoStore(t *testing.T) {
	mu.Lock()
	prevStore, prevEng := engStore, activeEngagement
	engStore, activeEngagement = nil, "eng-without-store"
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore, activeEngagement = prevStore, prevEng
		mu.Unlock()
	})

	rec := doReq(t, handlePretextState, http.MethodGet, "/api/pretext/state", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d — the library half needs no store: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Library   []pretext.Pretext `json:"library"`
		StoreNote string            `json:"store_note"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if len(got.Library) == 0 {
		t.Error("no library without a store, so the card is empty for a build that is otherwise fine")
	}
	if got.StoreNote == "" {
		t.Error("nothing tells the operator why a draft cannot be saved. Silently dropping " +
			"edits is the worst version of this feature")
	}
	if !strings.Contains(got.StoreNote, "MESH_PSK") {
		t.Errorf("the note does not name the actual cause: %q", got.StoreNote)
	}
}

func TestPretextWorkbookRoundTripsThroughTheAPI(t *testing.T) {
	s := withStore(t)

	doc := `{"designs":[{"id":"px-1","name":"IT callback","status":"draft",` +
		`"flow":[{"key":"intro","say":"Hi {first_name}","arc":0}]}]}`
	rec := doReq(t, handlePretextDesigns, http.MethodPost, "/api/pretext/designs",
		mustJSON(t, map[string]string{"doc": doc}))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status %d: %s", rec.Code, rec.Body.String())
	}

	// Straight out of the store, byte for byte.
	stored, err := s.GetPretextDesigns()
	if err != nil {
		t.Fatalf("GetPretextDesigns: %v", err)
	}
	if stored != doc {
		t.Fatalf("stored workbook differs:\n got %s\nwant %s", stored, doc)
	}

	// And back out through the API.
	rec = doReq(t, handlePretextDesigns, http.MethodGet, "/api/pretext/designs", "")
	var out struct{ Doc string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Doc != doc {
		t.Errorf("GET returned %s", out.Doc)
	}

	// The state endpoint must serve the same workbook, since that is the call
	// the card actually makes on open.
	rec = doReq(t, handlePretextState, http.MethodGet, "/api/pretext/state", "")
	var st struct{ Doc string }
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.Doc != doc {
		t.Errorf("/state served a different workbook: %s", st.Doc)
	}
}

// A truncated body must be refused rather than stored. The doc is opaque to the
// store, so nothing downstream would notice — the operator would find out the
// next time they opened the card, with the drafts already gone.
func TestPretextRefusesToOverwriteWithAMalformedWorkbook(t *testing.T) {
	s := withStore(t)
	good := `{"designs":[{"id":"px-1","name":"keep me"}]}`
	if err := s.SetPretextDesigns(good); err != nil {
		t.Fatalf("seed: %v", err)
	}

	rec := doReq(t, handlePretextDesigns, http.MethodPost, "/api/pretext/designs",
		mustJSON(t, map[string]string{"doc": `{"designs":[ TRUNCATED`}))
	if rec.Code == http.StatusOK {
		t.Error("a workbook that is not JSON was accepted")
	}
	if stored, _ := s.GetPretextDesigns(); stored != good {
		t.Errorf("the stored workbook was destroyed by a malformed write: %q", stored)
	}

	// An explicitly empty workbook IS valid — that is how the last draft is
	// deleted — so it must not be caught by the same guard.
	rec = doReq(t, handlePretextDesigns, http.MethodPost, "/api/pretext/designs",
		mustJSON(t, map[string]string{"doc": `{"designs":[]}`}))
	if rec.Code != http.StatusOK {
		t.Errorf("clearing the workbook was refused (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestPretextDesignsNeedsAStore(t *testing.T) {
	mu.Lock()
	prevStore, prevEng := engStore, activeEngagement
	engStore, activeEngagement = nil, ""
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		engStore, activeEngagement = prevStore, prevEng
		mu.Unlock()
	})
	rec := doReq(t, handlePretextDesigns, http.MethodGet, "/api/pretext/designs", "")
	if rec.Code != http.StatusConflict {
		t.Errorf("status %d; writing a workbook with no engagement must be a 409 with a reason, "+
			"not a silent success", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "engagement") {
		t.Errorf("the refusal does not say what is missing: %s", rec.Body.String())
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}
