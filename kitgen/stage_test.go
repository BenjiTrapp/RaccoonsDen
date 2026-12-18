package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/staging"
)

// objStore is a tiny in-memory GET/PUT/DELETE object store over http, enough to
// back an HTTPSChannel in tests (mirrors pkg/staging/staging_test.go's store).
type objStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newObjStore() *objStore { return &objStore{data: map[string][]byte{}} }

func (s *objStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.data[r.URL.Path] = b
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		b, ok := s.data[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	case http.MethodDelete:
		delete(s.data, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestStageUploadRoundTrip(t *testing.T) {
	store := newObjStore()
	srv := httptest.NewServer(store)
	defer srv.Close()

	ch := &staging.HTTPSChannel{
		PayloadURL: srv.URL + "/o/p.enc",
		KeyURL:     srv.URL + "/o/k.enc",
	}
	const psk = "correct horse battery staple"
	payload := []byte("this-is-the-rascal-binary-bytes")

	peLen, keLen, err := stageUpload(context.Background(), ch, psk, payload)
	if err != nil {
		t.Fatalf("stageUpload: %v", err)
	}
	if peLen == 0 || keLen == 0 {
		t.Fatalf("expected non-zero enc lengths, got pe=%d ke=%d", peLen, keLen)
	}

	// Both objects must now exist in the store.
	if _, ok := store.data["/o/p.enc"]; !ok {
		t.Fatal("payload object was not uploaded")
	}
	if _, ok := store.data["/o/k.enc"]; !ok {
		t.Fatal("key object was not uploaded")
	}

	// The uploaded bytes must decrypt back to the original payload with the PSK.
	got, err := staging.Open(psk, store.data["/o/p.enc"], store.data["/o/k.enc"])
	if err != nil {
		t.Fatalf("Open uploaded artifacts: %v", err)
	}
	if !strings.EqualFold(string(got), string(payload)) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, payload)
	}

	// Cleanup removes both objects from the channel.
	if err := ch.Cleanup(context.Background()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if len(store.data) != 0 {
		t.Fatalf("expected empty store after cleanup, have %d objects", len(store.data))
	}
}

func TestStageAuthHeader(t *testing.T) {
	t.Setenv("LOTS_TOKEN", "")
	if h := stageAuthHeader(); h != nil {
		t.Fatalf("expected nil header without token, got %v", h)
	}
	t.Setenv("LOTS_TOKEN", "abc123")
	h := stageAuthHeader()
	if got := h.Get("Authorization"); got != "Bearer abc123" {
		t.Fatalf("Authorization = %q, want Bearer abc123", got)
	}
}
