package staging

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// objectStore is a tiny in-memory GET/PUT/DELETE object server for tests.
type objectStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newObjectStore() *objectStore { return &objectStore{objects: map[string][]byte{}} }

func (s *objectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		v, ok := s.objects[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(v)
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		s.objects[r.URL.Path] = body
		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		delete(s.objects, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *objectStore) has(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.objects[path]
	return ok
}

func newTestChannel(t *testing.T) (*HTTPSChannel, *objectStore, func()) {
	t.Helper()
	store := newObjectStore()
	srv := httptest.NewServer(store)
	ch := &HTTPSChannel{
		PayloadURL: srv.URL + "/payload.enc",
		KeyURL:     srv.URL + "/key.enc",
		Timeout:    5 * time.Second,
	}
	return ch, store, srv.Close
}

func TestSealOpenRoundtrip(t *testing.T) {
	psk := "correct horse battery staple"
	payload := bytes.Repeat([]byte("rascal-payload-"), 4096) // ~60 KB

	pe, ke, err := Seal(psk, payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(pe, payload) {
		t.Fatal("payload appears in plaintext in the sealed blob")
	}

	got, err := Open(psk, pe, ke)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("roundtrip payload mismatch")
	}
}

func TestOpenWrongPSK(t *testing.T) {
	pe, ke, err := Seal("psk-one", []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open("psk-two", pe, ke); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt with wrong psk, got %v", err)
	}
}

func TestOpenWithoutKeyFails(t *testing.T) {
	psk := "psk"
	pe, _, err := Seal(psk, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	// Simulate the one-time key having been deleted: no key material.
	if _, err := Open(psk, pe, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt without key, got %v", err)
	}
}

func TestHTTPSChannelRoundtrip(t *testing.T) {
	ch, store, closeFn := newTestChannel(t)
	defer closeFn()
	ctx := context.Background()

	payload := []byte("encrypted-payload-bytes")
	key := []byte("wrapped-key-bytes")

	if err := ch.Upload(ctx, payload, key); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if !store.has("/payload.enc") || !store.has("/key.enc") {
		t.Fatal("objects not stored after Upload")
	}

	gotP, gotK, err := ch.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !bytes.Equal(gotP, payload) || !bytes.Equal(gotK, key) {
		t.Fatal("fetched objects mismatch")
	}

	if err := ch.DeleteKey(ctx); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if store.has("/key.enc") {
		t.Fatal("key still present after DeleteKey")
	}
	if !store.has("/payload.enc") {
		t.Fatal("DeleteKey must not remove the payload")
	}

	if err := ch.Cleanup(ctx); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if store.has("/payload.enc") {
		t.Fatal("payload still present after Cleanup")
	}
}

func TestFetchEndToEnd(t *testing.T) {
	ch, store, closeFn := newTestChannel(t)
	defer closeFn()
	ctx := context.Background()

	psk := "shared-psk"
	payload := bytes.Repeat([]byte("R"), 100_000)

	pe, ke, err := Seal(psk, payload)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := ch.Upload(ctx, pe, ke); err != nil {
		t.Fatalf("Upload: %v", err)
	}

	got, err := Fetch(ctx, Config{PSK: psk, Channel: ch})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("end-to-end payload mismatch")
	}
	// One-time-use: the key must have been deleted, the payload left in place.
	if store.has("/key.enc") {
		t.Fatal("one-time key was not deleted after successful fetch")
	}
	if !store.has("/payload.enc") {
		t.Fatal("payload should remain until explicit Cleanup")
	}
}

func TestFetchWrongPSKKeepsKey(t *testing.T) {
	ch, store, closeFn := newTestChannel(t)
	defer closeFn()
	ctx := context.Background()

	pe, ke, err := Seal("real-psk", []byte("payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := ch.Upload(ctx, pe, ke); err != nil {
		t.Fatalf("Upload: %v", err)
	}

	if _, err := Fetch(ctx, Config{PSK: "wrong-psk", Channel: ch}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("want ErrDecrypt, got %v", err)
	}
	// A failed decrypt must NOT burn the key — a correct retry can still work.
	if !store.has("/key.enc") {
		t.Fatal("key was deleted despite decrypt failure")
	}
}

func TestFetchNoChannel(t *testing.T) {
	if _, err := Fetch(context.Background(), Config{PSK: "x"}); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("want ErrNoChannel, got %v", err)
	}
}

// flakyChannel fails Fetch failUntil times, then delegates to inner.
type flakyChannel struct {
	inner     Channel
	failUntil int
	attempts  int
}

func (f *flakyChannel) Upload(ctx context.Context, p, k []byte) error {
	return f.inner.Upload(ctx, p, k)
}
func (f *flakyChannel) DeleteKey(ctx context.Context) error { return f.inner.DeleteKey(ctx) }
func (f *flakyChannel) Cleanup(ctx context.Context) error   { return f.inner.Cleanup(ctx) }
func (f *flakyChannel) Fetch(ctx context.Context) ([]byte, []byte, error) {
	f.attempts++
	if f.attempts <= f.failUntil {
		return nil, nil, errors.New("transient")
	}
	return f.inner.Fetch(ctx)
}

func TestFetchRetry(t *testing.T) {
	ch, _, closeFn := newTestChannel(t)
	defer closeFn()
	ctx := context.Background()

	psk := "psk"
	payload := []byte("payload")
	pe, ke, _ := Seal(psk, payload)
	if err := ch.Upload(ctx, pe, ke); err != nil {
		t.Fatalf("Upload: %v", err)
	}

	flaky := &flakyChannel{inner: ch, failUntil: 2}
	got, err := Fetch(ctx, Config{PSK: psk, Channel: flaky, Retries: 3, RetryDelay: time.Millisecond})
	if err != nil {
		t.Fatalf("Fetch with retries: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch after retry")
	}
	if flaky.attempts != 3 {
		t.Fatalf("want 3 attempts, got %d", flaky.attempts)
	}
}
