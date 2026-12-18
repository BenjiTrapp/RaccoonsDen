package proxyfn

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/egress"
)

// memStore is an offline in-memory Store for exercising the drop-sink handler.
type memStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newMemStore() *memStore { return &memStore{objects: map[string][]byte{}} }

func (m *memStore) Put(_ context.Context, name string, body io.Reader, _ int64) (string, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[name] = data
	return "mem://" + name, nil
}

func (m *memStore) get(name string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[name]
	return b, ok
}

func dropHandler(store Store) http.Handler {
	return Handler(Config{Mode: egress.BackendDropSink, Secret: "s3cr3t", Store: store})
}

func TestDropSinkStoresBody(t *testing.T) {
	store := newMemStore()
	srv := httptest.NewServer(dropHandler(store))
	defer srv.Close()

	body := []byte("sealed exfil payload \x00\x01")
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/whatever", strings.NewReader(string(body)))
	req.Header.Set(egress.HdrAuth, "s3cr3t")
	req.Header.Set("X-Drop-Name", "ntds.dit")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	got, ok := store.get("ntds.dit")
	if !ok {
		t.Fatalf("object not stored under sanitized name; have %v", keys(store))
	}
	if string(got) != string(body) {
		t.Errorf("stored body mismatch: %q", got)
	}
}

func TestDropSinkAuthGate(t *testing.T) {
	store := newMemStore()
	srv := httptest.NewServer(dropHandler(store))
	defer srv.Close()

	// Wrong secret → 403, nothing stored.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/x", strings.NewReader("nope"))
	req.Header.Set(egress.HdrAuth, "wrong")
	req.Header.Set("X-Drop-Name", "x.bin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	if len(store.objects) != 0 {
		t.Errorf("unauthorized request stored an object: %v", keys(store))
	}
}

func TestDropSinkRejectsGet(t *testing.T) {
	store := newMemStore()
	srv := httptest.NewServer(dropHandler(store))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/x", nil)
	req.Header.Set(egress.HdrAuth, "s3cr3t")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", resp.StatusCode)
	}
}

func TestDropNameSanitize(t *testing.T) {
	cases := map[string]string{
		"ntds.dit":             "ntds.dit",
		`..\..\..\windows\sam`: "sam",
		"/etc/shadow":          "shadow",
		"a b*c?.zip":           "a_b_c_.zip",
		"":                     "drop.bin",
		"..":                   "drop.bin",
		"dir/sub/loot.tar.gz":  "loot.tar.gz",
	}
	for in, want := range cases {
		r, _ := http.NewRequest(http.MethodPut, "http://x/"+in, nil)
		if in != "" {
			r.Header.Set("X-Drop-Name", in)
		} else {
			r.URL.Path = "/"
		}
		if got := dropName(r); got != want {
			t.Errorf("dropName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDropSinkNoStoreConfigured(t *testing.T) {
	srv := httptest.NewServer(Handler(Config{Mode: egress.BackendDropSink, Secret: "s3cr3t"}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/x", strings.NewReader("data"))
	req.Header.Set(egress.HdrAuth, "s3cr3t")
	req.Header.Set("X-Drop-Name", "x.bin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("no-store status = %d, want 500", resp.StatusCode)
	}
}

func keys(m *memStore) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.objects {
		out = append(out, k)
	}
	return out
}
