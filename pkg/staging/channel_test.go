package staging

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestChannelHeaderAuth asserts that a secret supplied via HTTPSChannel.Header
// (e.g. a bearer token) is sent as a request header and never leaks onto the
// request URL/query string. This is the opsec contract: secrets go in headers,
// not in URLs (which land in proxy/access logs).
func TestChannelHeaderAuth(t *testing.T) {
	const token = "Bearer s3cr3t-staging-token"
	var sawAuth string
	var sawRawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawRawQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	ch := &HTTPSChannel{
		PayloadURL: srv.URL + "/payload.enc",
		KeyURL:     srv.URL + "/key.enc",
		Header:     http.Header{"Authorization": {token}},
		Timeout:    5 * time.Second,
	}
	if err := ch.Upload(context.Background(), []byte("p"), []byte("k")); err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if sawAuth != token {
		t.Fatalf("server saw Authorization %q, want %q", sawAuth, token)
	}
	if strings.Contains(sawRawQuery, "s3cr3t") {
		t.Fatalf("secret leaked into URL query: %q", sawRawQuery)
	}
}

// TestChannelFetchMissingObject asserts a GET for an object that does not exist
// surfaces as an error (non-2xx), rather than returning empty payload bytes.
func TestChannelFetchMissingObject(t *testing.T) {
	ch, _, closeFn := newTestChannel(t)
	defer closeFn()
	// Nothing uploaded → GET /payload.enc returns 404.
	if _, _, err := ch.Fetch(context.Background()); err == nil {
		t.Fatal("Fetch of missing object should error, got nil")
	} else if !strings.Contains(err.Error(), "404") {
		t.Fatalf("want a 404 status error, got %v", err)
	}
}

// TestChannelUploadNon2xx asserts a server error on PUT is propagated.
func TestChannelUploadNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	ch := &HTTPSChannel{
		PayloadURL: srv.URL + "/payload.enc",
		KeyURL:     srv.URL + "/key.enc",
		Timeout:    5 * time.Second,
	}
	if err := ch.Upload(context.Background(), []byte("p"), []byte("k")); err == nil {
		t.Fatal("Upload against a 500 server should error, got nil")
	} else if !strings.Contains(err.Error(), "500") {
		t.Fatalf("want a 500 status error, got %v", err)
	}
}
