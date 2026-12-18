package lots

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/transport"
)

func TestConstructorsAndNames(t *testing.T) {
	cases := []struct {
		be       Backend
		wantName string
	}{
		{NewSlackBackend("tok", "C1"), "slack:C1"},
		{NewSheetsBackend("tok", "s1"), "sheets:s1"},
		{NewNotionBackend("tok", "b1"), "notion:b1"},
		{NewMSGraphBackend("tok"), "msgraph:rd"},
	}
	for _, c := range cases {
		if got := c.be.Name(); got != c.wantName {
			t.Errorf("Name() = %q, want %q", got, c.wantName)
		}
	}
	// Defaults applied by the constructors.
	if s := NewSheetsBackend("t", "id"); s.rng() != "A:A" {
		t.Errorf("default sheets range = %q, want A:A", s.rng())
	}
	if n := NewNotionBackend("t", "b"); n.Version != notionVersion {
		t.Errorf("default notion version = %q, want %q", n.Version, notionVersion)
	}
	if m := NewMSGraphBackend("t"); m.folder() != "rd" {
		t.Errorf("default msgraph folder = %q, want rd", m.folder())
	}
	// Empty-field fallbacks in the helper accessors.
	if (&SheetsBackend{}).rng() != "A:A" {
		t.Error("empty sheets range should fall back to A:A")
	}
	if (&MSGraphBackend{}).folder() != "rd" {
		t.Error("empty msgraph folder should fall back to rd")
	}
}

func TestCryptoRandDuration(t *testing.T) {
	if d := cryptoRandDuration(5*time.Second, 5*time.Second); d != 5*time.Second {
		t.Errorf("min==max: got %v, want 5s", d)
	}
	if d := cryptoRandDuration(10*time.Second, time.Second); d != 10*time.Second {
		t.Errorf("max<min: got %v, want min (10s)", d)
	}
	for i := 0; i < 200; i++ {
		d := cryptoRandDuration(time.Second, 3*time.Second)
		if d < time.Second || d > 3*time.Second {
			t.Fatalf("out of range: %v", d)
		}
	}
}

func TestSnippet(t *testing.T) {
	if got := snippet([]byte("  short  ")); got != "short" {
		t.Errorf("snippet trim = %q, want short", got)
	}
	long := strings.Repeat("x", 500)
	got := snippet([]byte(long))
	if !strings.HasSuffix(got, "…") || len([]rune(got)) != 161 {
		t.Errorf("snippet(long) = %d runes, want 160+ellipsis", len([]rune(got)))
	}
}

func TestDoJSON_Non2xxCarriesSnippet(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, "access denied by policy")
	}))
	defer ts.Close()

	err := doJSON(context.Background(), ts.Client(), http.MethodGet, ts.URL, nil, nil, nil)
	if err == nil {
		t.Fatal("expected error on 403")
	}
	if !strings.Contains(err.Error(), "access denied") {
		t.Errorf("error %q should carry the response snippet", err)
	}
}

func TestDoJSON_DecodeError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "this is not json")
	}))
	defer ts.Close()

	var out struct {
		OK bool `json:"ok"`
	}
	if err := doJSON(context.Background(), ts.Client(), http.MethodGet, ts.URL, nil, nil, &out); err == nil {
		t.Error("expected decode error for non-JSON body")
	}
}

func TestApiClient_SchemeSelection(t *testing.T) {
	// https -> uTLS-backed client; http -> stdlib. Both must be usable clients.
	if c := apiClient("https://example.com", time.Second); c == nil || c.Timeout != time.Second {
		t.Error("https apiClient not built with timeout")
	}
	if c := apiClient("http://127.0.0.1:1/x", time.Second); c == nil {
		t.Error("http apiClient nil")
	}
}

// TestNewHTTPClient_IsTheUTLSClient guards the exported form: an https caller
// outside this package must get the Chrome-mimicking round-tripper with
// certificate verification enabled, not Go's default transport. The handshake
// itself is asserted at handshake level by the consumer; only the wiring and
// the verification are asserted here.
func TestNewHTTPClient_IsTheUTLSClient(t *testing.T) {
	c := NewHTTPClient("https://example.com", 3*time.Second)
	if c.Timeout != 3*time.Second {
		t.Errorf("timeout = %s, want 3s", c.Timeout)
	}
	if _, ok := c.Transport.(*transport.UTLSRoundTripper); !ok {
		t.Errorf("transport = %T, want *transport.UTLSRoundTripper", c.Transport)
	}
	if plain := NewHTTPClient("http://127.0.0.1:1/x", time.Second); plain.Transport != nil {
		t.Errorf("plain-http transport = %T, want the stdlib default", plain.Transport)
	}

	// Verification is on, unlike the internal apiClient: a server presenting a
	// certificate no CA in the trust store signed must be refused.
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "should not be read")
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // the aborted handshake is the point
	ts.StartTLS()
	defer ts.Close()
	if _, err := NewHTTPClient(ts.URL, time.Second).Get(ts.URL); err == nil {
		t.Error("GET against a self-signed server succeeded — verification is off")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate verification failure", err)
	}
}
