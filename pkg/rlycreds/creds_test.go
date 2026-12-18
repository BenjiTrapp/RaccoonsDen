//go:build relayalt

package rlycreds

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"internal/sync-mesh/pkg/transport"
)

// The two responses as the live endpoints shaped them on 2026-11-05: the
// visitor call answers a SkypeToken nested under "tokens", the token call a
// flat credential. realm arrives WITH quote characters inside the value, which
// is not a typo in these fixtures (see TestRealmQuotesAreNotStripped).
const (
	testSkypeToken = "skypetoken-for-the-test-only"
	testRealm      = `"rtcmedia"`
)

func visitorBody(token string) []byte {
	b, _ := json.Marshal(map[string]any{
		"tokens":    map[string]any{"skypeToken": token, "expiresIn": 86399, "tokenType": "Bearer"},
		"region":    "emea",
		"partition": "emea01",
	})
	return b
}

func tokensBody() []byte {
	b, _ := json.Marshal(map[string]any{
		"realm":    testRealm,
		"username": "relay-user",
		"password": "relay-pass",
		"expires":  604800,
	})
	return b
}

// seenReq is one request as the test server received it.
type seenReq struct {
	method  string
	path    string
	headers http.Header
	// contentLength is net/http's parsed value; rawLength is the header as it
	// arrived, which is the only way to tell "Content-Length: 0" from a request
	// that omitted the header altogether.
	contentLength int64
	rawLength     string
}

// recorder is the request log the test server writes to.
type recorder struct {
	mu   sync.Mutex
	reqs []seenReq
}

func (rec *recorder) record(r *http.Request) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.reqs = append(rec.reqs, seenReq{
		method:        r.Method,
		path:          r.URL.Path,
		headers:       r.Header.Clone(),
		contentLength: r.ContentLength,
		rawLength:     r.Header.Get("Content-Length"),
	})
}

func (rec *recorder) at(t *testing.T, i int) seenReq {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.reqs) <= i {
		t.Fatalf("server saw %d requests, want more than %d", len(rec.reqs), i)
	}
	return rec.reqs[i]
}

// teamsHandler serves the two endpoints, recording every request. brotliEnc
// compresses both bodies and labels them Content-Encoding: br.
func teamsHandler(rec *recorder, brotliEnc bool) http.HandlerFunc {
	write := func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		if !brotliEnc {
			w.Write(body)
			return
		}
		var buf bytes.Buffer
		bw := brotli.NewWriter(&buf)
		bw.Write(body)
		bw.Close()
		w.Header().Set("Content-Encoding", "br")
		w.Write(buf.Bytes())
	}
	return func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		switch r.URL.Path {
		case visitorPath:
			write(w, visitorBody(testSkypeToken))
		case tokensPath:
			write(w, tokensBody())
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}
}

// newTeams starts a plain-http test server for the two endpoints and returns a
// fetcher pointed at it. The fetcher carries the server's own client, so no
// test but TestFetchCredsUsesTheUTLSClient depends on the default one.
func newTeams(t *testing.T, brotliEnc bool) (*CredsFetcher, *recorder) {
	t.Helper()
	rec := &recorder{}
	ts := httptest.NewServer(teamsHandler(rec, brotliEnc))
	t.Cleanup(ts.Close)
	return &CredsFetcher{BaseURL: ts.URL, HTTPClient: ts.Client()}, rec
}

func TestVisitorRequestShape(t *testing.T) {
	f, rec := newTeams(t, false)
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	got := rec.at(t, 0)
	if got.method != http.MethodPost {
		t.Errorf("method = %s, want POST", got.method)
	}
	if got.path != "/api/authsvc/v1.0/authz/visitor" {
		t.Errorf("path = %q, want /api/authsvc/v1.0/authz/visitor", got.path)
	}
	// The bare word, not "Bearer <something>": the endpoint wants the header
	// present and empty.
	if h := got.headers.Get("Authorization"); h != "Bearer" {
		t.Errorf("Authorization = %q, want the bare word %q", h, "Bearer")
	}
	if h := got.headers.Get("Ms-Teams-Auth-Type"); h != "ExplicitLogin" {
		t.Errorf("Ms-Teams-Auth-Type = %q, want ExplicitLogin", h)
	}
	if got.contentLength != 0 {
		t.Errorf("ContentLength = %d, want 0", got.contentLength)
	}
	if got.rawLength != "0" {
		t.Errorf("Content-Length header = %q, want it explicitly set to 0", got.rawLength)
	}
}

// TestVisitorOmittedLengthIsABug is the 411 trap. A request that leaves the
// length off gets 411 Length Required from the live endpoint, which is how the
// spike's first version failed, so the test server refuses the same way: if
// FetchCreds ever stops sending the length, this goes red.
func TestVisitorOmittedLengthIsABug(t *testing.T) {
	rec := &recorder{}
	inner := teamsHandler(rec, false)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == visitorPath && r.Header.Get("Content-Length") == "" {
			http.Error(w, "length required", http.StatusLengthRequired)
			return
		}
		inner(w, r)
	}))
	defer ts.Close()

	f := &CredsFetcher{BaseURL: ts.URL, HTTPClient: ts.Client()}
	creds, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch against a 411-on-missing-length server: %v", err)
	}
	if creds.Username == "" || creds.Password == "" {
		t.Error("credentials came back empty")
	}
}

func TestTokenRequestCarriesSkypeToken(t *testing.T) {
	f, rec := newTeams(t, false)
	creds, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	got := rec.at(t, 1)
	if got.method != http.MethodGet {
		t.Errorf("method = %s, want GET", got.method)
	}
	if got.path != "/trap-exp/tokens" {
		t.Errorf("path = %q, want /trap-exp/tokens", got.path)
	}
	if h := got.headers.Get("X-Skypetoken"); h != testSkypeToken {
		t.Errorf("X-Skypetoken = %q, want the token the visitor call issued", h)
	}
	if got.headers.Get("Authorization") != "" {
		t.Error("the token call must not carry the visitor call's Authorization header")
	}
	if creds.Username != "relay-user" || creds.Password != "relay-pass" {
		t.Errorf("credentials = %q/%q, want relay-user/relay-pass", creds.Username, creds.Password)
	}
	if creds.Expires != 604800*time.Second {
		t.Errorf("Expires = %s, want 168h0m0s", creds.Expires)
	}
}

// TestBrotliResponseIsDecoded covers both calls: net/http unwraps only the gzip
// it asked for itself, so a Brotli body reaches the JSON decode compressed
// unless FetchCreds undoes it.
func TestBrotliResponseIsDecoded(t *testing.T) {
	f, rec := newTeams(t, true)
	creds, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch with Brotli-encoded responses: %v", err)
	}
	if creds.Username != "relay-user" || creds.Password != "relay-pass" {
		t.Errorf("credentials = %q/%q, want relay-user/relay-pass", creds.Username, creds.Password)
	}
	// Both responses were compressed, so the second call proves the first was
	// decoded too: without the token it never happens.
	if h := rec.at(t, 1).headers.Get("X-Skypetoken"); h != testSkypeToken {
		t.Errorf("X-Skypetoken = %q — the Brotli visitor body was not decoded", h)
	}
}

// TestRealmQuotesAreNotStripped pins the oddity: realm comes back as the
// literal `"rtcmedia"`, quote characters included, and those characters are
// part of the value. Nothing may parse, unquote or trim it.
func TestRealmQuotesAreNotStripped(t *testing.T) {
	f, _ := newTeams(t, false)
	creds, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if creds.Realm != `"rtcmedia"` {
		t.Errorf("Realm = %q, want the verbatim %q including both quote characters", creds.Realm, `"rtcmedia"`)
	}
}

// isGREASE reports whether v is one of TLS's GREASE reserved values (RFC 8701):
// both bytes equal and the low nibble 0xa.
func isGREASE(v uint16) bool {
	return byte(v>>8) == byte(v) && v&0x0f == 0x0a
}

// TestFetchCredsUsesTheUTLSClient asserts the handshake, not a field, and
// asserts two properties of it at once. A fetcher with no client of its own
// must reach an https endpoint through pkg/lots' Chrome-mimicking uTLS
// round-tripper, so (1) the ClientHello the server sees carries GREASE values,
// which Go's own TLS client never sends, and (2) the certificate is verified —
// the test server's self-signed one is refused until its CA is trusted.
//
// The two are asserted together on purpose: an earlier version of this test
// passed only BECAUSE verification was off, which is exactly the kind of silent
// dependency the assertion is supposed to catch.
func TestFetchCredsUsesTheUTLSClient(t *testing.T) {
	rec := &recorder{}
	var (
		mu     sync.Mutex
		hellos [][]uint16 // cipher-suite list of every ClientHello the server saw
	)
	ts := httptest.NewUnstartedServer(teamsHandler(rec, false))
	ts.TLS = &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			hellos = append(hellos, chi.CipherSuites)
			return nil, nil // keep the server's own config, just observe
		},
	}
	// The refusal below aborts a handshake, which the server would otherwise log
	// to stderr and dirty the test output with.
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()

	// No HTTPClient: the default is the one under test. It is taken once and
	// kept, because the CA has to be installed on the very round-tripper the
	// fetch then uses.
	f := &CredsFetcher{BaseURL: ts.URL}
	f.HTTPClient = f.client()
	rt, ok := f.HTTPClient.Transport.(*transport.UTLSRoundTripper)
	if !ok {
		t.Fatalf("default transport = %T, want pkg/lots' uTLS round-tripper", f.HTTPClient.Transport)
	}

	// Verification first: the test server's certificate is signed by a CA no
	// trust store knows, so the fetch must fail on the certificate.
	if _, err := f.Fetch(context.Background()); err == nil {
		t.Error("Fetch succeeded against a self-signed server — the credential fetch does not verify certificates")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate verification failure", err)
	}

	// Now trust that CA and let the same client through for real.
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	rt.SetVerifyCertificates(pool)
	if _, err := f.Fetch(context.Background()); err != nil {
		t.Fatalf("Fetch over https with the default client and the test CA trusted: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(hellos) == 0 {
		t.Fatal("server recorded no ClientHello")
	}
	for i, suites := range hellos {
		grease := false
		for _, cs := range suites {
			if isGREASE(cs) {
				grease = true
			}
		}
		if !grease {
			t.Errorf("ClientHello %d: cipher suites %#04x carry no GREASE value — this is Go's own TLS client, not pkg/lots' uTLS one", i, suites)
		}
	}
}

// TestFetchCredsRefusesAnEmptyCredential: a 200 that carries no token or no
// credential must be an error, not an empty *rlymesh.Creds that fails much
// later in the allocation. The error must name the status and nothing from the
// body.
func TestFetchCredsRefusesAnEmptyCredential(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"no skype token", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"tokens":{"skypeToken":""}}`)
		}},
		{"no username", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == visitorPath {
				w.Write(visitorBody(testSkypeToken))
				return
			}
			io.WriteString(w, `{"realm":"\"rtcmedia\"","username":"","password":"p"}`)
		}},
		{"visitor refuses", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "the body says pass123", http.StatusForbidden)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts := httptest.NewServer(c.handler)
			defer ts.Close()
			f := &CredsFetcher{BaseURL: ts.URL, HTTPClient: ts.Client()}
			creds, err := f.Fetch(context.Background())
			if err == nil {
				t.Fatalf("Fetch = %+v, want an error", creds)
			}
			if bytes.Contains([]byte(err.Error()), []byte("pass123")) {
				t.Errorf("error %q quotes the response body — these bodies carry credentials", err)
			}
		})
	}
}

// TestFetchCredsLive is THE GATE. It talks to Microsoft, so it runs only with
// RD_RLY_LIVE=1 and never in CI. Both calls must answer HTTP 200 — a non-200 at
// either step is returned as an error, so reaching the assertions below IS the
// two 200s — and the credential must be usable.
//
// It logs lengths, realm and lifetime; never a credential.
func TestFetchCredsLive(t *testing.T) {
	if os.Getenv("RD_RLY_LIVE") != "1" {
		t.Skip("set RD_RLY_LIVE=1 to run the live credential gate against teams.microsoft.com")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	creds, err := FetchCreds(ctx)
	if err != nil {
		t.Fatalf("live FetchCreds: %v — if either endpoint no longer answers, the TURN path is dead", err)
	}
	if creds.Username == "" || creds.Password == "" {
		t.Fatal("live credential came back empty")
	}
	if creds.Expires <= 0 {
		t.Errorf("Expires = %s, want a positive lifetime", creds.Expires)
	}
	t.Logf("live: both endpoints answered 200; username %d bytes, password %d bytes, realm %q, expires %s",
		len(creds.Username), len(creds.Password), creds.Realm, creds.Expires)
}
