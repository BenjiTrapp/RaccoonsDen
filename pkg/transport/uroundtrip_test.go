package transport

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	utls "github.com/refraction-networking/utls"
)

// countingListener counts accepted connections so a test can assert that
// multiple requests ride a single reused TCP/TLS connection.
type countingListener struct {
	net.Listener
	mu    sync.Mutex
	count int
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.count++
		l.mu.Unlock()
	}
	return c, err
}

func (l *countingListener) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// startConnectProxy runs a minimal HTTP CONNECT proxy for testing. It returns
// the proxy URL and a stop function.
func startConnectProxy(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				upstream, err := net.Dial("tcp", req.Host)
				if err != nil {
					io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer upstream.Close()
				io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { io.Copy(upstream, br); done <- struct{}{} }()
				go func() { io.Copy(client, upstream); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return "http://" + ln.Addr().String(), func() { ln.Close() }
}

func TestUTLSRoundTripper_ViaProxy(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "viaproxy")
	}))
	defer ts.Close()

	proxyURL, stop := startConnectProxy(t)
	defer stop()

	rt := NewUTLSRoundTripper("")
	pu, _ := url.Parse(proxyURL)
	rt.SetProxy(pu)

	resp, err := rt.StdClient(0).Get(ts.URL)
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "viaproxy" {
		t.Errorf("body = %q, want viaproxy (uTLS handshake did not complete through CONNECT tunnel)", body)
	}
}

func TestHybridRoundTripper_HTTPandHTTPS(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure")
	}))
	defer httpsSrv.Close()
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "plain")
	}))
	defer httpSrv.Close()

	client := &http.Client{Transport: NewHybridRoundTripper("")}

	for url, want := range map[string]string{httpsSrv.URL: "secure", httpSrv.URL: "plain"} {
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != want {
			t.Errorf("GET %s body = %q, want %q", url, body, want)
		}
	}
}

func TestUTLSRoundTripper_H1(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo back the User-Agent so we can assert it was set.
		w.Header().Set("X-Seen-UA", r.Header.Get("User-Agent"))
		io.WriteString(w, "pong")
	}))
	defer ts.Close()

	rt := NewUTLSRoundTripper("")
	client := rt.StdClient(0)

	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "pong" {
		t.Errorf("body = %q, want pong", body)
	}
	if resp.Header.Get("X-Seen-UA") != defaultChromeUA {
		t.Errorf("server saw UA %q, want default Chrome UA", resp.Header.Get("X-Seen-UA"))
	}
}

func TestUTLSRoundTripper_H2(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		io.WriteString(w, "h2ok")
	}))
	// Enable HTTP/2 via ALPN on the test server.
	ts.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	ts.StartTLS()
	defer ts.Close()

	rt := NewUTLSRoundTripper("")
	resp, err := rt.StdClient(0).Get(ts.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "h2ok" {
		t.Errorf("body = %q, want h2ok", body)
	}
	if resp.Header.Get("X-Proto") != "HTTP/2.0" {
		t.Errorf("server proto = %q, want HTTP/2.0 (ALPN h2 not negotiated)", resp.Header.Get("X-Proto"))
	}
}

// TestUTLSRoundTripper_H2ConnectionReuse proves blueprint 3.4: repeated requests
// to the same authority reuse one pooled HTTP/2 connection rather than dialing +
// re-handshaking each time. The server's listener counts accepted connections.
func TestUTLSRoundTripper_H2ConnectionReuse(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/2.0" {
			t.Errorf("request proto = %q, want HTTP/2.0", r.Proto)
		}
		io.WriteString(w, "ok")
	}))
	cl := &countingListener{Listener: ts.Listener}
	ts.Listener = cl
	ts.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	ts.StartTLS()
	defer ts.Close()

	rt := NewUTLSRoundTripper("")
	defer rt.Close()
	client := rt.StdClient(0)

	const n = 4
	for i := 0; i < n; i++ {
		resp, err := client.Get(ts.URL)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	if got := cl.n(); got != 1 {
		t.Errorf("server accepted %d connections across %d requests, want 1 (H2 conn not reused)", got, n)
	}
	rt.mu.Lock()
	pooled := len(rt.conns)
	rt.mu.Unlock()
	if pooled != 1 {
		t.Errorf("pool holds %d conns, want 1", pooled)
	}

	// Close tears the pool down.
	rt.Close()
	rt.mu.Lock()
	after := len(rt.conns)
	rt.mu.Unlock()
	if after != 0 {
		t.Errorf("pool holds %d conns after Close, want 0", after)
	}
}

func TestUTLSRoundTripper_RejectsPlainHTTP(t *testing.T) {
	rt := NewUTLSRoundTripper("")
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Error("expected error for non-https URL")
	}
}

// TestUTLSRoundTripper_SetVerifyCertificates covers both halves of the opt-in:
// the default still accepts a self-signed server (every existing caller links
// to peers that present one), and a round-tripper that has opted in refuses the
// same server until it is given the CA that signed it.
func TestUTLSRoundTripper_SetVerifyCertificates(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "verified")
	}))
	// The refusal below aborts a handshake, which the server would otherwise
	// log to stderr and dirty the test output with.
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()

	// Default: unchanged, the self-signed certificate is accepted.
	resp, err := NewUTLSRoundTripper("").StdClient(0).Get(ts.URL)
	if err != nil {
		t.Fatalf("default round-tripper: GET: %v", err)
	}
	resp.Body.Close()

	// Opted in with the host's trust store: the test CA is not in it.
	verifying := NewUTLSRoundTripper("")
	verifying.SetVerifyCertificates(nil)
	if _, err := verifying.StdClient(0).Get(ts.URL); err == nil {
		t.Error("GET succeeded against a self-signed server after SetVerifyCertificates(nil)")
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate verification failure", err)
	}

	// Opted in with the server's own CA: verification passes.
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	trusting := NewUTLSRoundTripper("")
	trusting.SetVerifyCertificates(pool)
	resp2, err := trusting.StdClient(0).Get(ts.URL)
	if err != nil {
		t.Fatalf("GET with the test CA trusted: %v", err)
	}
	defer resp2.Body.Close()
	body, _ := io.ReadAll(resp2.Body)
	if string(body) != "verified" {
		t.Errorf("body = %q, want verified", body)
	}
}

func TestUTLSRoundTripper_CustomUA(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-UA", r.Header.Get("User-Agent"))
	}))
	defer ts.Close()

	rt := NewUTLSRoundTripper("")
	rt.SetUserAgent("CustomAgent/1.0")
	resp, err := rt.StdClient(0).Get(ts.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Seen-UA") != "CustomAgent/1.0" {
		t.Errorf("UA = %q, want CustomAgent/1.0", resp.Header.Get("X-Seen-UA"))
	}
}

func TestClientHelloByName(t *testing.T) {
	cases := []struct {
		name   string
		want   utls.ClientHelloID
		wantOK bool
	}{
		{"", ChromeHelloID, true},
		{"chrome", ChromeHelloID, true},
		{"Chromium", ChromeHelloID, true}, // case-insensitive
		{"  firefox ", utls.HelloFirefox_Auto, true},
		{"safari", utls.HelloSafari_Auto, true},
		{"edge", utls.HelloEdge_Auto, true},
		{"ios", utls.HelloIOS_Auto, true},
		{"randomized", utls.HelloRandomized, true},
		{"random", utls.HelloRandomized, true},
		{"netscape", ChromeHelloID, false}, // unknown => Chrome fallback + ok=false
	}
	for _, c := range cases {
		got, ok := ClientHelloByName(c.name)
		if ok != c.wantOK {
			t.Errorf("ClientHelloByName(%q) ok = %v, want %v", c.name, ok, c.wantOK)
		}
		if got != c.want {
			t.Errorf("ClientHelloByName(%q) = %s, want %s", c.name, got.Str(), c.want.Str())
		}
	}
}

func TestSetClientHello(t *testing.T) {
	rt := NewUTLSRoundTripper("")
	if rt.clientID != ChromeHelloID {
		t.Fatalf("default clientID = %s, want pinned Chrome %s", rt.clientID.Str(), ChromeHelloID.Str())
	}
	rt.SetClientHello(utls.HelloFirefox_Auto)
	if rt.clientID != utls.HelloFirefox_Auto {
		t.Errorf("after SetClientHello, clientID = %s, want Firefox", rt.clientID.Str())
	}
}

func TestCanonicalAddr(t *testing.T) {
	cases := map[string]string{
		"https://example.com/path":      "example.com:443",
		"https://example.com:8443/path": "example.com:8443",
	}
	for in, want := range cases {
		req, _ := http.NewRequest(http.MethodGet, in, nil)
		if got := canonicalAddr(req.URL); got != want {
			t.Errorf("canonicalAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
