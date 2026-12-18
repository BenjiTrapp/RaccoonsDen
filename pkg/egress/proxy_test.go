package egress

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func newProxy(t *testing.T, eps []Endpoint, pol RotationPolicy) *Proxy {
	t.Helper()
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	p, err := NewProxy(ProxyOptions{CA: ca, Endpoints: eps, Policy: pol})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	return p
}

func TestRotationRoundRobin(t *testing.T) {
	eps := []Endpoint{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	p := newProxy(t, eps, RoundRobin)
	var got []string
	for i := 0; i < 6; i++ {
		e, ok := p.pick("h")
		if !ok {
			t.Fatal("pick returned !ok")
		}
		got = append(got, e.ID)
	}
	want := "a,b,c,a,b,c"
	if strings.Join(got, ",") != want {
		t.Fatalf("round-robin = %v, want %s", got, want)
	}
}

func TestRotationStickyHost(t *testing.T) {
	eps := []Endpoint{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	p := newProxy(t, eps, StickyHost)
	p.rnd = func(n int) int { return 2 } // force index 2 on first sight
	e1, _ := p.pick("host1")
	e2, _ := p.pick("host1")
	if e1.ID != "c" || e2.ID != "c" {
		t.Fatalf("sticky host not pinned: %s then %s", e1.ID, e2.ID)
	}
}

func TestForwardNoEndpoints(t *testing.T) {
	p := newProxy(t, nil, RoundRobin)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://victim.example/x", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("no-endpoints code = %d, want 502", rec.Code)
	}
}

// fakeJumpHost mimics the deployed jump-host proxy contract: read X-Egress-Target,
// (optionally check X-Egress-Auth), fetch it, return the response. hits counts
// invocations so tests can assert rotation.
func fakeJumpHost(t *testing.T, hits *int32, wantSecret string) *httptest.Server {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		if wantSecret != "" && r.Header.Get(HdrAuth) != wantSecret {
			http.Error(w, "bad auth", http.StatusForbidden)
			return
		}
		tgt := r.Header.Get(HdrTarget)
		if tgt == "" {
			http.Error(w, "no target", http.StatusBadRequest)
			return
		}
		out, _ := http.NewRequest(r.Method, tgt, r.Body)
		resp, err := client.Do(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		copyHeader(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
}

func TestForwardJumpHostRotatesAcrossEndpoints(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "TARGET:"+r.URL.Path)
	}))
	defer target.Close()

	var hitsA, hitsB int32
	epA := fakeJumpHost(t, &hitsA, "s3cr3t")
	epB := fakeJumpHost(t, &hitsB, "s3cr3t")
	defer epA.Close()
	defer epB.Close()

	p := newProxy(t, []Endpoint{
		{ID: "a", Provider: "gcp", Region: "r1", URL: epA.URL, Backend: BackendJumpHost, Secret: "s3cr3t"},
		{ID: "b", Provider: "gcp", Region: "r2", URL: epB.URL, Backend: BackendJumpHost, Secret: "s3cr3t"},
	}, RoundRobin)

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", target.URL+"/p", nil)
		p.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("req %d code = %d, body=%s", i, rec.Code, rec.Body.String())
		}
		if got := rec.Body.String(); got != "TARGET:/p" {
			t.Fatalf("req %d body = %q, want TARGET:/p", i, got)
		}
	}
	if atomic.LoadInt32(&hitsA) != 1 || atomic.LoadInt32(&hitsB) != 1 {
		t.Fatalf("rotation uneven: A=%d B=%d, want 1/1", hitsA, hitsB)
	}
}

func TestForwardJumpHostRejectsBadSecret(t *testing.T) {
	var hits int32
	ep := fakeJumpHost(t, &hits, "correct-secret")
	defer ep.Close()
	// Proxy configured with the WRONG secret -> endpoint returns 403.
	p := newProxy(t, []Endpoint{{ID: "a", URL: ep.URL, Backend: BackendJumpHost, Secret: "wrong"}}, RoundRobin)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://victim.example/x", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad-secret code = %d, want 403", rec.Code)
	}
}

func TestForwardProxyPerRegionReplaysPath(t *testing.T) {
	// A proxy-per-region endpoint has the target baked in; the local proxy just
	// replays path+query onto the endpoint URL.
	var gotPath string
	ep := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RequestURI()
		_, _ = io.WriteString(w, "PPR-OK")
	}))
	defer ep.Close()

	p := newProxy(t, []Endpoint{
		{ID: "a", URL: ep.URL, Backend: BackendProxyPerRegion, Target: "https://victim.example"},
	}, RoundRobin)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://victim.example/deep/path?q=1", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "PPR-OK" {
		t.Fatalf("ppr code=%d body=%q", rec.Code, rec.Body.String())
	}
	if gotPath != "/deep/path?q=1" {
		t.Fatalf("replayed path = %q, want /deep/path?q=1", gotPath)
	}
}

// TestConnectMITMEndToEnd drives the full HTTPS path: an HTTP client is configured
// to use the proxy and trust the MITM CA, connects to an HTTPS target via CONNECT,
// the proxy terminates TLS and re-originates the request through a jump-host
// endpoint, which fetches the real (self-signed) target.
func TestConnectMITMEndToEnd(t *testing.T) {
	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "MITM-OK:"+r.URL.Path)
	}))
	defer targetTLS.Close()

	var hits int32
	ep := fakeJumpHost(t, &hits, "")
	defer ep.Close()

	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	p, err := NewProxy(ProxyOptions{
		CA:        ca,
		Endpoints: []Endpoint{{ID: "a", URL: ep.URL, Backend: BackendJumpHost}},
		Policy:    RoundRobin,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(p.CACertPEM()) {
		t.Fatal("failed to load MITM CA PEM")
	}
	proxyURL, _ := url.Parse(proxySrv.URL)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: caPool},
	}}

	resp, err := client.Get(targetTLS.URL + "/secret")
	if err != nil {
		t.Fatalf("client.Get via MITM proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "MITM-OK:/secret" {
		t.Fatalf("MITM e2e: code=%d body=%q", resp.StatusCode, string(body))
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("endpoint hit %d times, want 1", hits)
	}
}
