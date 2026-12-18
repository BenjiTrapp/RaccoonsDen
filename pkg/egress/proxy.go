package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

// Control headers of the deployed jump-host proxy contract. The deployed function
// reconstructs the request to HdrTarget, authenticated by HdrAuth, and forwards it.
const (
	// HdrTarget carries the absolute target URL the jump-host proxy must fetch.
	HdrTarget = "X-Egress-Target"
	// HdrAuth carries the per-deploy shared secret (prevents open-relay abuse).
	HdrAuth = "X-Egress-Auth"
)

// RotationPolicy selects which deployed endpoint a request egresses through.
type RotationPolicy int

const (
	// RoundRobin cycles through the pool in order (deterministic; best spread).
	RoundRobin RotationPolicy = iota
	// Random picks a uniformly random endpoint per request.
	Random
	// StickyHost pins each destination host to one endpoint (stable source IP per
	// host — useful when a target ties a session to a source IP).
	StickyHost
)

// Proxy is the local rotating front end. Tools point at it (HTTP or, via CONNECT
// MITM, HTTPS); each request is re-originated through a rotated cloud endpoint so
// the target sees the cloud's IP. The active endpoint pool is hot-swappable.
type Proxy struct {
	ca     *CA
	rt     http.RoundTripper
	policy RotationPolicy

	mu        sync.RWMutex
	endpoints []Endpoint
	sticky    map[string]int               // host -> endpoint index (StickyHost)
	socks     map[string]http.RoundTripper // ep.URL -> SOCKS5 transport (BackendSOCKS5)

	rr  uint64          // round-robin cursor
	rnd func(n int) int // injectable random source (tests)

	// Logf, if set, receives per-request routing lines.
	Logf func(format string, args ...any)
}

// ProxyOptions configure a Proxy.
type ProxyOptions struct {
	CA        *CA
	Endpoints []Endpoint
	Policy    RotationPolicy
	// Transport is the RoundTripper for the local->cloud hop. Defaults to a fresh
	// http.Transport. (Wiring the shared uTLS RoundTripper here is a later phase.)
	Transport http.RoundTripper
	// Rand is the random pick source (defaults to math/rand); injectable for tests.
	Rand func(n int) int
}

// NewProxy builds a Proxy. It errors only if no CA is supplied.
func NewProxy(opts ProxyOptions) (*Proxy, error) {
	if opts.CA == nil {
		return nil, fmt.Errorf("egress proxy: nil CA")
	}
	rt := opts.Transport
	if rt == nil {
		rt = &http.Transport{
			Proxy:                 nil,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	p := &Proxy{
		ca:        opts.CA,
		rt:        rt,
		policy:    opts.Policy,
		endpoints: append([]Endpoint(nil), opts.Endpoints...),
		sticky:    map[string]int{},
		socks:     map[string]http.RoundTripper{},
		rnd:       opts.Rand,
	}
	return p, nil
}

// SetEndpoints hot-swaps the active pool (e.g. after deploying/tearing down).
func (p *Proxy) SetEndpoints(eps []Endpoint) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.endpoints = append([]Endpoint(nil), eps...)
	p.sticky = map[string]int{}              // reset affinity on pool change
	p.socks = map[string]http.RoundTripper{} // drop transports for dropped endpoints
}

// EndpointCount reports how many endpoints are currently active.
func (p *Proxy) EndpointCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.endpoints)
}

// pick chooses an endpoint for the given destination host per the policy.
func (p *Proxy) pick(host string) (Endpoint, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.endpoints)
	if n == 0 {
		return Endpoint{}, false
	}
	switch p.policy {
	case Random:
		i := p.randn(n)
		return p.endpoints[i], true
	case StickyHost:
		if i, ok := p.sticky[host]; ok && i < n {
			return p.endpoints[i], true
		}
		i := p.randn(n)
		p.sticky[host] = i
		return p.endpoints[i], true
	default: // RoundRobin
		i := int(atomic.AddUint64(&p.rr, 1)-1) % n
		return p.endpoints[i], true
	}
}

func (p *Proxy) randn(n int) int {
	if p.rnd != nil {
		return p.rnd(n)
	}
	return globalRandN(n)
}

// ListenAndServe runs the proxy on addr until the context is cancelled.
func (p *Proxy) ListenAndServe(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: p}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// ServeHTTP implements the proxy: CONNECT is MITM'd; absolute-URI requests are
// forwarded directly.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	// Plain HTTP proxy request: r.URL is absolute.
	target := r.URL.String()
	resp, err := p.forward(r.Context(), r, target)
	if err != nil {
		http.Error(w, "egress: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// handleConnect terminates TLS locally (MITM) using a minted leaf, then serves the
// plaintext requests over that connection, forwarding each through a rotated
// endpoint as https://<host><uri>.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host // host:port from the CONNECT line
	host := hostOnly(authority)
	leaf, err := p.ca.LeafFor(host)
	if err != nil {
		http.Error(w, "egress mitm: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "egress: no hijack support", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		http.Error(w, "egress: hijack: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"}, // keep the MITM leg HTTP/1.1
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// This handles exactly ONE request per hijacked TLS connection: every path
	// below returns (there is no retry/keep-alive here despite looking like a
	// loop would help — Connection: close below is what makes the browser
	// reconnect for the next request on this authority, deliberately, per the
	// comment it carries).
	br := bufio.NewReader(tlsConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return // client closed / EOF
	}
	absURL := "https://" + authority + req.URL.RequestURI()
	resp, ferr := p.forward(r.Context(), req, absURL)
	if ferr != nil {
		writeConnErr(tlsConn, ferr)
		return
	}
	// Force close after each response to keep the MITM loop simple/robust.
	resp.Header.Set("Connection", "close")
	if werr := resp.Write(tlsConn); werr != nil {
		resp.Body.Close()
		return
	}
	resp.Body.Close()
}

// forward re-issues req through a rotated endpoint. absTarget is the absolute URL
// the caller intended to reach.
func (p *Proxy) forward(ctx context.Context, req *http.Request, absTarget string) (*http.Response, error) {
	ep, ok := p.pick(hostFromURL(absTarget))
	if !ok {
		return nil, fmt.Errorf("no active egress endpoints")
	}

	var upURL string
	rt := p.rt
	out := req.Clone(ctx)
	out.RequestURI = ""

	switch ep.Backend {
	case BackendSOCKS5:
		// The endpoint is a LOCAL SOCKS5 tunnel into an ephemeral cloud shell
		// (GitHub Codespaces). Fetch the REAL target through it — a genuine
		// end-to-end request, no reverse-proxy rewrite and no control header.
		t, terr := p.socksTransport(ep)
		if terr != nil {
			return nil, fmt.Errorf("socks tunnel %s/%s: %w", ep.Provider, ep.Region, terr)
		}
		rt = t
		upURL = absTarget
	case BackendProxyPerRegion:
		// Endpoint already forwards to the baked target; replay path+query onto it.
		upURL = strings.TrimRight(ep.URL, "/") + req.URL.RequestURI()
	default: // BackendJumpHost
		upURL = ep.URL
		out.Header.Set(HdrTarget, absTarget)
		if ep.Secret != "" {
			out.Header.Set(HdrAuth, ep.Secret)
		}
	}

	u, err := parseURL(upURL)
	if err != nil {
		return nil, fmt.Errorf("build upstream url: %w", err)
	}
	out.URL = u
	out.Host = u.Host
	stripHopByHop(out.Header)

	if p.Logf != nil {
		p.Logf("egress: %s %s -> %s/%s (%s)", req.Method, absTarget, ep.Provider, ep.Region, ep.Backend)
	}
	resp, err := rt.RoundTrip(out)
	if err != nil {
		return nil, fmt.Errorf("via %s/%s: %w", ep.Provider, ep.Region, err)
	}
	return resp, nil
}

// socksTransport returns (and caches) a RoundTripper that dials every target
// through the endpoint's local SOCKS5 listener (a Codespaces ssh -D tunnel). It is
// keyed by ep.URL, so a hot-swap that drops the endpoint also drops its transport.
func (p *Proxy) socksTransport(ep Endpoint) (http.RoundTripper, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.socks == nil {
		p.socks = map[string]http.RoundTripper{}
	}
	if rt, ok := p.socks[ep.URL]; ok {
		return rt, nil
	}
	addr := ep.URL
	if u, err := parseURL(ep.URL); err == nil && u.Host != "" {
		addr = u.Host // strip the socks5:// scheme
	}
	d, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("socks5 dialer lacks context support")
	}
	rt := &http.Transport{
		DialContext:           cd.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	p.socks[ep.URL] = rt
	return rt, nil
}

// CACertPEM exposes the MITM CA the operator must trust in their tools.
func (p *Proxy) CACertPEM() []byte { return p.ca.CertPEM() }

// --- helpers ---

func writeConnErr(w io.Writer, err error) {
	resp := "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\negress: " + err.Error()
	_, _ = io.WriteString(w, resp)
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// hopByHop headers must not be forwarded (RFC 7230 §6.1).
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func stripHopByHop(h http.Header) {
	for _, k := range hopByHop {
		h.Del(k)
	}
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
