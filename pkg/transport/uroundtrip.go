package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// ChromeMajorVersion is the single source of truth for the Chrome major used
// by BOTH the pinned uTLS ClientHello (ChromeHelloID) and the User-Agent
// (ChromeUserAgent). They MUST stay coupled: a UA advertising one Chrome major
// over a ClientHello (JA3/JA4) matching a different one is a fingerprint tell
// (blueprint M7). When bumping the uTLS dependency, bump this and ChromeHelloID
// together.
const ChromeMajorVersion = 133

// ChromeHelloID is the pinned uTLS ClientHello. We pin an explicit version
// rather than HelloChrome_Auto so the JA3/JA4 fingerprint is deterministic and
// matches ChromeUserAgent's major — HelloChrome_Auto floats to whatever Chrome
// hello the uTLS build supports, silently drifting away from the UA constant.
var ChromeHelloID = utls.HelloChrome_133

// ChromeUserAgent is a plausible Chrome User-Agent whose major version matches
// ChromeHelloID (see ChromeMajorVersion). Sending a matching UA avoids the Go
// default "Go-http-client/1.1" IoC (blueprint IOC-R11) and keeps every HTTP
// path from emitting a framework-identifying UA. It is the single source of
// truth for the client UA across polling, dead-drops, and the armory fetcher.
const ChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

// defaultChromeUA retains the internal name used within this package.
const defaultChromeUA = ChromeUserAgent

// UTLSRoundTripper is an http.RoundTripper that mimics a Chrome TLS
// fingerprint via uTLS, with client session-ticket resumption and ALPN-aware
// dispatch to HTTP/2 or HTTP/1.1. It is used by the HTTPS polling client and
// the HTTP dead-drop provider so all agent-originated HTTPS traffic shares the
// browser-like fingerprint that the libp2p transport already presents
// (blueprint Module F: eliminates IOC-R7 session-ticket gap and IOC-R9
// Go-default-TLS on the polling path).
type UTLSRoundTripper struct {
	sni          string
	clientID     utls.ClientHelloID
	insecure     bool
	rootCAs      *x509.CertPool
	userAgent    string
	dialer       *net.Dialer
	proxyURL     *url.URL // optional upstream HTTP(S) proxy (CONNECT tunnel)
	sessionCache utls.ClientSessionCache

	mu    sync.Mutex
	h2    *http2.Transport             // linked to a net/http.Transport via ConfigureTransports
	conns map[string]*http2.ClientConn // authority (host:port) -> live pooled HTTP/2 conn
}

// NewUTLSRoundTripper returns a RoundTripper that presents a Chrome fingerprint.
// If sni is empty the SNI is taken from each request's host. Certificate
// verification is skipped by default (the peers use self-signed certs and
// payloads carry their own PSK-based encryption); this mirrors the existing
// libp2p uTLS and polling behaviour. A caller for whom neither clause holds
// turns it back on with SetVerifyCertificates.
func NewUTLSRoundTripper(sni string) *UTLSRoundTripper {
	// x/net/http2's Transport must be linked to a net/http.Transport (Go 1.27+)
	// before NewClientConn can craft a ClientConn from a raw net.Conn.
	h1 := &http.Transport{}
	h2, err := http2.ConfigureTransports(h1)
	if err != nil {
		// ConfigureTransports only fails on incompatible net/http versions; fall
		// back to an unlinked transport (h2 path will error, h1 path still works).
		h2 = &http2.Transport{}
	}
	// Chrome-approximate knob. Full SETTINGS-frame fidelity (order and exact
	// values, blueprint IOC-R8) is not reachable through x/net/http2 and remains
	// a documented residual gap.
	h2.MaxHeaderListSize = 262144
	h2.ReadIdleTimeout = 30 * time.Second
	h2.PingTimeout = 15 * time.Second

	return &UTLSRoundTripper{
		sni:          sni,
		clientID:     ChromeHelloID,
		insecure:     true,
		userAgent:    defaultChromeUA,
		dialer:       &net.Dialer{Timeout: 15 * time.Second},
		sessionCache: utls.NewLRUClientSessionCache(32),
		h2:           h2,
	}
}

// SetUserAgent overrides the default Chrome User-Agent.
func (rt *UTLSRoundTripper) SetUserAgent(ua string) { rt.userAgent = ua }

// SetVerifyCertificates turns certificate verification ON for this
// round-tripper, against roots (nil = the host's own trust store). It applies
// to the origin handshake and to the hop to an https proxy alike.
//
// It is opt-in because the default-off is load-bearing for the callers this
// type was written for: links to peers presenting self-signed certificates,
// whose payloads carry their own PSK-based encryption, where a CA has nothing
// to say. A caller fetching a secret from a public API over a real CA-signed
// certificate is in the opposite position — the TLS session is the only thing
// protecting the response, and the environment this mesh assumes is precisely
// one with an on-path TLS-inspecting proxy.
//
// Fidelity and verification are separate concerns. What makes this
// round-tripper look like Chrome is the ClientHello, and Chrome verifies
// certificates — so switching this on makes the mimicry MORE faithful rather
// than trading against it.
func (rt *UTLSRoundTripper) SetVerifyCertificates(roots *x509.CertPool) {
	rt.insecure = false
	rt.rootCAs = roots
}

// SetClientHello overrides the pinned Chrome ClientHello with another browser
// fingerprint. Used by the malleable-profile path (ADV-6, network.tls_hello) so
// the beacon's JA3/JA4 can mimic Firefox/Safari/Edge/iOS or be randomized.
//
// Honesty note: only the Chrome hello is version-PINNED (HelloChrome_133, kept
// coupled to ChromeUserAgent — see ChromeMajorVersion). The other families use
// uTLS *_Auto IDs whose exact fingerprint floats with the uTLS build, and this
// setter does NOT change the User-Agent — set network.user_agent alongside it to
// keep UA and JA3 coherent (the evasion linter flags a mismatch).
func (rt *UTLSRoundTripper) SetClientHello(id utls.ClientHelloID) { rt.clientID = id }

// ClientHelloByName maps a malleable-profile tls_hello token
// (chrome|chromium|firefox|safari|edge|ios|randomized) to a uTLS ClientHelloID.
// It mirrors evasion.knownHellos. An empty name is the (valid) Chrome default;
// an UNrecognized name returns ChromeHelloID with ok=false so the caller can
// fall back to Chrome and warn rather than silently mimic the wrong browser.
func ClientHelloByName(name string) (id utls.ClientHelloID, ok bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome", "chromium":
		return ChromeHelloID, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "edge":
		return utls.HelloEdge_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "randomized", "random":
		return utls.HelloRandomized, true
	default:
		return ChromeHelloID, false
	}
}

// SetProxy routes connections through an upstream HTTP(S) proxy via CONNECT.
// The uTLS handshake still runs end-to-end to the target inside the tunnel, so
// the Chrome fingerprint (and session resumption) is preserved even when an
// egress proxy is required — closing the Go-default-TLS gap that the previous
// proxy fallback exposed (blueprint IOC-R9 on the proxied polling path).
func (rt *UTLSRoundTripper) SetProxy(u *url.URL) { rt.proxyURL = u }

// RoundTrip implements http.RoundTripper.
func (rt *UTLSRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("utls roundtripper: only https is supported (got %q)", req.URL.Scheme)
	}
	if req.Header.Get("User-Agent") == "" && rt.userAgent != "" {
		req.Header.Set("User-Agent", rt.userAgent)
	}

	addr := canonicalAddr(req.URL)

	// Reuse a live pooled HTTP/2 connection for this authority when one exists, so
	// repeated beacons ride a single TLS session instead of re-handshaking on every
	// request (blueprint 3.4: persistent H2 connection reuse — a fresh TLS handshake
	// per beacon is itself an IOC, and reuse is what finally makes the shared session
	// cache pay off). A dead/draining conn is evicted and we fall back to a fresh
	// dial, replaying the request only when it is safe to do so.
	if cc := rt.takePooledH2(addr); cc != nil {
		resp, err := cc.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		rt.evictH2(addr, cc)
		if !requestIsReplayable(req) {
			return nil, err
		}
		if req.GetBody != nil {
			body, berr := req.GetBody()
			if berr != nil {
				return nil, err
			}
			req.Body = body
		}
		// fall through to a fresh dial
	}

	return rt.dialAndRoundTrip(req, addr)
}

// dialAndRoundTrip opens a fresh uTLS connection to addr, runs the Chrome
// handshake, and dispatches by negotiated ALPN. An h2 connection is registered
// in the reuse pool; an h1 connection stays single-use.
func (rt *UTLSRoundTripper) dialAndRoundTrip(req *http.Request, addr string) (*http.Response, error) {
	sni := rt.sni
	if sni == "" {
		sni = hostnameOnly(req.URL.Host)
	}

	var (
		rawConn net.Conn
		err     error
	)
	if rt.proxyURL != nil {
		rawConn, err = rt.dialViaProxy(req.Context(), addr)
	} else {
		rawConn, err = rt.dialer.DialContext(req.Context(), "tcp", addr)
	}
	if err != nil {
		return nil, err
	}

	uconn := utls.UClient(rawConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: rt.insecure,
		RootCAs:            rt.rootCAs,
		NextProtos:         []string{"h2", "http/1.1"},
		ClientSessionCache: rt.sessionCache,
	}, rt.clientID)

	if err := uconn.HandshakeContext(req.Context()); err != nil {
		rawConn.Close()
		return nil, err
	}

	switch uconn.ConnectionState().NegotiatedProtocol {
	case "h2":
		return rt.roundTripH2(req, uconn, addr)
	default:
		return rt.roundTripH1(req, uconn)
	}
}

// takePooledH2 returns a healthy pooled HTTP/2 connection for addr, or nil if
// none exists or the cached one can no longer take a new request (peer GOAWAY,
// idle-timeout PING failure, or a dead socket). A stale entry is dropped so the
// caller dials fresh.
func (rt *UTLSRoundTripper) takePooledH2(addr string) *http2.ClientConn {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	cc := rt.conns[addr]
	if cc == nil {
		return nil
	}
	if !cc.CanTakeNewRequest() {
		delete(rt.conns, addr)
		cc.Close()
		return nil
	}
	return cc
}

// evictH2 removes cc from the pool (only if it is still the current entry for
// addr, so a concurrently-dialed replacement is not clobbered) and closes it.
func (rt *UTLSRoundTripper) evictH2(addr string, cc *http2.ClientConn) {
	rt.mu.Lock()
	if rt.conns[addr] == cc {
		delete(rt.conns, addr)
	}
	rt.mu.Unlock()
	cc.Close()
}

// requestIsReplayable reports whether a request may be re-sent on a fresh
// connection after a pooled-conn failure without duplicating a side effect: a
// bodyless request (GET-style beacon fetch) always is, and a request whose body
// can be regenerated via GetBody is too. A one-shot streaming body is not.
func requestIsReplayable(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.GetBody != nil
}

// Close tears down all pooled HTTP/2 connections. Safe to call more than once.
func (rt *UTLSRoundTripper) Close() {
	rt.mu.Lock()
	conns := rt.conns
	rt.conns = nil
	rt.mu.Unlock()
	for _, cc := range conns {
		cc.Close()
	}
}

// dialViaProxy opens a TCP connection to the configured proxy and issues an
// HTTP CONNECT for targetAddr, returning the tunnelled connection. For an https
// proxy the hop to the proxy itself is wrapped in std TLS first; the end-to-end
// uTLS handshake to the target then runs inside the tunnel.
func (rt *UTLSRoundTripper) dialViaProxy(ctx context.Context, targetAddr string) (net.Conn, error) {
	proxyAddr := canonicalAddr(rt.proxyURL)
	conn, err := rt.dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}

	if rt.proxyURL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         hostnameOnly(rt.proxyURL.Host),
			InsecureSkipVerify: rt.insecure,
			RootCAs:            rt.rootCAs,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if u := rt.proxyURL.User; u != nil {
		pass, _ := u.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + pass))
		connectReq.Header.Set("Proxy-Authorization", "Basic "+cred)
	}

	if err := connectReq.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %s", targetAddr, resp.Status)
	}
	// The proxy must not send tunnel bytes before the client speaks TLS; if the
	// reader buffered anything past the CONNECT response the stream is unsafe.
	if br.Buffered() > 0 {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: unexpected buffered bytes", targetAddr)
	}
	return conn, nil
}

func (rt *UTLSRoundTripper) roundTripH2(req *http.Request, conn net.Conn, addr string) (*http.Response, error) {
	rt.mu.Lock()
	cc, err := rt.h2.NewClientConn(conn)
	if err != nil {
		rt.mu.Unlock()
		conn.Close()
		return nil, err
	}
	// Register the new conn for reuse. If another dial for the same authority
	// raced us, retire the loser so we do not leak a connection.
	if rt.conns == nil {
		rt.conns = make(map[string]*http2.ClientConn)
	}
	if old := rt.conns[addr]; old != nil {
		old.Close()
	}
	rt.conns[addr] = cc
	rt.mu.Unlock()

	resp, err := cc.RoundTrip(req)
	if err != nil {
		// The conn is unusable for the pool; drop and close it. Its own read loop
		// owns the underlying socket, so evict (which calls cc.Close) is enough.
		rt.evictH2(addr, cc)
		return nil, err
	}
	// NOTE: unlike the h1 path we do NOT wrap the body in connBody — the http2
	// ClientConn multiplexes and stays live for the next beacon; closing resp.Body
	// ends only this stream, not the pooled connection.
	return resp, nil
}

func (rt *UTLSRoundTripper) roundTripH1(req *http.Request, conn net.Conn) (*http.Response, error) {
	// Single-use HTTP/1.1 exchange over the uTLS connection.
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body = &connBody{ReadCloser: resp.Body, conn: conn}
	return resp, nil
}

// connBody closes the underlying connection when the response body is closed,
// so single-use connections are not leaked.
type connBody struct {
	io.ReadCloser
	conn net.Conn
	once sync.Once
}

func (b *connBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() { b.conn.Close() })
	return err
}

// StdClient wraps the RoundTripper in an *http.Client with the given timeout.
func (rt *UTLSRoundTripper) StdClient(timeout time.Duration) *http.Client {
	return &http.Client{Transport: rt, Timeout: timeout}
}

// hybridRoundTripper dispatches by scheme: https requests use the uTLS Chrome
// fingerprint, http requests use a plain transport. It exists for callers (e.g.
// the armory fetcher) that may legitimately target either scheme — there is no
// TLS fingerprint to hide on plaintext http, so routing it through uTLS would
// only break those requests.
type hybridRoundTripper struct {
	https *UTLSRoundTripper
	http  http.RoundTripper
}

func (h *hybridRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "http" {
		return h.http.RoundTrip(req)
	}
	return h.https.RoundTrip(req)
}

// NewHybridRoundTripper returns a RoundTripper that presents the Chrome uTLS
// fingerprint for https and falls back to a standard transport for http.
func NewHybridRoundTripper(sni string) http.RoundTripper {
	return &hybridRoundTripper{
		https: NewUTLSRoundTripper(sni),
		http: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}

func canonicalAddr(u *url.URL) string {
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		// No port present; default to 443 for https.
		return net.JoinHostPort(host, "443")
	}
	return host
}

func hostnameOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// interface assertion
var _ http.RoundTripper = (*UTLSRoundTripper)(nil)
