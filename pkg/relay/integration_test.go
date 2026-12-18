package relay

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeNTLMTarget is an in-process HTTP server that demands NTLM and authenticates
// the CONNECTION (like IIS): once a Type-3 arrives on a socket, every later
// request on THAT socket is served as authenticated. Tokens are treated
// opaquely (no crypto) — this exercises the relay plumbing, not Windows interop.
type fakeNTLMTarget struct {
	ln         net.Listener
	challenge  []byte
	publicPath map[string]bool // paths served 200 without auth (for -k probing)
	secretBody string
}

func startFakeTarget(t *testing.T, public map[string]bool) *fakeNTLMTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	ft := &fakeNTLMTarget{
		ln:         ln,
		challenge:  []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04},
		publicPath: public,
		secretBody: "TOP-SECRET-INTRANET",
	}
	go ft.serve()
	t.Cleanup(func() { ln.Close() })
	return ft
}

func (ft *fakeNTLMTarget) addr() string { return ft.ln.Addr().String() }

func (ft *fakeNTLMTarget) serve() {
	for {
		conn, err := ft.ln.Accept()
		if err != nil {
			return
		}
		go ft.handleConn(conn)
	}
}

func (ft *fakeNTLMTarget) handleConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	authed := false
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Body != nil {
			io.Copy(io.Discard, req.Body)
			req.Body.Close()
		}
		path := req.URL.Path

		// Public paths are always served anonymously (models static content that
		// resets HTTP.sys auth context — the -k workaround target).
		if ft.publicPath[path] {
			writeHTTP(conn, 200, "", "PUBLIC "+path)
			continue
		}
		if authed {
			writeHTTP(conn, 200, "", ft.secretBody+" "+path)
			continue
		}

		token, _ := extractNTLMToken(req.Header, "Authorization")
		if token == nil {
			writeHTTP(conn, 401, "WWW-Authenticate: NTLM", "")
			continue
		}
		mt, err := MessageType(token)
		if err != nil {
			writeHTTP(conn, 400, "", "")
			return
		}
		switch mt {
		case MsgNegotiate:
			type2 := buildNTLM(MsgChallenge, ft.challenge)
			hdr := "WWW-Authenticate: NTLM " + base64.StdEncoding.EncodeToString(type2)
			writeHTTP(conn, 401, hdr, "")
		case MsgAuthenticate:
			authed = true
			writeHTTP(conn, 200, "", "AUTH-OK")
		default:
			writeHTTP(conn, 400, "", "")
			return
		}
	}
}

// writeHTTP writes a keep-alive HTTP/1.1 response with an optional extra header.
func writeHTTP(w io.Writer, status int, extraHeader, body string) {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if extraHeader != "" {
		b.WriteString(extraHeader + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", len(body), body)
	io.WriteString(w, b.String())
}

// dialerFor returns a DialFunc that connects to the fake target's address.
func dialerFor(addr string) DialFunc {
	return func() (net.Conn, error) { return net.DialTimeout("tcp", addr, 5*time.Second) }
}

// victimAuthenticate drives a victim NTLM handshake against the capture server
// on a single keep-alive connection, returning the final status code.
func victimAuthenticate(t *testing.T, captureAddr string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", captureAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("victim dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	// Type-1 (opaque, structurally valid).
	send := func(token []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, "http://capture.local/", nil)
		req.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(token))
		req.Header.Set("Connection", "keep-alive")
		if err := req.Write(conn); err != nil {
			t.Fatalf("victim write: %v", err)
		}
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			t.Fatalf("victim read: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}

	resp1 := send(buildNTLM(MsgNegotiate, nil))
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("victim Type-1: got %d, want 401", resp1.StatusCode)
	}
	if _, err := extractNTLMToken(resp1.Header, "WWW-Authenticate"); err != nil {
		t.Fatalf("victim: no relayed Type-2 challenge: %v", err)
	}
	resp3 := send(buildNTLM(MsgAuthenticate, nil))
	return resp3.StatusCode
}

// TestRelayEndToEnd runs the full Stage-1 chain: victim → capture → HTTP relay →
// target authentication → registered session → SOCKS hijack that browses as the
// victim and reads the target's authenticated content.
func TestRelayEndToEnd(t *testing.T) {
	target := startFakeTarget(t, nil)

	mgr := NewManager()
	factory := func() (Target, error) {
		return NewHTTPTarget("http://target.local/", WithDialer(dialerFor(target.addr())))
	}
	capture := NewCaptureServer(factory, mgr, nil)
	cln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen capture: %v", err)
	}
	go capture.Serve(cln)
	defer capture.Close()

	if code := victimAuthenticate(t, cln.Addr().String()); code != http.StatusOK {
		t.Fatalf("victim handshake final status = %d, want 200", code)
	}

	// Exactly one authenticated session must now be tracked.
	if _, ok := mgr.Auto(); !ok {
		t.Fatal("no auto-selectable session after relay")
	}
	if got := mgr.List(); len(got) != 1 || got[0].Challenge != "deadbeef01020304" {
		t.Fatalf("session list unexpected: %+v", got)
	}

	// Operator SOCKS hijack: browse the target as the victim.
	hij := NewSocksHijackAuto(mgr, nil)
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	go hij.Serve(sln)
	defer hij.Close()

	body, status := socksBrowse(t, sln.Addr().String(), "/admin")
	if status != http.StatusOK {
		t.Fatalf("hijack GET status = %d, want 200", status)
	}
	if !strings.Contains(body, target.secretBody) {
		t.Fatalf("hijack did not return authenticated content; got %q", body)
	}
}

// TestRelayKernelModeAuth verifies the -k probe-first workaround: public paths
// are served from a fresh anonymous connection and never consume the single
// authenticated relay socket, while protected paths route through it.
func TestRelayKernelModeAuth(t *testing.T) {
	target := startFakeTarget(t, map[string]bool{"/style.css": true})

	tgt, err := NewHTTPTarget("http://target.local/",
		WithDialer(dialerFor(target.addr())), WithKernelAuth(true))
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	// Drive the relay handshake directly (no capture front-end needed here).
	s := NewRelaySession("k1", tgt)
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err != nil {
		t.Fatalf("OfferChallenge: %v", err)
	}
	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	hij, err := s.Hijacker()
	if err != nil {
		t.Fatalf("Hijacker: %v", err)
	}

	// Public path: served anonymously.
	pub := roundTrip(t, hij, "/style.css")
	if !strings.Contains(pub, "PUBLIC /style.css") {
		t.Fatalf("public path not served anonymously; got %q", pub)
	}
	// Protected path: routed through the authenticated relay socket.
	sec := roundTrip(t, hij, "/secret")
	if !strings.Contains(sec, target.secretBody) {
		t.Fatalf("protected path not relayed; got %q", sec)
	}
}

func roundTrip(t *testing.T, hij Hijacker, path string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://target.local"+path, nil)
	resp, err := hij.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip %s: %v", path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

// socksBrowse performs a SOCKS5 no-auth CONNECT then sends one HTTP GET through
// the tunnel, returning the response body and status.
func socksBrowse(t *testing.T, socksAddr, path string) (string, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("socks dial: %v", err)
	}
	defer conn.Close()

	// Greeting: VER=5, 1 method, no-auth.
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatalf("socks greeting reply: %v", err)
	}
	if greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("socks greeting reply = %v", greet)
	}
	// CONNECT to 127.0.0.1:80 (target is discarded by the hijack proxy).
	if _, err := conn.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatalf("socks connect: %v", err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("socks connect reply: %v", err)
	}
	if reply[1] != 0 {
		t.Fatalf("socks connect status = %d", reply[1])
	}

	req, _ := http.NewRequest(http.MethodGet, "http://target.local"+path, nil)
	if err := req.Write(conn); err != nil {
		t.Fatalf("browser write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("browser read: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b), resp.StatusCode
}
