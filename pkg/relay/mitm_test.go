package relay

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// cannedHijacker is a Hijacker test double that returns a fixed response for
// every request and records the last request line it saw.
type cannedHijacker struct {
	body    string
	lastReq string
	closed  bool
}

func (h *cannedHijacker) RoundTrip(req *http.Request) (*http.Response, error) {
	h.lastReq = req.Method + " " + req.URL.String() + " host=" + req.Host
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(h.body)),
		Request:    req,
	}
	resp.Header.Set("Content-Type", "text/plain")
	resp.ContentLength = int64(len(h.body))
	return resp, nil
}

func (h *cannedHijacker) Close() error { h.closed = true; return nil }

// hijackTarget is a Target whose Hijacker() yields a canned response, used to
// drive an authenticated RelaySession end-to-end without any real upstream.
type hijackTarget struct {
	hij *cannedHijacker
}

func (t *hijackTarget) Negotiate(type1 []byte) ([]byte, error) {
	return buildNTLM(MsgChallenge, make([]byte, 8)), nil
}
func (t *hijackTarget) Authenticate(type3 []byte) error { return nil }
func (t *hijackTarget) Hijacker() (Hijacker, error)     { return t.hij, nil }
func (t *hijackTarget) Close() error                    { return nil }

// authSession returns a RelaySession already driven to the authenticated state,
// whose Hijacker yields hij.
func authSession(t *testing.T, id string, hij *cannedHijacker) *RelaySession {
	t.Helper()
	s := NewRelaySession(id, &hijackTarget{hij: hij})
	if _, err := s.OfferChallenge(buildNTLM(MsgNegotiate, nil)); err != nil {
		t.Fatalf("OfferChallenge: %v", err)
	}
	if err := s.CompleteAuth(buildNTLM(MsgAuthenticate, nil)); err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	return s
}

func TestMITMCAMintsTrustedLeaf(t *testing.T) {
	ca, err := NewMITMCA()
	if err != nil {
		t.Fatalf("NewMITMCA: %v", err)
	}
	if len(ca.CACertPEM()) == 0 {
		t.Fatal("CACertPEM is empty")
	}
	// A leaf minted for a hostname must chain to the CA.
	cert, err := ca.leafFor("intranet.corp.local:443")
	if err != nil {
		t.Fatalf("leafFor: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CACertPEM()) {
		t.Fatal("failed to add CA to pool")
	}
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{
		DNSName: "intranet.corp.local",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf does not verify against CA: %v", err)
	}
	// Caching: same host returns the identical *tls.Certificate.
	cert2, _ := ca.leafFor("intranet.corp.local")
	if cert2 != cert {
		t.Fatal("leafFor did not cache the minted cert per host")
	}
	// An IP host lands in IPAddresses, not DNSNames.
	ipCert, err := ca.leafFor("10.0.0.5:8443")
	if err != nil {
		t.Fatalf("leafFor ip: %v", err)
	}
	if len(ipCert.Leaf.IPAddresses) != 1 || len(ipCert.Leaf.DNSNames) != 0 {
		t.Fatalf("IP leaf SANs = ip:%v dns:%v", ipCert.Leaf.IPAddresses, ipCert.Leaf.DNSNames)
	}
}

// TestSocksHijackMITMEndToEnd exercises the full HTTPS-target browsing leg: a
// SOCKS5 client CONNECTs, presents a TLS ClientHello, the hijack terminates it
// with a minted leaf, reads the plaintext HTTP request, and returns the canned
// upstream response re-encrypted to the browser.
func TestSocksHijackMITMEndToEnd(t *testing.T) {
	hij := &cannedHijacker{body: "victim-only secret"}
	sess := authSession(t, "s1", hij)

	ca, err := NewMITMCA()
	if err != nil {
		t.Fatalf("NewMITMCA: %v", err)
	}
	h := NewSocksHijack(func() (*RelaySession, error) { return sess, nil }, nil)
	h.SetMITM(ca)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go h.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// SOCKS5 greeting: VER, NMETHODS=1, METHOD=no-auth.
	if _, err := conn.Write([]byte{socks5Version, 1, socksNoAuth}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read method reply: %v", err)
	}
	if reply[0] != socks5Version || reply[1] != socksNoAuth {
		t.Fatalf("method reply = %x", reply)
	}

	// CONNECT intranet.corp.local:443 (domain atyp).
	host := "intranet.corp.local"
	req := []byte{socks5Version, socksCmdConn, socksReserved, atypDomain, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, 0x01, 0xBB) // port 443
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	connReply := make([]byte, 10) // VER,REP,RSV,ATYP=ipv4,4-byte addr,2-byte port
	if _, err := io.ReadFull(conn, connReply); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if connReply[1] != socksOK {
		t.Fatalf("connect reply status = 0x%02x", connReply[1])
	}

	// TLS handshake as the browser, trusting the ephemeral CA.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CACertPEM()) {
		t.Fatal("add CA to pool")
	}
	tconn := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("browser TLS handshake: %v", err)
	}

	// Send an HTTP/1.1 request through the tunnel; expect the canned body back.
	if _, err := tconn.Write([]byte("GET /secret HTTP/1.1\r\nHost: " + host + "\r\n\r\n")); err != nil {
		t.Fatalf("write http: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read http response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != hij.body {
		t.Fatalf("body = %q, want %q", body, hij.body)
	}
	if !strings.Contains(hij.lastReq, "/secret") || !strings.Contains(hij.lastReq, "host="+host) {
		t.Fatalf("hijacker saw unexpected request: %q", hij.lastReq)
	}
}

// TestSocksHijackPlaintextStillWorks confirms the non-MITM path (plain HTTP over
// the tunnel) is unaffected when MITM is enabled but the browser speaks HTTP.
func TestSocksHijackPlaintextStillWorks(t *testing.T) {
	hij := &cannedHijacker{body: "plain ok"}
	sess := authSession(t, "s1", hij)

	h := NewSocksHijack(func() (*RelaySession, error) { return sess, nil }, nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go h.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	conn.Write([]byte{socks5Version, 1, socksNoAuth})
	io.ReadFull(conn, make([]byte, 2))
	host := "web.corp.local"
	req := []byte{socks5Version, socksCmdConn, socksReserved, atypDomain, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, 0x00, 0x50) // port 80
	conn.Write(req)
	io.ReadFull(conn, make([]byte, 10))

	if _, err := conn.Write([]byte("GET /x HTTP/1.1\r\nHost: " + host + "\r\n\r\n")); err != nil {
		t.Fatalf("write http: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read http response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != hij.body {
		t.Fatalf("body = %q, want %q", body, hij.body)
	}
}
