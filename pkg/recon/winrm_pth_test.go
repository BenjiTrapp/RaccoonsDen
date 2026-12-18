package recon

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// End-to-end WinRM pass-the-hash: the real executor (NewWinRMExecutor →
// masterzen/winrm → our pthTransporter → pkg/ntlmv2) driven over real TCP against
// a server that performs genuine server-side NTLMv2 verification and then speaks
// just enough WS-Management to complete a command.
//
// What this proves, and what it does not. It proves the whole local stack is
// wired correctly: the transporter replaces the library's password-only NTLM path,
// the three-leg handshake completes from a bare NT hash over one connection, the
// SOAP envelopes survive it, and a WRONG hash is refused. It does NOT prove
// interoperability with a real Windows WinRM listener — no licensed Windows host
// is in this test. That remains an honest rest-gap (surfaced in winrmRestGaps),
// the same posture pkg/relay and pkg/teamsphish take for their live legs.

// ── a minimal NTLM + WS-Management server ────────────────────────────────────

type wsmanServer struct {
	ntHash          []byte
	serverChallenge [8]byte
	shellID         string
	commandID       string
	stdout          string

	handshakes atomic.Int32
	rejected   atomic.Int32
}

func newWSManServer(ntHash []byte, stdout string) *wsmanServer {
	s := &wsmanServer{
		ntHash:    ntHash,
		shellID:   "11111111-1111-1111-1111-111111111111",
		commandID: "22222222-2222-2222-2222-222222222222",
		stdout:    stdout,
	}
	copy(s.serverChallenge[:], []byte{9, 8, 7, 6, 5, 4, 3, 2})
	return s
}

func (s *wsmanServer) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		if authz == "" {
			w.Header().Set("Www-Authenticate", "Negotiate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fields := strings.Fields(authz)
		if len(fields) != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tok, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(tok) < 12 || string(tok[:8]) != "NTLMSSP\x00" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch binary.LittleEndian.Uint32(tok[8:12]) {
		case 1: // NEGOTIATE → CHALLENGE
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Www-Authenticate", "Negotiate "+
				base64.StdEncoding.EncodeToString(s.challengeMessage()))
			w.WriteHeader(http.StatusUnauthorized)
		case 3: // AUTHENTICATE → verify, then act as a WS-Man endpoint
			if err := s.verifyNTLM(tok); err != nil {
				s.rejected.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			s.handshakes.Add(1)
			body, _ := io.ReadAll(r.Body)
			s.soap(w, string(body))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

// challengeMessage builds a CHALLENGE_MESSAGE with a TargetInfo AV_PAIR list.
func (s *wsmanServer) challengeMessage() []byte {
	target := utf16leBytes("LAB")
	avpairs := []byte{
		0x02, 0x00, 0x06, 0x00, 'L', 0x00, 'A', 0x00, 'B', 0x00, // MsvAvNbDomainName
		0x00, 0x00, 0x00, 0x00, // MsvAvEOL
	}
	const hdr = 48
	b := make([]byte, hdr)
	copy(b, []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(b[8:], 2)
	// UNICODE | REQUEST_TARGET | NTLM | TARGET_INFO | EXTENDED_SESSION_SECURITY
	binary.LittleEndian.PutUint32(b[20:], 0x00000001|0x00000002|0x00000200|0x00800000|0x00080000)
	copy(b[24:32], s.serverChallenge[:])
	binary.LittleEndian.PutUint16(b[12:], uint16(len(target)))
	binary.LittleEndian.PutUint16(b[14:], uint16(len(target)))
	binary.LittleEndian.PutUint32(b[16:], hdr)
	binary.LittleEndian.PutUint16(b[40:], uint16(len(avpairs)))
	binary.LittleEndian.PutUint16(b[42:], uint16(len(avpairs)))
	binary.LittleEndian.PutUint32(b[44:], uint32(hdr+len(target)))
	return append(append(b, target...), avpairs...)
}

// verifyNTLM recomputes NTProofStr exactly as a Windows host would.
func (s *wsmanServer) verifyNTLM(tok []byte) error {
	ntLen := int(binary.LittleEndian.Uint16(tok[20:]))
	ntOff := int(binary.LittleEndian.Uint32(tok[24:]))
	if ntLen < 16 || ntOff+ntLen > len(tok) {
		return fmt.Errorf("malformed NtChallengeResponse")
	}
	proof, blob := tok[ntOff:ntOff+16], tok[ntOff+16:ntOff+ntLen]

	str := func(off int) string {
		n := int(binary.LittleEndian.Uint16(tok[off:]))
		o := int(binary.LittleEndian.Uint32(tok[off+4:]))
		if n == 0 || o+n > len(tok) {
			return ""
		}
		u := make([]uint16, 0, n/2)
		for i := 0; i+1 < n; i += 2 {
			u = append(u, binary.LittleEndian.Uint16(tok[o+i:]))
		}
		return string(utf16.Decode(u))
	}
	domain, user := str(28), str(36)

	k := hmac.New(md5.New, s.ntHash)
	k.Write(utf16leBytes(strings.ToUpper(user) + domain))
	keyNT := k.Sum(nil)

	m := hmac.New(md5.New, keyNT)
	m.Write(s.serverChallenge[:])
	m.Write(blob)
	if !hmac.Equal(m.Sum(nil), proof) {
		return fmt.Errorf("NTProofStr mismatch for %s\\%s", domain, user)
	}
	return nil
}

// soap answers the three WS-Management calls the client makes: Create (shell),
// Command, Receive. The library dispatches on the SOAP **response** header's
// <a:Action>, so each envelope must carry the matching *Response action URI —
// omitting it yields "unsupported action:" with an empty value.
func (s *wsmanServer) soap(w http.ResponseWriter, body string) {
	const (
		nsEnv   = "http://www.w3.org/2003/05/soap-envelope"
		nsAddr  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
		nsShell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"

		actCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse"
		actCommand = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse"
		actReceive = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse"
	)
	envelope := func(action, inner string) string {
		return `<s:Envelope xmlns:s="` + nsEnv + `" xmlns:a="` + nsAddr + `" xmlns:rsp="` + nsShell + `">` +
			`<s:Header><a:Action>` + action + `</a:Action></s:Header>` +
			`<s:Body>` + inner + `</s:Body></s:Envelope>`
	}

	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	switch {
	case strings.Contains(body, "transfer/Create"):
		s.write(w, envelope(actCreate,
			`<rsp:Shell><rsp:ShellId>`+s.shellID+`</rsp:ShellId></rsp:Shell>`))
	case strings.Contains(body, "shell/Command"):
		s.write(w, envelope(actCommand,
			`<rsp:CommandResponse><rsp:CommandId>`+s.commandID+`</rsp:CommandId></rsp:CommandResponse>`))
	case strings.Contains(body, "shell/Receive"):
		out := base64.StdEncoding.EncodeToString([]byte(s.stdout))
		s.write(w, envelope(actReceive,
			`<rsp:ReceiveResponse>`+
				`<rsp:Stream Name="stdout" CommandId="`+s.commandID+`">`+out+`</rsp:Stream>`+
				`<rsp:CommandState CommandId="`+s.commandID+`" `+
				`State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">`+
				`<rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>`+
				`</rsp:ReceiveResponse>`))
	default:
		// Shell deletion and anything else: an empty, well-formed envelope.
		s.write(w, envelope("http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse", ""))
	}
}

func (s *wsmanServer) write(w http.ResponseWriter, body string) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func utf16leBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[2*i:], r)
	}
	return out
}

// hostPort splits an httptest URL into host and port for WinRMDialConfig.
func hostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	h := strings.TrimPrefix(rawURL, "http://")
	host, portStr, err := net.SplitHostPort(h)
	if err != nil {
		t.Fatalf("split %q: %v", h, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	return host, port
}

// ── the tests ────────────────────────────────────────────────────────────────

func TestWinRMPassTheHash_EndToEnd(t *testing.T) {
	ntHash, err := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0") // NT hash of ""
	if err != nil {
		t.Fatal(err)
	}
	srv := newWSManServer(ntHash, "nt authority\\system")
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	// NOTE: no Password anywhere — only the hash.
	exec, err := NewWinRMExecutor(WinRMDialConfig{
		Host:    host,
		Port:    port,
		Domain:  "LAB",
		User:    "svc_admin",
		NTHash:  ntHash,
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWinRMExecutor: %v", err)
	}

	res, err := exec.Run(context.Background(), ShellCmd, "whoami")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Stdout != "nt authority\\system" {
		t.Errorf("stdout = %q, want %q", res.Stdout, "nt authority\\system")
	}
	if res.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", res.ExitCode)
	}
	if srv.handshakes.Load() == 0 {
		t.Error("the server never verified an AUTHENTICATE — PtH did not actually happen")
	}
	if srv.rejected.Load() != 0 {
		t.Errorf("the server rejected %d authentications", srv.rejected.Load())
	}
}

// A wrong hash must be refused by the server and surface as an authentication
// error — not as a hang, and not as a success.
func TestWinRMPassTheHash_WrongHashFails(t *testing.T) {
	real, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	wrong, _ := hex.DecodeString("00000000000000000000000000000000")
	srv := newWSManServer(real, "unreachable")
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	exec, err := NewWinRMExecutor(WinRMDialConfig{
		Host: host, Port: port, Domain: "LAB", User: "svc_admin",
		NTHash: wrong, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWinRMExecutor: %v", err)
	}
	_, runErr := exec.Run(context.Background(), ShellCmd, "whoami")
	if runErr == nil {
		t.Fatal("a wrong hash authenticated — the verification path is broken")
	}
	if !strings.Contains(runErr.Error(), "authentication failed") &&
		!strings.Contains(runErr.Error(), "401") {
		t.Errorf("error should name the auth failure, got: %v", runErr)
	}
	if strings.Contains(runErr.Error(), hex.EncodeToString(wrong)) {
		t.Errorf("SECRET LEAK: the error contains the hash: %v", runErr)
	}
	if srv.rejected.Load() == 0 {
		t.Error("the server never rejected anything — the client may not have sent an AUTHENTICATE")
	}
}

// The password path now rides the SAME transporter, so it must keep working.
func TestWinRMPassword_EndToEndThroughSameTransport(t *testing.T) {
	// NT hash of "Password" (MS-NLMP vector), so the server can verify a
	// password-derived response.
	ntHash, _ := hex.DecodeString("a4f49c406510bdcab6824ee7c30fd852")
	srv := newWSManServer(ntHash, "lab\\user")
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	host, port := hostPort(t, ts.URL)

	exec, err := NewWinRMExecutor(WinRMDialConfig{
		Host: host, Port: port, Domain: "LAB", User: "User",
		Password: "Password", Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWinRMExecutor: %v", err)
	}
	res, err := exec.Run(context.Background(), ShellCmd, "whoami")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Stdout != "lab\\user" {
		t.Errorf("stdout = %q", res.Stdout)
	}
}

// Basic auth transmits the password itself; a hash cannot satisfy it, and the
// combination must be refused before any dial.
func TestWinRMBasicRejectsHash(t *testing.T) {
	_, err := NewWinRMExecutor(WinRMDialConfig{
		Host: "h", Port: 5986, HTTPS: true, Basic: true,
		User: "u", NTHash: make([]byte, 16),
	})
	if err == nil || !strings.Contains(err.Error(), "pass-the-hash") {
		t.Fatalf("err = %v, want a pass-the-hash/Basic conflict", err)
	}
}

// The --via mesh dialer must be honoured on the PtH path too, otherwise a scoped
// peer would silently egress from the wrong host.
func TestWinRMPassTheHash_UsesSuppliedDialer(t *testing.T) {
	ntHash, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	srv := newWSManServer(ntHash, "via")
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	realHost, realPort := hostPort(t, ts.URL)

	var dialed atomic.Int32
	exec, err := NewWinRMExecutor(WinRMDialConfig{
		// A bogus target: only the custom dialer knows where the server really is,
		// so a reply proves the dialer was used.
		Host: "winrm-via-target.invalid", Port: 5985,
		Domain: "LAB", User: "svc_admin", NTHash: ntHash,
		Timeout: 10 * time.Second,
		Dial: func(network, _ string) (net.Conn, error) {
			dialed.Add(1)
			return net.Dial(network, net.JoinHostPort(realHost, strconv.Itoa(realPort)))
		},
	})
	if err != nil {
		t.Fatalf("NewWinRMExecutor: %v", err)
	}
	res, err := exec.Run(context.Background(), ShellCmd, "whoami")
	if err != nil {
		t.Fatalf("Run through the custom dialer: %v", err)
	}
	if res.Stdout != "via" {
		t.Errorf("stdout = %q, want via", res.Stdout)
	}
	if dialed.Load() == 0 {
		t.Error("the supplied dialer was never called — --via would be ignored")
	}
}
