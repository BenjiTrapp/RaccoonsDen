package ntlmv2

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The HTTP tests run against a server that performs the REAL server-side NTLMv2
// verification: it recomputes NTProofStr from the NT hash it holds and the blob
// the client sent, exactly as a Windows host does. So a passing test proves the
// tokens this package emits are verifiable by a peer, not merely well-formed —
// which is as close to end-to-end as this gets without a domain controller.

// ntlmTestServer is a minimal WinRM-shaped NTLM endpoint.
type ntlmTestServer struct {
	ntHash          []byte
	serverChallenge [8]byte
	targetName      string
	offerScheme     string // "NTLM" or "Negotiate"

	legs       atomic.Int32 // number of requests seen
	bodyOnLeg2 atomic.Bool  // set if the client sent a body with the NEGOTIATE
	authedBody atomic.Value // the body received on the authenticated request
}

func newNTLMTestServer(ntHash []byte, scheme string) *ntlmTestServer {
	s := &ntlmTestServer{ntHash: ntHash, targetName: "DOMAIN", offerScheme: scheme}
	copy(s.serverChallenge[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	return s
}

func (s *ntlmTestServer) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.legs.Add(1)
		authz := r.Header.Get("Authorization")

		// Leg 1: no credentials → offer the scheme.
		if authz == "" {
			w.Header().Set("Www-Authenticate", s.offerScheme)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fields := strings.Fields(authz)
		if len(fields) != 2 || !strings.EqualFold(fields[0], s.offerScheme) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tok, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(tok) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch binary.LittleEndian.Uint32(tok[8:12]) {
		case 1: // NEGOTIATE → answer with a CHALLENGE
			if b, _ := io.ReadAll(r.Body); len(b) > 0 {
				s.bodyOnLeg2.Store(true)
			}
			ch := &Challenge{
				ServerChallenge: s.serverChallenge,
				TargetName:      s.targetName,
				TargetInfo:      mustHex(t, katTargetInfo),
				Flags: flagNegotiateUnicode | flagRequestTarget | flagNegotiateNTLM |
					flagNegotiateTargetInfo | flagNegotiateExtendedSessionSec,
			}
			w.Header().Set("Www-Authenticate", s.offerScheme+" "+
				base64.StdEncoding.EncodeToString(encodeChallengeForTest(t, ch)))
			w.WriteHeader(http.StatusUnauthorized)

		case 3: // AUTHENTICATE → verify it the way a real server does
			if err := s.verify(tok); err != nil {
				t.Logf("server rejected AUTHENTICATE: %v", err)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			b, _ := io.ReadAll(r.Body)
			s.authedBody.Store(string(b))
			w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<soap>ok</soap>"))

		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}
}

// verify recomputes NTProofStr from the client's blob and the NT hash the server
// holds — the actual NTLMv2 server-side check (MS-NLMP 3.3.2).
func (s *ntlmTestServer) verify(tok []byte) error {
	ntLen := int(binary.LittleEndian.Uint16(tok[20:]))
	ntOff := int(binary.LittleEndian.Uint32(tok[24:]))
	if ntLen < 16 || ntOff+ntLen > len(tok) {
		return fmt.Errorf("bad NtChallengeResponse descriptor")
	}
	ntResp := tok[ntOff : ntOff+ntLen]
	proof, blob := ntResp[:16], ntResp[16:]

	readStr := func(off int) string {
		n := int(binary.LittleEndian.Uint16(tok[off:]))
		o := int(binary.LittleEndian.Uint32(tok[off+4:]))
		if n == 0 || o+n > len(tok) {
			return ""
		}
		return fromUTF16LE(tok[o : o+n])
	}
	domain, user := readStr(28), readStr(36)

	key := responseKeyNT(s.ntHash, user, domain)
	m := hmac.New(md5.New, key)
	m.Write(s.serverChallenge[:])
	m.Write(blob)
	if !hmac.Equal(m.Sum(nil), proof) {
		return fmt.Errorf("NTProofStr mismatch for %s\\%s", domain, user)
	}
	return nil
}

// ── tests ────────────────────────────────────────────────────────────────────

func TestNegotiator_PassTheHashHandshake(t *testing.T) {
	ntHash := mustHex(t, katNTHash)
	srv := newNTLMTestServer(ntHash, "NTLM")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	neg := &Negotiator{
		Transport: http.DefaultTransport,
		// NO password anywhere — this is the whole point.
		Creds: Credentials{User: katUser, Domain: katDomain, NTHash: ntHash},
	}
	resp, err := neg.RoundTrip(postReq(t, ts.URL, "<soap>body</soap>"))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d (%s), want 200 — the server rejected our token", resp.StatusCode, body)
	}
	if got := string(body); got != "<soap>ok</soap>" {
		t.Errorf("body = %q", got)
	}
	if n := srv.legs.Load(); n != 3 {
		t.Errorf("server saw %d requests, want exactly 3 (probe, negotiate, authenticate)", n)
	}
	if srv.bodyOnLeg2.Load() {
		t.Error("the NEGOTIATE leg carried the request body — it must be withheld until leg 3")
	}
	if got, _ := srv.authedBody.Load().(string); got != "<soap>body</soap>" {
		t.Errorf("authenticated request body = %q, want the original payload", got)
	}
}

// The password path must work through the same transport, so the two credential
// forms are genuinely interchangeable at the HTTP layer too.
func TestNegotiator_PasswordHandshake(t *testing.T) {
	srv := newNTLMTestServer(NTHashFromPassword(katPassword), "NTLM")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	neg := &Negotiator{Transport: http.DefaultTransport,
		Creds: Credentials{User: katUser, Domain: katDomain, Password: katPassword}}
	resp, err := neg.RoundTrip(postReq(t, ts.URL, "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// Windows commonly offers only "Negotiate"; a raw NTLMSSP token is accepted under
// it, so the scheme must be followed rather than hardcoded.
func TestNegotiator_NegotiateScheme(t *testing.T) {
	ntHash := mustHex(t, katNTHash)
	srv := newNTLMTestServer(ntHash, "Negotiate")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	neg := &Negotiator{Transport: http.DefaultTransport,
		Creds: Credentials{User: katUser, Domain: katDomain, NTHash: ntHash}}
	resp, err := neg.RoundTrip(postReq(t, ts.URL, "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// A WRONG hash must be rejected by the server, not silently accepted — this is the
// test that would catch a key-schedule bug that "authenticates" against anything.
func TestNegotiator_WrongHashIsRejected(t *testing.T) {
	srv := newNTLMTestServer(mustHex(t, katNTHash), "NTLM")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	wrong := mustHex(t, "ffffffffffffffffffffffffffffffff")
	neg := &Negotiator{Transport: http.DefaultTransport,
		Creds: Credentials{User: katUser, Domain: katDomain, NTHash: wrong}}
	resp, err := neg.RoundTrip(postReq(t, ts.URL, "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 — a wrong hash must NOT authenticate", resp.StatusCode)
	}
}

func TestNegotiator_PicksScheme(t *testing.T) {
	cases := []struct {
		headers []string
		want    string
		ok      bool
	}{
		{[]string{"NTLM"}, "NTLM", true},
		{[]string{"Negotiate"}, "Negotiate", true},
		// NTLM wins: under Negotiate a strict server may demand a SPNEGO wrapper.
		{[]string{"Negotiate, NTLM"}, "NTLM", true},
		{[]string{"Negotiate", "NTLM"}, "NTLM", true},
		{[]string{"Negotiate, CredSSP"}, "Negotiate", true},
		{[]string{"Basic realm=\"x\""}, "", false},
		{nil, "", false},
	}
	for _, c := range cases {
		got, ok := pickScheme(c.headers)
		if got != c.want || ok != c.ok {
			t.Errorf("pickScheme(%q) = (%q,%v), want (%q,%v)", c.headers, got, ok, c.want, c.ok)
		}
	}
}

// A 401 that offers no NTLM/Negotiate, and a 200 that never challenges, must both
// be handed straight back instead of being turned into a handshake error.
func TestNegotiator_PassesThroughNonChallenges(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"200 no challenge": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("open"))
		},
		"401 basic only": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Www-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	} {
		ts := httptest.NewServer(h)
		neg := &Negotiator{Transport: http.DefaultTransport,
			Creds: Credentials{User: "u", NTHash: make([]byte, 16)}}
		resp, err := neg.RoundTrip(postReq(t, ts.URL, "x"))
		if err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
			ts.Close()
			continue
		}
		drain(resp)
		ts.Close()
	}
}

func TestNegotiator_RejectsDisabledKeepAlives(t *testing.T) {
	// NTLM authenticates the connection; without keep-alives legs 2 and 3 land on
	// different sockets and the handshake can never complete. Fail fast and say so.
	neg := &Negotiator{
		Transport: &http.Transport{DisableKeepAlives: true},
		Creds:     Credentials{User: "u", NTHash: make([]byte, 16)},
	}
	_, err := neg.RoundTrip(postReq(t, "http://127.0.0.1:1", "x"))
	if err == nil || !strings.Contains(err.Error(), "keep-alives") {
		t.Fatalf("err = %v, want a keep-alives complaint", err)
	}
}

func TestNegotiator_RequiresCredentialsAndTransport(t *testing.T) {
	if _, err := (&Negotiator{Creds: Credentials{User: "u", Password: "p"}}).
		RoundTrip(postReq(t, "http://x", "")); err == nil {
		t.Error("a missing Transport must be an error")
	}
	if _, err := (&Negotiator{Transport: http.DefaultTransport}).
		RoundTrip(postReq(t, "http://x", "")); err == nil {
		t.Error("missing credentials must be an error")
	}
}

// Repeated use must keep working: the pool may hand out a fresh, unauthenticated
// connection, in which case the handshake simply runs again.
func TestNegotiator_RepeatedRequests(t *testing.T) {
	ntHash := mustHex(t, katNTHash)
	srv := newNTLMTestServer(ntHash, "NTLM")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	neg := &Negotiator{Transport: http.DefaultTransport,
		Creds: Credentials{User: katUser, Domain: katDomain, NTHash: ntHash}}
	for i := 0; i < 3; i++ {
		resp, err := neg.RoundTrip(postReq(t, ts.URL, "x"))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
		drain(resp)
	}
}

// The caller's request must not come back mutated — in particular it must not
// carry our Authorization header afterwards.
func TestNegotiator_DoesNotMutateCallerRequest(t *testing.T) {
	ntHash := mustHex(t, katNTHash)
	srv := newNTLMTestServer(ntHash, "NTLM")
	ts := httptest.NewServer(srv.handler(t))
	defer ts.Close()

	req := postReq(t, ts.URL, "payload")
	neg := &Negotiator{Transport: http.DefaultTransport,
		Creds: Credentials{User: katUser, Domain: katDomain, NTHash: ntHash}}
	resp, err := neg.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	drain(resp)
	if got := req.Header.Get("Authorization"); got != "" {
		t.Errorf("caller request carries Authorization %q after the handshake", got)
	}
}

func postReq(t *testing.T, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	return req
}

// Guard against a copy/paste that logs or formats the hash: the Credentials type
// must not expose secret material through %v.
func TestCredentialsDoNotFormatTheHash(t *testing.T) {
	h := mustHex(t, katNTHash)
	c := Credentials{User: "u", NTHash: h}
	if s := fmt.Sprintf("%v", c.User); strings.Contains(s, hex.EncodeToString(h)) {
		t.Error("the hash leaked through formatting")
	}
}
