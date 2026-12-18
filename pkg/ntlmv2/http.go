package ntlmv2

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Negotiator is an http.RoundTripper that performs the three-leg NTLM handshake
// (MS-NLMP over HTTP, as used by WinRM) and can do it from a bare NT hash.
//
// Flow, which mirrors what a Windows client does:
//
//  1. the request goes out unauthenticated      → 401 + WWW-Authenticate: NTLM|Negotiate
//  2. Authorization: <scheme> <NEGOTIATE>,
//     with an EMPTY body                        → 401 + WWW-Authenticate: <scheme> <CHALLENGE>
//  3. Authorization: <scheme> <AUTHENTICATE>,
//     now carrying the real body                → 200
//
// The body is withheld until leg 3 on purpose: a half-authenticated POST should
// never reach the application, and the payload is not sent twice.
//
// CONNECTION AFFINITY — the one thing to understand about NTLM over HTTP: NTLM
// authenticates the TCP CONNECTION, not the request. Legs 2 and 3 must travel on
// the same connection, so this type
//
//   - serialises handshakes with a mutex (a concurrent request must not steal the
//     connection mid-handshake),
//   - drains and closes every intermediate response body so the connection goes
//     back to the idle pool instead of being abandoned,
//   - requires keep-alives (it rejects a transport with DisableKeepAlives).
//
// Even so, a load balancer or forward proxy that does not pin the connection
// defeats NTLM entirely. That is a property of the protocol, not of this code, and
// it is reported as an error rather than retried forever.
//
// Subsequent requests reuse the already-authenticated connection; if the pool
// hands out a fresh one the server answers 401 and the handshake simply runs
// again, so the type is safe for repeated use.
type Negotiator struct {
	// Transport is the underlying RoundTripper. Required; keep-alives must be on.
	Transport http.RoundTripper
	// Creds carry the identity. NTHash set == pass-the-hash.
	Creds Credentials

	mu sync.Mutex
}

// maxChallengeToken bounds the base64 token accepted from a server header. A
// CHALLENGE_MESSAGE is well under 1 KiB; anything larger is a malformed or hostile
// peer and must not be decoded into memory unbounded.
const maxChallengeToken = 8 << 10

// RoundTrip implements http.RoundTripper.
func (n *Negotiator) RoundTrip(req *http.Request) (*http.Response, error) {
	if n.Transport == nil {
		return nil, fmt.Errorf("ntlmv2: no underlying Transport")
	}
	if err := n.Creds.Validate(); err != nil {
		return nil, err
	}
	if t, ok := n.Transport.(*http.Transport); ok && t.DisableKeepAlives {
		return nil, fmt.Errorf("ntlmv2: the transport has keep-alives disabled — " +
			"NTLM authenticates the CONNECTION, so the handshake cannot complete")
	}

	// Buffer the body once: the handshake replays the request.
	body, err := drainBody(req)
	if err != nil {
		return nil, err
	}

	// Leg 1 — unauthenticated probe. A server that does not challenge is done.
	resp, err := n.Transport.RoundTrip(cloneWithBody(req, body))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	scheme, ok := pickScheme(resp.Header.Values("Www-Authenticate"))
	if !ok {
		// 401 without an NTLM/Negotiate offer: nothing we can do, hand the
		// response back so the caller sees the server's own message.
		return resp, nil
	}
	drain(resp)

	n.mu.Lock()
	defer n.mu.Unlock()

	// Leg 2 — NEGOTIATE, empty body.
	negReq := cloneWithBody(req, nil)
	negReq.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(Negotiate()))
	negResp, err := n.Transport.RoundTrip(negReq)
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: negotiate leg: %w", err)
	}
	token, err := challengeToken(negResp, scheme)
	if err != nil {
		// Hand the server's own response back on a protocol mismatch so the caller
		// can report the real status instead of a synthesised one.
		if negResp.StatusCode != http.StatusUnauthorized {
			return negResp, nil
		}
		drain(negResp)
		return nil, err
	}
	drain(negResp)

	ch, err := ParseChallenge(token)
	if err != nil {
		return nil, err
	}
	auth, err := AuthenticateRandom(n.Creds, ch)
	if err != nil {
		return nil, err
	}

	// Leg 3 — AUTHENTICATE, with the real body.
	authReq := cloneWithBody(req, body)
	authReq.Header.Set("Authorization", scheme+" "+base64.StdEncoding.EncodeToString(auth.Authenticate))
	finalResp, err := n.Transport.RoundTrip(authReq)
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: authenticate leg: %w", err)
	}
	return finalResp, nil
}

// pickScheme chooses the auth scheme from the server's offers. NTLM is preferred
// over Negotiate: both accept a raw NTLMSSP token, but under Negotiate a strict
// server may expect a SPNEGO wrapper, which this package does not produce.
func pickScheme(headers []string) (string, bool) {
	var negotiate bool
	for _, h := range headers {
		for _, part := range strings.Split(h, ",") {
			switch strings.ToLower(strings.Fields(strings.TrimSpace(part) + " ")[0]) {
			case "ntlm":
				return "NTLM", true
			case "negotiate":
				negotiate = true
			}
		}
	}
	if negotiate {
		return "Negotiate", true
	}
	return "", false
}

// challengeToken extracts and decodes the CHALLENGE_MESSAGE from the 401 that
// answers our NEGOTIATE.
func challengeToken(resp *http.Response, scheme string) ([]byte, error) {
	for _, h := range resp.Header.Values("Www-Authenticate") {
		fields := strings.Fields(h)
		if len(fields) < 2 || !strings.EqualFold(fields[0], scheme) {
			continue
		}
		if len(fields[1]) > maxChallengeToken {
			return nil, fmt.Errorf("ntlmv2: challenge token too large (%d bytes)", len(fields[1]))
		}
		b, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			return nil, fmt.Errorf("ntlmv2: undecodable challenge token: %w", err)
		}
		return b, nil
	}
	return nil, fmt.Errorf("ntlmv2: server did not return a %s challenge (status %d) — "+
		"NTLM may be disabled, or a proxy/load balancer is not pinning the connection",
		scheme, resp.StatusCode)
}

// drainBody reads and replaces req.Body so the request can be replayed.
func drainBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(req.Body)
	cerr := req.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: buffer request body: %w", err)
	}
	if cerr != nil {
		return nil, fmt.Errorf("ntlmv2: close request body: %w", cerr)
	}
	return b, nil
}

// cloneWithBody returns a copy of req carrying body (nil == no body). Headers are
// copied so a per-leg Authorization header never leaks into the caller's request.
func cloneWithBody(req *http.Request, body []byte) *http.Request {
	r := req.Clone(req.Context())
	r.Header = req.Header.Clone()
	if body == nil {
		r.Body = nil
		r.ContentLength = 0
		r.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		return r
	}
	r.ContentLength = int64(len(body))
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	return r
}

// drain empties and closes an intermediate response so its connection returns to
// the idle pool — without this the next leg may get a FRESH, unauthenticated
// connection and the handshake can never complete.
func drain(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}
