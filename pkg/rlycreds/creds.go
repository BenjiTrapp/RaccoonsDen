//go:build relayalt

// Package rlycreds fetches the anonymous TURN credential the relay transport
// allocates with: two unauthenticated calls to the Teams web front end, over
// pkg/lots' Chrome-mimicking uTLS round-tripper.
//
// It is a package of its own, and the reason is a layering rule rather than a
// taste for small packages. THE RELAY TRANSPORT'S DEPENDENCY CONE MAY CONTAIN
// ONLY stdlib, go-libp2p, pion, quic-go and leaf packages of this transport —
// never a SaaS channel package — because pkg/lots and pkg/polling both import
// pkg/transport for the uTLS round-tripper, and pkg/transport is where the
// transport itself has to live, beside its sibling overlay transport. An HTTP
// credential fetch inside pkg/rlymesh made that mesh package reach pkg/lots and
// so closed transport → rlymesh → lots → transport, which is an import cycle
// and not a style objection: the transport could not be written at all. Here
// the arrow runs the other way — rlycreds → rlymesh, rlycreds → lots — and
// pkg/rlymesh stays a leaf. pkg/rlymesh/deps_test.go is what keeps it one.
//
// Nothing in pkg/rlymesh may import this package. That would lengthen the same
// cycle rather than break it, which is why Creds is declared there and returned
// from here instead of the other way round.
//
// The whole package is behind the relayalt build tag. The reason is the string
// table, not the binary size: an untagged build has no reason to carry
// teams.microsoft.com's credential paths or X-Skypetoken, which are the
// strongest YARA material this transport produces.
package rlycreds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/andybalholm/brotli"

	"internal/sync-mesh/pkg/lots"
	"internal/sync-mesh/pkg/rlymesh"
)

const (
	// teamsBaseURL is the host both credential calls go to. Not the relay host:
	// that is the allocation's business, and these two are plain HTTPS to the
	// Teams web front end.
	teamsBaseURL = "https://teams.microsoft.com"

	visitorPath = "/api/authsvc/v1.0/authz/visitor"
	tokensPath  = "/trap-exp/tokens"

	// credsTimeout bounds both calls. Generous: this runs once per allocation,
	// and a credential fetch that gives up early costs the whole transport.
	credsTimeout = 20 * time.Second

	// credsBodyLimit caps what we read, compressed and decompressed alike, so a
	// hostile or misconfigured endpoint cannot exhaust memory — and so a Brotli
	// body cannot expand without bound. Same reasoning as pkg/lots' fetchLimit.
	credsBodyLimit = 1 << 20
)

// CredsFetcher fetches one anonymous TURN credential set with two
// unauthenticated calls. The zero value is the live configuration; BaseURL and
// HTTPClient exist so a test can point it at a local server, in the shape
// pkg/lots' backends already use.
type CredsFetcher struct {
	BaseURL    string       // credential host (default https://teams.microsoft.com)
	HTTPClient *http.Client // optional; defaults to pkg/lots' uTLS client
}

// FetchCreds fetches one credential set from the live endpoints.
func FetchCreds(ctx context.Context) (*rlymesh.Creds, error) {
	return (&CredsFetcher{}).Fetch(ctx)
}

func (f *CredsFetcher) baseURL() string {
	if f.BaseURL == "" {
		return teamsBaseURL
	}
	return strings.TrimSuffix(f.BaseURL, "/")
}

// client returns the explicit client if set, otherwise pkg/lots' shared one:
// the Chrome-mimicking uTLS round-tripper for https. A Go-shaped ClientHello to
// teams.microsoft.com is a worse tell than anything else in this transport, and
// mimicking the User-Agent without the handshake mimics the wrong layer.
func (f *CredsFetcher) client() *http.Client {
	if f.HTTPClient != nil {
		return f.HTTPClient
	}
	return lots.NewHTTPClient(f.baseURL(), credsTimeout)
}

// Fetch runs the two calls in order: the visitor call issues a SkypeToken, the
// token call exchanges it for the TURN credential.
func (f *CredsFetcher) Fetch(ctx context.Context) (*rlymesh.Creds, error) {
	token, err := f.skypeToken(ctx)
	if err != nil {
		return nil, err
	}
	return f.turnCreds(ctx, token)
}

// skypeToken performs the unauthenticated visitor call.
func (f *CredsFetcher) skypeToken(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.baseURL()+visitorPath, http.NoBody)
	if err != nil {
		return "", err
	}
	// THE LENGTH IS NOT OPTIONAL: without Content-Length: 0 the endpoint answers
	// HTTP 411 Length Required, which is how the first version of the spike
	// failed. http.NoBody is what emits it — net/http sends Content-Length: 0
	// for a POST whose body is nil or NoBody, but a body whose length it cannot
	// determine in advance (anything else, an empty io.NopCloser included)
	// switches the request to chunked encoding and the header disappears. The
	// empty body here is therefore load-bearing rather than decoration, and
	// TestVisitorOmittedLengthIsABug answers a lengthless request with 411 the
	// way the live endpoint does.
	//
	// The bare word in Authorization is equally deliberate, with no token after
	// it: the API wants the header present and empty.
	req.Header.Set("Authorization", "Bearer")
	req.Header.Set("Ms-Teams-Auth-Type", "ExplicitLogin")
	req.Header.Set("Accept", "application/json, text/plain, */*")

	var out struct {
		Tokens struct {
			SkypeToken string `json:"skypeToken"`
		} `json:"tokens"`
	}
	if err := f.do(req, &out); err != nil {
		return "", err
	}
	if out.Tokens.SkypeToken == "" {
		return "", errors.New("rlycreds: visitor call answered 200 with no skype token")
	}
	return out.Tokens.SkypeToken, nil
}

// turnCreds exchanges a SkypeToken for the TURN credential.
func (f *CredsFetcher) turnCreds(ctx context.Context, skypeToken string) (*rlymesh.Creds, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.baseURL()+tokensPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Skypetoken", skypeToken)
	req.Header.Set("Accept", "application/json, text/javascript")

	var out struct {
		Realm    string `json:"realm"`
		Username string `json:"username"`
		Password string `json:"password"`
		Expires  int64  `json:"expires"`
	}
	if err := f.do(req, &out); err != nil {
		return nil, err
	}
	if out.Username == "" || out.Password == "" {
		return nil, errors.New("rlycreds: token call answered 200 with no credential")
	}
	return &rlymesh.Creds{
		Username: out.Username,
		Password: out.Password,
		Realm:    out.Realm,
		Expires:  time.Duration(out.Expires) * time.Second,
	}, nil
}

// do performs req and decodes the response into out.
//
// Unlike pkg/lots' doJSON it never puts any part of the body into an error, not
// even a snippet: both of these responses carry a credential and an error
// string ends up in a log. The status code is the whole diagnosis. (json's own
// decode error names a byte offset and at most the one offending character, so
// wrapping it carries no secret either.)
func (f *CredsFetcher) do(req *http.Request, out any) error {
	resp, err := f.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("rlycreds: %s %s: status %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	data, err := readBody(resp)
	if err != nil {
		return fmt.Errorf("rlycreds: %s %s: read response: %w", req.Method, req.URL.Path, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("rlycreds: %s %s: decode response: %w", req.Method, req.URL.Path, err)
	}
	return nil
}

// readBody reads the capped response body, undoing Brotli when the response
// says it used it. net/http transparently decompresses only the gzip it asked
// for itself, so a Brotli body would otherwise reach the JSON decode still
// compressed.
//
// Honest scope: on 2026-11-05 both responses arrived UNCOMPRESSED through this
// client, which advertises no br. The branch is here because the endpoint is
// known to serve Brotli to clients that do — the Apache-2.0 reference
// implementation undoes it on both calls — and because the uTLS round-tripper
// may one day send Chrome's full Accept-Encoding, at which point it stops being
// defensive. It is not the measured path, and TestBrotliResponseIsDecoded is
// the only thing that exercises it.
func readBody(resp *http.Response) ([]byte, error) {
	var r io.Reader = io.LimitReader(resp.Body, credsBodyLimit)
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "br") {
		r = io.LimitReader(brotli.NewReader(r), credsBodyLimit)
	}
	return io.ReadAll(r)
}
