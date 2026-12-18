package staging

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// HTTPSChannel is a generic staging channel backed by two HTTP(S) object URLs:
// one for the encrypted payload and one for the wrapped one-time key. It uses
// GET to fetch, PUT to upload, and DELETE to remove — the lowest common
// denominator that gists, S3-style object stores, WebDAV, and custom endpoints
// all support. LoTS-API-specific channels (Notion/Sheets/Graph/Slack) will wrap
// their own APIs behind the Channel interface separately.
//
// The HTTP client is a Chrome-fingerprinted uTLS client for https and a plain
// client for http (test servers) via transport.NewHybridRoundTripper, so the
// same code path is exercised in tests and in production.
type HTTPSChannel struct {
	// PayloadURL is the location of the encrypted payload (GET/PUT/DELETE).
	PayloadURL string
	// KeyURL is the location of the wrapped one-time key (GET/PUT/DELETE).
	KeyURL string
	// Header, if set, is applied to every request (e.g. Authorization). Secrets
	// belong here, never on a URL query string or in logs.
	Header http.Header
	// Client overrides the default uTLS client (used by tests). If nil a client
	// is built from PayloadURL's host.
	Client *http.Client
	// Timeout bounds each request when the default client is built (default 30s).
	Timeout time.Duration
}

func (c *HTTPSChannel) client() (*http.Client, error) {
	if c.Client != nil {
		return c.Client, nil
	}
	u, err := url.Parse(c.PayloadURL)
	if err != nil {
		return nil, fmt.Errorf("staging: bad payload url: %w", err)
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Transport: transport.NewHybridRoundTripper(u.Hostname()),
		Timeout:   timeout,
	}, nil
}

// Upload PUTs the payload and key to their URLs.
func (c *HTTPSChannel) Upload(ctx context.Context, payload, key []byte) error {
	if err := c.do(ctx, http.MethodPut, c.PayloadURL, payload, nil); err != nil {
		return fmt.Errorf("staging: upload payload: %w", err)
	}
	if err := c.do(ctx, http.MethodPut, c.KeyURL, key, nil); err != nil {
		return fmt.Errorf("staging: upload key: %w", err)
	}
	return nil
}

// Fetch GETs the payload and key.
func (c *HTTPSChannel) Fetch(ctx context.Context) (payload, key []byte, err error) {
	if err = c.do(ctx, http.MethodGet, c.PayloadURL, nil, &payload); err != nil {
		return nil, nil, fmt.Errorf("staging: fetch payload: %w", err)
	}
	if err = c.do(ctx, http.MethodGet, c.KeyURL, nil, &key); err != nil {
		return nil, nil, fmt.Errorf("staging: fetch key: %w", err)
	}
	return payload, key, nil
}

// DeleteKey DELETEs only the key URL.
func (c *HTTPSChannel) DeleteKey(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, c.KeyURL, nil, nil)
}

// Cleanup DELETEs both the key and payload URLs, tolerating already-absent
// objects (best-effort; returns the first hard error).
func (c *HTTPSChannel) Cleanup(ctx context.Context) error {
	errKey := c.do(ctx, http.MethodDelete, c.KeyURL, nil, nil)
	errPayload := c.do(ctx, http.MethodDelete, c.PayloadURL, nil, nil)
	if errKey != nil {
		return errKey
	}
	return errPayload
}

// do issues one request. If out is non-nil the (capped) response body is read
// into it. Non-2xx responses are errors.
func (c *HTTPSChannel) do(ctx context.Context, method, rawURL string, body []byte, out *[]byte) error {
	cl, err := c.client()
	if err != nil {
		return err
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return err
	}
	for k, vs := range c.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("staging: %s %s: status %d", method, rawURL, resp.StatusCode)
	}
	if out != nil {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxPayload+1))
		if err != nil {
			return err
		}
		if len(data) > maxPayload {
			return fmt.Errorf("staging: response exceeds %d bytes", maxPayload)
		}
		*out = data
	}
	return nil
}
