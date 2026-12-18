package discovery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// dropFetchLimit caps how much of a dead-drop response we read, so a hostile or
// mistaken endpoint can't exhaust memory. 1 MiB is far more than any legitimate
// sealed-blob body.
const dropFetchLimit = 1 << 20

// httpClientForURL returns an HTTP client suitable for a dead-drop URL: https
// targets go through the Chrome-mimicking uTLS RoundTripper (blueprint Module F)
// so drop retrieval carries the same fingerprint as the rest of the mesh
// traffic; plain http:// falls back to the stdlib client (local testing only).
func httpClientForURL(rawURL string, timeout time.Duration) *http.Client {
	if u, err := url.Parse(rawURL); err == nil && u.Scheme == "https" {
		return transport.NewUTLSRoundTripper(u.Hostname()).StdClient(timeout)
	}
	return &http.Client{Timeout: timeout}
}

// fetchBody performs a GET and returns the (length-capped) response body as a
// string. name is used only for error messages. Non-200 responses are errors.
func fetchBody(ctx context.Context, client *http.Client, name, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %s: status %d", name, rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dropFetchLimit))
	if err != nil {
		return "", err
	}
	return string(body), nil
}
