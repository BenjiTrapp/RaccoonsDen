package discovery

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// HTTPDrop fetches a dead-drop from an ordinary HTTPS URL (paste site, CDN,
// object store, ...). The body is expected to contain one base64-encoded
// sealed blob per line. HTTPS fetches go through the uTLS RoundTripper so the
// drop retrieval carries the same Chrome fingerprint as the rest of the mesh
// traffic (blueprint Module F). Plain http:// URLs fall back to the stdlib
// client (used for local testing only).
type HTTPDrop struct {
	URL    string
	client *http.Client
}

// NewHTTPDrop builds an HTTPDrop. For https targets it uses the Chrome-mimicking
// uTLS transport; for http it uses a plain client.
func NewHTTPDrop(rawURL string) *HTTPDrop {
	return &HTTPDrop{URL: rawURL, client: httpClientForURL(rawURL, 20*time.Second)}
}

func (h *HTTPDrop) Name() string { return "http:" + h.URL }

func (h *HTTPDrop) Fetch(ctx context.Context) ([][]byte, error) {
	body, err := fetchBody(ctx, h.client, "http drop", h.URL)
	if err != nil {
		return nil, err
	}
	blobs := decodeBase64Blobs(strings.TrimSpace(body))
	if len(blobs) == 0 {
		return nil, fmt.Errorf("http drop %s: no valid blobs", h.URL)
	}
	return blobs, nil
}
