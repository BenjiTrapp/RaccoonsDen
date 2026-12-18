package lots

import (
	"net"
	"net/http"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// CDNFront routes requests through a CDN edge so egress monitoring sees only the
// CDN, not operator infrastructure (blueprint IOC-R6). It dials the edge host
// (TLS SNI = edge) while carrying the origin/backend host in the HTTP Host
// header, so the CDN routes the request onward on Host. The underlying
// connection uses the Chrome-mimicking uTLS RoundTripper (Module F), so the
// fronted call is fingerprint-consistent with the rest of the mesh.
//
// Rest-gap (honest): classic "domain fronting" — SNI for an unrelated
// high-reputation domain, Host for the real backend — is blocked by most modern
// CDNs (Cloudflare, CloudFront, Fastly) which now validate SNI↔Host alignment.
// This implementation targets the still-viable pattern where the operator
// controls the edge (a CDN worker / reverse proxy the operator provisioned)
// that forwards on Host. It does not attempt to defeat SNI/Host-alignment
// enforcement; where enforced, front the traffic through an operator-run edge
// on an allow-listed CDN rather than an arbitrary third-party domain.
type CDNFront struct {
	// EdgeHost is the CDN edge to dial and present in the TLS SNI, e.g.
	// "cdn.example-worker.workers.dev". Optionally host:port (default :443).
	EdgeHost string
	// FrontHost is the Host header sent to the edge for onward routing, e.g.
	// the operator backend behind the CDN.
	FrontHost string

	rt *transport.UTLSRoundTripper
}

// NewCDNFront builds a front that dials edgeHost (SNI=edgeHost) and sends
// frontHost as the Host header.
func NewCDNFront(edgeHost, frontHost string) *CDNFront {
	// SNI presents the edge hostname only (a host:port edge for testing must not
	// leak the port into the TLS ServerName).
	sni := edgeHost
	if h, _, err := net.SplitHostPort(edgeHost); err == nil {
		sni = h
	}
	return &CDNFront{
		EdgeHost:  edgeHost,
		FrontHost: frontHost,
		rt:        transport.NewUTLSRoundTripper(sni),
	}
}

// RoundTrip rewrites the request to dial the edge while preserving the origin
// Host header, then delegates to the uTLS RoundTripper.
func (f *CDNFront) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	// Host header the CDN routes on (origin/backend). Set both fields: net/http
	// prefers req.Host for the header when non-empty.
	if f.FrontHost != "" {
		out.Host = f.FrontHost
	}
	// Dial + SNI target = the CDN edge.
	out.URL.Host = f.EdgeHost
	out.URL.Scheme = "https"
	return f.rt.RoundTrip(out)
}

// Client wraps the front in an *http.Client for use as a backend's HTTPClient.
func (f *CDNFront) Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: f, Timeout: timeout}
}

var _ http.RoundTripper = (*CDNFront)(nil)
