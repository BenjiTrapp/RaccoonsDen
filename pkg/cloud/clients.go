package cloud

import (
	"net/http"
	"time"

	"internal/sync-mesh/pkg/transport"
)

// egressClientOrDefault returns the injected egress client (tests) or a uTLS
// RoundTripper-backed client that presents a Chrome fingerprint. External
// cloud control-plane calls (STS, Secrets Manager, Key Vault) go through this so
// they blend with the browser-like TLS the rest of the implant already uses.
//
// Note (honesty): IMDS is NOT routed here — it is plain HTTP to a link-local
// address, so it uses opts.metaClient. Only genuine external HTTPS egress uses
// the uTLS client.
func (o Options) egressClientOrDefault() *http.Client {
	if o.egressClient != nil {
		return o.egressClient
	}
	return &http.Client{
		Transport: transport.NewUTLSRoundTripper(""), // SNI derived per-request
		Timeout:   20 * time.Second,
	}
}

// nowUTC is the signing clock. It is a package var so tests could pin it, but
// production reads the wall clock.
func nowUTC() time.Time { return time.Now().UTC() }
