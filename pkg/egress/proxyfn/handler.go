// Package proxyfn is the code that runs INSIDE the deployed cloud proxy. The same
// handler is shipped to every provider (as a Cloud Run container or an Azure
// Functions custom handler); the local rotating proxy (pkg/egress) speaks the
// contract implemented here. Keeping it a plain http.Handler makes it fully
// unit-testable offline — no cloud needed to verify the forwarding logic.
//
// Contract (see pkg/egress/proxy.go):
//   - jump-host mode: read the absolute target from X-Egress-Target, authenticated
//     by X-Egress-Auth == Secret, fetch it, stream the response back.
//   - proxy-per-region mode: the target is baked into Config.Target; the incoming
//     request path+query is appended to it (the fireprox model).
package proxyfn

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"internal/sync-mesh/pkg/egress"
)

// Config parameterizes the deployed proxy (populated from env in cmd/egress-proxyfn).
type Config struct {
	Mode   egress.Backend // proxy-per-region | jump-host | drop-sink
	Target string         // baked target (proxy-per-region only)
	Secret string         // required shared secret; empty disables auth (NOT recommended)
	// Client is the outbound fetcher; nil uses a default with sane timeouts.
	Client *http.Client
	// Store is the durable object sink for BackendDropSink. Required in that mode;
	// ignored otherwise. Kept an interface so the handler stays offline-testable.
	Store Store
}

// Store is the durable backing for a drop-sink: it persists one uploaded object.
// Implementations live in store.go (disk + S3-compatible). Put returns a
// human-readable location for the operator (path/URL), never the object bytes.
type Store interface {
	Put(ctx context.Context, name string, body io.Reader, size int64) (location string, err error)
}

// hopByHop headers are not forwarded in either direction.
var hopByHop = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// Handler returns the deployed proxy's http.Handler. It serves GET /healthz for
// liveness probes and proxies everything else.
func Handler(cfg Config) http.Handler {
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: 55 * time.Second, // under the common 60s serverless gateway cap
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // let the caller see redirects
			},
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, cfg, client)
	})
	return mux
}

func serve(w http.ResponseWriter, r *http.Request, cfg Config, client *http.Client) {
	if r.URL.Path == "/healthz" {
		_, _ = io.WriteString(w, "ok")
		return
	}
	// Auth (constant-work compare is not critical here — the secret is high-entropy
	// and the endpoint is short-lived — but reject early and uniformly).
	if cfg.Secret != "" && r.Header.Get(egress.HdrAuth) != cfg.Secret {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if cfg.Mode == egress.BackendDropSink {
		serveDropSink(w, r, cfg)
		return
	}

	target, err := resolveTarget(cfg, r)
	if err != nil {
		http.Error(w, "egress-proxyfn: "+err.Error(), http.StatusBadRequest)
		return
	}

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		http.Error(w, "egress-proxyfn: build request: "+err.Error(), http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		if hopByHop[http.CanonicalHeaderKey(k)] || k == egress.HdrTarget || k == egress.HdrAuth {
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	// Let the outbound host header reflect the real target.
	out.Header.Del("Host")

	resp, err := client.Do(out)
	if err != nil {
		http.Error(w, "egress-proxyfn: upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// serveDropSink stores the request body (pwnlift-style exfil receiver). Auth has
// already been checked by the caller. Only PUT/POST carry a body; anything else is
// rejected so the endpoint is not mistaken for a forwarder. The stored bytes are
// whatever the client sent — the `exfil` command / httpdrop BOF seal them with the
// engagement PSK before upload, so at-rest they are ciphertext unless --raw was used.
func serveDropSink(w http.ResponseWriter, r *http.Request, cfg Config) {
	if cfg.Store == nil {
		http.Error(w, "egress-proxyfn: drop-sink has no store configured", http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "drop-sink: use PUT or POST", http.StatusMethodNotAllowed)
		return
	}
	name := dropName(r)
	loc, err := cfg.Store.Put(r.Context(), name, r.Body, r.ContentLength)
	if err != nil {
		http.Error(w, "egress-proxyfn: store: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusCreated)
	// Echo the stored object name only (not the backend location, which may embed
	// bucket/credentials-adjacent detail) — the operator correlates via the ledger.
	_, _ = io.WriteString(w, "stored "+name+"\n")
	_ = loc
}

// dropName derives a safe, flat object name from the X-Drop-Name header (falling
// back to the request path), stripping any directory components so a client cannot
// traverse out of the store's prefix. Empty names become "drop.bin".
func dropName(r *http.Request) string {
	n := r.Header.Get("X-Drop-Name")
	if n == "" {
		n = r.URL.Path
	}
	// Reduce to the final path element and drop anything unusual.
	n = path.Base(strings.ReplaceAll(n, `\`, "/"))
	n = strings.TrimSpace(n)
	if n == "" || n == "." || n == "/" || n == ".." {
		return "drop.bin"
	}
	// Keep only a conservative charset; replace the rest with '_'.
	var b strings.Builder
	for _, c := range n {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.' || c == '-' || c == '_':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

// resolveTarget computes the absolute upstream URL for the request per mode.
func resolveTarget(cfg Config, r *http.Request) (string, error) {
	switch cfg.Mode {
	case egress.BackendProxyPerRegion:
		if cfg.Target == "" {
			return "", fmt.Errorf("proxy-per-region: no baked target configured")
		}
		return strings.TrimRight(cfg.Target, "/") + r.URL.RequestURI(), nil
	case egress.BackendJumpHost:
		t := r.Header.Get(egress.HdrTarget)
		if t == "" {
			return "", fmt.Errorf("jump-host: missing %s header", egress.HdrTarget)
		}
		if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") {
			return "", fmt.Errorf("jump-host: %s must be an absolute http(s) URL", egress.HdrTarget)
		}
		return t, nil
	default:
		return "", fmt.Errorf("unknown mode %q", cfg.Mode)
	}
}
