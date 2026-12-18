// Package tlsview is the operator-side half of the on-target TLS
// intercept-and-modify capability. It receives decrypted TLS plaintext (framed
// TLS1 frames) that a mesh-delivered capture library produced inside a target's
// TLS boundary, decodes it into protocol messages (HTTP/1.x, HTTP/2, LDAP,
// WebSocket), and serves a loopback browser UI with a tamper-rule editor.
//
// It is vendored from a standalone viewer and adapted to run embedded in the
// controller: instead of accepting agent connections on its own TCP/unix
// listener, frames arrive over Ingest — a single duplex byte stream that the
// operator's local rascal bridges in from the mesh over IPC. Everything here is
// controller-side only; the rascal never imports this package (it would drag the
// decoder, the UI, and the "TLS1"/tool strings onto the implant).
package tlsview

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"

	"internal/sync-mesh/pkg/tlsview/auth"
	"internal/sync-mesh/pkg/tlsview/rules"
	"internal/sync-mesh/pkg/tlsview/server"
	"internal/sync-mesh/pkg/tlsview/store"
)

//go:embed all:ui
var uiFS embed.FS

// Options configures an embedded Viewer.
type Options struct {
	// HTTPAddr is the loopback address for the browser UI. It must resolve to a
	// loopback host; the viewer serves decrypted traffic and refuses to bind
	// anywhere else. Empty defaults to a random loopback port ("127.0.0.1:0").
	HTTPAddr string
	// Capacity bounds how many decoded messages are kept before the oldest are
	// evicted. Zero uses store.DefaultCapacity.
	Capacity int
	// Token is the shared secret an agent must present in its HELLO frame and the
	// browser must present to the UI. Empty generates one (see Token()).
	Token string
	// NoAuth disables the shared secret entirely. Only sensible on a machine
	// where no other account can reach loopback.
	NoAuth bool
}

// Viewer is an embedded TLS-intercept viewer: a decode store, a rule set, an
// agent hub fed over Ingest, and a loopback HTTP UI.
type Viewer struct {
	store *store.Store
	rules *rules.Set
	hub   *server.AgentHub
	guard *auth.Guard

	srv *http.Server
	ln  net.Listener

	stopOnce sync.Once
}

// New builds a Viewer but does not start serving; call Start.
func New(opts Options) (*Viewer, error) {
	guard, err := auth.New(opts.NoAuth, opts.Token, "")
	if err != nil {
		return nil, err
	}
	st := store.New(opts.Capacity)
	rs := rules.NewSet()
	hub := server.NewAgentHub(st, rs, guard)

	v := &Viewer{store: st, rules: rs, hub: hub, guard: guard}

	ui, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return nil, err
	}
	// The shutdown hook lets the self-hosted UI's shutdown control stop this
	// embedded viewer cleanly rather than the whole controller.
	api := server.NewAPI(st, rs, hub, guard, ui, v.Stop)
	v.srv = &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: the SSE event stream is deliberately long-lived.
	}
	return v, nil
}

// Start binds the loopback UI listener and serves in the background. It returns
// the bound address so the caller can hand the operator a URL.
func (v *Viewer) Start(opts Options) (net.Addr, error) {
	addr := opts.HTTPAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := requireLoopback(addr); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	v.ln = ln
	go func() {
		if err := v.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// The controller owns logging; a serve error after Stop is expected.
			_ = err
		}
	}()
	return ln.Addr(), nil
}

// Handler returns the viewer's guarded HTTP handler (UI + JSON API). It lets a
// host embed the viewer under a sub-path on an already-bound loopback mux instead
// of Start()ing a second listener — the controller mounts it under /tlsview/ so it
// rides the same origin as the graph UI (and, in the demo, the same socat bridge).
// The SPA and the token form use relative URLs, so they resolve under any prefix;
// the host is responsible for StripPrefix and for prefixing redirect Locations.
func (v *Viewer) Handler() http.Handler { return v.srv.Handler }

// Ingest drives one capture agent over an already-established duplex stream. The
// operator's local rascal accepts the target's mesh stream and bridges it here
// as a net.Conn (via IPC); the agent authenticates with a HELLO frame carrying
// the shared token before any traffic is believed. Blocks until the stream ends.
func (v *Viewer) Ingest(conn net.Conn) { v.hub.ServeConn(conn) }

// Token returns the shared secret an agent (and the browser) must present. Empty
// when auth is disabled. The operator passes this to `intercept start` so the
// target's capture library greets the viewer with a matching token.
func (v *Viewer) Token() string { return v.guard.Token() }

// AuthDisabled reports whether the viewer runs without a shared secret.
func (v *Viewer) AuthDisabled() bool { return v.guard.Disabled() }

// Addr is the bound UI address, or nil before Start.
func (v *Viewer) Addr() net.Addr {
	if v.ln == nil {
		return nil
	}
	return v.ln.Addr()
}

// Stop shuts the UI listener down. Safe to call more than once and from the API
// shutdown hook. In-flight agent streams end when their underlying conn closes.
func (v *Viewer) Stop() {
	v.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = v.srv.Shutdown(ctx)
	})
}

// requireLoopback mirrors the standalone viewer's bind guard: the UI serves
// decrypted traffic, so it must never leave loopback. Remote access is the
// operator's own port-forward decision.
func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("bind address must name a loopback host, not all interfaces")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if host == "localhost" {
			return nil
		}
		return errors.New("bind address must be a loopback address, got " + host)
	}
	if !ip.IsLoopback() {
		return errors.New("refusing to bind " + host +
			": this viewer serves decrypted traffic and must stay on loopback")
	}
	return nil
}
