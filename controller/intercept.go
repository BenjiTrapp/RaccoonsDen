package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/tlsview"
	"internal/sync-mesh/pkg/tlsview/wire"
)

// The controller hosts the operator-side viewer for the on-target TLS intercept
// capability. Decoded plaintext and the tamper-rule editor live entirely here —
// the rascals only shuttle opaque bytes (see pkg/command/intercept.go and
// pkg/tlsview). Rather than bind a second loopback listener (unreachable from the
// host when the controller runs inside the demo container — only the graph port is
// socat-bridged), the viewer is mounted UNDER the graph mux at /tlsview/, so it
// shares the controller's already-bound loopback origin. It is created lazily on
// the first request. The viewer's SPA + token form use relative URLs, so they
// resolve correctly under the prefix; we only have to re-prefix redirect Locations.

// tlsViewerMount is the sub-path the viewer is served under on the graph mux.
const tlsViewerMount = "/tlsview"

var (
	tlsViewerMu sync.Mutex
	tlsViewer   *tlsview.Viewer
)

// ensureTLSViewer builds the embedded viewer once (no listener — it is served via
// the graph mux under tlsViewerMount) and returns it. Safe for concurrent callers.
func ensureTLSViewer() (*tlsview.Viewer, error) {
	tlsViewerMu.Lock()
	defer tlsViewerMu.Unlock()
	if tlsViewer != nil {
		return tlsViewer, nil
	}
	v, err := tlsview.New(tlsview.Options{}) // generated token, auth on
	if err != nil {
		return nil, err
	}
	tlsViewer = v
	return v, nil
}

// startIntercept ensures the viewer is up, sends the peer the `intercept start`
// command (with the viewer's token injected so the target's capture library
// greets it authenticated), subscribes to the resulting mesh stream, and feeds
// it into the viewer over a duplex adapter conn. It returns the viewer URL.
func startIntercept(client *ipc.ControllerClient, peer, libID string, argv []string) (string, error) {
	v, err := ensureTLSViewer()
	if err != nil {
		return "", fmt.Errorf("start viewer: %w", err)
	}
	url := viewerURL(v)

	var sb strings.Builder
	sb.WriteString("intercept start ")
	sb.WriteString(libID)
	if tok := v.Token(); tok != "" {
		sb.WriteString(" --token ")
		sb.WriteString(tok)
	}
	sb.WriteString(" -- ")
	sb.WriteString(strings.Join(argv, " "))

	cmdID, err := client.Send("intercept", peer, sb.String())
	if err != nil {
		return "", err
	}
	if cmdID == "" || strings.HasPrefix(cmdID, "error:") || strings.HasPrefix(cmdID, "usage:") {
		return "", fmt.Errorf("rascal: %s", cmdID)
	}

	conn := newIPCStreamConn(client, peer, cmdID)
	go v.Ingest(conn)
	return url, nil
}

// stopIntercept tells the target to tear its capture session down.
func stopIntercept(client *ipc.ControllerClient, peer string) error {
	_, err := client.Send("intercept-stop", peer)
	return err
}

// registerInterceptHandlers wires the intercept viewer onto the graph mux:
// /api/intercept/viewer hands the Tools ▾ menu a same-origin tokened URL, and the
// viewer's own UI + API are served UNDER tlsViewerMount so they ride the graph
// origin (and its socat bridge in the demo). Controller-side only — the rascal
// never learns the viewer exists.
func registerInterceptHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/api/intercept/viewer", handleInterceptViewer)
	// /tlsview → /tlsview/ so relative URLs in the SPA resolve under the prefix.
	mux.HandleFunc(tlsViewerMount, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsViewerMount+"/"+queryString(r), http.StatusFound)
	})
	// /tlsview/… → the viewer, prefix stripped for its internal routing and
	// re-prepended onto any redirect Location it emits.
	mux.Handle(tlsViewerMount+"/", http.HandlerFunc(serveTLSViewer))
}

// viewerURL is the same-origin path the operator's browser opens, carrying the
// auth token as a one-time query param (the viewer moves it into an HttpOnly
// cookie on first load, then redirects the token out of the address bar).
func viewerURL(v *tlsview.Viewer) string {
	url := tlsViewerMount + "/"
	if tok := v.Token(); tok != "" {
		url += "?token=" + neturl.QueryEscape(tok)
	}
	return url
}

// handleInterceptViewer builds the TLS-intercept viewer on demand and returns the
// same-origin URL the Tools ▾ menu should open. The capture session itself is
// started from the REPL (`intercept start <lib> -- <cmd>`); this endpoint only
// opens the plaintext viewer so the operator can watch and edit tamper rules.
func handleInterceptViewer(w http.ResponseWriter, r *http.Request) {
	v, err := ensureTLSViewer()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]string{"url": viewerURL(v)})
}

// serveTLSViewer lazily ensures the viewer exists, strips the mount prefix for its
// internal routing, and re-prefixes any redirect Location it emits (the ?token→
// cookie redirect, the post-login redirect, and FileServer directory redirects all
// hand back rooted paths that would otherwise drop the /tlsview prefix).
func serveTLSViewer(w http.ResponseWriter, r *http.Request) {
	v, err := ensureTLSViewer()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	handler := http.StripPrefix(tlsViewerMount, v.Handler())
	handler.ServeHTTP(&locationPrefixWriter{ResponseWriter: w, prefix: tlsViewerMount}, r)
}

// queryString returns the request's raw query prefixed with "?", or "".
func queryString(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

// locationPrefixWriter re-prepends the mount prefix onto a rooted redirect Location
// before the headers are flushed, so the browser stays under /tlsview/. It leaves
// absolute-URL and protocol-relative ("//host") Locations untouched, and preserves
// http.Flusher so the viewer's Server-Sent-Events stream keeps working.
type locationPrefixWriter struct {
	http.ResponseWriter
	prefix   string
	wroteHdr bool
}

func (w *locationPrefixWriter) WriteHeader(code int) {
	if !w.wroteHdr {
		w.wroteHdr = true
		if loc := w.Header().Get("Location"); strings.HasPrefix(loc, "/") &&
			!strings.HasPrefix(loc, "//") && !strings.HasPrefix(loc, w.prefix+"/") &&
			loc != w.prefix {
			w.Header().Set("Location", w.prefix+loc)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *locationPrefixWriter) Write(b []byte) (int, error) {
	if !w.wroteHdr {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush forwards to the underlying writer so the SSE event stream flushes.
func (w *locationPrefixWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ipcStreamConn adapts the controller's one-way IPC push stream (up) plus the
// intercept-rules IPC verb (down) into a full-duplex net.Conn, which is what the
// viewer's agent hub expects (it reads frames and writes RULES on the same conn).
type ipcStreamConn struct {
	client *ipc.ControllerClient
	peer   string

	pr *io.PipeReader
	pw *io.PipeWriter

	cancelSub func()
	closeOnce sync.Once
}

func newIPCStreamConn(client *ipc.ControllerClient, peer, cmdID string) *ipcStreamConn {
	ch, cancel := client.SubscribeStream(cmdID)
	pr, pw := io.Pipe()
	c := &ipcStreamConn{client: client, peer: peer, pr: pr, pw: pw, cancelSub: cancel}
	// Drain the base64 IPC push stream into the pipe as a continuous byte stream,
	// so the viewer's frame reader can span arbitrary IPC-chunk boundaries.
	go func() {
		defer pw.Close()
		for b64 := range ch {
			data, derr := base64.StdEncoding.DecodeString(b64)
			if derr != nil {
				continue
			}
			if _, werr := pw.Write(data); werr != nil {
				return
			}
		}
	}()
	return c
}

func (c *ipcStreamConn) Read(p []byte) (int, error) { return c.pr.Read(p) }

// Write ships one frame down to the target. The viewer writes each frame in a
// single Write call, so one Write == one whole frame == one IPC message. Three
// frame types travel this path: RULES pushes; for interactive intercept, RESOLVE
// decisions; and for the Repeater, REPLAY sends. They take different IPC verbs so
// the rascal routes each to the right relay method, so the type byte (offset 5 in
// the 12-byte header) is peeked here to pick the verb.
func (c *ipcStreamConn) Write(p []byte) (int, error) {
	verb := "intercept-rules"
	if len(p) >= wire.HeaderLen {
		switch p[5] {
		case wire.TypeResolve:
			verb = "intercept-resolve"
		case wire.TypeReplay:
			verb = "intercept-replay"
		}
	}
	resp, err := c.client.Send(verb, c.peer, base64.StdEncoding.EncodeToString(p))
	if err != nil {
		return 0, err
	}
	if strings.HasPrefix(resp, "error:") {
		return 0, fmt.Errorf("%s", resp)
	}
	return len(p), nil
}

func (c *ipcStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancelSub()
		c.pw.Close()
		c.pr.Close()
	})
	return nil
}

func (c *ipcStreamConn) LocalAddr() net.Addr  { return ipcConnAddr("controller") }
func (c *ipcStreamConn) RemoteAddr() net.Addr { return ipcConnAddr("mesh:" + c.peer) }

// Deadlines are no-ops: the underlying transport is a loopback IPC round-trip.
func (c *ipcStreamConn) SetDeadline(time.Time) error      { return nil }
func (c *ipcStreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *ipcStreamConn) SetWriteDeadline(time.Time) error { return nil }

type ipcConnAddr string

func (a ipcConnAddr) Network() string { return "ipc" }
func (a ipcConnAddr) String() string  { return string(a) }
