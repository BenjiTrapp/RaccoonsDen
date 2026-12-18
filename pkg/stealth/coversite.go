package stealth

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
)

// CoverSite serves innocuous content to connections that fail knock
// authentication. This makes the listener indistinguishable from a
// legitimate web server to active probers and scanners.
//
// Two modes:
//   - Static: serves a built-in corporate placeholder page
//   - Proxy:  reverse-proxies to a real website (e.g. "https://example.com")
type CoverSite struct {
	handler http.Handler
	mu      sync.Mutex
	active  int // number of active cover connections being served

	// serverHeader is chosen ONCE per instance (see NewCoverSite). A real web
	// server returns a stable Server banner for its lifetime; randomizing it per
	// request is itself a fingerprint (blueprint Sprint 0.5) — a prober that
	// sees "nginx" then "IIS" then "Apache" from one socket knows it's a decoy.
	serverHeader string
}

// NewCoverSite creates a cover site. If target is empty or "static", a
// built-in page is served. Otherwise target is treated as a URL to
// reverse-proxy to (e.g. "https://www.example.com").
func NewCoverSite(target string) *CoverSite {
	cs := &CoverSite{serverHeader: randomServer()}

	target = strings.TrimSpace(target)
	if target == "" || target == "static" {
		cs.handler = http.HandlerFunc(cs.staticHandler)
		logger.Debug("Cover site: static page")
	} else {
		u, err := url.Parse(target)
		if err != nil {
			logger.Warn("Cover site: invalid proxy URL %q, falling back to static", target)
			cs.handler = http.HandlerFunc(cs.staticHandler)
		} else {
			proxy := httputil.NewSingleHostReverseProxy(u)
			proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
				// On proxy error, serve static page instead of leaking error details
				cs.staticHandler(w, r)
			}
			cs.handler = proxy
			logger.Debug("Cover site: reverse proxy to %s", target)
		}
	}

	return cs
}

// ServeConn handles a failed-knock connection by serving HTTP content.
// The connection is fully consumed and closed when done.
func (cs *CoverSite) ServeConn(conn net.Conn) {
	cs.mu.Lock()
	cs.active++
	cs.mu.Unlock()

	defer func() {
		cs.mu.Lock()
		cs.active--
		cs.mu.Unlock()
	}()

	// Serve exactly one HTTP request then close — don't keep alive
	server := &http.Server{
		Handler:      cs.handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	// Create a single-connection listener
	sl := &singleConnListener{conn: conn, done: make(chan struct{})}
	server.Serve(sl)
}

// ActiveConnections returns the number of cover connections currently being served.
func (cs *CoverSite) ActiveConnections() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.active
}

// staticHandler serves a realistic-looking corporate placeholder page.
func (cs *CoverSite) staticHandler(w http.ResponseWriter, r *http.Request) {
	// Respond to common probe paths
	switch r.URL.Path {
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /admin/\nDisallow: /api/\n")
		return
	case "/favicon.ico":
		w.WriteHeader(http.StatusNotFound)
		return
	}

	// Add realistic headers
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", cs.serverHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)

	io.WriteString(w, coverHTML)
}

// randomServer returns a plausible Server header value.
func randomServer() string {
	servers := []string{
		"nginx/1.24.0",
		"Apache/2.4.58",
		"nginx/1.25.3",
		"Microsoft-IIS/10.0",
		"cloudflare",
	}
	return servers[rand.Intn(len(servers))]
}

// singleConnListener wraps a net.Conn as a net.Listener that yields
// exactly one connection then blocks forever.
type singleConnListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	// Block until server shuts down
	<-l.done
	return nil, fmt.Errorf("listener closed")
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

// coverHTML is a plausible corporate placeholder page. Deliberately bland
// and generic — the kind of page you'd find on a parked domain or internal
// staging server. No raccoon references.
const coverHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;display:flex;justify-content:center;align-items:center;min-height:100vh;background:#f5f5f5;color:#333}
.c{text-align:center;padding:2rem}
h1{font-size:1.5rem;font-weight:400;margin-bottom:.5rem}
p{color:#666;font-size:.9rem}
</style>
</head>
<body>
<div class="c">
<h1>Site Under Maintenance</h1>
<p>We are currently performing scheduled maintenance.<br>Please check back later.</p>
</div>
</body>
</html>`
