package spider

// Headless crawling: the one thing katana could do that this crawler could not.
//
// Everything else katana offered was already here — breadth-first traversal,
// scope rules, form extraction, robots/sitemap seeding — so taking it over came
// down to rendering. A page whose links are built by JavaScript is invisible to
// an HTML parser, and no amount of regexing script text fixes that: the URL may
// be assembled from three variables at runtime.
//
// This drives a real Chromium over CDP, reusing the client and the launcher that
// already exist in pkg/tunnel rather than adding a browser-automation
// dependency. Two things are collected per page:
//
//	the RENDERED DOM   (document.documentElement.outerHTML after settling)
//	                   fed through the SAME extractor as the static path, so a
//	                   JS-built <a href> is indistinguishable from a server-sent
//	                   one — which is the point.
//	the REQUESTS MADE  (Network.requestWillBeSent) — what the page actually
//	                   fetched. This is strictly better than katana's
//	                   -xhr-extraction by observation rather than by parsing, and
//	                   it is the only way to see a fetch() URL that was computed.
//
// THE COST, and it is not small: this executes the target's JavaScript on the
// operator's machine. Every script on the page runs, with whatever the page
// wants it to do, in a browser process this console started. That is a different
// trust position from parsing HTML, and the card says so.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

// headlessSession is one browser for a whole crawl. Launching one per page would
// cost ~1s of process start each and lose every cookie the site set.
type headlessSession struct {
	client     *tunnel.CDPClient
	proc       *os.Process
	profileDir string

	mu       sync.Mutex
	observed map[string]bool // URLs the page requested, per navigation
	// docStatus holds the HTTP status of the DOCUMENT responses seen since the
	// last navigation, keyed by URL. Subresources are deliberately excluded: a
	// page's status is the status of the page, not of the last image on it.
	docStatus map[string]int
}

// HeadlessAvailable reports whether a Chromium this crawler can drive exists,
// and which one. Used by the console to grey out the option honestly rather than
// letting it fail at crawl time.
func HeadlessAvailable() (path, browser string, ok bool) {
	p, b, err := tunnel.FindBrowser()
	if err != nil {
		return "", "", false
	}
	return p, b, true
}

func startHeadless(ctx context.Context, o *Options) (*headlessSession, error) {
	var extra []string
	if o.SocksAddr != "" {
		// Chrome's own proxy, so the page's own requests go through it too —
		// not just the navigation.
		extra = append(extra, "--proxy-server=socks5://"+o.SocksAddr)
	}
	if o.InsecureTLS {
		extra = append(extra, "--ignore-certificate-errors")
	}
	port, proc, dir, err := tunnel.LaunchHeadless("rd-spider", extra...)
	if err != nil {
		return nil, fmt.Errorf("launch headless browser: %w", err)
	}
	s := &headlessSession{proc: proc, profileDir: dir,
		observed: map[string]bool{}, docStatus: map[string]int{}}
	s.client = tunnel.NewCDPClient(port)
	if err := s.client.Connect(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("connect to the headless browser: %w", err)
	}
	// Watch what the page fetches. The handler runs on the read loop, so it only
	// records and never calls back into the client.
	s.client.SetEventHandler(func(method string, params json.RawMessage) {
		switch method {
		case "Network.requestWillBeSent":
			var ev struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			}
			if json.Unmarshal(params, &ev) != nil {
				return
			}
			u := strings.TrimSpace(ev.Request.URL)
			if u == "" || !strings.HasPrefix(u, "http") {
				return
			}
			s.mu.Lock()
			s.observed[u] = true
			s.mu.Unlock()
		case "Network.responseReceived":
			// The status the static path gets for free. Without this a rendered
			// page reported status 0, which reads in a table as a failed
			// request next to a title that proves it rendered.
			var ev struct {
				Type     string `json:"type"`
				Response struct {
					URL    string `json:"url"`
					Status int    `json:"status"`
				} `json:"response"`
			}
			if json.Unmarshal(params, &ev) != nil || ev.Type != "Document" {
				return
			}
			u := strings.TrimSpace(ev.Response.URL)
			if u == "" || ev.Response.Status <= 0 {
				return
			}
			s.mu.Lock()
			s.docStatus[u] = ev.Response.Status
			s.mu.Unlock()
		}
	})
	if _, err := s.client.Call(ctx, "Network.enable", map[string]any{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("enable network observation: %w", err)
	}
	if _, err := s.client.Call(ctx, "Page.enable", map[string]any{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("enable page events: %w", err)
	}
	return s, nil
}

func (s *headlessSession) Close() {
	if s == nil {
		return
	}
	if s.client != nil {
		_ = s.client.Close()
	}
	if s.proc != nil {
		_ = s.proc.Kill()
		_, _ = s.proc.Wait()
	}
	if s.profileDir != "" {
		// Leave no trace: the profile is ours and carries the target's cookies.
		_ = os.RemoveAll(s.profileDir)
	}
}

// takeObserved returns and clears the URLs seen since the last call, and clears
// the document statuses with them — both belong to one navigation.
func (s *headlessSession) takeObserved() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.observed))
	for u := range s.observed {
		out = append(out, u)
	}
	s.observed = map[string]bool{}
	s.docStatus = map[string]int{}
	return out
}

// documentStatus returns the status of the first of these URLs that produced a
// Document response, or 0 when none did — which stays honest about the cases
// this cannot see: a response served from cache, or a navigation that never
// produced one.
func (s *headlessSession) documentStatus(urls ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range urls {
		if u == "" {
			continue
		}
		if st, ok := s.docStatus[u]; ok {
			return st
		}
	}
	// A single document response is the common case; if the URL did not match
	// exactly (a trailing slash Chrome normalised, say), use it rather than
	// reporting nothing.
	if len(s.docStatus) == 1 {
		for _, st := range s.docStatus {
			return st
		}
	}
	return 0
}

// fetchHeadless navigates to one URL, lets the page settle, and extracts from
// the RENDERED DOM plus the requests the page made.
func (s *headlessSession) fetchHeadless(ctx context.Context, o *Options, it item, pc *pacer) (Page, *extracted, error) {
	p := Page{URL: it.url, Depth: it.depth, From: it.from}

	// A navigation is a request too — and it drags every subresource of the
	// page with it, so pacing the navigations is the only lever this path has.
	if err := pc.wait(ctx); err != nil {
		return p, nil, err
	}
	s.takeObserved() // discard anything from the previous page
	if err := s.client.NavigateTo(ctx, it.url); err != nil {
		return p, nil, err
	}
	settle := o.HeadlessSettle
	if settle <= 0 {
		settle = 1500 * time.Millisecond
	}
	select {
	case <-time.After(settle):
	case <-ctx.Done():
		return p, nil, ctx.Err()
	}

	// The rendered DOM, which is the whole reason for this path.
	html, err := s.client.Execute(ctx, "document.documentElement.outerHTML")
	if err != nil {
		return p, nil, err
	}
	if title, terr := s.client.Execute(ctx, "document.title"); terr == nil {
		p.Title = strings.TrimSpace(title)
	}
	var final string
	if loc, lerr := s.client.Execute(ctx, "location.href"); lerr == nil {
		if cur := strings.TrimSpace(loc); cur != "" && cur != it.url {
			final = cur
			// A client-side redirect: record it as a hop like the static path does.
			if c, cerr := Canonical(cur); cerr == nil {
				p.Redirect = c
			}
		}
	}
	// The status, correlated from the Document response Chrome reported. It used
	// to be left at 0 with a comment that 0 was more honest than a made-up 200
	// — true, but 0 still reads as a failure next to a title that proves the
	// page rendered. Now it is the real status, and 0 means no Document response
	// was observed (a cached navigation, or one that produced none).
	p.Status = s.documentStatus(final, it.url)
	p.Bytes = int64(len(html))
	p.ContentType = "text/html (rendered)"

	base, _ := url.Parse(it.url)
	ex, perr := extractHTML(base, strings.NewReader(html), o.MaxJSBytes)
	if perr != nil {
		ex = &extracted{NoFollow: map[string]bool{}, AssetSource: map[string]string{}}
	}
	// Everything the page actually fetched. Every observed request is recorded as
	// surface; a same-origin request that is NOT a static file is also queued as a
	// page, because the page asked for a document or an API endpoint and
	// following it is the point of observing at all. This is the only place a
	// computed fetch() URL — one that appears nowhere as a literal — can be seen.
	for _, u := range s.takeObserved() {
		c, cerr := Canonical(u)
		if cerr != nil || c == it.url {
			continue
		}
		addExtractedAsset(ex, c, it.url)
		if sameHost(c, it.url) && !looksLikeStaticAsset(c) {
			addExtractedLink(ex, c)
		}
	}
	p.Links = len(ex.Links)
	return p, ex, nil
}

// sameHost reports whether two absolute URLs share a host (case-insensitive,
// port included). Used to decide whether an observed request stays inside the
// crawl's own origin or is a third-party asset.
func sameHost(a, b string) bool {
	ua, e1 := url.Parse(a)
	ub, e2 := url.Parse(b)
	if e1 != nil || e2 != nil {
		return false
	}
	return ua.Host != "" && strings.EqualFold(ua.Host, ub.Host)
}
