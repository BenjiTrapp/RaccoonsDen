package intelfeed

// Fetching: one HTTP GET per feed, conditional where the source supports it.
//
// EVERY FETCH LEAVES THIS HOST. A feed read is attributable to the operator's
// address, and thirty feeds on a timer is a recognisable pattern — which is why
// refreshing is something the operator asks for (see the package comment) and
// why Client takes an optional SOCKS5 proxy: the mesh's own exit, or a Tor
// instance the operator already runs. Nothing is proxied by default, because a
// default that silently routes traffic somewhere is worse than one that does not.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// maxBody caps a single feed response. Advisory indexes are large; a hostile or
// broken source serving an endless body should not be able to fill the corpus.
const maxBody = 8 << 20 // 8 MiB

// Client fetches feeds.
type Client struct {
	HTTP *http.Client
	// UserAgent is sent as-is. It is deliberately honest rather than disguised:
	// this reads public feeds, and pretending to be a browser to do it would be
	// a lie with no benefit. Operators who want a different one set it.
	UserAgent string
}

// NewClient builds a client. socksAddr is optional ("host:port"); when set,
// every fetch goes through that SOCKS5 proxy — including DNS, so the resolver
// does not leak the feed list to the local network.
func NewClient(socksAddr string, timeout time.Duration) (*Client, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		// Feeds are read once per refresh; keeping connections open to thirty
		// hosts afterwards is a footprint with no payoff.
		DisableKeepAlives: false,
	}
	if socksAddr != "" {
		d, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
		if err != nil {
			return nil, fmt.Errorf("intelfeed: socks5 %q: %w", socksAddr, err)
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("intelfeed: socks5 dialer does not support contexts")
		}
		tr.Proxy = nil // an explicit proxy wins over the environment
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return cd.DialContext(ctx, network, addr)
		}
	}
	return &Client{
		HTTP: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				return nil
			},
		},
		UserAgent: "raccoons-den-intelfeed/1 (+public feed reader)",
	}, nil
}

// FetchResult is what one refresh of one feed produced.
type FetchResult struct {
	Feed         Feed   `json:"feed"`
	Status       string `json:"status"` // "ok", "not-modified", or the error
	HTTPStatus   int    `json:"http_status"`
	Items        []Item `json:"-"`
	Parsed       int    `json:"parsed"`
	DetectedKind Kind   `json:"detected_kind"`
	Bytes        int    `json:"bytes"`
	Took         string `json:"took"`
}

// Fetch reads one feed. The feed's ETag/Last-Modified are sent when present, so
// an unchanged source costs a 304 and no body.
//
// It returns the updated Feed (with new validators and status) even on failure,
// so a source that is down records WHY instead of looking untried.
func (c *Client) Fetch(ctx context.Context, f Feed) FetchResult {
	start := time.Now()
	res := FetchResult{Feed: f}
	defer func() { res.Took = time.Since(start).Round(time.Millisecond).String() }()

	if _, err := url.ParseRequestURI(f.URL); err != nil {
		res.Status = "bad url: " + err.Error()
		res.Feed.LastStatus = res.Status
		res.Feed.LastFetch = time.Now().UTC()
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		res.Status = err.Error()
		res.Feed.LastStatus = res.Status
		res.Feed.LastFetch = time.Now().UTC()
		return res
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/atom+xml, application/rss+xml, application/feed+json, application/json, text/xml, */*")
	// NO explicit Accept-Encoding. Setting it by hand turns OFF net/http's
	// transparent decompression — the transport only gunzips a response when it
	// added the header itself. Nine of thirteen default feeds "failed to parse"
	// with bodies starting \x1f\x8b before this line was removed.
	if f.ETag != "" {
		req.Header.Set("If-None-Match", f.ETag)
	}
	if f.LastModified != "" {
		req.Header.Set("If-Modified-Since", f.LastModified)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		res.Status = trimErr(err)
		res.Feed.LastStatus = res.Status
		res.Feed.LastFetch = time.Now().UTC()
		return res
	}
	defer resp.Body.Close()
	res.HTTPStatus = resp.StatusCode
	res.Feed.LastFetch = time.Now().UTC()

	if resp.StatusCode == http.StatusNotModified {
		res.Status = "not-modified"
		res.Feed.LastStatus = res.Status
		return res
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Status = fmt.Sprintf("HTTP %d", resp.StatusCode)
		res.Feed.LastStatus = res.Status
		return res
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		res.Status = "read: " + trimErr(err)
		res.Feed.LastStatus = res.Status
		return res
	}
	if len(body) > maxBody {
		res.Status = fmt.Sprintf("body over %d MiB cap", maxBody>>20)
		res.Feed.LastStatus = res.Status
		return res
	}
	res.Bytes = len(body)

	items, kind, err := Parse(f.ID, body, f.Kind)
	if err != nil {
		res.Status = "parse: " + trimErr(err)
		res.Feed.LastStatus = res.Status
		return res
	}
	res.Items, res.Parsed, res.DetectedKind = items, len(items), kind
	res.Status = "ok"
	res.Feed.LastStatus = res.Status
	res.Feed.ETag = resp.Header.Get("ETag")
	res.Feed.LastModified = resp.Header.Get("Last-Modified")
	// Record what the body actually was, so a feed that changes format is
	// visible in the list instead of silently re-sniffed forever.
	if f.Kind == "" || f.Kind == KindAuto {
		res.Feed.Kind = kind
	}
	if res.Parsed == 0 {
		// Parsed cleanly and produced nothing: that is a finding about the feed,
		// not a success to report as one.
		res.Status = "ok (0 items — source returned an empty " + string(kind) + " document)"
		res.Feed.LastStatus = res.Status
	}
	return res
}

// trimErr shortens the URL-laden errors net/http produces, keeping the cause.
func trimErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 && len(s)-i < 80 {
		s = s[i+2:]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}
