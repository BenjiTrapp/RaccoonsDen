package spider

// robots.txt and sitemap.xml as a source of PATHS.
//
// The choice made here is explicit and recorded in the result's Notes: these
// files are read for DISCOVERY, not obeyed. A Disallow entry names a path the
// owner would rather nobody crawled, which in an authorised assessment is a
// reason to look at it — /admin, /backup, /internal and /.git have all been
// found this way. Outside an authorised assessment the same behaviour is simply
// rude, which is why it is opt-in (Options.SeedFromRobots) rather than default.

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const maxRobots = 512 << 10 // a robots.txt larger than this is not a robots.txt

// discoverFromRobots returns absolute URLs found in /robots.txt (Allow, Disallow
// and Sitemap lines) and in any sitemap they name, plus /sitemap.xml itself.
func discoverFromRobots(ctx context.Context, c *http.Client, o *Options, seed string) []string {
	base, err := url.Parse(seed)
	if err != nil {
		return nil
	}
	root := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: "/"}

	out := map[string]bool{}
	add := func(raw string) {
		if u := Resolve(root, raw); u != "" {
			out[u] = true
		}
	}

	var sitemaps []string
	if body := fetchText(ctx, c, o, root.String()+"robots.txt"); body != "" {
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "disallow", "allow":
				// A wildcard entry names a pattern, not a path. The directory
				// prefix before the wildcard is still a useful target.
				if i := strings.IndexAny(v, "*$"); i >= 0 {
					v = v[:i]
				}
				if v != "" && v != "/" {
					add(v)
				}
			case "sitemap":
				sitemaps = append(sitemaps, v)
			}
		}
	}
	// Try the conventional location too: plenty of sites ship a sitemap without
	// mentioning it in robots.txt.
	sitemaps = append(sitemaps, root.String()+"sitemap.xml")

	seenMap := map[string]bool{}
	for _, sm := range sitemaps {
		abs := Resolve(root, sm)
		if abs == "" || seenMap[abs] {
			continue
		}
		seenMap[abs] = true
		for _, loc := range sitemapLocs(fetchText(ctx, c, o, abs)) {
			add(loc)
		}
	}

	res := make([]string, 0, len(out))
	for u := range out {
		res = append(res, u)
	}
	return res
}

// sitemapLocs pulls <loc> values out of a sitemap or a sitemap index. Nested
// indexes are NOT followed one level deeper — one hop keeps a hostile or
// enormous sitemap tree from becoming the whole crawl.
func sitemapLocs(body string) []string {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	var doc struct {
		URLs []struct {
			Loc string `xml:"loc"`
		} `xml:"url"`
		Maps []struct {
			Loc string `xml:"loc"`
		} `xml:"sitemap"`
	}
	if err := xml.Unmarshal([]byte(body), &doc); err != nil {
		return nil
	}
	out := make([]string, 0, len(doc.URLs)+len(doc.Maps))
	for _, u := range doc.URLs {
		if s := strings.TrimSpace(u.Loc); s != "" {
			out = append(out, s)
		}
	}
	for _, m := range doc.Maps {
		if s := strings.TrimSpace(m.Loc); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func fetchText(ctx context.Context, c *http.Client, o *Options, raw string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", o.UserAgent)
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	if o.Cookie != "" {
		req.Header.Set("Cookie", o.Cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRobots))
	if err != nil {
		return ""
	}
	return string(b)
}
