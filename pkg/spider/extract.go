package spider

// HTML extraction. The tag set matters more than it looks: a crawler that only
// reads <a href> misses most of an application's surface — the login form's
// action, the iframe holding the real UI, the <base> that changes what every
// other relative link means, and the meta-refresh that is the only way onward
// from a landing page. ZAP's spider parses all of those, so this does too.
//
// What is NOT done here: executing JavaScript. URLs that only exist after a
// script runs are invisible to this extractor. A conservative regex does pick
// absolute and root-relative URLs out of inline script text, which finds API
// endpoints a fetch() call hard-codes, but it cannot and does not pretend to
// reach DOM states a framework builds at runtime.

import (
	"io"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Field is one input of a discovered form.
type Field struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

// Form is a form found on a page. It is REPORTED by default; submitting it is a
// separate, opt-in decision (Options.SubmitForms), because a GET form is a
// navigation and a POST form is a change to someone's data.
type Form struct {
	Page   string  `json:"page"`
	Action string  `json:"action"`
	Method string  `json:"method"`
	Fields []Field `json:"fields,omitempty"`
}

// extracted is everything one HTML document yielded.
type extracted struct {
	Title       string
	Links       []string // navigable, same semantics as a click
	Assets      []string // script/img/css/media sources — surface, not navigation
	Forms       []Form
	NoFollow    map[string]bool // links the page marked rel=nofollow
	MetaRefresh string
	// Generator is the <meta name="generator"> content — the tag CMSs use to
	// name themselves and, often, their version.
	Generator string

	// AssetSource maps an asset URL to the resource that carried it: the page
	// for markup, or the JavaScript bundle for an endpoint recovered by scanning
	// a bundle's text. gospider prints an asset as "[url] - [source]" and this is
	// that source, kept as data so the console can show where each one lives.
	AssetSource map[string]string
}

// jsURL finds absolute or root-relative URLs inside script text. Deliberately
// narrow: it wants /api/v1/users and https://cdn.example/x.js, not every string
// containing a slash. A greedy pattern here produces noise that looks like
// discovered endpoints, which is worse than missing some.
var jsURL = regexp.MustCompile(`["'\x60](https?://[^"'\x60\s]{4,512}|/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{2,512})["'\x60]`)

// extractHTML parses one document. base is the page's own URL; a <base href>
// inside the document overrides it for relative resolution, which is the whole
// point of that tag and a classic source of wrong crawl targets when ignored.
func extractHTML(pageURL *url.URL, body io.Reader, maxJSBytes int) (*extracted, error) {
	doc, err := html.Parse(body)
	if err != nil {
		return nil, err
	}
	out := &extracted{NoFollow: map[string]bool{}, AssetSource: map[string]string{}}
	base := pageURL

	// Pass 1: honour <base href> before resolving anything else.
	var findBase func(*html.Node)
	findBase = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "base" {
			if href := attr(n, "href"); href != "" {
				if ref, err := url.Parse(strings.TrimSpace(href)); err == nil {
					base = pageURL.ResolveReference(ref)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findBase(c)
		}
	}
	findBase(doc)

	seenLink := map[string]bool{}
	seenAsset := map[string]bool{}
	addLink := func(raw, rel string) {
		u := Resolve(base, raw)
		if u == "" || seenLink[u] {
			return
		}
		seenLink[u] = true
		out.Links = append(out.Links, u)
		if strings.Contains(strings.ToLower(rel), "nofollow") {
			out.NoFollow[u] = true
		}
	}
	addAsset := func(raw string) {
		u := Resolve(base, raw)
		if u == "" || seenAsset[u] {
			return
		}
		seenAsset[u] = true
		out.Assets = append(out.Assets, u)
		// The page itself carried this one. A bundle-scanned endpoint sets a
		// different source (the bundle) in parseJSBundles.
		if _, ok := out.AssetSource[u]; !ok {
			out.AssetSource[u] = pageURL.String()
		}
	}

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "title":
				if out.Title == "" {
					out.Title = strings.TrimSpace(textOf(n))
				}
			// Navigable: following these is equivalent to a click.
			case "a", "area":
				addLink(attr(n, "href"), attr(n, "rel"))
			case "frame", "iframe":
				addLink(attr(n, "src"), "")
			case "form":
				out.Forms = append(out.Forms, formOf(n, base, pageURL.String()))
			case "meta":
				// <meta http-equiv="refresh" content="0; url=/next">
				if strings.EqualFold(attr(n, "http-equiv"), "refresh") {
					if u := refreshURL(attr(n, "content")); u != "" {
						addLink(u, "")
						out.MetaRefresh = u
					}
				}
				// <meta name="generator" content="WordPress 6.4.2">
				if out.Generator == "" && strings.EqualFold(attr(n, "name"), "generator") {
					out.Generator = strings.TrimSpace(attr(n, "content"))
				}
			// Surface, not navigation: recorded because they describe the
			// application (a /static/app.js is where its endpoints live) but not
			// queued as pages.
			case "script":
				if src := attr(n, "src"); src != "" {
					addAsset(src)
				} else if maxJSBytes > 0 {
					body := textOf(n)
					if len(body) > maxJSBytes {
						body = body[:maxJSBytes]
					}
					for _, m := range jsURL.FindAllStringSubmatch(body, 200) {
						addAsset(m[1])
					}
				}
			case "link":
				// rel=stylesheet/icon/preload are assets; rel=canonical/alternate
				// name a PAGE.
				rel := strings.ToLower(attr(n, "rel"))
				href := attr(n, "href")
				if href == "" {
					break
				}
				if strings.Contains(rel, "canonical") || strings.Contains(rel, "alternate") {
					addLink(href, rel)
				} else {
					addAsset(href)
				}
			case "img", "source", "embed", "track", "audio", "video":
				addAsset(attr(n, "src"))
				if ss := attr(n, "srcset"); ss != "" {
					for _, part := range strings.Split(ss, ",") {
						if f := strings.Fields(strings.TrimSpace(part)); len(f) > 0 {
							addAsset(f[0])
						}
					}
				}
			case "object":
				addAsset(attr(n, "data"))
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out, nil
}

// addExtractedAsset appends an asset discovered AFTER HTML extraction (a URL
// scraped from a JavaScript bundle, or a request observed in headless mode) and
// records where it came from. Kept here beside the extractor because it maintains
// the same invariants addAsset does: de-duplicated by URL, source kept.
func addExtractedAsset(ex *extracted, u, source string) {
	if ex == nil || u == "" {
		return
	}
	for _, a := range ex.Assets {
		if a == u {
			return
		}
	}
	ex.Assets = append(ex.Assets, u)
	if ex.AssetSource == nil {
		ex.AssetSource = map[string]string{}
	}
	if _, ok := ex.AssetSource[u]; !ok {
		ex.AssetSource[u] = source
	}
}

// addExtractedLink queues a URL discovered after HTML extraction as a navigable
// page. De-duplicated against the links already found, so scanning two bundles
// that name the same endpoint adds it once.
func addExtractedLink(ex *extracted, u string) {
	if ex == nil || u == "" {
		return
	}
	for _, l := range ex.Links {
		if l == u {
			return
		}
	}
	ex.Links = append(ex.Links, u)
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func textOf(n *html.Node) string {
	var sb strings.Builder
	var rec func(*html.Node)
	rec = func(x *html.Node) {
		if x.Type == html.TextNode {
			sb.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			rec(c)
		}
	}
	rec(n)
	return sb.String()
}

// refreshURL pulls the target out of a meta-refresh content attribute. The
// format is loose in the wild: "5", "0;url=/x", "0; URL='/x'".
func refreshURL(content string) string {
	low := strings.ToLower(content)
	i := strings.Index(low, "url=")
	if i < 0 {
		return ""
	}
	v := strings.TrimSpace(content[i+4:])
	v = strings.Trim(v, `"'`)
	if j := strings.IndexAny(v, ";,"); j >= 0 {
		v = v[:j]
	}
	return strings.TrimSpace(v)
}

// formOf records a form's action, method and inputs. An empty action means "this
// page", which is why pageSelf is passed in — resolving "" against the base
// would otherwise silently produce the base, and a form posting to the base is
// not the same as a form posting to the current page.
func formOf(n *html.Node, base *url.URL, pageSelf string) Form {
	method := strings.ToUpper(strings.TrimSpace(attr(n, "method")))
	if method == "" {
		method = "GET"
	}
	action := strings.TrimSpace(attr(n, "action"))
	resolved := pageSelf
	if action != "" {
		if u := Resolve(base, action); u != "" {
			resolved = u
		}
	}
	f := Form{Page: pageSelf, Action: resolved, Method: method}

	var rec func(*html.Node)
	rec = func(x *html.Node) {
		if x.Type == html.ElementNode {
			switch x.Data {
			case "input":
				t := strings.ToLower(attr(x, "type"))
				if t == "" {
					t = "text"
				}
				name := attr(x, "name")
				if name != "" || t == "submit" {
					val := attr(x, "value")
					// A password's default value is not interesting and keeping
					// it would put a credential in a report.
					if t == "password" {
						val = ""
					}
					f.Fields = append(f.Fields, Field{Name: name, Type: t, Value: val})
				}
			case "textarea", "select":
				if name := attr(x, "name"); name != "" {
					f.Fields = append(f.Fields, Field{Name: name, Type: x.Data})
				}
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			rec(c)
		}
	}
	rec(n)
	return f
}
