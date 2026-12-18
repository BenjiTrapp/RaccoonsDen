package intelfeed

// Feed parsing: RSS 2.0, Atom 1.0 and JSON Feed, with the format SNIFFED from
// the body rather than trusted from a configuration field — a source that
// switches from RSS to Atom, or serves Atom from a ".rss" URL, is common enough
// that believing the label means losing the feed silently.

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"
)

// ── RSS 2.0 ────────────────────────────────────────────────────────────────

type rssDoc struct {
	XMLName xml.Name `xml:"rss"`
	Channel struct {
		Title string `xml:"title"`
		Items []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			GUID        string `xml:"guid"`
			Description string `xml:"description"`
			Encoded     string `xml:"encoded"` // content:encoded
			PubDate     string `xml:"pubDate"`
			Date        string `xml:"date"`    // dc:date
			Creator     string `xml:"creator"` // dc:creator
			Author      string `xml:"author"`
		} `xml:"item"`
	} `xml:"channel"`
}

// ── RSS 1.0 (RDF) ──────────────────────────────────────────────────────────
//
// Still in use — JPCERT/CC publishes it, and the shape is different enough to
// break a parser written only for RSS 2.0: the root is <rdf:RDF>, and <item>
// elements are SIBLINGS of <channel> rather than children of it. Probing JPCERT
// is what surfaced this ("expected element type <rss> but have <RDF>").

type rdfDoc struct {
	XMLName xml.Name `xml:"RDF"`
	Channel struct {
		Title string `xml:"title"`
	} `xml:"channel"`
	Items []struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		Description string `xml:"description"`
		Date        string `xml:"date"`    // dc:date
		Creator     string `xml:"creator"` // dc:creator
	} `xml:"item"`
}

func parseRDF(feedID string, body []byte) ([]Item, error) {
	var doc rdfDoc
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("rss1.0/rdf: %w", err)
	}
	out := make([]Item, 0, len(doc.Items))
	for _, it := range doc.Items {
		out = append(out, newItem(feedID, it.Title, it.Link, it.Description, it.Creator, it.Date))
	}
	return out, nil
}

// ── Atom 1.0 ───────────────────────────────────────────────────────────────

type atomDoc struct {
	XMLName xml.Name `xml:"feed"`
	Title   string   `xml:"title"`
	Entries []struct {
		Title string `xml:"title"`
		Links []struct {
			Href string `xml:"href,attr"`
			Rel  string `xml:"rel,attr"`
			Type string `xml:"type,attr"`
		} `xml:"link"`
		ID        string `xml:"id"`
		Summary   string `xml:"summary"`
		Content   string `xml:"content"`
		Updated   string `xml:"updated"`
		Published string `xml:"published"`
		Author    struct {
			Name string `xml:"name"`
		} `xml:"author"`
	} `xml:"entry"`
}

// ── JSON Feed 1.1, plus the flat-array shape several vendor endpoints use ──

type jsonFeedDoc struct {
	Title string `json:"title"`
	Items []struct {
		ID            string `json:"id"`
		URL           string `json:"url"`
		ExternalURL   string `json:"external_url"`
		Title         string `json:"title"`
		Summary       string `json:"summary"`
		ContentText   string `json:"content_text"`
		ContentHTML   string `json:"content_html"`
		DatePublished string `json:"date_published"`
		DateModified  string `json:"date_modified"`
		Author        struct {
			Name string `json:"name"`
		} `json:"author"`
	} `json:"items"`
}

// SniffKind guesses the format from the first bytes of the body.
func SniffKind(body []byte) Kind {
	head := strings.TrimLeft(string(trimBOM(body)), " \t\r\n")
	if len(head) > 2048 {
		head = head[:2048]
	}
	switch {
	case strings.HasPrefix(head, "{"), strings.HasPrefix(head, "["):
		return KindJSON
	case strings.Contains(head, "<rss"), strings.Contains(head, "<rdf:RDF"):
		return KindRSS
	case strings.Contains(head, "<feed"):
		return KindAtom
	}
	return KindAuto
}

func trimBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

// Parse turns a feed body into items. feedID is needed because an item's
// identity is scoped to its source: two feeds carrying the same article are two
// items, so that disabling one feed does not silently remove the other's history.
func Parse(feedID string, body []byte, hint Kind) ([]Item, Kind, error) {
	body = trimBOM(body)
	kind := hint
	if kind == "" || kind == KindAuto {
		kind = SniffKind(body)
	}
	var items []Item
	var err error
	switch kind {
	case KindJSON:
		items, err = parseJSON(feedID, body)
	case KindAtom:
		items, err = parseAtom(feedID, body)
	case KindRSS:
		items, err = parseRSS(feedID, body)
	default:
		// Last resort: try all three before giving up, so a feed served with a
		// surprising content type is not lost. The error names what was tried.
		if items, err = parseRSS(feedID, body); err == nil && len(items) > 0 {
			return items, KindRSS, nil
		}
		if items, err = parseAtom(feedID, body); err == nil && len(items) > 0 {
			return items, KindAtom, nil
		}
		if items, err = parseJSON(feedID, body); err == nil && len(items) > 0 {
			return items, KindJSON, nil
		}
		return nil, KindAuto, fmt.Errorf("not RSS, Atom or JSON (first bytes: %q)",
			firstRunes(string(body), 60))
	}
	if err != nil {
		return nil, kind, err
	}
	return items, kind, nil
}

func parseRSS(feedID string, body []byte) ([]Item, error) {
	var doc rssDoc
	if err := xml.Unmarshal(body, &doc); err != nil {
		// RSS 1.0 has an <rdf:RDF> root, which the RSS 2.0 struct refuses by
		// name ("expected element type <rss> but have <RDF>"). Try it before
		// giving up rather than reporting the source as unparseable.
		if items, rerr := parseRDF(feedID, body); rerr == nil && len(items) > 0 {
			return items, nil
		}
		return nil, fmt.Errorf("rss: %w", err)
	}
	out := make([]Item, 0, len(doc.Channel.Items))
	for _, it := range doc.Channel.Items {
		link := strings.TrimSpace(it.Link)
		if link == "" && strings.HasPrefix(it.GUID, "http") {
			link = it.GUID
		}
		summary := it.Description
		if strings.TrimSpace(summary) == "" {
			summary = it.Encoded
		}
		author := firstNonEmpty(it.Creator, it.Author)
		out = append(out, newItem(feedID, it.Title, link, summary, author,
			firstNonEmpty(it.PubDate, it.Date)))
	}
	return out, nil
}

func parseAtom(feedID string, body []byte) ([]Item, error) {
	var doc atomDoc
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("atom: %w", err)
	}
	out := make([]Item, 0, len(doc.Entries))
	for _, e := range doc.Entries {
		// rel="alternate" is the article; rel="self"/"edit" are not. Blogspot
		// and several advisory feeds ship four links per entry.
		link := ""
		for _, l := range e.Links {
			if l.Rel == "alternate" || l.Rel == "" {
				link = l.Href
				break
			}
		}
		if link == "" && len(e.Links) > 0 {
			link = e.Links[0].Href
		}
		if link == "" && strings.HasPrefix(e.ID, "http") {
			link = e.ID
		}
		summary := firstNonEmpty(e.Summary, e.Content)
		out = append(out, newItem(feedID, e.Title, link, summary, e.Author.Name,
			firstNonEmpty(e.Published, e.Updated)))
	}
	return out, nil
}

func parseJSON(feedID string, body []byte) ([]Item, error) {
	var doc jsonFeedDoc
	if err := json.Unmarshal(body, &doc); err == nil && len(doc.Items) > 0 {
		out := make([]Item, 0, len(doc.Items))
		for _, it := range doc.Items {
			out = append(out, newItem(feedID, it.Title,
				firstNonEmpty(it.URL, it.ExternalURL),
				firstNonEmpty(it.Summary, it.ContentText, it.ContentHTML),
				it.Author.Name,
				firstNonEmpty(it.DatePublished, it.DateModified)))
		}
		return out, nil
	}

	// A flat array of objects, or an object wrapping one — the shape several
	// vulnerability endpoints use (CISA KEV among them). Fields are taken by a
	// list of likely names rather than one fixed schema, and anything without a
	// usable title is skipped instead of producing an empty row.
	var generic []map[string]any
	if err := json.Unmarshal(body, &generic); err != nil {
		var wrapper map[string]any
		if err2 := json.Unmarshal(body, &wrapper); err2 != nil {
			return nil, fmt.Errorf("json: %w", err)
		}
		for _, v := range wrapper {
			if arr, ok := v.([]any); ok {
				for _, e := range arr {
					if m, ok := e.(map[string]any); ok {
						generic = append(generic, m)
					}
				}
			}
		}
		if len(generic) == 0 {
			return nil, fmt.Errorf("json: no array of objects found")
		}
	}
	out := make([]Item, 0, len(generic))
	for _, m := range generic {
		// These names are not guesses: they are the fields the endpoints in the
		// default set actually ship. CISA KEV uses cveID/vulnerabilityName;
		// ransomware.live's recentvictims uses victim/group; ransomwatch uses
		// post_title/group_name. A JSON endpoint almost never uses JSON Feed's
		// own field names.
		title := pickString(m, "title", "cveID", "vulnerabilityName", "post_title",
			"victim", "name", "id", "summary")
		if strings.TrimSpace(title) == "" {
			continue
		}
		link := pickString(m, "url", "link", "claim_url", "post_url", "reference",
			"notes", "externalUrl")
		summary := pickString(m, "shortDescription", "description", "summary",
			"requiredAction", "content_text", "notes", "activity")
		date := pickString(m, "dateAdded", "date_published", "published", "pubDate",
			"discovered", "attackdate", "dueDate", "modified")
		author := pickString(m, "vendorProject", "vendor", "group", "group_name",
			"author", "source")
		out = append(out, newItem(feedID, title, link, summary, author, date))
	}
	return out, nil
}

func newItem(feedID, title, link, summary, author, date string) Item {
	title = cleanText(title)
	summary = cleanText(summary)
	return Item{
		ID:        ItemID(feedID, link, title),
		FeedID:    feedID,
		Title:     title,
		Link:      strings.TrimSpace(link),
		Summary:   summary,
		Author:    cleanText(author),
		Published: parseTime(date),
	}
}

// No repeat bound: Go's regexp is RE2, so there is no backtracking to guard
// against — and {1,2000} is above its own repeat limit of 1000, which panics at
// package init. A bound added "for safety" that crashes the binary is worse than
// the unbounded pattern it replaced.
var tagRE = regexp.MustCompile(`<[^>]*>`)

// cleanText strips markup and decodes entities, because keyword matching over
// raw HTML both misses matches (a term split by a <b>) and invents them (a term
// appearing inside an attribute or a tracking URL).
func cleanText(s string) string {
	s = tagRE.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = collapseSpace(s)
	return strings.ToValidUTF8(strings.TrimSpace(s), "")
}

// timeLayouts covers what feeds actually send, which is not only RFC 1123.
var timeLayouts = []string{
	time.RFC1123Z, time.RFC1123, time.RFC3339, time.RFC3339Nano, time.RFC822Z, time.RFC822,
	"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST",
	"2006-01-02T15:04:05Z0700", "2006-01-02 15:04:05", "2006-01-02",
}

// parseTime returns the zero time when a feed's date is unusable, and callers
// fall back to FirstSeen. Inventing time.Now() here would make an undated item
// look like breaking news on every refresh.
func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch s := v.(type) {
			case string:
				if strings.TrimSpace(s) != "" {
					return s
				}
			case float64:
				return fmt.Sprintf("%v", s)
			}
		}
	}
	return ""
}

func firstRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
