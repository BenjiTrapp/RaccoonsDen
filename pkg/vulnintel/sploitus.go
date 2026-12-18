package vulnintel

// sploitus.com search. The site exposes a JSON search endpoint (POST /search)
// that its own frontend calls; this reproduces that public request shape. Like
// exploit-db it is Cloudflare-fronted and may reject non-browser clients.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// sploitusURL is a var (not const) so tests can point it at an httptest server.
var sploitusURL = "https://sploitus.com/search"

// sploitusMarker matches the "# Field:" / "## <url>" comment markers sploitus
// splices into a single-line title (Exploit-DB header style). The first marker
// is where the concise headline ends and the detail dump begins.
var sploitusMarker = regexp.MustCompile(`\s#{1,2}\s`)

// splitSploitusEntry separates a sploitus result string into a concise headline
// (Title) and the full body (Detail). sploitus frequently returns the ENTIRE
// exploit header — Exploit-DB-style "# Field: value" comment lines plus a
// "## <source-url>" link — crammed onto one line as the title, which renders as
// an unreadable wall of text. We keep the human headline as Title and hand the
// raw remainder to the UI as Detail (rendered there as a readable field list).
// A title without that structure is returned unchanged (detail empty).
func splitSploitusEntry(raw string) (title, detail string) {
	raw = strings.TrimSpace(raw)
	loc := sploitusMarker.FindStringIndex(raw)
	if loc == nil {
		return raw, ""
	}
	title = strings.TrimSpace(raw[:loc[0]])
	detail = strings.TrimSpace(raw[loc[0]:]) // keep the leading marker; the UI splitter handles it
	// Cap a pathological headline (e.g. no clear break) for list sanity.
	if len([]rune(title)) > 180 {
		title = strings.TrimSpace(string([]rune(title)[:180])) + "…"
	}
	detail = boundDetail(detail)
	return title, detail
}

// boundDetail caps a body/detail blob so a full source-code paste cannot bloat
// the payload or the UI. sploitus returns whole exploit dumps (thousands of
// bytes) in its "source" field.
func boundDetail(s string) string {
	const maxDetail = 8000
	s = strings.TrimSpace(s)
	if len(s) > maxDetail {
		s = strings.TrimSpace(s[:maxDetail]) + " …[truncated]"
	}
	return s
}

func searchSploitus(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	sortMode := "default"
	if strings.ToLower(opts.Sort) == "date" {
		sortMode = "date"
	}
	// sploitus splits its index into "exploits" and "tools"; map the shared
	// type filter (only "tools" is meaningful here).
	kind := "exploits"
	if strings.ToLower(opts.Type) == "tools" {
		kind = "tools"
	}
	reqBody, _ := json.Marshal(map[string]interface{}{
		"type":   kind,
		"sort":   sortMode,
		"query":  opts.Query,
		"title":  false,
		"offset": 0,
	})
	hdr := map[string]string{
		"Content-Type": "application/json",
		"Origin":       "https://sploitus.com",
		"Referer":      "https://sploitus.com/",
	}
	// sploitus field semantics (verified against the live endpoint):
	//   title       — concise headline ("CentOS-WebPanel")
	//   type        — upstream origin (github / exploitdb / exploitpack / …)
	//   source      — the FULL exploit body/dump (thousands of bytes, the "wall")
	//   description — a short summary
	//   cve_list    — parsed CVEs (authoritative when present)
	var body struct {
		Exploits []struct {
			ID          string   `json:"id"`
			Href        string   `json:"href"`
			Title       string   `json:"title"`
			Type        string   `json:"type"` // upstream origin, not "exploit"/"tool"
			Published   string   `json:"published"`
			Source      string   `json:"source"` // full body dump
			Description string   `json:"description"`
			Score       float64  `json:"score"`
			CVEList     []string `json:"cve_list"`
			CVEString   string   `json:"cve_string"`
		} `json:"exploits"`
	}
	if err := doJSON(ctx, opts.HTTPClient, http.MethodPost, sploitusURL, bytes.NewReader(reqBody), hdr, &body); err != nil {
		return nil, err
	}
	var out []Exploit
	for _, x := range body.Exploits {
		// Prefer the concise title; if sploitus left it empty, carve a headline
		// out of the body dump instead of showing the whole wall.
		title := strings.TrimSpace(x.Title)
		if title == "" {
			title, _ = splitSploitusEntry(x.Source)
		}
		// The wall belongs in Detail (folded behind a disclosure in the UI),
		// NOT in Author — dumping it there rendered it inline as the meta line.
		detail := boundDetail(x.Source)
		cves := x.CVEList
		if len(cves) == 0 {
			cves = findCVEs(x.CVEString + " " + title + " " + detail + " " + x.ID)
		}
		// A short description is a useful meta line, but drop it when it merely
		// echoes the title (avoids a redundant line under the headline).
		note := boundNote(x.Description)
		if strings.EqualFold(note, title) {
			note = ""
		}
		e := Exploit{
			Source:    "sploitus",
			ID:        x.ID,
			Title:     title,
			URL:       x.Href,
			Type:      x.Type, // upstream origin — shown as a tag
			Published: x.Published,
			Score:     x.Score,
			Note:      note,
			Detail:    detail,
			CVEs:      cves,
		}
		out = append(out, e)
		if len(out) >= opts.Limit {
			break
		}
	}
	return out, nil
}

// boundNote keeps the short sploitus "description" to a single readable meta
// line (empty if it is just a truncated echo of the body).
func boundNote(s string) string {
	s = strings.TrimSpace(s)
	if len([]rune(s)) > 160 {
		s = strings.TrimSpace(string([]rune(s)[:160])) + "…"
	}
	return s
}
