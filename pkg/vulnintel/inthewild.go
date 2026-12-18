package vulnintel

// inthewild.io — exploited-in-the-wild intelligence. The public API is CVE-keyed
// (GET /api/vuln/{cve}); it returns two record sets for a CVE: published
// exploits and observed real-world exploitation ("use cases", the KEV-style
// signal). That real-world-exploitation flag is inthewild's unique value over
// the other sources, so a hit is worth flagging in triage.
//
// Because the endpoint is CVE-keyed there is no keyword search: a non-CVE query
// returns an honest error rather than a silent empty list. Keyless.
//
// HONESTY: this parser is compile-verified, not live-verified — inthewild.io was
// unreachable from the build host at authoring time (connection timeout), so the
// field mapping follows the documented API shape and parses the timestamp field
// defensively (timeStamp / timeAdded / dateAdded). If the live shape differs, the
// per-source error path surfaces it rather than corrupting the merged results.

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

var inTheWildBase = "https://inthewild.io/api"

// itwRef is one exploit or use-case record. Timestamp field name varies across
// the feed's history, so all known spellings are captured and coalesced.
type itwRef struct {
	ReferenceURL string `json:"referenceURL"`
	SourceID     string `json:"sourceID"`
	Description  string `json:"description"`
	TimeStamp    string `json:"timeStamp"`
	TimeAdded    string `json:"timeAdded"`
	DateAdded    string `json:"dateAdded"`
}

func (r itwRef) when() string {
	for _, t := range []string{r.TimeStamp, r.TimeAdded, r.DateAdded} {
		if t = strings.TrimSpace(t); t != "" {
			return t
		}
	}
	return ""
}

func searchInTheWild(ctx context.Context, opts ExploitOptions) ([]Exploit, error) {
	if !isCVE(opts.Query) {
		return nil, errNotCVE
	}
	cve := strings.ToUpper(strings.TrimSpace(opts.Query))

	var body struct {
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Exploits    []itwRef `json:"exploits"`
		UseCases    []itwRef `json:"useCases"`
	}
	if err := doJSON(ctx, opts.HTTPClient, http.MethodGet, inTheWildBase+"/vuln/"+url.PathEscape(cve), nil, nil, &body); err != nil {
		return nil, err
	}

	var out []Exploit
	// Published exploit references.
	for _, e := range body.Exploits {
		if e.ReferenceURL == "" {
			continue
		}
		title := e.Description
		if title == "" {
			title = "Exploit reference (" + refHost(e.ReferenceURL) + ")"
		}
		out = append(out, Exploit{
			Source:    "inthewild",
			ID:        firstNonEmpty(e.SourceID, e.ReferenceURL),
			Title:     truncate(title, 200),
			URL:       e.ReferenceURL,
			Type:      "exploit",
			Author:    e.SourceID,
			Published: e.when(),
			CVEs:      []string{cve},
		})
		if len(out) >= opts.Limit {
			return out, nil
		}
	}
	// Real-world exploitation observations — the distinguishing signal.
	for _, u := range body.UseCases {
		title := "Exploited in the wild"
		if u.Description != "" {
			title += ": " + truncate(u.Description, 180)
		}
		out = append(out, Exploit{
			Source:    "inthewild",
			ID:        firstNonEmpty(u.SourceID, u.ReferenceURL, cve+"-itw"),
			Title:     title,
			URL:       u.ReferenceURL,
			Type:      "in-the-wild",
			Author:    u.SourceID,
			Published: u.when(),
			CVEs:      []string{cve},
		})
		if len(out) >= opts.Limit {
			break
		}
	}
	return out, nil
}

func refHost(u string) string {
	if p, err := url.Parse(u); err == nil && p.Host != "" {
		return p.Host
	}
	return "link"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
