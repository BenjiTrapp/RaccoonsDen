package vulnintel

// endoflife.date API v1 client (https://endoflife.date/docs/api/v1/).
//
// Two calls: EOLProducts lists/filters the product catalogue (for the picker),
// and EOLCheck fetches one product's release cycles and — when a version is
// supplied — matches it to its cycle and renders an explicit support verdict
// (EOL / maintained / scheduled) plus whether a newer patch exists.

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// eolAPIBase is the endoflife.date API v1 root. A var (not const) so tests can
// point it at an httptest server.
var eolAPIBase = "https://endoflife.date/api/v1"

// EOLRelease is one release cycle of a product (v1 "releases[]" element,
// flattened — the nested latest{} is lifted onto Latest* fields).
type EOLRelease struct {
	Name         string `json:"name"`
	Label        string `json:"label,omitempty"`
	ReleaseDate  string `json:"releaseDate,omitempty"`
	IsLts        bool   `json:"isLts,omitempty"`
	IsMaintained bool   `json:"isMaintained"`
	IsEol        bool   `json:"isEol"`
	EolFrom      string `json:"eolFrom,omitempty"`
	IsEoas       bool   `json:"isEoas,omitempty"` // end of active support
	EoasFrom     string `json:"eoasFrom,omitempty"`
	LatestName   string `json:"latestName,omitempty"`
	LatestDate   string `json:"latestDate,omitempty"`
	LatestLink   string `json:"latestLink,omitempty"`
}

// EOLResult is the answer for one product(+version) lookup.
type EOLResult struct {
	Product     string       `json:"product"`
	Label       string       `json:"label,omitempty"`
	Category    string       `json:"category,omitempty"`
	Version     string       `json:"version,omitempty"`
	Matched     *EOLRelease  `json:"matched,omitempty"`
	Verdict     string       `json:"verdict"` // eol | maintained | scheduled | unknown
	Outdated    bool         `json:"outdated"`
	LatestPatch string       `json:"latestPatch,omitempty"`
	Link        string       `json:"link,omitempty"`
	Releases    []EOLRelease `json:"releases,omitempty"`
	ExploitHint string       `json:"exploitHint,omitempty"` // suggested exploit-search query
	Errors      []string     `json:"errors,omitempty"`
}

// EOLProduct is one catalogue entry.
type EOLProduct struct {
	Name     string `json:"name"`
	Label    string `json:"label,omitempty"`
	Category string `json:"category,omitempty"`
}

// EOLProducts returns the product catalogue, optionally filtered by a
// case-insensitive substring of the name/label. cap limits the returned slice.
func EOLProducts(ctx context.Context, c *http.Client, q string, cap int) ([]EOLProduct, error) {
	var body struct {
		Result []struct {
			Name     string   `json:"name"`
			Label    string   `json:"label"`
			Aliases  []string `json:"aliases"`
			Category string   `json:"category"`
		} `json:"result"`
	}
	if err := doJSON(ctx, c, http.MethodGet, eolAPIBase+"/products", nil, nil, &body); err != nil {
		return nil, err
	}
	q = strings.ToLower(strings.TrimSpace(q))
	if cap <= 0 {
		cap = 60
	}
	out := make([]EOLProduct, 0, cap)
	for _, p := range body.Result {
		if q != "" {
			hit := strings.Contains(strings.ToLower(p.Name), q) || strings.Contains(strings.ToLower(p.Label), q)
			for _, a := range p.Aliases {
				if strings.Contains(strings.ToLower(a), q) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		out = append(out, EOLProduct{Name: p.Name, Label: p.Label, Category: p.Category})
		if len(out) >= cap {
			break
		}
	}
	return out, nil
}

// EOLCheck fetches a product and, if version is non-empty, matches it to its
// release cycle and computes the support verdict.
func EOLCheck(ctx context.Context, c *http.Client, product, version string) *EOLResult {
	product = strings.ToLower(strings.TrimSpace(product))
	version = strings.TrimSpace(version)
	res := &EOLResult{Product: product, Version: version, Verdict: "unknown"}
	if product == "" {
		res.Errors = append(res.Errors, "product required (use the endoflife.date slug, e.g. nginx, ubuntu, python)")
		return res
	}

	var body struct {
		Result struct {
			Name     string `json:"name"`
			Label    string `json:"label"`
			Category string `json:"category"`
			Links    struct {
				HTML string `json:"html"`
			} `json:"links"`
			Releases []struct {
				Name         string `json:"name"`
				Label        string `json:"label"`
				ReleaseDate  string `json:"releaseDate"`
				IsLts        bool   `json:"isLts"`
				IsMaintained bool   `json:"isMaintained"`
				IsEol        bool   `json:"isEol"`
				EolFrom      string `json:"eolFrom"`
				IsEoas       bool   `json:"isEoas"`
				EoasFrom     string `json:"eoasFrom"`
				Latest       struct {
					Name string `json:"name"`
					Date string `json:"date"`
					Link string `json:"link"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := doJSON(ctx, c, http.MethodGet, eolAPIBase+"/products/"+url.PathEscape(product), nil, nil, &body); err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			res.Errors = append(res.Errors, "product \""+product+"\" not found on endoflife.date — check the exact slug (see the product picker)")
		} else {
			res.Errors = append(res.Errors, "endoflife.date: "+err.Error())
		}
		return res
	}
	res.Label = body.Result.Label
	res.Category = body.Result.Category
	res.Link = body.Result.Links.HTML
	for _, r := range body.Result.Releases {
		res.Releases = append(res.Releases, EOLRelease{
			Name: r.Name, Label: r.Label, ReleaseDate: r.ReleaseDate,
			IsLts: r.IsLts, IsMaintained: r.IsMaintained,
			IsEol: r.IsEol, EolFrom: r.EolFrom, IsEoas: r.IsEoas, EoasFrom: r.EoasFrom,
			LatestName: r.Latest.Name, LatestDate: r.Latest.Date, LatestLink: r.Latest.Link,
		})
	}
	if version == "" {
		return res // catalogue view: all cycles, no verdict
	}

	m := matchRelease(version, res.Releases)
	if m == nil {
		res.Errors = append(res.Errors, "version \""+version+"\" did not match any known release cycle of "+product)
		res.ExploitHint = product + " " + version
		return res
	}
	res.Matched = m
	res.LatestPatch = m.LatestName
	switch {
	case m.IsEol:
		res.Verdict = "eol"
	case m.EolFrom != "":
		res.Verdict = "scheduled" // known EOL date, not reached yet
	default:
		res.Verdict = "maintained"
	}
	if m.LatestName != "" && versionLess(version, m.LatestName) {
		res.Outdated = true
	}
	res.ExploitHint = product + " " + version
	return res
}

// matchRelease picks the release whose Name is the longest dotted-prefix of the
// version (so "1.24.0" matches cycle "1.24" over "1"), falling back to an exact
// name match. Returns nil if nothing matches.
func matchRelease(version string, releases []EOLRelease) *EOLRelease {
	var best *EOLRelease
	bestLen := -1
	for i := range releases {
		n := releases[i].Name
		if n == "" {
			continue
		}
		if version == n || strings.HasPrefix(version, n+".") {
			if len(n) > bestLen {
				bestLen = len(n)
				best = &releases[i]
			}
		}
	}
	return best
}

// versionLess reports whether dotted-numeric version a is older than b. Numeric
// components compare as integers; non-numeric suffixes fall back to string
// order for that component. Missing components count as 0 (so 1.24 < 1.24.1).
func versionLess(a, b string) bool {
	as, bs := splitVer(a), splitVer(b)
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xi, xerr := strconv.Atoi(x)
		yi, yerr := strconv.Atoi(y)
		if xerr == nil && yerr == nil {
			if xi != yi {
				return xi < yi
			}
			continue
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func splitVer(v string) []string {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(v), "v"))
	if v == "" {
		return nil
	}
	return strings.Split(v, ".")
}
