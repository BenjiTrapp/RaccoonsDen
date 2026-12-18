package spider

// Duplicates, of which there are three different kinds. Conflating them is the
// usual mistake, and it is why "1732 collapsed as duplicates" could be true and
// still tell an operator nothing.
//
//	URL VARIANTS    Collapsed BEFORE fetching, by Fingerprint: same host, same
//	                path, same parameter NAMES. These were never requested, so
//	                there is nothing here to clean up — what was missing is the
//	                account of WHICH page absorbed how many, which is a counter
//	                per group rather than one number for the crawl.
//
//	IDENTICAL BODIES  Two URLs, byte-identical response. Not detected at all
//	                before this: both were fetched, both were reported, and a
//	                result over two mirrored hostnames looked twice as rich as
//	                the site is. Detected by hashing the bytes the parser is
//	                already streaming, so it costs no request and no copy.
//
//	ASSET VARIANTS  The same file behind a cachebuster — app.js?v=7 and
//	                app.js?v=8 — or the same path on a mirror host. Deduplicated
//	                only on the exact string before this, so each one counted.
//
// NOTHING IS DISCARDED. A byte-identical mirror under a second hostname is a
// FINDING: it is how staging copies, CDN origins and forgotten alternative
// hosts show up. Dropping it would delete the very thing the crawl is for, so
// the result groups and counts, and the console collapses the VIEW.

import (
	"net/url"
	"sort"
	"strings"
)

// DupGroup reports one group of URLs that were treated as the same page, and
// how many there were.
type DupGroup struct {
	Canonical string `json:"canonical"`
	Count     int    `json:"count"`
	// Sample holds a few of the collapsed URLs — enough to see WHAT varied
	// (a session id, a page number, a tracking parameter) without carrying
	// four hundred of them into every result.
	Sample []string `json:"sample,omitempty"`
}

// dupSampleMax caps how many collapsed URLs are kept per group.
const dupSampleMax = 3

// dupGroup is the live counter behind a fingerprint during a crawl.
type dupGroup struct {
	canonical string
	count     int
	sample    []string
}

func (g *dupGroup) add(raw string) {
	g.count++
	if len(g.sample) < dupSampleMax {
		g.sample = append(g.sample, raw)
	}
}

// topDupGroups returns the biggest groups, largest first, so a result can name
// the page that absorbed four hundred URLs instead of printing the total.
func topDupGroups(seen map[string]*dupGroup, n int) []DupGroup {
	out := make([]DupGroup, 0, len(seen))
	for _, g := range seen {
		if g == nil || g.count == 0 {
			continue
		}
		out = append(out, DupGroup{Canonical: g.canonical, Count: g.count, Sample: g.sample})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Canonical < out[j].Canonical
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// cachebusterParams are query parameters that identify a REVISION of the same
// file rather than different content. The list is deliberately short: every
// entry is a guess that two URLs are one file, and a wrong guess here hides a
// real asset. Anything not on it keeps its own identity.
var cachebusterParams = map[string]bool{
	"v": true, "ver": true, "_": true, "cb": true,
	"rev": true, "cachebust": true, "cachebuster": true, "nocache": true,
}

// assetGroupKey is the identity an asset is grouped BY. It is never stored in
// place of the URL: Result.Assets keeps exactly what the markup said, because
// the cachebuster is part of what the site actually serves and an operator
// fetching the "clean" URL may get something else.
func assetGroupKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	q := u.Query()
	var stripped bool
	for name := range q {
		if cachebusterParams[strings.ToLower(name)] {
			q.Del(name)
			stripped = true
		}
	}
	if !stripped {
		return raw
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// groupAssets buckets assets that are the same file behind different
// cachebusters. Only static-looking assets are grouped: "?v=2" on an endpoint
// may well select a different API, and merging those would be a claim about the
// target's routing that this crawl cannot make.
//
// It returns canonical → the other URLs in its group (never including the
// canonical itself), and the number of distinct files.
func groupAssets(assets []string) (map[string][]string, int) {
	byKey := make(map[string]string, len(assets))
	groups := map[string][]string{}
	unique := 0
	for _, a := range assets {
		if !looksLikeStaticAsset(a) {
			unique++
			continue
		}
		k := assetGroupKey(a)
		first, ok := byKey[k]
		if !ok {
			byKey[k] = a
			unique++
			continue
		}
		groups[first] = append(groups[first], a)
	}
	for k := range groups {
		sort.Strings(groups[k])
	}
	if len(groups) == 0 {
		return nil, unique
	}
	return groups, unique
}
