// Package intelfeed is a threat-intelligence feed reader with its own encrypted
// SQLite corpus: public advisory/news feeds in, operator keyword matches out.
//
// WHY A CLEAN-ROOM IMPLEMENTATION. The shape is inspired by
// LuemmelSec/Threat-Intel-Nom-Nom — feeds, keywords with criticality, alerts.
// None of its code or data is reused, for two reasons, and the first one is
// decisive:
//
//  1. THAT REPOSITORY CARRIES NO LICENSE. Without one, the default is "all
//     rights reserved": copying its source, its schema or its curated feed list
//     into a GPL-3.0 project is not something a missing LICENSE file permits.
//     So this is the concept, implemented here, with a default feed list chosen
//     from sources this file names and a schema written for this store.
//  2. IT IS SEVEN CONTAINERS. FastAPI, PostgreSQL, Redis, Celery worker, Celery
//     beat, a Tor proxy and a React dev server. This framework is two static Go
//     binaries; adding a docker-compose stack to read RSS would be the largest
//     dependency in the tree for the smallest feature.
//
// WHAT IS DELIBERATELY NOT REPRODUCED.
//
//   - NO TOR / .onion SOURCES. TINN ships a Tor proxy container to reach dark-web
//     forums. This package takes an optional SOCKS5 proxy instead, so an operator
//     who already runs Tor — or who wants the fetch to leave from a mesh exit
//     rather than from their own address — can point it there. Shipping the proxy
//     is infrastructure; pointing at one is a flag.
//   - NO BACKGROUND SCHEDULER BY DEFAULT. Celery Beat polls on a timer. Here a
//     refresh is something the operator asks for, with an opt-in interval, for
//     the reason the rest of this framework gives: a tool that reaches out to
//     thirty sites on its own produces traffic nobody decided to produce.
//   - NO NOTIFICATION FAN-OUT (Teams/Slack/webhooks). An alert that leaves the
//     console takes the operator's watch list with it.
//
// THE PROPERTY THAT MATTERS FOR OPSEC. Matching is LOCAL. A feed fetch reveals
// only that this host read a public feed; the keywords — which are intelligence
// about what the operation cares about — never leave the machine. They do get
// persisted, which is why the corpus is encrypted with the same adiantum VFS the
// engagement store uses: the feed content is public, the watch list is not.
package intelfeed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ErrNotAvailable mirrors pkg/store: a build made with the "nosqlite" tag reports
// this rather than failing in a way a caller cannot tell from a corrupt corpus.
// It lives here, untagged, so both builds can compare against it.
var ErrNotAvailable = errors.New("intelfeed: sqlite not available in this build")

// Criticality is an operator's own ranking of a keyword, carried onto its
// alerts. It is NOT a severity: nothing here reads CVSS, and a "critical"
// keyword matching a news headline is still a headline.
type Criticality string

const (
	CritLow      Criticality = "low"
	CritMedium   Criticality = "medium"
	CritHigh     Criticality = "high"
	CritCritical Criticality = "critical"
)

func (c Criticality) Valid() bool {
	switch c {
	case CritLow, CritMedium, CritHigh, CritCritical:
		return true
	}
	return false
}

// rank orders criticality for sorting; unknown sorts last.
func (c Criticality) rank() int {
	switch c {
	case CritCritical:
		return 0
	case CritHigh:
		return 1
	case CritMedium:
		return 2
	case CritLow:
		return 3
	}
	return 4
}

// Kind is the wire format of a feed.
type Kind string

const (
	KindRSS  Kind = "rss"  // RSS 2.0 (<rss><channel><item>)
	KindAtom Kind = "atom" // Atom 1.0 (<feed><entry>)
	KindJSON Kind = "json" // JSON Feed 1.1, or a flat JSON array of objects
	KindAuto Kind = "auto" // sniff from the body — what the UI uses by default
)

// Feed is one source.
type Feed struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Kind     Kind   `json:"kind"`
	Category string `json:"category"`
	Enabled  bool   `json:"enabled"`

	// Conditional-GET state. Keeping it is not only politeness: a 304 is one
	// request with no body, which is both faster and quieter than re-reading a
	// 400 KB advisory index every refresh.
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`

	LastFetch  time.Time `json:"last_fetch"`
	LastStatus string    `json:"last_status"`
	ItemCount  int       `json:"item_count"`
}

// Item is one entry from a feed, after parsing.
type Item struct {
	ID      string `json:"id"` // content hash — see ItemID
	FeedID  string `json:"feed_id"`
	Title   string `json:"title"`
	Link    string `json:"link"`
	Summary string `json:"summary"`
	Author  string `json:"author,omitempty"`

	// Published is what the feed CLAIMS. Feeds lie about this — republished
	// items get today's date, some sources omit it entirely — so FirstSeen is
	// recorded separately and is the only timestamp this package trusts.
	Published time.Time `json:"published"`
	FirstSeen time.Time `json:"first_seen"`
}

// ItemID is the dedupe key: a hash over the identity of an entry, not over its
// body. Feeds re-send the same entry with an edited summary, a tracking
// parameter appended to the link, or a fresh date; hashing the whole thing would
// make every refresh look like news.
func ItemID(feedID, link, title string) string {
	h := sha256.Sum256([]byte(feedID + "\x00" + canonLink(link) + "\x00" + strings.TrimSpace(title)))
	return hex.EncodeToString(h[:12])
}

// canonLink strips the tracking parameters that make the same article arrive
// twice (utm_*, feedburner's bits), lowercases the host and drops a fragment.
func canonLink(link string) string {
	link = strings.TrimSpace(link)
	if i := strings.IndexByte(link, '#'); i >= 0 {
		link = link[:i]
	}
	if i := strings.IndexByte(link, '?'); i >= 0 {
		base, query := link[:i], link[i+1:]
		var keep []string
		for _, kv := range strings.Split(query, "&") {
			k := strings.ToLower(kv)
			if strings.HasPrefix(k, "utm_") || strings.HasPrefix(k, "mc_") ||
				strings.HasPrefix(k, "fbclid") || strings.HasPrefix(k, "gclid") {
				continue
			}
			if kv != "" {
				keep = append(keep, kv)
			}
		}
		if len(keep) == 0 {
			link = base
		} else {
			link = base + "?" + strings.Join(keep, "&")
		}
	}
	return strings.ToLower(strings.TrimSuffix(link, "/"))
}

// Keyword is one watch term.
type Keyword struct {
	ID    string      `json:"id"`
	Term  string      `json:"term"`
	Crit  Criticality `json:"criticality"`
	Regex bool        `json:"regex"`
	// WholeWord avoids the classic false-positive mill: "ESX" matching
	// "ESXi" is wanted, but "AD" matching "ADVISORY", "GRADUAL" and "READ" is
	// not. Non-regex terms default to whole-word matching for that reason.
	WholeWord bool   `json:"whole_word"`
	Enabled   bool   `json:"enabled"`
	Note      string `json:"note,omitempty"`

	re *regexp.Regexp // compiled on first use
}

// Alert is a keyword that matched an item.
type Alert struct {
	ID        string      `json:"id"`
	ItemID    string      `json:"item_id"`
	KeywordID string      `json:"keyword_id"`
	Term      string      `json:"term"`
	Crit      Criticality `json:"criticality"`
	// Where names the field the match was found in, and Snippet shows it in
	// context — an alert an operator cannot judge without opening the link is an
	// alert they will stop reading.
	Where   string    `json:"where"`
	Snippet string    `json:"snippet"`
	Created time.Time `json:"created"`
	Acked   bool      `json:"acked"`

	// Denormalised for display, filled by the DB read path.
	ItemTitle string `json:"item_title,omitempty"`
	ItemLink  string `json:"item_link,omitempty"`
	FeedName  string `json:"feed_name,omitempty"`
}

// compile builds the matcher for a keyword. An invalid regex is reported rather
// than silently never matching, which is the failure mode of a watch list that
// quietly stops working.
func (k *Keyword) compile() error {
	if k.re != nil {
		return nil
	}
	pat := k.Term
	if !k.Regex {
		pat = regexp.QuoteMeta(k.Term)
		if k.WholeWord {
			pat = `\b` + pat + `\b`
		}
	}
	re, err := regexp.Compile(`(?i)` + pat)
	if err != nil {
		return err
	}
	k.re = re
	return nil
}

// Match runs the keyword list over one item and returns the alerts it produces.
//
// ONE ALERT PER KEYWORD PER ITEM, not per occurrence: a keyword appearing eight
// times in one advisory is one finding, and eight rows would bury the next item.
func Match(item Item, keywords []Keyword, now time.Time) ([]Alert, error) {
	var out []Alert
	var firstErr error
	fields := []struct {
		where string
		text  string
	}{
		{"title", item.Title},
		{"summary", item.Summary},
		{"link", item.Link},
	}
	for i := range keywords {
		k := &keywords[i]
		if !k.Enabled {
			continue
		}
		if err := k.compile(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, f := range fields {
			loc := k.re.FindStringIndex(f.text)
			if loc == nil {
				continue
			}
			out = append(out, Alert{
				ID:        alertID(item.ID, k.ID),
				ItemID:    item.ID,
				KeywordID: k.ID,
				Term:      k.Term,
				Crit:      k.Crit,
				Where:     f.where,
				Snippet:   snippet(f.text, loc[0], loc[1]),
				Created:   now,
			})
			break // first field that matches is enough
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Crit.rank() < out[j].Crit.rank() })
	return out, firstErr
}

func alertID(itemID, keywordID string) string {
	h := sha256.Sum256([]byte(itemID + "\x00" + keywordID))
	return hex.EncodeToString(h[:12])
}

// snippet returns the match with a window of context, on rune boundaries.
func snippet(text string, from, to int) string {
	const pad = 90
	lo, hi := from-pad, to+pad
	if lo < 0 {
		lo = 0
	}
	if hi > len(text) {
		hi = len(text)
	}
	s := strings.TrimSpace(collapseSpace(text[lo:hi]))
	if lo > 0 {
		s = "…" + s
	}
	if hi < len(text) {
		s += "…"
	}
	return strings.ToValidUTF8(s, "")
}

var spaceRE = regexp.MustCompile(`\s+`)

func collapseSpace(s string) string { return spaceRE.ReplaceAllString(s, " ") }

// Stats is the corpus at a glance. Untagged, because the nosqlite stub returns one too.
type Stats struct {
	Feeds        int       `json:"feeds"`
	FeedsEnabled int       `json:"feeds_enabled"`
	Items        int       `json:"items"`
	Keywords     int       `json:"keywords"`
	Alerts       int       `json:"alerts"`
	AlertsOpen   int       `json:"alerts_open"`
	NewestItem   time.Time `json:"newest_item"`
	Path         string    `json:"path"`
}

// Summary is what one refresh did — per feed, so a source that is failing is
// visible rather than averaged away.
type Summary struct {
	Started   time.Time     `json:"started"`
	Took      string        `json:"took"`
	Results   []FetchResult `json:"results"`
	NewItems  int           `json:"new_items"`
	NewAlerts int           `json:"new_alerts"`
	Fetched   int           `json:"fetched"`
	Failed    int           `json:"failed"`
	NotMod    int           `json:"not_modified"`
	// Warnings carries problems that are not per-feed: an uncompilable keyword,
	// a store error on one batch. They are surfaced, not swallowed.
	Warnings []string `json:"warnings,omitempty"`
}

// RefreshOpts controls one refresh.
type RefreshOpts struct {
	// Only restricts the run to one feed id ("" = every enabled feed).
	Only string
	// Parallel is the fetch window; 0 selects a deliberately small default.
	Parallel int
}
