//go:build !nosqlite

package intelfeed

// Refresh: fetch the enabled feeds, store what is new, match the watch list over
// ONLY the new items, persist the alerts.
//
// THE ORDER IS THE DESIGN. Store first, then match the stored-new set — not
// match-then-store. Matching the whole corpus on every refresh would re-raise
// every alert the operator already acknowledged, and matching before storing
// would raise alerts for items that failed to persist.
//
// CONCURRENCY IS BOUNDED AND LOW. Thirteen simultaneous TLS handshakes from one
// address is a recognisable burst; a small window spreads it, costs a few
// seconds, and keeps one slow source from holding up the rest.

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Refresh runs a full cycle. It returns a Summary even on partial failure,
// because "four sources answered, one is 404 and one timed out" is the useful
// answer, not an error.
func Refresh(ctx context.Context, db *DB, c *Client, opts RefreshOpts) (Summary, error) {
	start := time.Now()
	sum := Summary{Started: start.UTC()}

	feeds, err := db.Feeds()
	if err != nil {
		return sum, err
	}
	keywords, err := db.Keywords()
	if err != nil {
		return sum, err
	}

	var todo []Feed
	for _, f := range feeds {
		if opts.Only != "" && f.ID != opts.Only {
			continue
		}
		if opts.Only == "" && !f.Enabled {
			continue
		}
		todo = append(todo, f)
	}

	par := opts.Parallel
	if par <= 0 {
		par = 4
	}
	if par > len(todo) {
		par = len(todo)
	}
	if par < 1 {
		par = 1
	}

	results := make([]FetchResult, len(todo))
	var wg sync.WaitGroup
	gate := make(chan struct{}, par)
	for i, f := range todo {
		wg.Add(1)
		go func(i int, f Feed) {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			results[i] = c.Fetch(ctx, f)
		}(i, f)
	}
	wg.Wait()

	// Persist serially: one connection, and the order of writes should be
	// deterministic so a crash mid-refresh leaves a comprehensible corpus.
	for i := range results {
		r := &results[i]
		if err := db.SaveFetchState(r.Feed); err != nil {
			sum.Warnings = append(sum.Warnings, "saving feed state for "+r.Feed.Name+": "+err.Error())
		}
		switch {
		case r.Status == "not-modified":
			sum.NotMod++
			continue
		case r.Status != "ok" && !isSoftOK(r.Status):
			sum.Failed++
			continue
		}
		sum.Fetched++

		fresh, err := db.PutItems(r.Items, time.Now())
		if err != nil {
			sum.Warnings = append(sum.Warnings, "storing items from "+r.Feed.Name+": "+err.Error())
			continue
		}
		sum.NewItems += len(fresh)

		var alerts []Alert
		for _, it := range fresh {
			as, err := Match(it, keywords, time.Now())
			if err != nil {
				// One bad pattern must not silence the rest of the watch list.
				sum.Warnings = append(sum.Warnings, "keyword: "+err.Error())
			}
			alerts = append(alerts, as...)
		}
		if len(alerts) > 0 {
			n, err := db.PutAlerts(alerts)
			if err != nil {
				sum.Warnings = append(sum.Warnings, "storing alerts: "+err.Error())
			}
			sum.NewAlerts += n
		}
	}

	sum.Results = results
	sort.SliceStable(sum.Results, func(i, j int) bool {
		// Failures first: the list is read to find out what is broken.
		fi, fj := sum.Results[i].Status != "ok", sum.Results[j].Status != "ok"
		if fi != fj {
			return fi
		}
		return sum.Results[i].Feed.Name < sum.Results[j].Feed.Name
	})
	sum.Warnings = dedupe(sum.Warnings)
	sum.Took = time.Since(start).Round(time.Millisecond).String()
	return sum, nil
}

// isSoftOK accepts the "ok (0 items …)" status: the fetch worked, the source had
// nothing. It is reported as a per-feed note rather than counted as a failure.
func isSoftOK(status string) bool {
	return len(status) >= 2 && status[:2] == "ok"
}

func dedupe(in []string) []string {
	if len(in) < 2 {
		return in
	}
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
