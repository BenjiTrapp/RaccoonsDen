package opchat

import (
	"strconv"
	"testing"
	"time"
)

// TestPruneSeenEvictsOldestNotAll pins L5: when the dedup set exceeds its cap,
// pruneSeenLocked evicts the OLDEST ids down to the low-water mark and KEEPS the
// most recent — rather than the old full wipe that briefly forgot every id (which
// let a just-seen message re-integrate as a duplicate).
func TestPruneSeenEvictsOldestNotAll(t *testing.T) {
	oc := &OpChat{seen: make(map[string]int64)}
	now := time.Now().Unix()

	// Fill past the cap with distinct, all-in-window ids (ts increasing = newer).
	total := seenCap + 200
	for i := 0; i < total; i++ {
		oc.seen["id"+strconv.Itoa(i)] = now - int64(total-i) // older ids have smaller ts
	}
	oc.pruneSeenLocked()

	if len(oc.seen) > seenCap {
		t.Fatalf("prune left %d entries, want <= cap %d", len(oc.seen), seenCap)
	}
	if len(oc.seen) == 0 {
		t.Fatal("prune wiped the whole set (regression: L5 full-reset behaviour)")
	}
	// The newest id must survive; the oldest must have been evicted.
	if _, ok := oc.seen["id"+strconv.Itoa(total-1)]; !ok {
		t.Fatal("newest id was evicted — prune did not keep the most recent")
	}
	if _, ok := oc.seen["id0"]; ok {
		t.Fatal("oldest id survived — prune did not evict oldest-first")
	}
}

// TestRateLimiterPerOriginWindow pins L6: an origin gets rlPerWindow allowances,
// then is throttled — while a DIFFERENT origin is unaffected (independent budgets).
func TestRateLimiterPerOriginWindow(t *testing.T) {
	r := newRateLimiter(rlPerWindow, rlWindow)

	for i := 0; i < rlPerWindow; i++ {
		if !r.allow("flooder") {
			t.Fatalf("message %d should be allowed (within budget)", i)
		}
	}
	if r.allow("flooder") {
		t.Fatal("message beyond the per-window budget should be throttled")
	}
	// A separate origin has its own budget and is not affected by the flooder.
	if !r.allow("honest-op") {
		t.Fatal("a different origin must not be throttled by another's flood")
	}
}

// TestRateLimiterNilAllowsAll confirms a nil limiter is a pass-through (no-PSK /
// unconfigured paths must not deadlock or drop).
func TestRateLimiterNilAllowsAll(t *testing.T) {
	var r *rateLimiter
	for i := 0; i < 1000; i++ {
		if !r.allow("anyone") {
			t.Fatal("nil rateLimiter must allow everything")
		}
	}
}

// TestPruneSeenAgePassDropsStale pins the FIRST phase of L5's pruneSeenLocked: when
// over cap, entries older than the freshness window (pastSkew) are dropped outright —
// they can no longer replay, since valid() rejects them on TS. If that age pass alone
// brings the set under cap the LRU pass never runs, so recent in-window ids are all
// kept. This complements TestPruneSeenEvictsOldestNotAll, which exercises the LRU pass
// for an all-in-window burst.
func TestPruneSeenAgePassDropsStale(t *testing.T) {
	oc := &OpChat{seen: make(map[string]int64)}
	now := time.Now().Unix()
	stalePast := now - int64(pastSkew/time.Second) - 60 // safely outside the freshness window

	// Mostly stale ids (age-prunable), plus a modest set of fresh in-window ids. Total
	// exceeds the cap so prune runs; after the age pass the fresh remainder is < cap so
	// the LRU pass is skipped and every fresh id survives.
	const fresh = 100
	for i := 0; i < seenCap+fresh; i++ {
		if i < fresh {
			oc.seen["fresh"+strconv.Itoa(i)] = now
		} else {
			oc.seen["stale"+strconv.Itoa(i)] = stalePast
		}
	}
	oc.pruneSeenLocked()

	if _, ok := oc.seen["stale"+strconv.Itoa(seenCap+fresh-1)]; ok {
		t.Fatal("a stale (out-of-window) id survived the age pass")
	}
	for i := 0; i < fresh; i++ {
		if _, ok := oc.seen["fresh"+strconv.Itoa(i)]; !ok {
			t.Fatalf("fresh in-window id fresh%d was evicted — age pass over-pruned", i)
		}
	}
	if len(oc.seen) != fresh {
		t.Fatalf("after age pass want exactly %d fresh ids, got %d", fresh, len(oc.seen))
	}
}

// TestRateLimiterMemoryBounded pins the L6 memory backstop (rlMaxOrigins): a churn of
// distinct origin peer ids — e.g. a spoofing flood cycling source peers — must not
// grow the per-origin table without limit. After feeding far more distinct origins
// than the cap, the table stays bounded.
func TestRateLimiterMemoryBounded(t *testing.T) {
	r := newRateLimiter(rlPerWindow, rlWindow)
	for i := 0; i < rlMaxOrigins*3; i++ {
		r.allow("origin-" + strconv.Itoa(i))
	}
	// The bound is enforced at the top of allow(): once the table exceeds rlMaxOrigins
	// it prunes expired windows and, if still large, hard-resets — so it can briefly sit
	// just above the cap but never grows unbounded.
	if len(r.windows) > rlMaxOrigins+1 {
		t.Fatalf("rate-limiter table grew to %d, exceeding the rlMaxOrigins=%d bound", len(r.windows), rlMaxOrigins)
	}
}
