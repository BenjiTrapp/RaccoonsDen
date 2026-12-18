package protocol

import (
	"sync"
	"time"

	"internal/sync-mesh/pkg/logger"
)

// replayGuard is a time-bounded dedup set for message IDs. Unlike a fixed-size
// LRU, eviction is by AGE, not by count: an ID is retained for exactly the
// freshness window (ttl == maxMessageAge, the same window isExpired enforces).
//
// This closes blueprint M3: a count-bounded LRU let a burst of more than
// cacheSize distinct messages within the freshness window evict a still-fresh
// ID, so replaying that (signed, still-in-window) message would sail past dedup.
// With age-based eviction a flood can never push out an ID that is still young
// enough to be replayed — the guard holds the entire fresh window.
//
// maxSize is a memory safety cap for flood conditions only; exceeding it is
// logged (never silent) because dropping fresh IDs is the sole residual replay
// risk and it requires a sustained flood within the ttl window.
//
// Residual gap (documented, not silently claimed solved): the set is in-memory,
// so a process restart empties it. An attacker who captured a signed message can
// replay it once within maxMessageAge of a restart. Persisting the set to disk
// was rejected as it conflicts with the implant's ephemeral/quiet posture; the
// window is bounded by maxMessageAge and the signature still binds the timestamp
// (see Message.SignableContent), so the exposure is a single 5-minute window.
type replayGuard struct {
	mu         sync.Mutex
	seen       map[string]int64 // id -> unix expiry (insert time + ttl)
	ttl        time.Duration
	maxSize    int
	purgeEvery time.Duration
	lastPurge  time.Time
	now        func() time.Time // injectable clock for tests
}

func newReplayGuard(ttl time.Duration, maxSize int) *replayGuard {
	return &replayGuard{
		seen:       make(map[string]int64),
		ttl:        ttl,
		maxSize:    maxSize,
		purgeEvery: 30 * time.Second,
		now:        time.Now,
	}
}

// seenBefore records id and reports whether it was already present and still
// within its ttl. Expired entries are purged lazily (amortized) so the guard's
// footprint tracks the message rate over the freshness window.
func (g *replayGuard) seenBefore(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	nowU := now.Unix()

	if exp, ok := g.seen[id]; ok && exp > nowU {
		return true
	}

	if now.Sub(g.lastPurge) >= g.purgeEvery || len(g.seen) > g.maxSize {
		g.purgeLocked(nowU)
		g.lastPurge = now
	}

	g.seen[id] = nowU + int64(g.ttl/time.Second)
	return false
}

// purgeLocked removes expired entries and, only if a flood keeps the fresh set
// above maxSize, drops the surplus (logged). Caller holds g.mu.
func (g *replayGuard) purgeLocked(nowU int64) {
	for k, exp := range g.seen {
		if exp <= nowU {
			delete(g.seen, k)
		}
	}
	if g.maxSize > 0 && len(g.seen) > g.maxSize {
		over := len(g.seen) - g.maxSize
		dropped := 0
		for k := range g.seen {
			if dropped >= over {
				break
			}
			delete(g.seen, k)
			dropped++
		}
		logger.Warn("replay guard over capacity (>%d fresh IDs); dropped %d — replay window widened under sustained flood", g.maxSize, dropped)
	}
}
