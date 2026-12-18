package protocol

import (
	"strconv"
	"testing"
	"time"
)

// newTestGuard returns a guard with a controllable clock.
func newTestGuard(ttl time.Duration, maxSize int) (*replayGuard, *time.Time) {
	g := newReplayGuard(ttl, maxSize)
	clock := time.Unix(1_700_000_000, 0)
	g.now = func() time.Time { return clock }
	return g, &clock
}

func TestReplayGuard_SeenWithinTTL(t *testing.T) {
	g, _ := newTestGuard(5*time.Minute, 4096)
	if g.seenBefore("abc") {
		t.Fatal("first sighting must not be a duplicate")
	}
	if !g.seenBefore("abc") {
		t.Fatal("second sighting within TTL must be a duplicate")
	}
}

func TestReplayGuard_ReacceptsAfterTTL(t *testing.T) {
	g, clock := newTestGuard(5*time.Minute, 4096)
	g.seenBefore("abc")
	*clock = clock.Add(6 * time.Minute) // past TTL — isExpired would already reject,
	// but the guard must also not treat it as a live duplicate.
	if g.seenBefore("abc") {
		t.Fatal("ID older than TTL must not count as a duplicate")
	}
}

// TestReplayGuard_NoVolumeEviction is the core M3 guarantee: a burst of distinct
// fresh IDs (well past the old LRU behaviour) must not evict any still-fresh ID.
func TestReplayGuard_NoVolumeEviction(t *testing.T) {
	const n = 4000 // under the safety cap; all should remain within TTL
	g, _ := newTestGuard(5*time.Minute, 4096)
	for i := 0; i < n; i++ {
		if g.seenBefore("id-" + strconv.Itoa(i)) {
			t.Fatalf("unexpected duplicate inserting id-%d", i)
		}
	}
	// Every one of them must still be recognised as seen — none evicted by volume.
	for i := 0; i < n; i++ {
		if !g.seenBefore("id-" + strconv.Itoa(i)) {
			t.Fatalf("id-%d was evicted while still fresh (M3 replay hole)", i)
		}
	}
}

// TestReplayGuard_PurgesExpired verifies memory is reclaimed by age so the set
// tracks the freshness window rather than growing without bound.
func TestReplayGuard_PurgesExpired(t *testing.T) {
	g, clock := newTestGuard(1*time.Minute, 4096)
	g.seenBefore("old")

	// Advance past both the TTL and the amortized purge interval, then insert a
	// new ID to trigger the lazy purge.
	*clock = clock.Add(2 * time.Minute)
	g.seenBefore("new")

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.seen["old"]; ok {
		t.Fatal("expired ID should have been purged")
	}
	if len(g.seen) != 1 {
		t.Fatalf("expected only the fresh ID to remain, got %d entries", len(g.seen))
	}
}
