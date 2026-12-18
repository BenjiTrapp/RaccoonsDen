package spider

// Pacing, and why it is not a per-worker sleep.
//
// Options.Delay waits inside EACH worker, so four workers with a 250 ms delay
// make about sixteen requests a second, not four: the number the operator set
// is not the number the target sees. Pacing is therefore a property of the
// CRAWL, not of a goroutine — one shared gate that decides when the next
// request may leave, whichever worker asks for it, and it covers bundle fetches
// and rendered navigations too, because each of those is a request in the
// target's log exactly like a page is.
//
// THE BURST IS ONE, DELIBERATELY. A token bucket that accumulates allowance
// spends it in a spike the moment the crawl has somewhere to go, which is the
// precise shape a rate limit exists to prevent. Strict spacing is the honest
// reading of "N requests per second".
//
// AN UNPACED CRAWL IS STILL A GATE. Representing "no pacing" as a nil throttle
// read well until the rate-limit work needed it: a crawl the operator did not
// pace is exactly the crawl a 429 should be able to slow down, and a nil
// pointer has nothing to slow. So the gate always exists, `paced` says whether
// it is currently spacing anything, and adaptation can switch that on and —
// via relax — back off again. It also means every request passes one counter,
// which is where the MEASURED rate in the result comes from instead of the
// configured one.
//
// Hand-rolled rather than golang.org/x/time/rate: the vendored copy is marked
// indirect in go.mod, so importing it directly means touching module metadata
// in a tree that vendors everything and ships vendor/ inside kitgen's source
// archive — for behaviour that is clock arithmetic plus the AIMD adjustment
// that rate-limit adaptation needs anyway.

import (
	"context"
	"sync"
	"time"
)

const (
	// throttleCeiling caps how far adaptation may slow a crawl down. Without a
	// ceiling, a server that answers every request with a Retry-After pushes
	// the gap up without limit, and a crawl making one request an hour is
	// indistinguishable from one that hung.
	throttleCeiling = 30 * time.Second
	// adaptStartGap is where adaptation begins when the crawl was NOT paced:
	// doubling zero stays zero, so the first slowdown has to choose a rate. Two
	// requests a second is slow enough to be a real retreat and fast enough
	// that the crawl still finishes.
	adaptStartGap = 500 * time.Millisecond
)

// throttle paces requests across one crawl. Always non-nil: newThrottle never
// returns nil, and the methods deliberately do not nil-check, so a nil gate
// panics at once instead of silently removing pacing.
type throttle struct {
	mu sync.Mutex
	// paced says whether the gate currently spaces requests at all. It starts
	// as "did the operator ask for a rate" and adaptation may turn it on.
	paced bool
	// gap is the current minimum spacing. It MOVES: slowDown multiplies it,
	// relax walks it back toward base.
	gap  time.Duration
	base time.Duration // the requested gap; 0 when the operator wanted no pacing
	next time.Time     // earliest moment the next request may leave

	granted   int           // requests let through, paced or not
	waited    time.Duration // total time spent waiting at this gate
	slowdowns int           // how often adaptation reduced the rate
	adapted   bool          // adaptation changed the pacing at least once
}

// newThrottle returns the gate for a crawl paced to perSec requests a second.
// perSec <= 0 means the operator asked for no pacing; the gate still exists, so
// it can count requests and so adaptation has something to slow down.
func newThrottle(perSec float64) *throttle {
	if perSec <= 0 {
		return &throttle{}
	}
	gap := time.Duration(float64(time.Second) / perSec)
	if gap <= 0 {
		return &throttle{}
	}
	return &throttle{paced: true, gap: gap, base: gap}
}

// wait blocks until this request may leave, or until ctx ends, in which case it
// returns ctx.Err() so a caller that ignores the error does not make the
// request anyway. An unpaced gate only counts.
func (t *throttle) wait(ctx context.Context) error {
	t.mu.Lock()
	t.granted++
	if !t.paced {
		t.mu.Unlock()
		return ctx.Err()
	}
	now := time.Now()
	slot := t.next
	if slot.Before(now) {
		slot = now
	}
	t.next = slot.Add(t.gap)
	d := slot.Sub(now)
	t.waited += d
	t.mu.Unlock()

	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pause pushes the next slot out by d on top of the normal spacing. This is how
// a Retry-After is honoured: it is a one-off instruction about WHEN, not a
// statement about the steady rate, so it is deliberately not slowDown.
func (t *throttle) pause(d time.Duration) {
	if d <= 0 {
		return
	}
	if d > throttleCeiling {
		d = throttleCeiling
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// A pause has to hold even on an unpaced crawl, or honouring Retry-After
	// would depend on whether the operator happened to set a rate.
	t.paced = true
	t.adapted = true
	base := t.next
	if now := time.Now(); base.Before(now) {
		base = now
	}
	t.next = base.Add(d)
}

// slowDown halves the rate (multiplicative decrease), bounded by the ceiling.
// On a crawl that was not paced it introduces pacing at adaptStartGap, because
// "slow down" has to mean something there too.
func (t *throttle) slowDown() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.slowdowns++
	t.adapted = true
	if !t.paced || t.gap <= 0 {
		t.paced = true
		t.gap = adaptStartGap
		// Make the retreat bite NOW: while unpaced, wait() never maintained
		// next, so without this the first request after a slowdown sails
		// through at full speed and "slowed to 2 req/s" describes nothing.
		// Only ever push next LATER — a pause from a Retry-After may already
		// hold a longer wait, and moving the slot earlier would discard it.
		if n := time.Now().Add(t.gap); n.After(t.next) {
			t.next = n
		}
		return
	}
	t.gap *= 2
	if t.gap > throttleCeiling {
		t.gap = throttleCeiling
	}
}

// relax walks the gap back toward what the operator asked for, a quarter of the
// remaining distance at a time. Additive and slow on purpose: recovering as
// abruptly as we backed off would reproduce the burst that earned the 429. When
// the operator asked for no pacing at all, reaching base means pacing goes away
// again, which is the symmetric opposite of slowDown introducing it.
func (t *throttle) relax() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.paced || t.gap <= t.base {
		return
	}
	step := (t.gap - t.base) / 4
	if step <= 0 {
		// Integer division floored to zero. Without this the walk creeps to
		// base+3ns and STOPS there, because a quarter of 3ns is 0 — which left
		// a crawl reporting itself paced at 333 million requests a second.
		// Finish the walk instead of approaching base forever.
		t.gap = t.base
	} else {
		t.gap -= step
	}
	if t.gap <= t.base {
		t.gap = t.base
		if t.base <= 0 {
			t.paced = false
		}
	}
}

// rate reports the currently permitted requests per second — what the result
// should show after adaptation has moved it, not the figure requested. Zero
// means unpaced.
func (t *throttle) rate() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.paced || t.gap <= 0 {
		return 0
	}
	return float64(time.Second) / float64(t.gap)
}

// stats reports what the gate actually did, so a result can say "2.0 req/s
// after slowing down 3 times, 41s spent waiting" instead of repeating its
// configuration back at the operator.
func (t *throttle) stats() (granted int, waited time.Duration, slowdowns int, adapted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.granted, t.waited, t.slowdowns, t.adapted
}
