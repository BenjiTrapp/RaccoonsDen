package opchat

import (
	"sync"
	"time"
)

// rlMaxOrigins bounds the rate-limiter's per-origin table so a churn of distinct
// origin peer ids cannot grow it without limit (memory-safety backstop; rate
// limiting itself is best-effort).
const rlMaxOrigins = 4096

// rateLimiter is a per-origin fixed-window throttle. opchat uses it to bound how
// many messages from a single origin peer a node will do expensive work for —
// notably the Ed25519 signature verify in valid() — so a mesh insider holding the
// PSK cannot flood the topic with correctly-sealed but bad-signature messages and
// force a verify on every node (L6). GossipSub peer-scoring already bounds this at
// the transport; this is a cheap in-process second line that drops floods BEFORE
// the crypto. It is deliberately best-effort: legitimate traffic (one presence
// beacon per operator every ~15s plus human-paced chat) sits far below the cap.
type rateLimiter struct {
	mu      sync.Mutex
	windows map[string]*rlBucket
	max     int           // events allowed per window per origin
	window  time.Duration // window length
}

type rlBucket struct {
	start int64 // unix seconds — window start
	count int
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{windows: make(map[string]*rlBucket), max: max, window: window}
}

// allow reports whether an event from origin is within budget, counting it when so.
// A nil limiter allows everything (no PSK / not configured).
func (r *rateLimiter) allow(origin string) bool {
	if r == nil {
		return true
	}
	now := time.Now().Unix()
	win := int64(r.window / time.Second)
	if win < 1 {
		win = 1
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	// Memory bound: when the table has grown large, drop expired windows; if still
	// large, hard-reset (best-effort — a reset only briefly forgets counts).
	if len(r.windows) > rlMaxOrigins {
		for k, w := range r.windows {
			if now-w.start >= win {
				delete(r.windows, k)
			}
		}
		if len(r.windows) > rlMaxOrigins {
			r.windows = make(map[string]*rlBucket)
		}
	}

	w := r.windows[origin]
	if w == nil || now-w.start >= win {
		r.windows[origin] = &rlBucket{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= r.max
}
