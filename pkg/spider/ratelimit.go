package spider

// Rate-limit awareness.
//
// WHAT WAS THERE BEFORE: nothing. A 429 fell into the same branch as any other
// 4xx (`resp.StatusCode >= 400`), was counted as an error, and the crawl carried
// on at exactly the rate that had just earned it. That is both rude and useless:
// past the limit every response IS the limit, so the pages come back as refusals
// and the result reports them as if they were the site.
//
// WHAT IS ASSERTED AND WHAT IS NOT. Only what the server actually says is
// treated as a rate limit:
//
//	429                     the status exists for this and means nothing else
//	503 + Retry-After       an outage does not normally say when to come back
//	RateLimit-Remaining: 0  the server is telling us the next one will fail
//
// A plain 503 is NOT claimed as a rate limit — it is far more often an outage,
// and guessing would turn a broken site into an accusation. A silent limit
// (tarpit, shadowban, slowly poisoned responses) is not detectable here at all,
// and the rest-gaps say so rather than letting the absence of events read as an
// absence of limiting.

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RateEvent records one moment the target said it was being hit too hard, and
// what this crawl did about it. The raw header travels with it: "Retry-After:
// 120" and our decision to cap the wait are two different facts, and collapsing
// them would hide the cap.
type RateEvent struct {
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
	// Signal names the evidence, not an interpretation of it.
	Signal     string `json:"signal"`
	RetryAfter string `json:"retryAfter,omitempty"` // header value, exactly as sent
	Waited     string `json:"waited,omitempty"`     // what we actually paused
	Action     string `json:"action"`
	At         string `json:"at"`
}

// relaxAfter is how many clean responses in a row it takes before the rate
// walks back toward what was asked for. Recovering on the first success would
// make a single lucky request undo the retreat.
const relaxAfter = 10

// pacer owns the gate, the adaptation policy and the record of what happened.
// It is one object rather than three parameters because every request path has
// to pass all three, and a path that got the gate but not the recording would
// slow down silently.
type pacer struct {
	th    *throttle
	adapt bool

	mu     sync.Mutex
	events []RateEvent
	hits   int // rate-limit signals seen
	clean  int // consecutive clean responses since the last signal
}

func newPacer(perSec float64, adapt bool) *pacer {
	return &pacer{th: newThrottle(perSec), adapt: adapt}
}

func (p *pacer) wait(ctx context.Context) error { return p.th.wait(ctx) }

// observe inspects one response. It returns true when the caller should treat
// the URL as NOT FETCHED and re-queue it once, which is only the case for a
// refusal we actually waited out — otherwise the page would be recorded as if
// its refusal were its content.
func (p *pacer) observe(url string, status int, h http.Header) (requeue bool) {
	signal, hard := rateSignal(status, h)
	if signal == "" {
		p.mu.Lock()
		p.clean++
		relax := p.clean >= relaxAfter
		if relax {
			p.clean = 0
		}
		p.mu.Unlock()
		if relax && p.adapt {
			p.th.relax()
		}
		return false
	}

	raw := strings.TrimSpace(h.Get("Retry-After"))
	wait, haveWait := parseRetryAfter(raw, time.Now())

	ev := RateEvent{
		URL:        url,
		Status:     status,
		Signal:     signal,
		RetryAfter: raw,
		At:         time.Now().UTC().Format(time.RFC3339),
	}

	if !p.adapt {
		ev.Action = "IGNORED: adaptation is off, so the crawl kept its rate and did not retry"
		p.record(ev)
		return false
	}

	// Honour the instruction first (it is about WHEN), then reduce the steady
	// rate (that is about HOW FAST) — two separate things, see throttle.pause.
	if haveWait {
		capped := wait
		if capped > throttleCeiling {
			capped = throttleCeiling
		}
		p.th.pause(capped)
		ev.Waited = capped.Round(time.Millisecond).String()
		if capped < wait {
			ev.Waited += " (capped from " + wait.Round(time.Second).String() + ")"
		}
	}
	p.th.slowDown()
	ev.Action = "slowed to " + strconv.FormatFloat(math.Round(p.th.rate()*100)/100, 'f', -1, 64) +
		" request(s)/second"
	if hard {
		ev.Action += " and re-queued this URL once"
	}
	p.record(ev)
	return hard
}

func (p *pacer) record(ev RateEvent) {
	p.mu.Lock()
	p.events = append(p.events, ev)
	p.hits++
	p.clean = 0
	p.mu.Unlock()
}

func (p *pacer) snapshot() (events []RateEvent, hits int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]RateEvent(nil), p.events...), p.hits
}

// hitCount is the cheap half of snapshot, for the progress path: copying every
// event once a second to report one integer would be a waste that grows with
// the number of events.
func (p *pacer) hitCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits
}

// rateSignal classifies a response. hard reports whether the request was
// REFUSED (so its body is not the page and the URL deserves one retry) as
// opposed to a warning carried by a response that succeeded.
func rateSignal(status int, h http.Header) (signal string, hard bool) {
	switch {
	case status == http.StatusTooManyRequests:
		return "429 Too Many Requests", true
	case status == http.StatusServiceUnavailable && strings.TrimSpace(h.Get("Retry-After")) != "":
		// A plain 503 is an outage until the server says when to return.
		return "503 Service Unavailable with Retry-After", true
	}
	for _, k := range []string{"RateLimit-Remaining", "X-RateLimit-Remaining", "Ratelimit-Remaining"} {
		v := strings.TrimSpace(h.Get(k))
		if v == "" {
			continue
		}
		if n, err := strconv.Atoi(v); err == nil && n <= 0 {
			// The response arrived, so this is a warning about the NEXT one.
			return k + ": " + v + " (the next request would be refused)", false
		}
	}
	return "", false
}

// parseRetryAfter reads both forms RFC 9110 allows: a number of seconds, and an
// HTTP date. Supporting only the first is a common bug, and it fails in the
// direction that keeps hammering — the date form parses as 0 and looks like
// "no wait requested".
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	for _, layout := range []string{http.TimeFormat, time.RFC1123, time.RFC1123Z, time.RFC850, time.ANSIC} {
		if ts, err := time.Parse(layout, v); err == nil {
			if d := ts.Sub(now); d > 0 {
				return d, true
			}
			// A date already in the past means "now", not "never".
			return 0, true
		}
	}
	return 0, false
}
