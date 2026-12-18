package static

// THE FROZEN WINDOW, and the guards that keep it unfrozen.
//
// Reported as "after Start the window freezes and everything is hard to use",
// with 1263 rows on screen. MEASURED rather than guessed:
//
//	unfiltered macOS Unified Logging       1791 events/s
//	logxRenderRows at 1000 rows             10.8 ms
//	logxRenderRows at 2000 rows             22.6 ms
//	logxRenderRows at 4000 rows (the cap)   42.1 ms
//
// The SSE handler called logxRenderRows on EVERY message, and that function
// rebuilt the whole list and replaced innerHTML. 1791 × 13 ms is 23 SECONDS of
// rendering per second of events: the main thread can never catch up, which is
// why the window did not recover even after the stream was stopped.
//
// Three compounding causes, three fixes, each measured:
//
//	1. no coalescing      → requestAnimationFrame, at most one render per frame
//	2. full rebuild       → append only the rows that arrived
//	3. forced layout      → the scrollTop pin cost 15.3 ms of the 16.3 ms that
//	                        remained after (2); throttled to 4×/s and skipped
//	                        entirely when the reader has scrolled up
//
// Result on the real page, simulating one second of the firehose as 30 frames of
// 30 rows onto a full 4000-row buffer: 1177 ms → 28.4 ms, with 0 full rebuilds.
//
// A FOURTH THING, recorded because the first version of the fix was useless
// without it: at 1791 events/s the 4000-row buffer fills in about two seconds,
// after which EVERY event drops a row off the front. Invalidating the append
// path on a front-drop therefore meant a full rebuild every frame anyway —
// measured at 39 ms/frame, no better than before. The index has to MOVE with the
// array instead.

import (
	"strings"
	"testing"
)

// logxSection returns the Log Explorer's JS, so the assertions below cannot be
// satisfied by some unrelated part of a 2 MB page.
func logxSection(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	start := strings.Index(page, "function logxOpenStream")
	if start < 0 {
		t.Fatal("logxOpenStream not found — the Log Explorer was renamed or removed")
	}
	end := strings.Index(page[start:], "function logxOpenAnalyze")
	if end < 0 {
		end = 40000
	}
	return page[start : start+end]
}

// The stream handler must NOT render synchronously. This is the defect itself.
func TestTheStreamHandlerDoesNotRenderPerEvent(t *testing.T) {
	js := logxSection(t)
	handler := js[strings.Index(js, "logxES.onmessage"):]
	if cut := strings.Index(handler, "logxES.onerror"); cut > 0 {
		handler = handler[:cut]
	}
	if strings.Contains(handler, "logxRenderRows()") {
		t.Error("the SSE handler calls logxRenderRows() directly. At 1791 events/s and ~13 ms " +
			"per render that is 23 seconds of work per second of events — the window freezes " +
			"and does not recover. It must schedule a coalesced render instead.")
	}
	if !strings.Contains(handler, "logxScheduleRender()") {
		t.Error("the SSE handler does not schedule a coalesced render")
	}
}

// Coalescing has to be frame-based, not a bare setTimeout chain that can queue
// up behind itself.
func TestRendersAreCoalescedPerFrame(t *testing.T) {
	js := logxSection(t)
	sched := js[strings.Index(js, "function logxScheduleRender"):]
	sched = sched[:strings.Index(sched, "\n}")+2]
	for _, want := range []string{"logxRenderPending", "requestAnimationFrame"} {
		if !strings.Contains(sched, want) {
			t.Errorf("logxScheduleRender does not use %s, so renders can still pile up", want)
		}
	}
}

// The append path is the fix that matters; without it, coalescing to 60 fps
// still costs 13 ms × 60 = 780 ms per second.
func TestTheAppendPathExistsAndIsGuarded(t *testing.T) {
	js := logxSection(t)
	render := js[strings.Index(js, "function logxRenderRows"):]
	if cut := strings.Index(render, "function logxFindCat"); cut > 0 {
		render = render[:cut]
	}
	for _, want := range []string{
		"insertAdjacentHTML",               // append rather than replace
		"logxRenderedKey",                  // only valid under an unchanged filter
		"logxRenderedTo",                   // and only for rows not yet rendered
		"childElementCount > LOGX_ROW_CAP", // the DOM must be capped too
	} {
		if !strings.Contains(render, want) {
			t.Errorf("the append path is missing %q", want)
		}
	}
	// The full rebuild must still exist for filter changes.
	if !strings.Contains(render, "host.innerHTML = html") {
		t.Error("the full-rebuild path is gone; a filter change could not re-render")
	}
}

// A front-drop must SHIFT the index, not invalidate the append path — the
// mistake that made the first version of this fix do nothing in the steady
// state, which is the only state that matters here.
func TestAFrontDropShiftsTheIndexInsteadOfInvalidating(t *testing.T) {
	js := logxSection(t)
	handler := js[strings.Index(js, "logxES.onmessage"):]
	if cut := strings.Index(handler, "logxES.onerror"); cut > 0 {
		handler = handler[:cut]
	}
	if !strings.Contains(handler, "logxRenderedTo = Math.max(0, logxRenderedTo - dropped)") {
		t.Error("a front-drop does not shift logxRenderedTo. At 1791 events/s the buffer fills " +
			"in two seconds and then EVERY event drops a row, so invalidating here means a full " +
			"rebuild every frame — measured at 39 ms/frame, no better than the original defect.")
	}
	// Invalidation is correct ONLY when a filter is active, because then the DOM
	// is not a 1:1 mirror of logxRows.
	if !strings.Contains(handler, "logxNoFilterKey()") {
		t.Error("the front-drop path does not distinguish the filtered case, where the DOM holds " +
			"only the matching subset and the index arithmetic does not hold")
	}
}

// The auto-scroll was 15.3 ms of the 16.3 ms that remained, and it also yanked
// the reader back to the bottom mid-sentence.
func TestTheAutoScrollIsThrottledAndRespectsTheScrollbar(t *testing.T) {
	js := logxSection(t)
	pin := js[strings.Index(js, "function logxPinToBottom"):]
	pin = pin[:strings.Index(pin, "\n}")+2]
	if !strings.Contains(pin, "logxLastPin") {
		t.Error("logxPinToBottom is not throttled; reading scrollHeight after a DOM write forces " +
			"a synchronous layout of the whole list, measured at 15.3 ms with 4000 rows")
	}
	if !strings.Contains(pin, "scrollHeight - host.clientHeight - host.scrollTop") {
		t.Error("logxPinToBottom does not check whether the reader has scrolled up, so it yanks " +
			"them back to the tail while they are reading")
	}
	// And the render path must go through it rather than scrolling directly.
	render := js[strings.Index(js, "function logxRenderRows"):]
	if cut := strings.Index(render, "function logxFindCat"); cut > 0 {
		render = render[:cut]
	}
	if strings.Contains(render, "host.scrollTop = host.scrollHeight") &&
		!strings.Contains(render, "logxPinToBottom(host)") {
		t.Error("the append path scrolls directly instead of using the throttled pin")
	}
}

// ONE copy of the row markup. The append path and the full rebuild both render
// rows; two copies is two places for an escaping bug to live, and only one of
// them would get fixed.
func TestTheRowMarkupExistsOnce(t *testing.T) {
	js := logxSection(t)
	// The marked-row background tint is unique to a rendered row.
	const marker = "background:rgba(245,165,36,0.06)"
	if n := strings.Count(js, marker); n != 1 {
		t.Errorf("the row markup appears %d times; it must live in logxRowHTML alone so the "+
			"append path and the full rebuild cannot drift apart", n)
	}
	if !strings.Contains(js, "function logxRowHTML") {
		t.Error("logxRowHTML does not exist")
	}
	// Both paths must use the shared filter predicate too.
	if n := strings.Count(js, "logxRowPasses("); n < 3 {
		t.Errorf("logxRowPasses is referenced %d times; both render paths and its definition "+
			"should account for three", n)
	}
}
