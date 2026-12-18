package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"mime"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"internal/sync-mesh/pkg/tunnel"
)

// Session Rider, the view: the ride browser's rendered page streamed to the
// console as JPEG frames over a websocket (Page.startScreencast), and the
// operator's mouse and keys sent back as Input.dispatch* events.
//
// What was measured before this was written (headless=new, --disable-gpu,
// --no-sandbox, the flags riderLaunch uses), because each one decides a line
// below:
//   - the first frame arrives within a few milliseconds of startScreencast;
//   - a page that is not changing produces NO frames at all, so silence is not
//     evidence of death and the stream has to look for it (riderLivenessEvery);
//   - Chrome keeps at most three frames unacknowledged and then sends nothing
//     until one is, so a lost ack is three frames and then a frozen picture;
//   - the sessionId on a frame names the screencast, not the frame (every
//     frame of one screencast carries the same id), and an ack carrying any
//     other id is ignored: acks are counted, one per frame, never deduplicated;
//   - a killed browser makes the next call hang until its timeout and the one
//     after fail at once, and a crashed renderer sends Inspector.targetCrashed
//     while the browser process goes on answering.

// riderMaxFPS and riderJPEGQuality are a judgement, and this is the argument for
// them. Uncapped, Chrome sent 60 frames a second for a page that changed every
// 16 ms. A busy 1280x657 page measured 76 KB a frame at quality 40, 97 KB at 60,
// 122 KB at 75 and 187 KB at 90; a plain one under 10 KB. The view is for
// driving a session, not watching video: what matters is that a click or a
// keystroke shows up quickly and that small text — a username, a token on a
// settings page — is legible.
//
// 15 fps puts about 67 ms between a change and its frame, which reads as
// immediate for typing and clicking, and at quality 75 costs about 1.8 MB/s on
// the busiest page and nothing on a still one. Below 10 fps typing visibly lags
// behind the keys, and an operator reads lag as "the target is slow", which is
// the misreading this view exists to avoid. Quality 75 rather than 60 because
// 60 smears small text, and the extra quarter in bytes travels over the
// console's own link (the browser runs on the controller; frames never cross
// the mesh). The cap is applied by pacing acknowledgements, so Chrome does not
// encode frames that would be thrown away; the three-frame window Chrome keeps
// in flight lets the first few after a quiet spell through faster. Frames are
// handed on as they arrive, not as they are acknowledged: delivering at ack
// time was measured at 7 fps against this cap of 15, because each frame then
// waited out the pacing of the ones queued in front of it.
const (
	riderMaxFPS      = 15
	riderJPEGQuality = 75
)

// riderLivenessEvery is how long a stream may see nothing before it asks the
// browser whether it is still there; riderLivenessTimeout bounds every call the
// stream makes. Together they bound how long a dead browser on a still page
// can go on looking alive: about six seconds at worst. A process exit is seen
// at once through the session's done channel; this is for the cases that do
// not end a process — a DevTools socket that closed, a browser that hung.
const (
	riderLivenessEvery   = 2 * time.Second
	riderLivenessTimeout = 2 * time.Second
)

// The claim exists because of the API: a CDPClient has exactly one event
// handler, and SetEventHandler replaces it rather than adding another. A second
// stream that installed its own handler would silently take every frame from
// the first, which would freeze on its last picture and keep looking alive. So
// a client is claimed while it streams, and a second riderFrames on it is
// refused with a reason.
//
// That makes this ONE SUBSCRIPTION PER RIDE, MANY VIEWERS, and it is meant to
// stay that way. Views do not call riderFrames; they call riderWatch, the
// fan-out below, which holds the one riderFrames per ride and copies its frames
// to every viewer, each through its own one-frame "latest wins" buffer so a
// slow tab cannot hold up an ack. So this refusal is no longer what a second
// tab meets: it fires only for a caller that went around riderWatch, and it
// must not be weakened, because the API cannot carry a second subscription.
// Any other code that needs events from a ride browser (Network, storage) must
// go through the same subscription, with this handler turned into a
// dispatcher, and never call SetEventHandler beside it.
//
// A claim is held until the departing stream has sent Page.stopScreencast.
// Releasing it first would let a new stream claim the client and start its own
// screencast, and then have it stopped by the departing one: the new view
// freezes on its last frame while the liveness probe keeps saying "alive".
// That ordering was measured to freeze a reconnect in 14 of 200 runs.
var (
	riderCastMu sync.Mutex
	riderCastBy = map[*tunnel.CDPClient]*riderClaim{}
)

// riderClaim is one stream's hold on a client. leaving is closed once the
// stream has begun to tear down, released once the claim is gone. A claim that
// is leaving is not a second viewer. It is the previous view letting go, which
// is what a reloaded console page meets.
type riderClaim struct {
	leaving  chan struct{}
	released chan struct{}
}

// riderClaimWait is how long a new stream waits for a leaving claim, counted
// from the moment it first sees the claim leaving. That is when the tear-down
// starts, and the tear-down is what is being waited for: the one
// Page.stopScreencast call it makes is bounded by riderLivenessTimeout (2 s),
// so 2 s + 1 s leaves a second of margin over the slowest tear-down that is
// going to finish. Counted from entry instead, the grace below (up to 1 s of a
// claim that still looks live) would come out of the same 3 s: 1 s + 2 s is
// 3.0 s, no margin at all against a wedged browser.
// Waiting at all, instead of refusing, is for the reload: refusing would tell an
// operator who pressed F5 that another view was open.
const riderClaimWait = riderLivenessTimeout + time.Second

// riderClaimGrace is how long a new stream waits for a claim that still looks
// live to start leaving. On a reload the new socket can be accepted before the
// server has read the old one's close, and for that moment the old view is
// indistinguishable from a live one. The cost is that a genuine second viewer
// is refused a second later than it could be.
const riderClaimGrace = time.Second

// riderTeardownGap, when set, runs in the departing stream's tear-down just
// before Page.stopScreencast is sent, with the claim still held. It is nil in
// production. It exists so a test can put a second claim into exactly that
// moment every time, rather than hoping a goroutine schedule lands there.
var riderTeardownGap atomic.Pointer[func()]

// riderClaimClient takes the claim on c. It waits up to riderClaimGrace for a
// claim that looks live to start leaving, then up to riderClaimWait, from then,
// for it to be released. Each of the three refusals names its own cause.
func riderClaimClient(ctx context.Context, c *tunnel.CDPClient) (*riderClaim, error) {
	var deadline *time.Timer
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	grace := time.NewTimer(riderClaimGrace)
	defer grace.Stop()
	for {
		riderCastMu.Lock()
		cl := riderCastBy[c]
		if cl == nil {
			cl = &riderClaim{leaving: make(chan struct{}), released: make(chan struct{})}
			riderCastBy[c] = cl
			riderCastMu.Unlock()
			return cl, nil
		}
		riderCastMu.Unlock()
		select {
		case <-cl.leaving:
		default:
			select {
			case <-cl.leaving:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-grace.C:
				return nil, errors.New("this ride's browser already has its one frame subscription, held by " +
					"another view; a second would take that view's frames (views of one ride share the " +
					"subscription through riderWatch, so this caller went around it)")
			}
		}
		if deadline == nil {
			deadline = time.NewTimer(riderClaimWait)
		}
		select {
		case <-cl.released:
		case <-ctx.Done():
			return nil, fmt.Errorf("the previous view of this ride was still shutting down when this "+
				"one gave up: %w", ctx.Err())
		case <-deadline.C:
			return nil, fmt.Errorf("the previous view of this ride has not finished shutting down "+
				"after %v; try again in a moment", riderClaimWait)
		}
	}
}

type riderCast struct {
	wake chan struct{}
	out  chan []byte

	mu sync.Mutex
	// unacked holds one sessionId per frame received and not yet acknowledged.
	// One entry per frame, not per id: Chrome counts acks.
	unacked []int64
	closed  bool // out is closed; nothing may be sent on it

	dead     chan struct{}
	deadOnce sync.Once
	why      string
}

func (rc *riderCast) kill(why string) {
	rc.deadOnce.Do(func() {
		rc.mu.Lock()
		rc.why = why
		rc.mu.Unlock()
		close(rc.dead)
	})
}

// event runs on the client's read loop, so it only records, delivers and
// signals: a CDP call from here would wait for a reply that this same goroutine
// has to read. It is the only sender on out, which makes the replace-the-unread
// frame below safe; out holds one frame, so a viewer that falls behind gets the
// latest picture, not a backlog, and a slow viewer never holds up an ack.
func (rc *riderCast) event(method string, params json.RawMessage) {
	switch method {
	case "Page.screencastFrame":
		var f struct {
			Data      string `json:"data"`
			SessionID *int64 `json:"sessionId"`
		}
		if err := json.Unmarshal(params, &f); err != nil || f.SessionID == nil {
			// Without the id there is nothing to acknowledge, and Chrome stops
			// once three frames are unacknowledged: end the stream, visibly,
			// rather than freeze on the last picture.
			rc.kill("a screencast frame arrived without a sessionId, so it could not be acknowledged")
			return
		}
		data, err := base64.StdEncoding.DecodeString(f.Data)
		rc.mu.Lock()
		rc.unacked = append(rc.unacked, *f.SessionID)
		// An undecodable frame is not shown, but it was queued for its ack
		// above: it still counts against Chrome's window.
		if err == nil && len(data) > 0 && !rc.closed {
			select {
			case rc.out <- data:
			default:
				select {
				case <-rc.out:
				default:
				}
				rc.out <- data
			}
		}
		rc.mu.Unlock()
		select {
		case rc.wake <- struct{}{}:
		default:
		}
	case "Inspector.targetCrashed":
		rc.kill("the page's renderer crashed")
	case "Inspector.detached":
		var d struct {
			Reason string `json:"reason"`
		}
		json.Unmarshal(params, &d)
		rc.kill("DevTools detached from the page: " + d.Reason)
	}
}

func (rc *riderCast) nextAck() (int64, bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.unacked) == 0 {
		return 0, false
	}
	id := rc.unacked[0]
	rc.unacked = rc.unacked[1:]
	return id, true
}

func (rc *riderCast) close() {
	rc.mu.Lock()
	rc.closed = true
	close(rc.out)
	rc.mu.Unlock()
}

// run acknowledges every frame, no sooner than one frame interval after the
// previous ack, and watches for the browser going away. It returns why the
// stream ended, or "" when it was stopped.
func (rc *riderCast) run(ctx context.Context, c *tunnel.CDPClient) string {
	interval := time.Second / time.Duration(riderMaxFPS)
	var lastAck time.Time
	probe := time.NewTimer(riderLivenessEvery)
	defer probe.Stop()
	call := func(method string, params any) error {
		cctx, cancel := context.WithTimeout(ctx, riderLivenessTimeout)
		defer cancel()
		_, err := c.Call(cctx, method, params)
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-rc.dead:
			rc.mu.Lock()
			why := rc.why
			rc.mu.Unlock()
			return why
		case <-probe.C:
			// Browser.getVersion rather than Runtime.evaluate: it is answered by
			// the browser process, so a page busy in its own script for a few
			// seconds is not mistaken for a dead browser.
			if err := call("Browser.getVersion", nil); err != nil {
				if ctx.Err() != nil {
					return ""
				}
				return "the browser stopped answering: " + err.Error()
			}
			probe.Reset(riderLivenessEvery)
		case <-rc.wake:
			for {
				id, ok := rc.nextAck()
				if !ok {
					break
				}
				// The death signal is checked here as well as in the outer
				// select: on a page that keeps changing this loop never runs
				// dry, and a crash noticed only between batches is never noticed.
				wait := time.Until(lastAck.Add(interval))
				if wait < 0 {
					wait = 0
				}
				select {
				case <-ctx.Done():
					return ""
				case <-rc.dead:
					rc.mu.Lock()
					why := rc.why
					rc.mu.Unlock()
					return why
				case <-time.After(wait):
				}
				if err := call("Page.screencastFrameAck", map[string]any{"sessionId": id}); err != nil {
					if ctx.Err() != nil {
						return ""
					}
					return "acknowledging a frame failed, so the browser would send no more: " + err.Error()
				}
				lastAck = time.Now()
			}
			probe.Reset(riderLivenessEvery)
		}
	}
}

// riderFrames streams the page in c as JPEG frames. The channel closes when ctx
// ends, when the browser crashes, detaches or stops answering, or when stop is
// called — never left open on a browser that is gone, because an open channel
// is a card that keeps its last frame and looks like a slow site rather than a
// dead one. stop is idempotent and returns once the client's event handler is
// released.
//
// A nil c streams nothing and closes with ctx, so the lifecycle is testable
// without a browser.
func riderFrames(ctx context.Context, c *tunnel.CDPClient) (<-chan []byte, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	out := make(chan []byte, 1)
	if c == nil {
		go func() { <-ctx.Done(); close(out) }()
		return out, cancel, nil
	}

	claim, err := riderClaimClient(ctx, c)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	leave := func() {
		c.SetEventHandler(nil)
		close(claim.leaving)
	}
	release := func() {
		riderCastMu.Lock()
		delete(riderCastBy, c)
		riderCastMu.Unlock()
		close(claim.released)
	}

	rc := &riderCast{wake: make(chan struct{}, 1), out: out, dead: make(chan struct{})}
	// Installed before the screencast starts: the first frame follows the reply
	// within milliseconds and would otherwise be missed, unacknowledged, and
	// the stream would never get a second.
	c.SetEventHandler(rc.event)
	sctx, scancel := context.WithTimeout(ctx, riderLivenessTimeout)
	// No maxWidth or maxHeight: a frame pixel stays a CSS pixel, which is what
	// lets riderInputCDP forward the viewer's coordinates unscaled. Downscaling
	// here would make every click land somewhere other than where it was aimed.
	_, err = c.Call(sctx, "Page.startScreencast", map[string]any{
		"format": "jpeg", "quality": riderJPEGQuality, "everyNthFrame": 1,
	})
	scancel()
	if err != nil {
		leave()
		release()
		cancel()
		return nil, nil, fmt.Errorf("start the screencast: %w", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		why := rc.run(ctx, c)
		// Marked leaving before the view is told anything: a viewer that sees
		// the close and reconnects at once must find a claim that is leaving,
		// which it waits for, not one that looks live, which it is refused by.
		leave()
		// Closed before the clean-up below, which can itself wait on a dead
		// browser: the view should say "gone" now, not after another timeout.
		rc.close()
		if why != "" {
			log.Printf("[rider] frame stream ended: %s", why)
		}
		if gap := riderTeardownGap.Load(); gap != nil {
			(*gap)()
		}
		stopCtx, stopCancel := context.WithTimeout(context.Background(), riderLivenessTimeout)
		c.Call(stopCtx, "Page.stopScreencast", nil)
		stopCancel()
		// Only now: see riderCastBy.
		release()
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	return out, stop, nil
}

// ---- the fan-out: one subscription per ride, many viewers ---------------------
//
// riderWatch is how a view gets frames. The first viewer of a ride starts its one
// riderFrames; later viewers join it. A pump goroutine reads the subscription's
// frames and offers each to every viewer's own one-slot buffer, replacing the
// frame still unread there. The offer never blocks, so the pump never waits on a
// viewer, and the acknowledgement does not wait on the pump either: riderCast's
// ack loop runs on its own and riderCast.out is itself latest-wins. A viewer that
// stops reading therefore costs only its own dropped frames, and its socket
// write, bounded by a deadline, ends it. Memory is bounded per viewer: one frame
// in its slot and one being written, plus one held as the ride's last picture.
//
// WHEN THE LAST VIEWER LEAVES, THE SUBSCRIPTION STOPS. Chrome then stops
// encoding a picture nobody is looking at, and the profile's browser does no
// work for a closed tab. The cost falls on a reload: the new socket finds no
// subscription and starts one, which goes through riderClaimClient and waits for
// the old one's Page.stopScreencast (milliseconds on a live browser, bounded by
// riderClaimWait on a wedged one). That path is the one the claim already
// handles, so a reload still reads as a reload, never as a conflict.
//
// A VIEWER THAT ARRIVES WHILE THE SUBSCRIPTION IS BEING TORN DOWN is not handed
// the dying one: an ending fan is taken out of riderFanBy before anything else
// happens to it, so the newcomer starts a fresh riderFrames, and riderFrames'
// three refusals reach it unchanged — it waits for a claim that is leaving, is
// told a tear-down overran if it overruns, and is told it gave up if it did.
// They are not folded into one message here.
var (
	riderFanMu sync.Mutex
	riderFanBy = map[*tunnel.CDPClient]*riderFan{}
)

type riderFan struct {
	ready  chan struct{} // closed once riderFrames has returned
	err    error         // why the subscription could not start; set before ready
	stop   func()        // riderFrames' stop; set before ready on success
	cancel context.CancelFunc

	// Guarded by riderFanMu.
	viewers map[*riderViewer]struct{}
	ending  bool   // out of riderFanBy; no viewer may join
	last    []byte // the latest frame, handed to a viewer as it joins
}

// riderViewer is one view's slot. out holds one frame; the fan's pump is its
// only sender and the view its only receiver, which is what makes replacing the
// unread frame safe. It is closed, under riderFanMu, exactly once: when the
// view leaves or when the subscription ends, whichever is first.
type riderViewer struct {
	out chan []byte
}

// offer puts f in the viewer's slot without ever blocking. Called with
// riderFanMu held, so out cannot be closed meanwhile.
func (v *riderViewer) offer(f []byte) {
	select {
	case v.out <- f:
	default:
		select {
		case <-v.out:
		default:
		}
		v.out <- f
	}
}

// riderWatch joins c's subscription, starting it if there is none. The channel
// closes when the subscription ends for a reason other than this viewer leaving
// (the browser exited, crashed, or stopped answering). leave is idempotent and
// returns once, if this was the last viewer, the subscription is torn down.
//
// ctx bounds only the wait for the subscription to start; once joined, the
// viewer lasts until leave.
func riderWatch(ctx context.Context, c *tunnel.CDPClient) (<-chan []byte, func(), error) {
	v := &riderViewer{out: make(chan []byte, 1)}
	riderFanMu.Lock()
	fan := riderFanBy[c]
	if fan == nil {
		sctx, cancel := context.WithCancel(context.Background())
		fan = &riderFan{ready: make(chan struct{}), cancel: cancel, viewers: map[*riderViewer]struct{}{}}
		riderFanBy[c] = fan
		go fan.start(sctx, c)
	}
	fan.viewers[v] = struct{}{}
	if fan.last != nil {
		// A still page sends no frames, so a viewer joining one would otherwise
		// see nothing until the page changed.
		v.offer(fan.last)
	}
	riderFanMu.Unlock()

	var once sync.Once
	leave := func() { once.Do(func() { fan.leave(c, v) }) }
	select {
	case <-fan.ready:
	case <-ctx.Done():
		leave()
		return nil, nil, fmt.Errorf("gave up waiting for this ride's stream to start: %w", ctx.Err())
	}
	if fan.err != nil {
		leave()
		return nil, nil, fan.err
	}
	return v.out, leave, nil
}

// start runs the ride's one riderFrames. Its context is the subscription's own,
// cancelled when the last viewer leaves, so a start that every viewer has given
// up on stops waiting for the claim.
func (fan *riderFan) start(ctx context.Context, c *tunnel.CDPClient) {
	frames, stop, err := riderFrames(ctx, c)
	if err != nil {
		riderFanMu.Lock()
		fan.err = err
		fan.end(c)
		riderFanMu.Unlock()
		close(fan.ready)
		return
	}
	fan.stop = stop
	close(fan.ready)
	for f := range frames {
		riderFanMu.Lock()
		fan.last = f
		for v := range fan.viewers {
			v.offer(f)
		}
		riderFanMu.Unlock()
	}
	riderFanMu.Lock()
	fan.end(c)
	for v := range fan.viewers {
		delete(fan.viewers, v)
		close(v.out)
	}
	riderFanMu.Unlock()
	stop()
}

// end takes the fan out of the registry so that no viewer joins it. Called with
// riderFanMu held.
func (fan *riderFan) end(c *tunnel.CDPClient) {
	fan.ending = true
	if riderFanBy[c] == fan {
		delete(riderFanBy, c)
	}
}

func (fan *riderFan) leave(c *tunnel.CDPClient, v *riderViewer) {
	riderFanMu.Lock()
	if _, ok := fan.viewers[v]; !ok {
		riderFanMu.Unlock()
		return
	}
	delete(fan.viewers, v)
	close(v.out)
	last := len(fan.viewers) == 0 && !fan.ending
	if last {
		fan.end(c)
	}
	riderFanMu.Unlock()
	if !last {
		return
	}
	fan.cancel()
	<-fan.ready
	if fan.stop != nil {
		fan.stop()
	}
}

// riderClientMsg and riderServerMsg are pkg/rdpview's clientMsg and serverMsg
// with a session id added, field for field and under the same JSON names, so
// the console has one vocabulary for a screen view whichever thing is behind
// it. A test pins that every rdpview field is here.
type riderClientMsg struct {
	Session string `json:"session"`
	Type    string `json:"type"`
	Event   string `json:"event"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
	Button  int    `json:"button"`
	Delta   int    `json:"delta"`
	Code    int    `json:"code"`
	Key     string `json:"key"`
}

type riderServerMsg struct {
	Type    string `json:"type"`
	Width   int    `json:"width,omitempty"`
	Height  int    `json:"height,omitempty"`
	Message string `json:"message,omitempty"`
}

// riderInputCDP turns one viewer event into the CDP call that performs it. An
// event it does not understand is an error, not a no-op: input that vanishes
// looks, from the operator's chair, exactly like a page that is not responding.
// Coordinates are CSS pixels, which is what a frame pixel is (see riderFrames).
func riderInputCDP(m riderClientMsg) (string, map[string]any, error) {
	clamp := func(v int) int {
		if v < 0 {
			return 0
		}
		return v
	}
	switch m.Type {
	case "mouse":
		button := map[int]string{0: "left", 1: "middle", 2: "right"}[m.Button]
		if button == "" {
			return "", nil, fmt.Errorf("mouse button %d is not 0 (left), 1 (middle) or 2 (right)", m.Button)
		}
		p := map[string]any{"x": clamp(m.X), "y": clamp(m.Y)}
		switch m.Event {
		case "move":
			p["type"], p["button"] = "mouseMoved", "none"
		case "down":
			p["type"], p["button"], p["clickCount"] = "mousePressed", button, 1
		case "up":
			p["type"], p["button"], p["clickCount"] = "mouseReleased", button, 1
		case "wheel":
			if m.Delta == 0 {
				return "", nil, errors.New("a wheel event with no delta scrolls nothing")
			}
			p["type"], p["deltaX"], p["deltaY"] = "mouseWheel", 0, m.Delta
		default:
			return "", nil, fmt.Errorf("unknown mouse event %q (want move, down, up or wheel)", m.Event)
		}
		return "Input.dispatchMouseEvent", p, nil
	case "key":
		if m.Key == "" {
			return "", nil, errors.New("a key event with no key names nothing to press")
		}
		p := map[string]any{"key": m.Key}
		if m.Code != 0 {
			p["windowsVirtualKeyCode"] = m.Code
		}
		switch m.Event {
		case "down":
			// A key that types needs its text on keyDown or nothing appears in
			// the field; one that does not (Backspace, arrows, Tab) must be a
			// rawKeyDown, or it is inserted as text. Enter types "\r", which is
			// what submits a form.
			switch {
			case m.Key == "Enter":
				p["type"], p["text"] = "keyDown", "\r"
			case utf8.RuneCountInString(m.Key) == 1:
				p["type"], p["text"] = "keyDown", m.Key
			default:
				p["type"] = "rawKeyDown"
			}
		case "up":
			p["type"] = "keyUp"
		default:
			return "", nil, fmt.Errorf("unknown key event %q (want down or up)", m.Event)
		}
		return "Input.dispatchKeyEvent", p, nil
	default:
		return "", nil, fmt.Errorf("unknown input type %q (want mouse or key)", m.Type)
	}
}

// riderStreamUpgrader admits only the console's own pages. The console's other
// sockets accept any origin and rely on listening on loopback, but loopback
// does not stop a page on another site, open in the operator's browser, from
// connecting to localhost — and this socket shows a hijacked session. The cost
// is that a console reached through a proxy that rewrites Host is refused here.
var riderStreamUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if origin == "" {
			return true
		}
		u, err := url.Parse(origin)
		return err == nil && u.Host == r.Host
	},
}

// handleRiderStream serves GET /api/rider/stream?session=ID: a "ready" message,
// then binary JPEG frames, then an "error" message when the browser goes away.
// Any number of these may be open on one ride (the console's card and a
// broken-out /rider tab); they share its one subscription through riderWatch.
// Refusals are sent as an "error" message after the upgrade, because a browser
// cannot read the body of a refused websocket upgrade and the operator would
// see only that it failed.
func handleRiderStream(w http.ResponseWriter, r *http.Request) {
	conn, err := riderStreamUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	var wmu sync.Mutex
	write := func(kind int, b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		// A viewer that stops reading must not hold the stream open forever.
		conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(kind, b)
	}
	sendJSON := func(m riderServerMsg) {
		b, _ := json.Marshal(m)
		write(websocket.TextMessage, b)
	}

	id := r.URL.Query().Get("session")
	s, ok := riderLookup(id)
	if !ok {
		sendJSON(riderServerMsg{Type: "error", Message: fmt.Sprintf("no ride session %q (already ended?)", id)})
		return
	}
	c, err := s.Browser()
	if err != nil {
		sendJSON(riderServerMsg{Type: "error", Message: err.Error()})
		return
	}
	if c == nil {
		sendJSON(riderServerMsg{Type: "error", Message: fmt.Sprintf("ride session %q has ended, so there is nothing to show", id)})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	// The wait for the stream to start also ends when the browser exits.
	wctx, wcancel := context.WithCancel(ctx)
	defer wcancel()
	go func() {
		select {
		case <-s.done:
			wcancel()
		case <-wctx.Done():
		}
	}()
	frames, leave, err := riderWatch(wctx, c)
	wcancel()
	if err != nil {
		sendJSON(riderServerMsg{Type: "error", Message: err.Error()})
		return
	}
	defer leave()
	sendJSON(riderServerMsg{Type: "ready"})
	gone := func() {
		sendJSON(riderServerMsg{Type: "error", Message: "the ride browser has gone away (it exited, crashed or " +
			"stopped answering), so this picture is no longer live; start a new ride"})
	}
	for {
		select {
		case f, open := <-frames:
			if !open {
				gone()
				return
			}
			// Synchronous and bounded by the write deadline: this viewer's
			// slot keeps only the latest frame while it writes, so a slow
			// socket here costs this viewer frames and nobody else anything.
			if write(websocket.BinaryMessage, f) != nil {
				return
			}
		case <-s.done:
			gone()
			return
		case <-ctx.Done():
			return
		}
	}
}

// riderBodyIsJSON is the content-type check every rider route that reads a
// body makes before reading it, and answers the refusal when it fails. A page
// on any other site can POST text/plain, a form or a multipart body without a
// CORS preflight, so a route that decodes whatever arrives can be driven by any
// page the operator visits — /api/rider/start needs no session id at all.
// application/json cannot be sent cross-site without a preflight, which this
// server never answers.
func riderBodyIsJSON(r *http.Request, enc *json.Encoder) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		enc.Encode(map[string]any{"error": "the body must be sent as application/json"})
		return false
	}
	return true
}

// handleRiderInput serves POST /api/rider/input: one riderClientMsg, delivered
// to the ride browser through the leak gate. Only application/json is read: a
// page on another site can POST text/plain or a form without a preflight, and
// could otherwise type into the operator's ride blind.
func handleRiderInput(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if r.Method != http.MethodPost {
		enc.Encode(map[string]any{"error": "POST only"})
		return
	}
	if !riderBodyIsJSON(r, enc) {
		return
	}
	var m riderClientMsg
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		enc.Encode(map[string]any{"error": "invalid request body: " + err.Error()})
		return
	}
	s, ok := riderLookup(m.Session)
	if !ok {
		enc.Encode(map[string]any{"error": fmt.Sprintf("no ride session %q (already ended?)", m.Session)})
		return
	}
	c, err := s.Browser()
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	if c == nil {
		enc.Encode(map[string]any{"error": fmt.Sprintf("ride session %q has ended, so there is no browser to send input to", m.Session)})
		return
	}
	method, params, err := riderInputCDP(m)
	if err != nil {
		enc.Encode(map[string]any{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), riderLivenessTimeout)
	defer cancel()
	if _, err := c.Call(ctx, method, params); err != nil {
		enc.Encode(map[string]any{"error": fmt.Sprintf("%s did not reach the browser: %v", method, err)})
		return
	}
	enc.Encode(map[string]any{"ok": true})
}

// riderPageSrc is the full-page view of one ride, GET /rider?session=ID: the
// console's "break out" opens it in a tab. It is the same ride, not a second
// browser — a second browser would be a second cookie jar — so it is one more
// viewer of /api/rider/stream and one more sender to /api/rider/input, in the
// vocabulary those two already speak. Frames are binary messages on that
// socket, and only status is text; see the page.
//
//go:embed riderpage.html
var riderPageSrc string

var riderPageTmpl = template.Must(template.New("rider").Parse(riderPageSrc))

// handleRiderPage serves the page through the same gate as every other route:
// the session's browser is obtained from (*riderSession).Browser(), and a ride
// it refuses — one whose traffic was measured leaving from the operator's own
// address, or whose egress was never verified — is refused here too. The page
// is still served, with the refusal written where the picture would be and no
// socket opened: a blank tab, or a bare 403, would say only that something
// failed, and the reason is the one thing the operator must read. The card does
// the same: it shows the warning rather than hiding the ride.
func handleRiderPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// The page drives a hijacked session; another site must not frame it and
	// steer the operator's clicks, and the session id in its URL is not sent on.
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	var page struct{ Session, Refused string }
	render := func(code int) {
		w.WriteHeader(code)
		riderPageTmpl.Execute(w, page)
	}
	if r.Method != http.MethodGet {
		page.Refused = "GET only"
		render(http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("session")
	page.Session = id
	s, ok := riderLookup(id)
	if !ok {
		page.Refused = fmt.Sprintf("no ride session %q (already ended?)", id)
		render(http.StatusNotFound)
		return
	}
	c, err := s.Browser()
	if err != nil {
		page.Refused = err.Error()
		render(http.StatusForbidden)
		return
	}
	if c == nil {
		page.Refused = fmt.Sprintf("ride session %q has ended, so there is nothing to show", id)
		render(http.StatusGone)
		return
	}
	render(http.StatusOK)
}
