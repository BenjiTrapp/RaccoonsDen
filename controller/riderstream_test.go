package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gws "github.com/gorilla/websocket"
	"golang.org/x/net/websocket"

	"internal/sync-mesh/pkg/tunnel"
)

func TestTheStreamClosesWhenTheBrowserDiesRatherThanHoldingTheLastFrame(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch, stop, err := riderFrames(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	cancel()
	select {
	case _, open := <-ch:
		if open {
			t.Error("a frame arrived after the context was cancelled")
		}
	case <-time.After(2 * time.Second):
		t.Error("the frame channel stayed open after the browser went away; the card " +
			"would keep showing the last frame and look like a hung page")
	}
}

func TestTheFrameRateAndQualityCapsAreNamedConstants(t *testing.T) {
	if riderMaxFPS <= 0 || riderMaxFPS > 30 {
		t.Errorf("riderMaxFPS = %d", riderMaxFPS)
	}
	if riderJPEGQuality <= 0 || riderJPEGQuality > 100 {
		t.Errorf("riderJPEGQuality = %d", riderJPEGQuality)
	}
	b, _ := os.ReadFile("riderstream.go")
	if !strings.Contains(string(b), "judgement") {
		t.Error("the caps are not argued for where they are defined; a screencast " +
			"that silently degrades looks like a hung page")
	}
}

// ---- a fake DevTools server that screencasts the way Chrome does -------------
//
// Measured against headless Chrome (task-7 report): every frame of one
// screencast carries that screencast's sessionId; at most three frames are
// unacknowledged at a time, and after that nothing is sent until an ack
// carrying that same id arrives. The fake models a page that never stops
// changing: it sends whenever the window allows. A stream that forgets an ack
// therefore sees three frames and then silence here, as it would live.

const fakeWindow = 3

type screencastCDP struct {
	srv *httptest.Server

	mu        sync.Mutex
	ws        *websocket.Conn
	sendMu    sync.Mutex
	session   int64 // the current screencast's id; 0 when none is running
	seq       int   // frames sent, ever; also each frame's content
	inflight  int
	acks      []int64
	starts    []map[string]any
	stops     int
	inputs    []map[string]any
	frameErr  bool          // the next frame carries no sessionId
	stopDelay time.Duration // how long Page.stopScreencast takes to answer
	// onStop runs when Page.stopScreencast arrives, before it is answered: the
	// moment the browser actually stops the screencast.
	onStop func()
	hold   bool // the page stopped changing: no more frames
	// jpeg, when set, is sent as every frame's picture instead of its sequence
	// number, for a viewer that has to decode what it is shown.
	jpeg []byte
}

func newScreencastCDP(t *testing.T) *screencastCDP {
	t.Helper()
	f := &screencastCDP{}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{
			"id": "T1", "type": "page", "url": "about:blank",
			"webSocketDebuggerUrl": "ws://" + r.Host + "/ws",
		}})
	})
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		f.mu.Lock()
		f.ws = ws
		f.mu.Unlock()
		for {
			var data []byte
			if err := websocket.Message.Receive(ws, &data); err != nil {
				return
			}
			var m struct {
				ID     int64
				Method string
				Params map[string]any
			}
			json.Unmarshal(data, &m)
			if m.Method == "Page.stopScreencast" {
				f.mu.Lock()
				d, hook := f.stopDelay, f.onStop
				f.mu.Unlock()
				if hook != nil {
					hook()
				}
				time.Sleep(d)
			}
			f.send(map[string]any{"id": m.ID, "result": map[string]any{}})
			switch m.Method {
			case "Page.startScreencast":
				f.mu.Lock()
				f.starts = append(f.starts, m.Params)
				f.session++
				f.inflight = 0
				f.mu.Unlock()
				f.pump()
			case "Page.screencastFrameAck":
				id, _ := m.Params["sessionId"].(float64)
				f.mu.Lock()
				f.acks = append(f.acks, int64(id))
				if int64(id) == f.session && f.inflight > 0 {
					f.inflight--
				}
				f.mu.Unlock()
				f.pump()
			case "Page.stopScreencast":
				f.mu.Lock()
				f.stops++
				f.session = 0
				f.mu.Unlock()
			case "Input.dispatchMouseEvent", "Input.dispatchKeyEvent":
				m.Params["method"] = m.Method
				f.mu.Lock()
				f.inputs = append(f.inputs, m.Params)
				f.mu.Unlock()
			}
		}
	}))
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// pump sends frames while the window has room, each one's JPEG bytes being its
// sequence number so a test can tell frames apart.
func (f *screencastCDP) pump() {
	for {
		f.mu.Lock()
		if f.session == 0 || f.hold || f.inflight >= fakeWindow {
			f.mu.Unlock()
			return
		}
		f.seq++
		f.inflight++
		data := []byte(strconv.Itoa(f.seq))
		if f.jpeg != nil {
			data = f.jpeg
		}
		params := map[string]any{
			"data":     base64.StdEncoding.EncodeToString(data),
			"metadata": map[string]any{"deviceWidth": 756, "deviceHeight": 413, "pageScaleFactor": 1},
		}
		if !f.frameErr {
			params["sessionId"] = f.session
		}
		f.frameErr = false
		f.mu.Unlock()
		f.send(map[string]any{"method": "Page.screencastFrame", "params": params})
	}
}

// raw sends one frame with the given data outside the pump, counted against
// the window as Chrome would count it.
func (f *screencastCDP) raw(data string) {
	f.mu.Lock()
	f.seq++
	f.inflight++
	id := f.session
	f.mu.Unlock()
	f.send(map[string]any{"method": "Page.screencastFrame",
		"params": map[string]any{"data": data, "sessionId": id}})
}

func (f *screencastCDP) setHold(h bool) {
	f.mu.Lock()
	f.hold = h
	f.mu.Unlock()
	f.pump()
}

func (f *screencastCDP) sentAndAcked() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seq, len(f.acks)
}

func (f *screencastCDP) send(v any) {
	f.mu.Lock()
	ws := f.ws
	f.mu.Unlock()
	if ws == nil {
		return
	}
	b, _ := json.Marshal(v)
	f.sendMu.Lock()
	websocket.Message.Send(ws, string(b))
	f.sendMu.Unlock()
}

// die closes the DevTools socket from the browser's side, which is what the
// controller sees when the browser process is killed.
func (f *screencastCDP) die() {
	f.mu.Lock()
	ws := f.ws
	f.mu.Unlock()
	if ws != nil {
		ws.Close()
	}
}

func (f *screencastCDP) client(t *testing.T) *tunnel.CDPClient {
	t.Helper()
	_, p, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	c, err := riderConnect(context.Background(), port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func recvFrame(t *testing.T, ch <-chan []byte, within time.Duration) ([]byte, bool) {
	t.Helper()
	select {
	case b, open := <-ch:
		return b, open
	case <-time.After(within):
		t.Fatalf("no frame and no close within %v", within)
		return nil, false
	}
}

// stopWithin calls stop and fails the test, rather than hanging the binary, if
// it does not return. Stop waits for the stream's worker, so a worker that
// never exits would otherwise hold every test after it until go's own timeout.
// The bound is the one browser call a tear-down makes, plus a second of slack.
func stopWithin(t *testing.T, stop func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(riderLivenessTimeout + time.Second):
		t.Errorf("stop did not return within %v: the stream's worker is not exiting",
			riderLivenessTimeout+time.Second)
	}
}

func waitClosed(t *testing.T, ch <-chan []byte, within time.Duration, why string) {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case _, open := <-ch:
			if !open {
				return
			}
		case <-deadline:
			t.Fatalf("the frame channel was still open %v after %s; the card would keep "+
				"showing the last frame and look like a slow site rather than a dead one", within, why)
		}
	}
}

// ---- every frame is acknowledged -------------------------------------------

// waitAllAcked stops the page changing and waits until every frame the fake
// sent has been acknowledged.
func waitAllAcked(t *testing.T, f *screencastCDP, within time.Duration) {
	t.Helper()
	f.setHold(true)
	deadline := time.Now().Add(within)
	for {
		sent, acked := f.sentAndAcked()
		if acked == sent {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d frames sent and only %d acknowledged; Chrome stops after %d "+
				"unacknowledged frames, so the picture would freeze", sent, acked, fakeWindow)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEveryFrameIsAcknowledgedSoTheStreamDoesNotStopAfterTheFirstFew(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	seen := map[string]bool{}
	deadline := time.Now().Add(5 * time.Second)
	for len(seen) < 2*fakeWindow+2 && time.Now().Before(deadline) {
		select {
		case b, open := <-ch:
			if !open {
				t.Fatal("the stream closed while the browser was alive")
			}
			seen[string(b)] = true
		case <-time.After(time.Second):
		}
	}
	if len(seen) < 2*fakeWindow+2 {
		t.Fatalf("only %d distinct frames arrived: frames are not being acknowledged, and Chrome "+
			"sends nothing once %d are outstanding, so the page would freeze", len(seen), fakeWindow)
	}
	waitAllAcked(t, f, 3*time.Second)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range f.acks {
		if id != f.session {
			t.Fatalf("an ack carried sessionId %d, not the screencast's %d; Chrome ignores it", id, f.session)
		}
	}
}

func TestAFrameThatCannotBeDecodedIsStillAcknowledged(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	waitAllAcked(t, f, 3*time.Second)
	// Not shown, but it holds a place in Chrome's window until it is acked.
	f.raw("%%% not base64 %%%")
	waitAllAcked(t, f, 3*time.Second)
}

func TestAFrameWithNoSessionIdEndsTheStreamInsteadOfStalling(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	f.setHold(true)
	f.mu.Lock()
	f.frameErr = true
	f.mu.Unlock()
	f.setHold(false)
	waitClosed(t, ch, 3*time.Second, "a frame arrived that could not be acknowledged")
}

// ---- the frame rate cap -----------------------------------------------------

func TestTheFrameRateIsCappedAtTheSourceByPacingTheAcks(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	// Past the opening burst Chrome's window allows.
	time.Sleep(500 * time.Millisecond)
	start, _ := f.sentAndAcked()
	time.Sleep(time.Second)
	end, _ := f.sentAndAcked()
	got := end - start
	// The fake sends the moment the window has room, so uncapped this would be
	// thousands a second. One frame of slack for timer edges.
	if got > riderMaxFPS+1 {
		t.Errorf("%d frames produced in one second, cap is %d: the browser is encoding "+
			"frames nobody asked for", got, riderMaxFPS)
	}
	if got < riderMaxFPS*2/3 {
		t.Errorf("only %d frames in one second against a cap of %d: the pacing is starving "+
			"the stream", got, riderMaxFPS)
	}
}

func TestFramesAreHandedOnAsTheyArriveNotAsTheyAreAcknowledged(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	time.Sleep(500 * time.Millisecond)
	n := 0
	deadline := time.After(time.Second)
loop:
	for {
		select {
		case <-ch:
			n++
		case <-deadline:
			break loop
		}
	}
	// Live Chrome showed 7 fps against a cap of 15 when frames were delivered
	// at ack time: each one waited out the pacing of those queued before it.
	if n < riderMaxFPS*2/3 {
		t.Errorf("the viewer received %d frames in a second against a cap of %d", n, riderMaxFPS)
	}
}

func TestTheScreencastIsStartedAtTheNamedQualityWithNoDownscale(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch, 3*time.Second)
	stopWithin(t, stop)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 1 {
		t.Fatalf("Page.startScreencast called %d times", len(f.starts))
	}
	p := f.starts[0]
	if p["format"] != "jpeg" || p["quality"] != float64(riderJPEGQuality) {
		t.Errorf("screencast started with %v", p)
	}
	// Input coordinates are forwarded as-is, which is only right while a frame
	// pixel is a CSS pixel; maxWidth/maxHeight would scale the frame and every
	// click would land somewhere else.
	if _, has := p["maxWidth"]; has {
		t.Errorf("the screencast is downscaled (%v); clicks would miss", p)
	}
	if _, has := p["maxHeight"]; has {
		t.Errorf("the screencast is downscaled (%v); clicks would miss", p)
	}
	if f.stops != 1 {
		t.Errorf("stop sent Page.stopScreencast %d times, want 1", f.stops)
	}
}

// ---- the stream ends when the browser does ----------------------------------

func TestTheStreamClosesWhenTheBrowserProcessDies(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	// A still page, so the only way to notice the death is to look for it
	// rather than to fail an ack.
	waitAllAcked(t, f, 3*time.Second)
	f.die()
	waitClosed(t, ch, riderLivenessEvery+2*riderLivenessTimeout+2*time.Second,
		"the browser's DevTools socket closed on a page that was not changing")
}

func TestTheStreamClosesWhenTheRendererCrashes(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	f.setHold(true)
	// Measured: a crashed renderer sends Inspector.targetCrashed and nothing
	// else, while the browser process keeps answering, so a liveness probe
	// alone would call it alive.
	f.send(map[string]any{"method": "Inspector.targetCrashed", "params": map[string]any{}})
	waitClosed(t, ch, 2*time.Second, "the renderer crashed")
}

// On a page that never stops changing the ack loop never runs dry, so a death
// noticed only between batches of acks would never be noticed at all.
func TestACrashOnAPageThatKeepsChangingStillEndsTheStream(t *testing.T) {
	f := newScreencastCDP(t)
	ch, stop, err := riderFrames(context.Background(), f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	f.send(map[string]any{"method": "Inspector.targetCrashed", "params": map[string]any{}})
	waitClosed(t, ch, 2*time.Second, "the renderer crashed while frames were still flowing")
}

// ---- the single event handler ------------------------------------------------

func TestASecondStreamOnTheSameBrowserIsRefusedNotSilentlyStarved(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	_, stop, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, stop2, err := riderFrames(context.Background(), c); err == nil {
		stopWithin(t, stop2)
		t.Fatal("a second stream took over the client's only event handler; the first " +
			"would have stopped receiving frames and frozen on its last one")
	}
	stopWithin(t, stop)
	ch, stop3, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatalf("after the first stream stopped, a new one was still refused: %v", err)
	}
	defer stopWithin(t, stop3)
	recvFrame(t, ch, 3*time.Second)
}

// The departing stream must not stop a screencast that a new stream started.
// riderTeardownGap runs at the one moment that matters (tear-down begun, stop
// not yet sent) and starts the second stream there every time. If the claim
// were released before the stop, the second stream would claim at once, start
// its screencast, and then have it stopped: three frames from Chrome's window
// and then a picture that never changes.
func TestAViewThatClaimsWhileTheOldOneIsLeavingIsNotStoppedByIt(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)

	// The direct check, independent of where the hook sits: when the departing
	// stream's Page.stopScreencast reaches the browser, the claim on the client
	// must still be that stream's. Any ordering that releases first, however
	// narrow the window, leaves no claim or a newer one there.
	riderCastMu.Lock()
	departing := riderCastBy[c]
	riderCastMu.Unlock()
	var seenMu sync.Mutex
	var stopClaims []*riderClaim
	f.mu.Lock()
	f.onStop = func() {
		riderCastMu.Lock()
		cl := riderCastBy[c]
		riderCastMu.Unlock()
		seenMu.Lock()
		stopClaims = append(stopClaims, cl)
		seenMu.Unlock()
	}
	f.mu.Unlock()

	type started struct {
		ch   <-chan []byte
		stop func()
		err  error
	}
	second := make(chan started, 1)
	gap := func() {
		go func() {
			ch, stop, err := riderFrames(context.Background(), c)
			second <- started{ch, stop, err}
		}()
		// Long enough for a claim that is (wrongly) free to be taken and its
		// screencast started: that is a few round trips to a local fake.
		time.Sleep(300 * time.Millisecond)
	}
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	stopWithin(t, stop1)
	riderTeardownGap.Store(nil)
	seenMu.Lock()
	first := append([]*riderClaim(nil), stopClaims...)
	seenMu.Unlock()
	if len(first) == 0 {
		t.Fatal("the departing stream never sent Page.stopScreencast")
	}
	if first[0] != departing {
		t.Fatalf("when the departing stream's Page.stopScreencast reached the browser the claim was "+
			"%p, not the departing stream's %p: it was released before the stop, so a stream that "+
			"claimed in between had its screencast stopped", first[0], departing)
	}

	var s started
	select {
	case s = <-second:
	case <-time.After(riderClaimWait + time.Second):
		t.Fatal("the second view never got the stream")
	}
	if s.err != nil {
		t.Fatalf("a view that arrived while the previous one was leaving was refused: %v", s.err)
	}
	defer stopWithin(t, s.stop)
	seen := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for len(seen) < 2*fakeWindow+2 {
		select {
		case b, open := <-s.ch:
			if !open {
				t.Fatal("the second view's stream closed")
			}
			seen[string(b)] = true
		case <-deadline:
			t.Fatalf("the second view got %d frames and then nothing: the departing view stopped "+
				"its screencast, and it would sit on its last frame looking alive", len(seen))
		}
	}
}

// A reloaded console page reconnects while its previous socket is still being
// torn down. That is not a second viewer, and must not be told it is.
func TestAReloadWaitsForThePreviousViewInsteadOfBeingToldAnotherIsOpen(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)
	f.mu.Lock()
	f.stopDelay = 500 * time.Millisecond
	f.mu.Unlock()
	stopped := make(chan struct{})
	go func() { defer close(stopped); stopWithin(t, stop1) }()
	t.Cleanup(func() { <-stopped })
	waitClosed(t, ch1, time.Second, "the old view was stopped")
	ch2, stop2, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatalf("the reload was refused while the old view was still letting go: %v", err)
	}
	defer stopWithin(t, stop2)
	recvFrame(t, ch2, 3*time.Second)
}

// On a reload the new socket can arrive before the server has read the old
// one's close, so for a moment the old view still looks live.
func TestAReloadThatArrivesBeforeTheOldViewNoticesItClosedStillGetsTheStream(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)
	go func() {
		time.Sleep(200 * time.Millisecond)
		stop1()
	}()
	ch2, stop2, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatalf("a reload whose old socket closed 200 ms later was told another view is open: %v", err)
	}
	defer stopWithin(t, stop2)
	recvFrame(t, ch2, 3*time.Second)
}

// The tear-down wait is counted from when the previous view starts leaving, not
// from when the new one arrived. Here the old view looks live for 0.8 s of the
// 1 s grace and then takes 2.5 s to tear down (the seam and a slow stop):
// 3.3 s in all, past riderClaimWait counted from arrival, inside it counted
// from leaving.
func TestTheTeardownWaitIsCountedFromWhenThePreviousViewStartsLeaving(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)
	gap := func() { time.Sleep(time.Second) }
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	f.mu.Lock()
	f.stopDelay = 1500 * time.Millisecond
	f.mu.Unlock()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		time.Sleep(800 * time.Millisecond)
		stopWithin(t, stop1)
	}()
	t.Cleanup(func() { <-stopped })
	start := time.Now()
	ch2, stop2, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatalf("refused after %v although the previous view finished its tear-down 2.5 s after it "+
			"began leaving: %v", time.Since(start).Round(time.Millisecond), err)
	}
	riderTeardownGap.Store(nil)
	f.mu.Lock()
	f.stopDelay = 0
	f.mu.Unlock()
	defer stopWithin(t, stop2)
	recvFrame(t, ch2, 3*time.Second)
}

// Each refusal names its own cause. All three used to be able to say "another
// view", which after a reload is simply untrue.
func TestATearDownThatOverrunsTheWaitIsReportedAsThatNotAsAnotherView(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)
	gap := func() { time.Sleep(riderClaimWait + 500*time.Millisecond) }
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	stopped := make(chan struct{})
	go func() { defer close(stopped); stop1() }()
	t.Cleanup(func() {
		select {
		case <-stopped:
		case <-time.After(riderClaimWait + riderLivenessTimeout + time.Second):
			t.Error("the overrunning tear-down never finished")
		}
	})
	waitClosed(t, ch1, time.Second, "the old view was stopped")
	_, _, err = riderFrames(context.Background(), c)
	if err == nil {
		t.Fatal("a claim whose tear-down overran the wait was taken anyway")
	}
	if !strings.Contains(err.Error(), "not finished shutting down") || strings.Contains(err.Error(), "another view") {
		t.Errorf("an overrunning tear-down was not reported as one: %v", err)
	}
}

func TestACallerThatGivesUpWhileThePreviousViewLeavesIsToldSo(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch1, stop1, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch1, 3*time.Second)
	gap := func() { time.Sleep(time.Second) }
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	stopped := make(chan struct{})
	go func() { defer close(stopped); stopWithin(t, stop1) }()
	t.Cleanup(func() { <-stopped })
	waitClosed(t, ch1, time.Second, "the old view was stopped")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _, err = riderFrames(ctx, c)
	if err == nil {
		t.Fatal("a caller that gave up still got the stream")
	}
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "gave up") ||
		strings.Contains(err.Error(), "another view") {
		t.Errorf("a caller giving up during the previous view's tear-down was not told so: %v", err)
	}
}

func TestALiveSecondViewerIsToldAnotherViewIsOpen(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	_, stop, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	_, _, err = riderFrames(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "another view") || strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("a second viewer on a live stream was not told another view is open: %v", err)
	}
	// NO DURATION ASSERTION HERE, AND THAT IS THE FIX.
	//
	// There used to be one: it failed if the refusal took longer than
	// riderClaimGrace+500ms, and its message said "only a view that is leaving
	// is worth waiting for". Both halves were wrong.
	//
	// It contradicted the code it tested. riderClaimClient returns this error
	// ONLY from the grace timer — there is no immediate path — because a claim
	// that still looks live is indistinguishable from the old socket of a reload
	// the server has not read the close of yet. riderClaimGrace's own comment
	// says so, and names the price: "the cost is that a genuine second viewer is
	// refused a second later than it could be." So the implementation always
	// takes about the grace, the assertion passed for that reason, and the
	// regression its message described — waiting the grace for a live view —
	// would not have failed it.
	//
	// And it was a wall-clock budget with 500ms of slack, which on a loaded
	// machine measures the scheduler.
	//
	// What actually distinguishes the two paths is the ERROR, which the
	// assertions above already pin: the grace path says "another view", the long
	// tear-down path says "shutting down", and this test requires the first and
	// refuses the second. A duration check adds nothing but a restatement of a
	// constant.
}

// riderCloseBudget is how long a live stream may take to close once its
// context is cancelled. Nothing on that path waits on the browser: the worker
// leaves at its next select, any call in flight is bound to the same context
// and returns with it, and the channel is closed before the tear-down's own
// browser call. Measured, it is effectively zero. 500 ms leaves room for a
// loaded machine under -race, and stays well under the 4.1 s the liveness probe
// takes to notice a death. A worker that only noticed the cancellation some
// other way fails this; it does not just get slower.
const riderCloseBudget = 500 * time.Millisecond

func TestCancellingTheContextClosesALiveStreamWithinItsBudget(t *testing.T) {
	f := newScreencastCDP(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, stop, err := riderFrames(ctx, f.client(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stopWithin(t, stop)
	recvFrame(t, ch, 3*time.Second)
	cancel()
	waitClosed(t, ch, riderCloseBudget, "the context was cancelled on a page that keeps changing")
}

// The read loop can still be inside the event handler after the stream has
// closed its channel. A send there would panic on the CDP read loop's
// goroutine and take the controller down with it.
func TestAFrameAfterTheStreamClosedIsNotSentOnTheClosedChannel(t *testing.T) {
	out := make(chan []byte, 1)
	rc := &riderCast{wake: make(chan struct{}, 1), out: out, dead: make(chan struct{})}
	rc.close()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a late frame panicked the read loop: %v", p)
		}
	}()
	rc.event("Page.screencastFrame", json.RawMessage(
		`{"data":"`+base64.StdEncoding.EncodeToString([]byte("late"))+`","sessionId":1}`))
	if b, open := <-out; open {
		t.Errorf("a frame (%q) was delivered after the stream closed", b)
	}
}

func TestStopIsIdempotentAndNothingIsAcknowledgedAfterIt(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	ch, stop, err := riderFrames(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	recvFrame(t, ch, 3*time.Second)
	f.setHold(true)
	stopWithin(t, stop)
	stopWithin(t, stop)
	waitClosed(t, ch, 2*time.Second, "stop was called")
	_, before := f.sentAndAcked()
	f.raw(base64.StdEncoding.EncodeToString([]byte("late")))
	time.Sleep(300 * time.Millisecond)
	if _, after := f.sentAndAcked(); after != before {
		t.Error("a frame was acknowledged after stop; the stopped stream is still running")
	}
}

// ---- the endpoints -------------------------------------------------------------

func verifiedSession(id string, c *tunnel.CDPClient) *riderSession {
	return &riderSession{ID: id, Client: c, done: make(chan struct{}),
		Egress: newRiderEgressReport(Egress{Mode: "direct"}, "203.0.113.9", nil, "", nil)}
}

func leakingSession(id string, c *tunnel.CDPClient) *riderSession {
	return &riderSession{ID: id, Client: c, done: make(chan struct{}),
		Egress: newRiderEgressReport(Egress{Mode: "peer", Peer: "p", ProxyAddr: "127.0.0.1:1080"},
			"203.0.113.9", nil, "203.0.113.9", nil)}
}

func dialStream(t *testing.T, session string) *gws.Conn {
	t.Helper()
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	conn, _, err := gws.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+
		"/api/rider/stream?session="+session, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readServerMsg(t *testing.T, conn *gws.Conn) (int, []byte) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	kind, b, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return kind, b
}

func TestTheStreamEndpointDeliversFramesFromAVerifiedRide(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("st1", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	conn := dialStream(t, "st1")
	_, b := readServerMsg(t, conn)
	var m riderServerMsg
	if json.Unmarshal(b, &m) != nil || m.Type != "ready" {
		t.Fatalf("first message is not ready: %s", b)
	}
	for i := 0; i < 3; i++ {
		kind, _ := readServerMsg(t, conn)
		if kind != gws.BinaryMessage {
			t.Fatalf("message %d is not a frame", i)
		}
	}
}

func TestTheStreamEndpointRefusesALeakingRideAndSendsNoFrame(t *testing.T) {
	f := newScreencastCDP(t)
	s := leakingSession("st2", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	conn := dialStream(t, "st2")
	kind, b := readServerMsg(t, conn)
	var m riderServerMsg
	if kind != gws.TextMessage || json.Unmarshal(b, &m) != nil || m.Type != "error" ||
		!strings.Contains(m.Message, "203.0.113.9") {
		t.Fatalf("a leaking ride was not refused by address: %s", b)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 0 {
		t.Error("a screencast was started on a browser whose traffic leaves from the operator's address")
	}
}

func TestTheViewerIsToldWhenTheBrowserProcessExits(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("st3", f.client(t))
	registerForTest(t, s)
	conn := dialStream(t, "st3")
	readServerMsg(t, conn) // ready
	readServerMsg(t, conn) // first frame
	close(s.done)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		kind, b := readServerMsg(t, conn)
		if kind != gws.TextMessage {
			continue
		}
		var m riderServerMsg
		if json.Unmarshal(b, &m) == nil && m.Type == "error" && m.Message != "" {
			return
		}
	}
	t.Error("the viewer was never told the browser exited; it would keep its last frame")
}

func TestTheStreamEndpointRefusesACrossSiteOrigin(t *testing.T) {
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	h := http.Header{"Origin": {"https://evil.example"}}
	conn, resp, err := gws.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+
		"/api/rider/stream?session=x", h)
	if err == nil {
		conn.Close()
		t.Fatal("a page on another origin opened the ride's frame stream")
	}
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		t.Fatal("/api/rider/stream is not registered")
	}
}

func postInput(t *testing.T, body string) map[string]any {
	t.Helper()
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rider/input", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatal("/api/rider/input is not registered")
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("not JSON: %v: %s", err, rec.Body.String())
	}
	return out
}

// inputDeliveryWindow is how long a forwarded input event gets to cross the
// websocket and be appended by the fake's read loop. Delivery normally takes
// microseconds in-process; this is the generous version of that, and it is
// shared so the two input tests cannot drift apart in what they believe about
// the same pipeline.
const inputDeliveryWindow = 250 * time.Millisecond

// waitForInputs blocks until the fake browser has recorded at least n input
// events, and fails naming what did arrive if it does not.
//
// WHY A WAIT AND NOT A COUNT. postInput returns when the HTTP handler answered;
// the event then crosses a websocket and is appended to f.inputs by the fake's
// own read loop (see the Input.dispatch* case above). Those are different
// moments, and nothing connected them: the test counted immediately and so
// raced the goroutine. CI run 44768314477 reported "1 input events reached the
// browser, want 2" with only the mouse event recorded, while 40 consecutive
// local runs passed — the gap is real and only load exposes it.
//
// The poll is 1ms rather than the 150ms pkg/opchat's waitFor uses: that helper
// waits on a libp2p mesh, this one on an in-process websocket that delivers in
// microseconds, and a 150ms granularity would make every run of this test at
// least that slow for nothing. Callers pass a deadline that is a MULTIPLE of
// inputDeliveryWindow, so the deadline's job stays distinct from the window's:
// the window is what delivery needs, the deadline is what turns a hang into a
// named failure.
func waitForInputs(t *testing.T, f *screencastCDP, n int, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		f.mu.Lock()
		got := len(f.inputs)
		f.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			f.mu.Lock()
			have := append([]map[string]any(nil), f.inputs...)
			f.mu.Unlock()
			t.Fatalf("%d input events reached the browser within %s, want %d: %v",
				len(have), d, n, have)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestInputReachesAVerifiedRideAsCDPInputEvents(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("in1", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	for _, body := range []string{
		`{"session":"in1","type":"mouse","event":"down","x":150,"y":120,"button":0}`,
		`{"session":"in1","type":"key","event":"down","key":"a","code":65}`,
	} {
		if out := postInput(t, body); out["error"] != nil {
			t.Fatalf("%s: %v", body, out)
		}
	}
	// 20x the window: delivery needs the window, the deadline only has to be
	// long enough that a hang is reported rather than hidden.
	waitForInputs(t, f, 2, 20*inputDeliveryWindow)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) != 2 {
		t.Fatalf("%d input events reached the browser, want 2: %v", len(f.inputs), f.inputs)
	}
	m := f.inputs[0]
	if m["method"] != "Input.dispatchMouseEvent" || m["type"] != "mousePressed" ||
		m["x"] != float64(150) || m["y"] != float64(120) || m["button"] != "left" {
		t.Errorf("mouse event: %v", m)
	}
	k := f.inputs[1]
	if k["method"] != "Input.dispatchKeyEvent" || k["type"] != "keyDown" || k["text"] != "a" {
		t.Errorf("key event: %v", k)
	}
}

func TestInputIsRefusedForALeakingRideBeforeAnythingIsSent(t *testing.T) {
	f := newScreencastCDP(t)
	s := leakingSession("in2", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	out := postInput(t, `{"session":"in2","type":"key","event":"down","key":"a","code":65}`)
	if msg, _ := out["error"].(string); !strings.Contains(msg, "203.0.113.9") {
		t.Errorf("a leaking ride was not refused by address: %v", out)
	}
	// THIS SECOND CLAIM IS WEAKER THAN IT READS, and saying so is the point.
	//
	// "Nothing reached the browser" was asserted the instant postInput
	// returned. But an event that IS forwarded crosses a websocket and is
	// appended by the fake's read loop afterwards — the same gap that made
	// TestInputReachesAVerifiedRideAsCDPInputEvents flake in CI run
	// 44768314477. So if the refusal above ever broke, this count could still
	// read zero because the goroutine had not run yet: the check would pass
	// for the wrong reason, on the safety claim that a leaking ride's input
	// must never reach the browser.
	//
	// A wait does not fix that — you cannot prove a negative by waiting a
	// while. What it does is give a forwarded event the same chance to arrive
	// that a legitimate one gets in the test above, which is the difference
	// between a check that would notice and one that would not. It waits
	// inputDeliveryWindow, the SAME constant the test above derives its
	// deadline from (20x it), so the two cannot come to believe different
	// things about how long this pipeline takes.
	//
	// WHAT WOULD MAKE IT A PROOF, so it does not have to be rediscovered:
	// forward a sentinel event through a VERIFIED session on this same fake,
	// wait for the sentinel, and then assert the refused event is absent — at
	// that point the pipeline has demonstrably drained and zero means zero.
	// Not done here because screencastCDP tracks a single session id
	// (f.session), so a second session on one fake needs the fake changed,
	// which is more than this fix is.
	deadline := time.Now().Add(inputDeliveryWindow)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		leaked := len(f.inputs)
		f.mu.Unlock()
		if leaked > 0 {
			break // report it below rather than spin out the deadline
		}
		time.Sleep(time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) != 0 {
		t.Errorf("%d input events reached a browser that leaks: %v", len(f.inputs), f.inputs)
	}
}

func TestInputThatIsNotJSONIsRefusedSoAnotherSiteCannotPostIt(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("in3", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	mux := http.NewServeMux()
	registerRiderHandlers(mux)
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", ""} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/rider/input",
			strings.NewReader(`{"session":"in3","type":"key","event":"down","key":"a","code":65}`))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		mux.ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		if out["error"] == nil {
			t.Errorf("Content-Type %q, which a cross-site form can send without a preflight, "+
				"was accepted: %s", ct, rec.Body.String())
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inputs) != 0 {
		t.Errorf("%d keystrokes reached the ride from a request that was not application/json", len(f.inputs))
	}
}

func TestInputEventsMapOntoCDP(t *testing.T) {
	cases := []struct {
		in     riderClientMsg
		method string
		want   map[string]any
	}{
		{riderClientMsg{Type: "mouse", Event: "move", X: 5, Y: 6}, "Input.dispatchMouseEvent",
			map[string]any{"type": "mouseMoved", "x": 5, "y": 6}},
		{riderClientMsg{Type: "mouse", Event: "up", X: 5, Y: 6, Button: 2}, "Input.dispatchMouseEvent",
			map[string]any{"type": "mouseReleased", "button": "right", "clickCount": 1}},
		{riderClientMsg{Type: "mouse", Event: "down", X: -4, Y: 6, Button: 1}, "Input.dispatchMouseEvent",
			map[string]any{"type": "mousePressed", "button": "middle", "x": 0}},
		{riderClientMsg{Type: "mouse", Event: "wheel", X: 5, Y: 6, Delta: -120}, "Input.dispatchMouseEvent",
			map[string]any{"type": "mouseWheel", "deltaY": -120}},
		{riderClientMsg{Type: "key", Event: "down", Key: "Backspace", Code: 8}, "Input.dispatchKeyEvent",
			map[string]any{"type": "rawKeyDown", "key": "Backspace", "windowsVirtualKeyCode": 8}},
		{riderClientMsg{Type: "key", Event: "down", Key: "Enter", Code: 13}, "Input.dispatchKeyEvent",
			map[string]any{"type": "keyDown", "text": "\r"}},
		{riderClientMsg{Type: "key", Event: "up", Key: "a", Code: 65}, "Input.dispatchKeyEvent",
			map[string]any{"type": "keyUp", "key": "a"}},
	}
	for _, c := range cases {
		method, params, err := riderInputCDP(c.in)
		if err != nil || method != c.method {
			t.Errorf("%+v: %s %v", c.in, method, err)
			continue
		}
		for k, v := range c.want {
			if !reflect.DeepEqual(params[k], v) {
				t.Errorf("%+v: %s = %#v, want %#v (all: %v)", c.in, k, params[k], v, params)
			}
		}
	}
	for _, bad := range []riderClientMsg{
		{Type: "mouse", Event: "drag"},
		{Type: "key", Event: "press", Key: "a"},
		{Type: "key", Event: "down"},
		{Type: "touch", Event: "down"},
	} {
		if _, _, err := riderInputCDP(bad); err == nil {
			t.Errorf("%+v was accepted; an event that does nothing must say so", bad)
		}
	}
}

// The console speaks one vocabulary to both viewers. riderClientMsg and
// riderServerMsg must carry every field rdpview's own messages carry, under the
// same JSON names, or one viewer's code silently sends a field the other drops.
func TestTheRideSpeaksTheScreenViewersMessageVocabulary(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "../pkg/rdpview/handler.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tags := func(name string) map[string]bool {
		out := map[string]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || ts.Name.Name != name {
				return true
			}
			for _, f := range ts.Type.(*ast.StructType).Fields.List {
				if f.Tag != nil {
					tag := reflect.StructTag(strings.Trim(f.Tag.Value, "`")).Get("json")
					out[strings.Split(tag, ",")[0]] = true
				}
			}
			return false
		})
		return out
	}
	ours := func(v any) map[string]bool {
		out := map[string]bool{}
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			out[strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]] = true
		}
		return out
	}
	for theirs, mine := range map[string]map[string]bool{
		"clientMsg": ours(riderClientMsg{}),
		"serverMsg": ours(riderServerMsg{}),
	} {
		want := tags(theirs)
		if len(want) == 0 {
			t.Fatalf("rdpview has no %s; this test no longer looks at what it pins", theirs)
		}
		for k := range want {
			if !mine[k] {
				t.Errorf("rdpview's %s has %q and the ride's message does not", theirs, k)
			}
		}
	}
}
