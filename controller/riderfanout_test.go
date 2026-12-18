package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gws "github.com/gorilla/websocket"

	"internal/sync-mesh/pkg/tunnel"
)

// ---- the fan-out: one subscription per ride, many viewers ---------------------
//
// Every test here is bounded by its own timer, so a fan-out that wedges fails
// the test and does not hang the binary.

func watch(t *testing.T, c *tunnel.CDPClient) (<-chan []byte, func()) {
	t.Helper()
	bound := riderClaimWait + riderClaimGrace + time.Second
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	type joined struct {
		ch    <-chan []byte
		leave func()
		err   error
	}
	got := make(chan joined, 1)
	go func() {
		ch, leave, err := riderWatch(ctx, c)
		got <- joined{ch, leave, err}
	}()
	// Bounded here as well as by ctx: a join that wedges on a lock never sees
	// its context, and must fail the test rather than hang the binary.
	select {
	case j := <-got:
		if j.err != nil {
			t.Fatalf("a viewer could not join the ride: %v", j.err)
		}
		return j.ch, j.leave
	case <-time.After(bound + time.Second):
		t.Fatalf("a viewer's join did not return within %v", bound+time.Second)
		return nil, nil
	}
}

// leaveWithin is stopWithin for a viewer: the last viewer's leave waits for the
// subscription's tear-down, which is one bounded browser call.
func leaveWithin(t *testing.T, leave func()) {
	t.Helper()
	stopWithin(t, leave)
}

func frameNum(b []byte) int {
	n, _ := strconv.Atoi(string(b))
	return n
}

// distinct reads ch until it has seen n distinct frames, the channel closes, or
// within runs out, and says which.
func distinct(ch <-chan []byte, n int, within time.Duration) (seen int, closed bool) {
	got := map[string]bool{}
	deadline := time.After(within)
	for len(got) < n {
		select {
		case b, open := <-ch:
			if !open {
				return len(got), true
			}
			got[string(b)] = true
		case <-deadline:
			return len(got), false
		}
	}
	return len(got), false
}

func TestTwoViewersOfOneRideShareOneSubscriptionAndBothSeeItMove(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	b, leaveB := watch(t, c)
	defer leaveWithin(t, leaveA)
	defer leaveWithin(t, leaveB)
	// Checked first, so a second subscription fails at once rather than after
	// the frames below time out. A frame on each means both starts were seen.
	recvFrame(t, a, 3*time.Second)
	recvFrame(t, b, 3*time.Second)
	f.mu.Lock()
	starts := len(f.starts)
	f.mu.Unlock()
	if starts != 1 {
		t.Fatalf("Page.startScreencast was called %d times for one ride with two viewers; the client has one "+
			"event handler, so a second subscription takes the first one's frames", starts)
	}

	want := 2*fakeWindow + 2
	type res struct {
		seen   int
		closed bool
	}
	var ra, rb res
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ra.seen, ra.closed = distinct(a, want, 3*time.Second) }()
	go func() { defer wg.Done(); rb.seen, rb.closed = distinct(b, want, 3*time.Second) }()
	wg.Wait()
	for name, r := range map[string]res{"the first": ra, "the second": rb} {
		if r.closed || r.seen < want {
			t.Errorf("%s viewer saw %d distinct frames (closed=%t), want %d: a viewer of a shared ride is "+
				"not being fed, and it would sit on its last picture looking alive", name, r.seen, r.closed, want)
		}
	}
}

// The important one. A tab that stops reading — backgrounded, on a stalled
// link — must cost only its own frames. If it held up the acknowledgement,
// Chrome would stop after three frames and every view would freeze, which is
// indistinguishable from a hung page.
func TestAViewerThatStopsReadingCostsOnlyItsOwnFramesNotTheAckOrTheOthers(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	// The reading viewer is joined, and read, first: its reader runs before
	// the slow viewer exists, so nothing in the set-up waits on the slow one,
	// and a fan-out that does wait shows up in the measurement below rather
	// than as a set-up that never returns.
	fast, leaveFast := watch(t, c)
	defer leaveWithin(t, leaveFast)
	var fastN atomic.Int64
	var fastClosed atomic.Bool
	go func() {
		for range fast {
			fastN.Add(1)
		}
		fastClosed.Store(true)
	}()
	slow, leaveSlow := watch(t, c) // never read
	defer leaveWithin(t, leaveSlow)

	// Past the opening burst, and long enough for the slow viewer's slot to fill.
	time.Sleep(500 * time.Millisecond)
	n0 := fastN.Load()
	_, ackStart := f.sentAndAcked()
	time.Sleep(time.Second)
	got := fastN.Load() - n0
	_, ackEnd := f.sentAndAcked()
	if fastClosed.Load() {
		t.Fatal("the reading viewer's stream closed while another viewer was merely not reading")
	}
	if got < riderMaxFPS*2/3 {
		t.Errorf("the reading viewer got %d frames in a second against a cap of %d while another viewer "+
			"was not reading: a slow tab is holding up the others", got, riderMaxFPS)
	}
	if acks := ackEnd - ackStart; acks < riderMaxFPS*2/3 {
		t.Errorf("%d frames acknowledged in a second against a cap of %d while a viewer was not reading: "+
			"the acknowledgement is waiting on a viewer, and Chrome stops after %d unacknowledged frames",
			acks, riderMaxFPS, fakeWindow)
	}
	if n := len(slow); n > 1 {
		t.Errorf("the viewer that stopped reading holds %d frames; its buffer is one frame, latest wins", n)
	}
}

// Each viewer's slot is its own and holds the LATEST frame only. A shared queue
// would let one viewer take another's frames; an unbounded one would hand a
// returning tab a backlog and lose the memory bound.
func TestEachViewerHoldsOnlyTheLatestFrameInItsOwnSlot(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	idle, leaveIdle := watch(t, c)
	busy, leaveBusy := watch(t, c)
	defer leaveWithin(t, leaveIdle)
	defer leaveWithin(t, leaveBusy)

	readerDone := make(chan struct{})
	stopReading := make(chan struct{})
	var busyLast []byte
	go func() {
		defer close(readerDone)
		for {
			select {
			case b, open := <-busy:
				if !open {
					return
				}
				busyLast = b
			case <-stopReading:
				return
			}
		}
	}()
	// Many frames go by while the idle viewer reads nothing.
	time.Sleep(700 * time.Millisecond)
	waitAllAcked(t, f, 3*time.Second)
	time.Sleep(100 * time.Millisecond)
	close(stopReading)
	<-readerDone
	sent, _ := f.sentAndAcked()

	var held [][]byte
drain:
	for {
		select {
		case b, open := <-idle:
			if !open {
				t.Fatal("the idle viewer's stream closed")
			}
			held = append(held, b)
		default:
			break drain
		}
	}
	if len(held) != 1 {
		t.Fatalf("the idle viewer holds %d frames after %d were sent; want exactly one, the latest. "+
			"More is a backlog (an unbounded buffer), none is a shared queue the other viewer emptied", len(held), sent)
	}
	if got := frameNum(held[0]); got != sent {
		t.Errorf("the idle viewer holds frame %d, not the latest (%d): an old picture is shown on return", got, sent)
	}
	if got := frameNum(busyLast); got != sent {
		t.Errorf("the reading viewer's last frame is %d, not the latest (%d)", got, sent)
	}
}

func TestAViewerLeavingDoesNotTakeTheStreamAwayFromTheOthers(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	b, leaveB := watch(t, c)
	defer leaveWithin(t, leaveB)
	if n, closed := distinct(a, 2, 2*time.Second); closed || n < 2 {
		t.Fatalf("the first viewer saw %d frames (closed=%t)", n, closed)
	}
	leaveWithin(t, leaveA)
	want := 2*fakeWindow + 2
	if n, closed := distinct(b, want, 3*time.Second); closed || n < want {
		t.Fatalf("after one viewer left, the other saw %d distinct frames (closed=%t), want %d: one tab "+
			"closing ended the ride's picture for every view", n, closed, want)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stops != 0 {
		t.Errorf("Page.stopScreencast was sent %d times while a viewer was still watching", f.stops)
	}
}

// The decision: the subscription stops with its last viewer, so the browser
// does not encode a picture nobody is looking at, and the next viewer starts a
// fresh one.
func TestTheLastViewerLeavingStopsTheSubscriptionAndTheNextStartsAgain(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	recvFrame(t, a, 3*time.Second)
	leaveWithin(t, leaveA)
	f.mu.Lock()
	stops := f.stops
	f.mu.Unlock()
	if stops != 1 {
		t.Errorf("after the last viewer left, Page.stopScreencast was sent %d times, want 1", stops)
	}
	riderFanMu.Lock()
	_, fan := riderFanBy[c]
	riderFanMu.Unlock()
	riderCastMu.Lock()
	_, claim := riderCastBy[c]
	riderCastMu.Unlock()
	if fan || claim {
		t.Errorf("after the last viewer left, the fan (%t) or the claim (%t) is still held", fan, claim)
	}
	b, leaveB := watch(t, c)
	defer leaveWithin(t, leaveB)
	recvFrame(t, b, 3*time.Second)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 2 {
		t.Errorf("Page.startScreencast called %d times, want 2 (one per subscription)", len(f.starts))
	}
}

// A still page sends nothing, so a viewer joining one would otherwise see an
// empty view until something on the page changed.
func TestAViewerJoiningAStillPageGetsThePictureAtOnce(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	defer leaveWithin(t, leaveA)
	recvFrame(t, a, 3*time.Second)
	waitAllAcked(t, f, 3*time.Second)
	time.Sleep(100 * time.Millisecond)
	sent, _ := f.sentAndAcked()
	b, leaveB := watch(t, c)
	defer leaveWithin(t, leaveB)
	got, open := recvFrame(t, b, time.Second)
	if !open || frameNum(got) != sent {
		t.Errorf("a viewer joining a still page got frame %q (open=%t), want the current picture %d", got, open, sent)
	}
}

// The case a reload meets: its old view was the last, so the subscription is
// being torn down when the new one arrives. riderTeardownGap puts the new
// viewer into exactly that moment every time. It must wait and get a live
// stream — not be told another view is open, and not get a screencast the
// departing one then stops.
func TestAViewerArrivingWhileTheSubscriptionIsTornDownWaitsAndGetsALiveStream(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	recvFrame(t, a, 3*time.Second)

	type joined struct {
		ch    <-chan []byte
		leave func()
		err   error
	}
	second := make(chan joined, 1)
	gap := func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), riderClaimWait+riderClaimGrace+time.Second)
			defer cancel()
			ch, leave, err := riderWatch(ctx, c)
			second <- joined{ch, leave, err}
		}()
		time.Sleep(300 * time.Millisecond)
	}
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	leaveWithin(t, leaveA)
	riderTeardownGap.Store(nil)

	var j joined
	select {
	case j = <-second:
	case <-time.After(riderClaimWait + riderClaimGrace + 2*time.Second):
		t.Fatal("the viewer that arrived during the tear-down never got an answer")
	}
	if j.err != nil {
		t.Fatalf("a viewer arriving while the subscription was torn down was refused: %v", j.err)
	}
	defer leaveWithin(t, j.leave)
	want := 2*fakeWindow + 2
	if n, closed := distinct(j.ch, want, 3*time.Second); closed || n < want {
		t.Fatalf("the viewer that arrived during the tear-down saw %d distinct frames (closed=%t), want %d: "+
			"its screencast was stopped by the departing subscription", n, closed, want)
	}
}

// riderFrames' refusals reach a viewer as they are: the fan-out must not fold
// a tear-down that overran into "another view", or into anything else.
func TestATearDownThatOverrunsReachesTheViewerAsThatNotAsAnotherView(t *testing.T) {
	f := newScreencastCDP(t)
	c := f.client(t)
	a, leaveA := watch(t, c)
	recvFrame(t, a, 3*time.Second)
	gap := func() { time.Sleep(riderClaimWait + 500*time.Millisecond) }
	riderTeardownGap.Store(&gap)
	defer riderTeardownGap.Store(nil)
	left := make(chan struct{})
	go func() { defer close(left); leaveA() }()
	t.Cleanup(func() {
		select {
		case <-left:
		case <-time.After(riderClaimWait + riderLivenessTimeout + time.Second):
			t.Error("the overrunning tear-down never finished")
		}
	})
	waitClosed(t, a, time.Second, "the viewer left")
	ctx, cancel := context.WithTimeout(context.Background(), riderClaimWait+riderClaimGrace+time.Second)
	defer cancel()
	_, leave, err := riderWatch(ctx, c)
	if err == nil {
		leaveWithin(t, leave)
		t.Fatal("a viewer joined while the previous subscription's tear-down overran the wait")
	}
	if !strings.Contains(err.Error(), "not finished shutting down") || strings.Contains(err.Error(), "another view") {
		t.Errorf("an overrunning tear-down did not reach the viewer as one: %v", err)
	}
}

func TestTheStreamEndpointServesTwoViewersOfOneRide(t *testing.T) {
	f := newScreencastCDP(t)
	s := verifiedSession("fan1", f.client(t))
	registerForTest(t, s)
	t.Cleanup(func() { close(s.done) })
	conns := []*gws.Conn{dialStream(t, "fan1"), dialStream(t, "fan1")}
	for i, conn := range conns {
		_, b := readServerMsg(t, conn)
		var m riderServerMsg
		if json.Unmarshal(b, &m) != nil || m.Type != "ready" {
			t.Fatalf("view %d: first message is not ready: %s", i, b)
		}
	}
	for i, conn := range conns {
		for k := 0; k < 3; k++ {
			if kind, b := readServerMsg(t, conn); kind != gws.BinaryMessage {
				t.Fatalf("view %d message %d is not a frame: %s", i, k, b)
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.starts) != 1 {
		t.Errorf("two views of one ride started %d screencasts", len(f.starts))
	}
}
