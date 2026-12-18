package capmod_test

// Tests for the module's side of mesh.dial: Agent and DialConn.
//
// The ruling that widened mesh.dial from one peer to an ordered chain exists so
// that a delivered plugin can serve commands that dial through the mesh; this
// is the client half it depends on, and it is the concurrency-sensitive half:
//
//   - one pipe carries host-service answers AND the traffic of an open dial, so
//     Agent keeps them apart (slot exclusion) and must not mistake what is left
//     of a finished dial for the next answer (frame dropping);
//   - an answer that was given up on may still arrive, so a lost answer poisons
//     the Agent rather than let the next call take it;
//   - tls.Conn and friends need a net.Conn whose Close wakes a blocked Read and
//     whose read deadline fires on a Read already blocked.
//
// Most tests run Agent against the real ServeHost over net.Pipe. net.Pipe is
// synchronous, which makes the order of frames deterministic but means a side
// that is not reading blocks the other: the one scenario that needs the pipe to
// buffer (a hang-up that crosses the module's own Close) uses OS pipes, as a
// real module does. A few tests use a hand-written peer instead of ServeHost
// to put exact frames on the wire.
//
// Run with -race: the deadline, Close and slot handling are all cross-goroutine.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

const wait = 5 * time.Second

// dialHost is a Host whose mesh.dial hands out the connections a test queued, in
// order, and can be told to stall.
type dialHost struct {
	mu    sync.Mutex
	conns chan net.Conn
	dials []dialRec
	calls int
	block chan struct{} // if non-nil, MeshDial waits for it to close
}

func newDialHost() *dialHost { return &dialHost{conns: make(chan net.Conn, 8)} }

func (h *dialHost) ScopeCheck(target string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	return target != "outside"
}
func (h *dialHost) LootWrite(string, []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
	return nil
}
func (h *dialHost) Progress(string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls++
}
func (h *dialHost) MeshDial(hops []string, addr string) (net.Conn, error) {
	h.mu.Lock()
	h.calls++
	h.dials = append(h.dials, dialRec{append([]string(nil), hops...), addr})
	block := h.block
	h.mu.Unlock()
	if block != nil {
		<-block
	}
	select {
	case c := <-h.conns:
		return c, nil
	default:
		return nil, errors.New("test host: no connection queued")
	}
}

func (h *dialHost) callCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls
}

func (h *dialHost) dialLog() []dialRec {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]dialRec(nil), h.dials...)
}

// remote queues a connection for the host's next dial and returns the far end.
func (h *dialHost) remote(t *testing.T) net.Conn {
	t.Helper()
	near, far := net.Pipe()
	h.conns <- near
	t.Cleanup(func() { far.Close() })
	return far
}

// tap counts the Write calls the host makes on its side of the pipe. A frame is
// two Writes (header, body), so a count that moved means the host has started a
// frame — which is how a test knows a pump is inside sendJSON without sleeping.
type tap struct {
	io.ReadWriteCloser
	writes atomic.Int64
}

func (t *tap) Write(p []byte) (int, error) {
	t.writes.Add(1)
	return t.ReadWriteCloser.Write(p)
}

func (t *tap) waitFor(tb testing.TB, n int64, what string) {
	tb.Helper()
	deadline := time.Now().Add(wait)
	for t.writes.Load() < n {
		if time.Now().After(deadline) {
			tb.Fatalf("host wrote %d times, wanted %d: %s", t.writes.Load(), n, what)
		}
		time.Sleep(time.Millisecond)
	}
}

// duplex is one end of a pair of OS pipes: unlike net.Pipe it buffers.
type duplex struct{ r, w *os.File }

func (d duplex) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d duplex) Write(p []byte) (int, error) { return d.w.Write(p) }
func (d duplex) Close() error {
	e1, e2 := d.r.Close(), d.w.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

type harness struct {
	agent *capmod.Agent
	host  *dialHost
	tap   *tap
	mod   io.ReadWriteCloser
	done  chan error
}

func newHarness(t *testing.T, buffered bool) *harness {
	t.Helper()
	h := &harness{host: newDialHost(), done: make(chan error, 1)}
	var hostEnd io.ReadWriteCloser
	if buffered {
		r1, w1, err := os.Pipe() // host -> module
		if err != nil {
			t.Fatal(err)
		}
		r2, w2, err := os.Pipe() // module -> host
		if err != nil {
			t.Fatal(err)
		}
		h.mod, hostEnd = duplex{r1, w2}, duplex{r2, w1}
	} else {
		h.mod, hostEnd = net.Pipe()
	}
	h.tap = &tap{ReadWriteCloser: hostEnd}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { h.done <- capmod.ServeHost(ctx, h.tap, h.host) }()
	h.agent = capmod.NewAgent(h.mod)
	t.Cleanup(func() {
		h.mod.Close()
		cancel()
		if h.host.block != nil {
			// a stalled MeshDial is released by the test; do not hang on it
			select {
			case <-h.done:
			case <-time.After(wait):
			}
			return
		}
		select {
		case <-h.done:
		case <-time.After(wait):
			t.Errorf("ServeHost did not return after the module's pipe closed")
		}
	})
	return h
}

func (h *harness) dial(t *testing.T, hops ...string) (net.Conn, net.Conn) {
	t.Helper()
	far := h.host.remote(t)
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	c, err := h.agent.MeshDial(ctx, hops, "10.0.0.9:445")
	if err != nil {
		t.Fatalf("MeshDial: %v", err)
	}
	return c, far
}

type readRes struct {
	b   []byte
	err error
	at  time.Time
}

func asyncRead(c net.Conn, n int) <-chan readRes {
	ch := make(chan readRes, 1)
	go func() {
		b := make([]byte, n)
		got, err := c.Read(b)
		ch <- readRes{b[:got], err, time.Now()}
	}()
	return ch
}

func await(t *testing.T, ch <-chan readRes, what string) readRes {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(wait):
		t.Fatalf("%s: Read did not return: a goroutine blocked in Read would be stuck for good", what)
		return readRes{}
	}
}

func mustRead(t *testing.T, c net.Conn, want string) {
	t.Helper()
	r := await(t, asyncRead(c, len(want)), "read "+want)
	if r.err != nil || string(r.b) != want {
		t.Fatalf("read (%q, %v), want %q", r.b, r.err, want)
	}
}

// within runs f and fails the test if it has not returned in time: a call that
// should have been refused or answered but waits instead is a hang, and a hung
// module is the failure being tested for.
func within[T any](t *testing.T, what string, f func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() { ch <- f() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(wait):
		t.Fatalf("%s did not return: it should have been answered or refused, not left waiting", what)
		var zero T
		return zero
	}
}

func mustScope(t *testing.T, a *capmod.Agent, target string, want bool) {
	t.Helper()
	got, err := a.ScopeCheck(target)
	if err != nil || got != want {
		t.Fatalf("ScopeCheck(%q) = (%v, %v), want (%v, nil)", target, got, err, want)
	}
}

// ---- ids, and frames that belong to a finished dial ----

// Open a dial, close it, open a second and it is id 2; ids are never reused, and
// that is what lets everything addressed to id 1 be recognised as stale. Bytes
// the peer sent before the module closed can still be on the wire when the next
// request goes out; they must not be taken for its answer.
func TestAgentSecondDialIsID2AndFramesOfTheFinishedDialAreDropped(t *testing.T) {
	h := newHarness(t, false)

	c1, far1 := h.dial(t, "peer-a", "peer-b")
	if got := capmod.DialID(c1); got != 1 {
		t.Fatalf("first dial has id %d, want 1", got)
	}
	if log := h.host.dialLog(); len(log) != 1 || len(log[0].hops) != 2 || log[0].hops[0] != "peer-a" || log[0].hops[1] != "peer-b" {
		t.Fatalf("host was asked to dial %+v: the chain did not arrive intact", log)
	}
	if got := c1.RemoteAddr().String(); !strings.Contains(got, "peer-a,peer-b") {
		t.Errorf("RemoteAddr %q does not show the chain", got)
	}
	go far1.Write([]byte("one"))
	mustRead(t, c1, "one")

	// The peer sends again; the pump reads it and blocks writing it to the
	// module, which is not reading. Wait until it is inside that write, then
	// the module closes: the frame is now in flight for a dial that is over.
	base := h.tap.writes.Load()
	if _, err := far1.Write([]byte("late-for-1")); err != nil {
		t.Fatal(err)
	}
	h.tap.waitFor(t, base+1, "the pump never started writing the late frame")
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}

	c2, far2 := h.dial(t, "peer-c")
	if got := capmod.DialID(c2); got != 2 {
		t.Fatalf("second dial has id %d, want 2: the late frame for dial 1 was taken for the answer, or ids were reused", got)
	}
	go far2.Write([]byte("two"))
	mustRead(t, c2, "two") // not "late-for-1": the stale frame never reached this conn

	// And now an ordinary callback after the second dial, with its own late frame.
	base = h.tap.writes.Load()
	if _, err := far2.Write([]byte("late-for-2")); err != nil {
		t.Fatal(err)
	}
	h.tap.waitFor(t, base+1, "the pump never started writing the second late frame")
	if err := c2.Close(); err != nil {
		t.Fatal(err)
	}
	mustScope(t, h.agent, "10.0.0.5", true)
	mustScope(t, h.agent, "outside", false)
	if err := h.agent.LootWrite("k", []byte("v")); err != nil {
		t.Fatalf("a call after the dials were closed failed: %v", err)
	}
}

// A hang-up that crosses the module's own Close leaves two frames behind: the
// peer's close, and the agent's "no such open dial" for the Close that arrived
// after the dial was already released. Needs a buffered pipe: with net.Pipe the
// host's reply blocks until the module reads, and the module's next request
// blocks until the host reads (see ServeHost's stated limitation).
func TestAgentDropsTheFramesLeftByAHangUpThatCrossedClose(t *testing.T) {
	h := newHarness(t, true)
	c, far := h.dial(t, "peer-a")
	base := h.tap.writes.Load()

	far.Close() // peer hangs up; the pump announces it
	h.tap.waitFor(t, base+2, "the host never sent the peer's close")
	if err := c.Close(); err != nil { // module closes without having read it
		t.Fatal(err)
	}
	// The host answers that close with "no such open dial" before it answers
	// the next request, so both stale frames precede the answer.
	mustScope(t, h.agent, "10.0.0.5", true)

	c2, _ := h.dial(t, "peer-a")
	if got := capmod.DialID(c2); got != 2 {
		t.Fatalf("second dial has id %d, want 2", got)
	}
	c2.Close()
}

// Stale frames can also turn up after the next dial's answer, when the dial is
// already open. DialConn.Read drops frames for a lower id for the same reason.
func TestDialConnSkipsFramesOfAnEarlierDial(t *testing.T) {
	mod, peer := net.Pipe()
	defer mod.Close()
	defer peer.Close()
	agent := capmod.NewAgent(mod)

	open := func(id uint32) net.Conn {
		type res struct {
			c   net.Conn
			err error
		}
		ch := make(chan res, 1)
		go func() {
			c, err := agent.MeshDial(context.Background(), []string{"p"}, "x:1")
			ch <- res{c, err}
		}()
		peerReadFrame(t, peer)
		peerSend(t, peer, map[string]any{"ok": true, "val": id})
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.c
	}

	c1 := open(1)
	closed := make(chan struct{})
	go func() { c1.Close(); close(closed) }()
	peerReadFrame(t, peer) // the close frame
	<-closed

	c2 := open(2)
	go func() {
		peerSend(t, peer, map[string]any{"dial": 1, "data": []byte("stale")})
		peerSend(t, peer, map[string]any{"dial": 1, "close": true, "err": "no such open dial"})
		peerSend(t, peer, map[string]any{"dial": 2, "data": []byte("fresh")})
	}()
	mustRead(t, c2, "fresh")
}

func peerReadFrame(t *testing.T, peer net.Conn) []byte {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(wait))
	b, err := capmod.ReadFrame(peer)
	if err != nil {
		t.Fatalf("peer: no frame from the module: %v", err)
	}
	return b
}

func peerSend(t *testing.T, peer net.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	peer.SetWriteDeadline(time.Now().Add(wait))
	if err := capmod.WriteFrame(peer, b); err != nil {
		t.Errorf("peer: cannot send: %v", err)
	}
}

// ---- slot exclusion ----

func TestAgentAllowsOnlyOneUseOfThePipeAtATime(t *testing.T) {
	h := newHarness(t, false)
	c1, _ := h.dial(t, "peer-a")
	callsWithDialOpen := h.host.callCount()

	t.Run("a host-service call while a dial is open fails at once and sends nothing", func(t *testing.T) {
		start := time.Now()
		err := within(t, "ScopeCheck during a dial", func() error { _, err := h.agent.ScopeCheck("10.0.0.5"); return err })
		if err == nil || !strings.Contains(err.Error(), "mesh.dial is open") {
			t.Fatalf("ScopeCheck during a dial = %v, want a refusal that names the open dial", err)
		}
		if time.Since(start) > time.Second {
			t.Errorf("the refusal took %v; it must not wait for the dial", time.Since(start))
		}
		if err := within(t, "Progress during a dial", func() error { return h.agent.Progress("x") }); err == nil {
			t.Error("Progress during a dial succeeded")
		}
		if err := within(t, "LootWrite during a dial", func() error { return h.agent.LootWrite("k", nil) }); err == nil {
			t.Error("LootWrite during a dial succeeded")
		}
		if got := h.host.callCount(); got != callsWithDialOpen {
			t.Errorf("the host saw %d calls, want %d: a refused call must not reach the pipe", got, callsWithDialOpen)
		}
	})

	t.Run("a second dial waits, and gives up with its context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		c, err := h.agent.MeshDial(ctx, []string{"peer-b"}, "10.0.0.9:445")
		if c != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second dial = (%v, %v), want the context's deadline", c, err)
		}
		if got := len(h.host.dialLog()); got != 1 {
			t.Errorf("host saw %d dials, want 1: the waiting dial must not have been sent", got)
		}
	})

	t.Run("a refused call does not poison the agent", func(t *testing.T) {
		if err := c1.Close(); err != nil {
			t.Fatal(err)
		}
		mustScope(t, h.agent, "10.0.0.5", true)
	})

	t.Run("a second dial gets the slot when the first is closed", func(t *testing.T) {
		c2, _ := h.dial(t, "peer-a")
		got := make(chan struct {
			c   net.Conn
			err error
		}, 1)
		h.host.remote(t)
		go func() {
			c, err := h.agent.MeshDial(context.Background(), []string{"peer-b"}, "10.0.0.9:445")
			got <- struct {
				c   net.Conn
				err error
			}{c, err}
		}()
		select {
		case r := <-got:
			t.Fatalf("second dial returned (%v, %v) while the first was open", r.c, r.err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := c2.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-got:
			if r.err != nil {
				t.Fatal(r.err)
			}
			if id := capmod.DialID(r.c); id != 3 {
				t.Errorf("dial id %d, want 3 (the dials so far were 1 and 2)", id)
			}
			r.c.Close()
		case <-time.After(wait):
			t.Fatal("closing the first dial did not let the waiting one proceed")
		}
	})
}

// ---- a lost answer poisons the agent ----

// If the wait for an answer is abandoned the answer may still arrive; read by
// the next call it would be taken for that call's. So the agent refuses to go
// on, instead of risking a scope answer that belongs to a different question.
func TestAgentIsPoisonedByALostAnswer(t *testing.T) {
	t.Run("the context ends while the host is stalled", func(t *testing.T) {
		h := newHarness(t, false)
		h.host.block = make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(h.host.block) }) }
		t.Cleanup(release)
		h.host.remote(t)

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		c, err := h.agent.MeshDial(ctx, []string{"peer-a"}, "10.0.0.9:445")
		if c != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled dial = (%v, %v), want the context's deadline", c, err)
		}
		release() // the answer is now on its way and nobody asked for it

		calls := h.host.callCount()
		for name, f := range map[string]func() error{
			"ScopeCheck": func() error { _, err := h.agent.ScopeCheck("10.0.0.5"); return err },
			"LootWrite":  func() error { return h.agent.LootWrite("k", []byte("v")) },
			"Progress":   func() error { return h.agent.Progress("x") },
			"MeshDial": func() error {
				ctx, cancel := context.WithTimeout(context.Background(), wait)
				defer cancel()
				c, err := h.agent.MeshDial(ctx, []string{"peer-a"}, "10.0.0.9:445")
				if c != nil {
					c.Close()
				}
				return err
			},
		} {
			err := within(t, name+" after a lost answer", f)
			if err == nil || !strings.Contains(err.Error(), "out of step") {
				t.Errorf("%s after a lost answer = %v, want a refusal saying the conversation is out of step", name, err)
			}
		}
		if got := h.host.callCount(); got != calls {
			t.Errorf("a poisoned agent still sent %d request(s)", got-calls)
		}
	})

	t.Run("the agent hangs up before answering", func(t *testing.T) {
		mod, peer := net.Pipe()
		defer mod.Close()
		agent := capmod.NewAgent(mod)
		go func() {
			peerReadFrame(t, peer)
			peer.Close()
		}()
		err := within(t, "ScopeCheck against a vanished agent", func() error { _, err := agent.ScopeCheck("10.0.0.5"); return err })
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ScopeCheck against a vanished agent = %v, want io.ErrUnexpectedEOF", err)
		}
		err = within(t, "a second call", func() error { _, err := agent.ScopeCheck("10.0.0.5"); return err })
		if err == nil || !strings.Contains(err.Error(), "out of step") {
			t.Errorf("a second call = %v, want it refused as out of step", err)
		}
	})

	t.Run("dial traffic where an answer was expected", func(t *testing.T) {
		mod, peer := net.Pipe()
		defer mod.Close()
		defer peer.Close()
		agent := capmod.NewAgent(mod)
		go func() {
			peerReadFrame(t, peer)
			peerSend(t, peer, map[string]any{"dial": 7, "data": []byte("x")})
		}()
		err := within(t, "ScopeCheck given dial traffic", func() error { _, err := agent.ScopeCheck("10.0.0.5"); return err })
		if err == nil || !strings.Contains(err.Error(), "dial 7") {
			t.Fatalf("ScopeCheck = %v, want an error naming the stray dial", err)
		}
		err = within(t, "a second call", func() error { _, err := agent.ScopeCheck("10.0.0.5"); return err })
		if err == nil || !strings.Contains(err.Error(), "out of step") {
			t.Errorf("a second call = %v, want it refused as out of step", err)
		}
	})
}

// ---- DialConn: deadline, Close ----

func TestDialConnReadDeadlineFiresOnABlockedRead(t *testing.T) {
	h := newHarness(t, false)
	c, far := h.dial(t, "peer-a")

	t.Run("a deadline set before the Read", func(t *testing.T) {
		start := time.Now()
		c.SetReadDeadline(start.Add(80 * time.Millisecond))
		r := await(t, asyncRead(c, 8), "deadline")
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = (%q, %v), want a deadline error", r.b, r.err)
		}
		var ne net.Error
		if !errors.As(r.err, &ne) || !ne.Timeout() {
			t.Errorf("%v is not a net.Error timeout: a TLS or HTTP client would treat it as fatal", r.err)
		}
		if d := r.at.Sub(start); d < 60*time.Millisecond || d > 2*time.Second {
			t.Errorf("the deadline fired after %v, want about 80ms", d)
		}
	})

	t.Run("a deadline that has already passed", func(t *testing.T) {
		c.SetReadDeadline(time.Now().Add(-time.Second))
		r := await(t, asyncRead(c, 8), "past deadline")
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = (%q, %v), want a deadline error", r.b, r.err)
		}
	})

	t.Run("a deadline set while the Read is already blocked", func(t *testing.T) {
		c.SetReadDeadline(time.Time{})
		ch := asyncRead(c, 8)
		select {
		case r := <-ch:
			t.Fatalf("Read returned (%q, %v) with no data and no deadline", r.b, r.err)
		case <-time.After(60 * time.Millisecond):
		}
		start := time.Now()
		c.SetReadDeadline(start.Add(50 * time.Millisecond))
		r := await(t, ch, "deadline set mid-Read")
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = (%q, %v), want a deadline error", r.b, r.err)
		}
	})

	t.Run("a deadline moved forward keeps the Read waiting", func(t *testing.T) {
		c.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		ch := asyncRead(c, 8)
		time.Sleep(20 * time.Millisecond)
		c.SetReadDeadline(time.Now().Add(wait))
		select {
		case r := <-ch:
			t.Fatalf("Read returned (%q, %v) at the old deadline, which had been moved", r.b, r.err)
		case <-time.After(200 * time.Millisecond):
		}
		go far.Write([]byte("data"))
		r := await(t, ch, "data after the deadline moved")
		if r.err != nil || string(r.b) != "data" {
			t.Fatalf("Read = (%q, %v), want data", r.b, r.err)
		}
	})

	t.Run("a timeout is not sticky and loses no frame", func(t *testing.T) {
		c.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		if r := await(t, asyncRead(c, 8), "timeout"); !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read = (%q, %v), want a deadline error", r.b, r.err)
		}
		// The read that timed out is still in flight; the frame it gets is the
		// next Read's.
		go far.Write([]byte("after"))
		time.Sleep(50 * time.Millisecond)
		c.SetReadDeadline(time.Time{})
		mustRead(t, c, "after")
	})

	t.Run("the connection is still good for a close and a call", func(t *testing.T) {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		mustScope(t, h.agent, "10.0.0.5", true)
	})
}

func TestDialConnCloseWakesABlockedRead(t *testing.T) {
	h := newHarness(t, false)
	c, _ := h.dial(t, "peer-a")

	ch := asyncRead(c, 8)
	select {
	case r := <-ch:
		t.Fatalf("Read returned (%q, %v) with nothing to read", r.b, r.err)
	case <-time.After(80 * time.Millisecond):
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	r := await(t, ch, "Close")
	if !errors.Is(r.err, net.ErrClosed) {
		t.Fatalf("a Read woken by Close returned (%q, %v), want net.ErrClosed", r.b, r.err)
	}

	if err := c.Close(); err != nil {
		t.Errorf("a second Close = %v, want nil", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("Write after Close succeeded")
	}
	if r := await(t, asyncRead(c, 8), "Read after Close"); r.err == nil {
		t.Errorf("Read after Close returned %q with no error", r.b)
	}

	// Close freed the slot, and the read it abandoned (still in flight on the
	// pipe) is handed to the next reader instead of being lost or racing it.
	mustScope(t, h.agent, "10.0.0.5", true)
}

// Close wakes a Read that a TLS handshake (or any other goroutine) is blocked
// in. Many iterations under -race, because Close, Read and the deadline all
// touch the same state from different goroutines.
func TestDialConnReadCloseAndDeadlineRace(t *testing.T) {
	h := newHarness(t, false)
	for i := 0; i < 25; i++ {
		c, _ := h.dial(t, "peer-a")
		ch := asyncRead(c, 8)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); c.SetReadDeadline(time.Now().Add(time.Duration(i%3) * time.Millisecond)) }()
		go func() { defer wg.Done(); time.Sleep(time.Duration(i%4) * time.Millisecond); c.Close() }()
		wg.Wait()
		r := await(t, ch, "racing Read")
		if !errors.Is(r.err, net.ErrClosed) && !errors.Is(r.err, os.ErrDeadlineExceeded) {
			t.Fatalf("iteration %d: Read = (%q, %v), want closed or deadline", i, r.b, r.err)
		}
		mustScope(t, h.agent, "10.0.0.5", true)
	}
}

// The peer hanging up is an EOF, and a peer failure is its message.
func TestDialConnReportsThePeerHangingUp(t *testing.T) {
	h := newHarness(t, true)
	c, far := h.dial(t, "peer-a")
	go far.Write([]byte("bye"))
	mustRead(t, c, "bye")
	far.Close()
	r := await(t, asyncRead(c, 8), "hang-up")
	if r.err != io.EOF {
		t.Fatalf("Read after the peer hung up = (%q, %v), want io.EOF", r.b, r.err)
	}
	if r := await(t, asyncRead(c, 8), "second Read"); r.err != io.EOF {
		t.Errorf("a second Read = %v, want io.EOF again", r.err)
	}
	c.Close()
	mustScope(t, h.agent, "10.0.0.5", true)
}
