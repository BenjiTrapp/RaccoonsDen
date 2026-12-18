package ipc

// ONE SLOW COMMAND NO LONGER HOLDS UP THE REST — and the four things that
// had to stay true while that changed.
//
// The server used to run the handler INLINE in the connection's read loop, so
// every request waited for the one before it. A topology collection sleeps
// three seconds by design, and the console's auth-status, peers and sightings
// panels sat behind it; measured on the live demo, first paint was 0.2s warm
// while confirmation took 12–15s, which is this queue and nothing else.
//
// Dispatching per request is a small edit with four ways to go wrong, and each
// one gets a test rather than a comment:
//
//   1. the point itself — a fast command overtakes a slow one;
//   2. responses must still reach the caller that asked (correlation was built
//      for exactly this and had never been exercised against a genuinely
//      concurrent server);
//   3. the concurrency has to stay BOUNDED, because a command here can spawn a
//      process and an implant with forty in flight is a louder signature;
//   4. a command that panics must still answer, or the caller waits out the
//      full 30-second timeout and the operator sees a dead panel.
//
// Plus the shutdown edge: `quit` closes the connection, and a command still
// writing its answer must not have the socket pulled out from under it.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startServerWithClient pairs a RascalServer with a real ControllerClient over
// a private socket — the actual path a console request takes, rather than a
// hand-rolled stand-in.
func startServerWithClient(t *testing.T, handler CommandHandler) (*RascalServer, *ControllerClient) {
	t.Helper()

	old := SocketPath
	sock := filepath.Join(os.TempDir(), fmt.Sprintf("rd-cc-%d-%d.sock", os.Getpid(), nextSock()))
	SetSocketPath(sock)
	t.Cleanup(func() { SetSocketPath(old); _ = os.Remove(sock) })

	s, err := NewRascalServer(handler)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	c, err := NewControllerClient()
	if err != nil {
		s.Stop()
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() { c.Close(); s.Stop() })
	return s, c
}

// 1. THE POINT. A fast command issued after a slow one must come back first.
func TestAFastCommandOvertakesASlowOne(t *testing.T) {
	const slowFor = 1500 * time.Millisecond

	_, c := startServerWithClient(t, func(cmd string, args []string) string {
		if cmd == "topology" {
			time.Sleep(slowFor)
			return "topology-done"
		}
		return cmd + "-done"
	})

	slowDone := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		if _, err := c.Send("topology"); err != nil {
			t.Error(err)
		}
		slowDone <- time.Since(start)
	}()

	// Make sure the slow one is genuinely in the handler before asking for the
	// fast one; otherwise the test could pass by racing ahead of it.
	time.Sleep(200 * time.Millisecond)

	start := time.Now()
	resp, err := c.Send("auth-status")
	fastTook := time.Since(start)
	if err != nil {
		t.Fatalf("the fast command failed: %v", err)
	}
	if resp != "auth-status-done" {
		t.Fatalf("the fast command got %q", resp)
	}

	// Generous, because this runs on loaded CI as well as a quiet laptop: the
	// claim is "it did not wait for the slow one", not a latency figure.
	if fastTook > slowFor/2 {
		t.Errorf("a command answerable instantly took %v while a %v command was "+
			"running: it is still queueing behind it, which is what dispatching "+
			"per request was supposed to end", fastTook, slowFor)
	}
	if took := <-slowDone; took < slowFor {
		t.Errorf("the slow command returned in %v, less than the %v it sleeps: "+
			"the test is not measuring what it thinks it is", took, slowFor)
	}
}

// 2. CORRELATION, now that responses genuinely come back out of order. The
// CmdID echo was added for this and had never faced a concurrent server.
func TestEveryResponseReachesTheCallerThatAskedForIt(t *testing.T) {
	// Each command sleeps a different amount, so the replies are guaranteed to
	// arrive in a different order from the requests.
	_, c := startServerWithClient(t, func(cmd string, args []string) string {
		var ms int
		_, _ = fmt.Sscanf(cmd, "cmd-%d", &ms)
		time.Sleep(time.Duration(ms%7*40) * time.Millisecond)
		return "answer-for-" + cmd
	})

	const callers = 24
	var wg sync.WaitGroup
	bad := make(chan string, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			cmd := fmt.Sprintf("cmd-%d", k)
			resp, err := c.Send(cmd)
			if err != nil {
				bad <- fmt.Sprintf("%s: %v", cmd, err)
				return
			}
			if resp != "answer-for-"+cmd {
				bad <- fmt.Sprintf("%s received %q", cmd, resp)
			}
		}(i)
	}
	wg.Wait()
	close(bad)

	for msg := range bad {
		t.Errorf("a caller got somebody else's response — the failure the CmdID "+
			"correlation exists to prevent: %s", msg)
	}
}

// 3. BOUNDED. Unbounded dispatch would be the easy version of this change and
// the wrong one: a command can spawn a process, and the number of them running
// at once is part of the implant's signature.
func TestConcurrencyStaysWithinTheBound(t *testing.T) {
	var running, peak int64
	release := make(chan struct{})

	_, c := startServerWithClient(t, func(cmd string, args []string) string {
		n := atomic.AddInt64(&running, 1)
		for {
			p := atomic.LoadInt64(&peak)
			if n <= p || atomic.CompareAndSwapInt64(&peak, p, n) {
				break
			}
		}
		<-release
		atomic.AddInt64(&running, -1)
		return "done"
	})

	// Far more callers than slots, all held inside the handler at once.
	const callers = maxConcurrentCommands * 4
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = c.Send("hold") }()
	}

	// Let the pool fill and the surplus pile up behind it.
	time.Sleep(400 * time.Millisecond)
	got := atomic.LoadInt64(&peak)
	close(release)
	wg.Wait()

	if got > maxConcurrentCommands {
		t.Errorf("%d commands ran at once against a bound of %d: the dispatch is "+
			"unbounded, and a burst of requests becomes a burst of concurrent "+
			"activity on the victim", got, maxConcurrentCommands)
	}
	if got < 2 {
		t.Errorf("peak concurrency was %d: nothing is running in parallel, so "+
			"this test would pass against the old sequential server and proves "+
			"nothing", got)
	}
	t.Logf("peak concurrency %d of a bound of %d, with %d callers",
		got, maxConcurrentCommands, callers)
}

// 4. A PANICKING COMMAND STILL ANSWERS. Without this the caller waits out the
// whole sendTimeout for a response that will never come.
func TestAPanickingCommandAnswersInsteadOfHanging(t *testing.T) {
	_, c := startServerWithClient(t, func(cmd string, args []string) string {
		if cmd == "boom" {
			panic("the command blew up")
		}
		return "fine"
	})

	type outcome struct {
		resp string
		err  error
		took time.Duration
	}
	done := make(chan outcome, 1)
	go func() {
		start := time.Now()
		r, err := c.Send("boom")
		done <- outcome{r, err, time.Since(start)}
	}()

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("a panicking command produced an error rather than a "+
				"reported failure: %v", got.err)
		}
		if !strings.Contains(got.resp, "failed") {
			t.Errorf("a panicking command answered %q; the operator needs to be "+
				"told it failed", got.resp)
		}
		t.Logf("answered in %v: %s", got.took, got.resp)
	case <-time.After(5 * time.Second):
		t.Fatalf("a panicking command never answered; the caller would wait out "+
			"the full %v and the console would show a dead panel", sendTimeout)
	}

	// And the connection survives it: one bad command must not take the
	// operator's session with it.
	resp, err := c.Send("ping")
	if err != nil || resp != "fine" {
		t.Errorf("the connection did not survive a panicking command: %q, %v", resp, err)
	}
}

// THE SHUTDOWN EDGE. `quit` ends the connection, and a command that is still
// writing its answer must not have the socket closed under it.
func TestQuitWaitsForCommandsThatAreStillAnswering(t *testing.T) {
	started := make(chan struct{})
	var slowFinished atomic.Bool

	_, c := startServerWithClient(t, func(cmd string, args []string) string {
		if cmd == "slow" {
			close(started)
			time.Sleep(600 * time.Millisecond)
			slowFinished.Store(true)
			return "slow-done"
		}
		return cmd + "-ok"
	})

	slowResp := make(chan string, 1)
	go func() {
		r, _ := c.Send("slow")
		slowResp <- r
	}()
	<-started

	if _, err := c.Send("quit"); err != nil {
		t.Fatalf("quit failed: %v", err)
	}

	select {
	case got := <-slowResp:
		if got != "slow-done" {
			t.Errorf("the in-flight command answered %q after a quit; its write "+
				"was cut off by the closing socket", got)
		}
		if !slowFinished.Load() {
			t.Error("the in-flight command never reached its end")
		}
	case <-time.After(5 * time.Second):
		t.Error("quit closed the connection while a command was still answering, " +
			"so its response was lost and the caller waits for ever")
	}
}
