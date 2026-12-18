package rdpclient

// Tests for the mesh path: the viewer reaching a host only a PEER can see.
//
// None of this needs a mesh. The exchange under test is entirely between this
// package and the operator-local command runner it is handed, so the runner is
// the thing to fake — and faking it is also how the honest failures get
// exercised, which a live mesh would make hard to arrange on purpose.

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMeshForwardKnowsItsPortBeforeItAsks(t *testing.T) {
	var sent []string
	s := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(cmd string, _ time.Duration) (string, error) {
				sent = append(sent, cmd)
				// Echo the port back the way the real command does.
				port := portFromCommand(cmd)
				return fmt.Sprintf("forward: 127.0.0.1:%d → 10.0.0.5:3389 via exit 12D3KooWAAAA…", port), nil
			},
		},
		viaPeer: "12D3KooWAAAABBBBCCCC",
	}

	addr, err := s.openMeshForward()
	if err != nil {
		t.Fatalf("openMeshForward: %v", err)
	}
	if s.forwardPort == 0 {
		t.Fatal("forwardPort is 0 after a successful start; the teardown has nothing to stop")
	}
	if addr != fmt.Sprintf("127.0.0.1:%d", s.forwardPort) {
		t.Errorf("dial address %q does not match the recorded port %d", addr, s.forwardPort)
	}
	if len(sent) != 1 {
		t.Fatalf("sent %d commands, want 1: %v", len(sent), sent)
	}
	for _, want := range []string{"forward start", "10.0.0.5:3389", "12D3KooWAAAABBBBCCCC",
		fmt.Sprintf("--port %d", s.forwardPort)} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("the command %q is missing %q", sent[0], want)
		}
	}
}

// A LATE ANSWER MUST NOT LEAK A FORWARD. This is the exact live failure: the
// command succeeded on the rascal and its reply timed out, the viewer said
// "failed: timeout", and `forward status` showed a live forward on port 41219
// that nothing would ever stop — because the only record of it had been the
// answer that never arrived.
func TestATimedOutStartStillKnowsWhichPortToStop(t *testing.T) {
	var sent []string
	s := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(cmd string, _ time.Duration) (string, error) {
				sent = append(sent, cmd)
				if strings.HasPrefix(cmd, "forward start") {
					return "", fmt.Errorf("timeout")
				}
				return "forward stopped", nil
			},
		},
		viaPeer: "12D3KooWAAAA",
	}

	_, err := s.openMeshForward()
	if err == nil {
		t.Fatal("a timed-out start was treated as success")
	}
	if s.forwardPort == 0 {
		t.Fatal("the port was forgotten on timeout, so the forward leaks")
	}
	port := s.forwardPort
	if !strings.Contains(err.Error(), fmt.Sprintf("127.0.0.1:%d", port)) {
		t.Errorf("the error %q does not name the port that may be left behind", err)
	}

	s.closeMeshForward()
	want := fmt.Sprintf("forward stop %d", port)
	if len(sent) != 2 || sent[1] != want {
		t.Errorf("teardown sent %v, want a %q", sent, want)
	}
}

// A port taken between the probe and the command must be retried, not reported
// as a failure: the collision will not repeat.
func TestMeshForwardRetriesACollidedPort(t *testing.T) {
	calls := 0
	s := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(cmd string, _ time.Duration) (string, error) {
				calls++
				if calls == 1 {
					return "127.0.0.1:1234 already forwards to 10.0.0.9:3389; pick another --port", nil
				}
				return fmt.Sprintf("forward: 127.0.0.1:%d → 10.0.0.5:3389 via exit x…",
					portFromCommand(cmd)), nil
			},
		},
		viaPeer: "12D3KooWAAAA",
	}
	if _, err := s.openMeshForward(); err != nil {
		t.Fatalf("a single collision was fatal: %v", err)
	}
	if calls != 2 {
		t.Errorf("made %d attempts, want 2 (one collision, one success)", calls)
	}
}

// portFromCommand reads the --port argument back out of a command line, so the
// fakes above answer with the port that was actually asked for.
func portFromCommand(cmd string) int {
	f := strings.Fields(cmd)
	for i, t := range f {
		if t == "--port" && i+1 < len(f) {
			n, _ := strconv.Atoi(f[i+1])
			return n
		}
	}
	return 0
}

// The teardown must name the port it opened. A forward left behind holds a
// local port and a mesh circuit for a session that no longer exists.
func TestMeshForwardIsStoppedByPort(t *testing.T) {
	var sent []string
	s := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(cmd string, _ time.Duration) (string, error) {
				sent = append(sent, cmd)
				return fmt.Sprintf("forward: 127.0.0.1:%d → 10.0.0.5:3389 via exit x…",
					portFromCommand(cmd)), nil
			},
		},
		viaPeer: "12D3KooWAAAA",
	}
	if _, err := s.openMeshForward(); err != nil {
		t.Fatal(err)
	}
	port := s.forwardPort
	s.closeMeshForward()

	if len(sent) != 2 {
		t.Fatalf("sent %v, want a start and a stop", sent)
	}
	want := fmt.Sprintf("forward stop %d", port)
	if sent[1] != want {
		t.Errorf("teardown sent %q, want %q — a bare `forward stop` is refused when several "+
			"are running, and could tear down the operator's own", sent[1], want)
	}

	// Calling it twice must not send a second stop: the port is forgotten.
	s.closeMeshForward()
	if len(sent) != 2 {
		t.Errorf("a second teardown sent %q as well", sent[2:])
	}
}

// A forward that answers something unexpected must produce a readable error
// carrying what it actually said — not a silent fall back to dialling the
// target directly, which would connect from the console after the operator
// asked for a peer.
func TestMeshForwardFailureSaysWhatTheCommandSaid(t *testing.T) {
	s2 := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(string, time.Duration) (string, error) {
				return "forward needs an exit peer: select one, or name it explicitly", nil
			},
		},
		viaPeer: "12D3KooWAAAA",
	}
	_, err := s2.openMeshForward()
	if err == nil {
		t.Fatal("a forward that reported no address was treated as success")
	}
	if !strings.Contains(err.Error(), "needs an exit peer") {
		t.Errorf("error %q does not carry what the command said, so the operator cannot act", err)
	}

	s3 := &session{
		cfg: Config{
			Addr: "10.0.0.5:3389",
			RunLocal: func(string, time.Duration) (string, error) {
				return "", fmt.Errorf("timeout")
			},
		},
		viaPeer: "12D3KooWAAAA",
	}
	if _, err := s3.openMeshForward(); err == nil {
		t.Error("a failed RunLocal was treated as success")
	} else if !strings.Contains(err.Error(), "mesh forward") {
		t.Errorf("error %q does not say which step failed", err)
	}
}

// closing the browser tab has to END the session, which means closing the
// TRANSPORT and not only signalling a channel.
//
// Run() checks the stop channel between PDUs and otherwise blocks in a read
// with NO deadline — correct, because an idle remote desktop sends nothing.
// So a channel alone cannot interrupt it. Found live: after the viewer's tab
// closed, `forward status` still reported
// "127.0.0.1:44701 → 192.168.64.4:3389 · 1 conns (1 active) · 8079507 bytes".
// The session and its mesh circuit outlived the operator.
type countingCloser struct{ closed int }

func (c *countingCloser) Close() error { c.closed++; return nil }

func TestShutdownClosesTheTransportSoABlockedReadReturns(t *testing.T) {
	tc := &countingCloser{}
	s := &session{transport: tc, stop: make(chan struct{})}

	s.shutdown()
	if tc.closed != 1 {
		t.Errorf("transport closed %d times, want 1 — without it Run stays blocked in a "+
			"read and the session never ends", tc.closed)
	}
	select {
	case <-s.stop:
	default:
		t.Error("the stop channel was not closed, so flushTiles keeps running")
	}

	// Twice must be harmless: both the WebSocket reader and the end of Run call it.
	s.shutdown()
	if tc.closed != 1 {
		t.Errorf("a second shutdown closed the transport again (%d) — a double close is how "+
			"a nil-pointer panic gets into a teardown path", tc.closed)
	}
}

// A session that never got as far as a transport must still shut down cleanly:
// an authentication failure returns before Dial's result is stored.
func TestShutdownWithoutATransportDoesNotPanic(t *testing.T) {
	s := &session{stop: make(chan struct{})}
	s.shutdown()
	select {
	case <-s.stop:
	default:
		t.Error("the stop channel was not closed")
	}
}
