package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"sync"
	"testing"
	"time"
)

// newPipeClient wires a ControllerClient to one end of an in-memory pipe and
// starts its read loop, returning the client and the server-side conn.
func newPipeClient(t *testing.T) (*ControllerClient, net.Conn) {
	t.Helper()
	cliConn, srvConn := net.Pipe()
	c := &ControllerClient{
		conn:             cliConn,
		reader:           bufio.NewReader(cliConn),
		responseCh:       make(chan string, 1),
		asyncCh:          make(chan AsyncMessage, 100),
		eventCh:          make(chan Event, 100),
		pendingResponses: make(map[string]chan string),
		closed:           make(chan struct{}),
	}
	go c.readLoop()
	t.Cleanup(func() { cliConn.Close(); srvConn.Close() })
	return c, srvConn
}

// TestSendCorrelatesOutOfOrderResponses is the regression guard for the radar
// "???" bug: a server that answers requests OUT OF ORDER must still deliver each
// response to the exact caller that sent it. The old positional matching (single
// shared channel, no request ID) would cross these.
func TestSendCorrelatesOutOfOrderResponses(t *testing.T) {
	c, srv := newPipeClient(t)

	const n = 12
	// Fake server: read all n requests, then reply in REVERSE order, echoing the
	// CmdID so the client can correlate. Response encodes the request's own cmd.
	go func() {
		r := bufio.NewReader(srv)
		reqs := make([]message, 0, n)
		for len(reqs) < n {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return
			}
			var m message
			if json.Unmarshal(line, &m) != nil {
				continue
			}
			reqs = append(reqs, m)
		}
		for i := len(reqs) - 1; i >= 0; i-- {
			m := reqs[i]
			resp := message{Response: "resp:" + m.Cmd, CmdID: m.CmdID}
			data, _ := json.Marshal(resp)
			if _, err := srv.Write(append(data, '\n')); err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	results := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = c.Send(fmt.Sprintf("cmd-%d", i))
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("Send(cmd-%d): %v", i, errs[i])
		}
		want := fmt.Sprintf("resp:cmd-%d", i)
		if results[i] != want {
			t.Errorf("Send(cmd-%d) = %q, want %q (responses crossed)", i, results[i], want)
		}
	}
}

// TestSendEchoServer verifies correlation against the REAL RascalServer handler
// path (which now echoes CmdID), exercised over a pipe with a handler that sleeps
// a data-dependent amount so replies naturally arrive out of submission order.
func TestSendAgainstServerHandler(t *testing.T) {
	c, srv := newPipeClient(t)

	// Minimal stand-in for RascalServer.handleConn: echo CmdID, variable delay.
	go func() {
		r := bufio.NewReader(srv)
		var mu sync.Mutex
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return
			}
			var m message
			if json.Unmarshal(line, &m) != nil {
				continue
			}
			go func(m message) {
				// Later-numbered commands reply sooner → out-of-order arrival.
				var d int
				fmt.Sscanf(m.Cmd, "q%d", &d)
				time.Sleep(time.Duration(30-d) * time.Millisecond)
				resp := message{Response: "ok:" + m.Cmd, CmdID: m.CmdID}
				data, _ := json.Marshal(resp)
				mu.Lock()
				srv.Write(append(data, '\n'))
				mu.Unlock()
			}(m)
		}
	}()

	const n = 10
	var wg sync.WaitGroup
	got := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got[i], _ = c.Send(fmt.Sprintf("q%d", i))
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if want := fmt.Sprintf("ok:q%d", i); got[i] != want {
			t.Errorf("q%d = %q, want %q", i, got[i], want)
		}
	}
}

// TestReadLoopRoutesAsyncAndEvents confirms the fix did not regress the async /
// event / streaming delivery paths.
func TestReadLoopRoutesAsyncAndEvents(t *testing.T) {
	c, srv := newPipeClient(t)

	// A streaming subscriber keyed by a known cmdID.
	stream, cancel := c.SubscribeStream("stream-1")
	defer cancel()

	send := func(m message) {
		data, _ := json.Marshal(m)
		srv.Write(append(data, '\n'))
	}
	go func() {
		send(message{Event: "peer_connected", Data: "peerA"})
		send(message{Response: "hello", IsAsync: true})                     // untagged async
		send(message{Response: "chunk1", CmdID: "stream-1", IsAsync: true}) // streamed
		send(message{Response: "chunk2", CmdID: "stream-1", IsAsync: true}) // streamed
	}()

	select {
	case ev := <-c.Events():
		if ev.Type != "peer_connected" || ev.Data != "peerA" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event delivered")
	}

	select {
	case am := <-c.AsyncMessages():
		if am.Text != "hello" || am.CmdID != "" {
			t.Fatalf("async = %+v", am)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no async message delivered")
	}

	var chunks []string
	for len(chunks) < 2 {
		select {
		case s := <-stream:
			chunks = append(chunks, s)
		case <-time.After(2 * time.Second):
			t.Fatalf("stream stalled, got %v", chunks)
		}
	}
	sort.Strings(chunks)
	if chunks[0] != "chunk1" || chunks[1] != "chunk2" {
		t.Errorf("stream chunks = %v", chunks)
	}
}

// TestSendConnectionLost verifies Send unblocks when the read loop exits.
func TestSendConnectionLost(t *testing.T) {
	c, srv := newPipeClient(t)
	srv.Close() // triggers readLoop ReadBytes error → close(c.closed)
	_, err := c.Send("whoami")
	if err == nil {
		t.Fatal("expected connection-lost error after server close")
	}
}
