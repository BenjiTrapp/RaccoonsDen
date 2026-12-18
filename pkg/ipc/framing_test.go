package ipc

// ONE MESSAGE PER LINE, WITH SEVERAL WRITERS — and why that is already safe.
//
// The IPC wire is newline-delimited JSON. Two things write to a controller's
// connection, and they always have:
//
//   - handleConn, answering a request;
//   - broadcast, from Push/PushWithCmdID/PushEvent, called from peer-event
//     handlers, file-transfer progress and chat delivery — arbitrary goroutines.
//
// I went looking for a framing bug here and did not find one. The reasoning
// that sent me looking was: net.Conn.Write loops over partial writes, so a
// second goroutine's Write should be able to land inside the first one's bytes,
// and a controller that does `if json.Unmarshal(line, &msg) != nil { continue }`
// would drop the damaged line SILENTLY — leaving the waiting Send to burn the
// full 30-second sendTimeout and report nothing useful. A plausible story for
// a panel that hangs and then fails.
//
// IT IS NOT WHAT HAPPENS. A probe that writes 4MB from one goroutine while
// twenty others write short messages into the same socket produced zero spliced
// lines, on macOS AND on Linux in a container. The reason is in the standard
// library, not in the kernel: internal/poll.FD.Write takes fd.writeLock(), so
// one complete Write call is atomic with respect to every other Write on that
// connection. net.Conn's documentation says as much — "multiple goroutines may
// invoke methods on a Conn simultaneously" — and it means it.
//
// SO WHAT IS THIS TEST FOR. It is the guard on that property, which is easy to
// lose by accident while making the server concurrent. The moment anybody
// wraps the connection in a bufio.Writer, or splits a message into a header
// write and a body write, the atomicity is gone and the silent-drop failure
// above becomes real. The test writes a response too large for one socket
// buffer while forty broadcasts fire into the same connection, and reads the
// bytes RAW — ControllerClient would hide the damage by dropping the broken
// line, which is exactly what makes this failure mode so quiet.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startServer brings up a RascalServer on a private socket and returns it with
// a raw client connection. Raw rather than ControllerClient, because what is
// under test is the BYTES on the wire.
func startServer(t *testing.T, handler CommandHandler) (*RascalServer, net.Conn) {
	t.Helper()

	// A socket per test: the default path is shared, and a leftover from
	// another test would have this one talking to the wrong server.
	//
	// NOT under t.TempDir(): that path embeds the test's NAME, and a unix
	// socket address is capped at 104 bytes on macOS — the first version of
	// this failed with "bind: invalid argument", which reads like a permissions
	// problem and is not one.
	old := SocketPath
	sock := filepath.Join(os.TempDir(), fmt.Sprintf("rd-ipc-%d-%d.sock", os.Getpid(), nextSock()))
	SetSocketPath(sock)
	t.Cleanup(func() { SetSocketPath(old); _ = os.Remove(sock) })

	s, err := NewRascalServer(handler)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	conn, err := net.Dial("unix", SocketPath)
	if err != nil {
		s.Stop()
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close(); s.Stop() })

	// The server registers the connection on its own goroutine; a broadcast
	// sent before that would simply find no connections and the test would
	// prove nothing.
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.connMu.RLock()
		n := len(s.connections)
		s.connMu.RUnlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server never registered the connection")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return s, conn
}

func TestABroadcastDoesNotCutIntoAResponse(t *testing.T) {
	// Big enough that the server's Write cannot complete in one syscall, which
	// is the condition for another writer to land inside it. A topology answer
	// for a mesh of any size is in this range.
	const payload = 512 * 1024
	big := strings.Repeat("T", payload)

	s, conn := startServer(t, func(cmd string, args []string) string {
		return big
	})

	// Ask for the big answer, then DO NOT READ for a moment. The socket's send
	// buffer fills, the server's Write blocks part-way through, and every
	// broadcast fired in that window has to go somewhere.
	req, _ := json.Marshal(message{Cmd: "topology", CmdID: "req-1"})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			s.PushEvent("peer_connected", fmt.Sprintf("12D3KooWPeer%02d", k))
		}(i)
	}

	// Now drain. Every line must be a whole message; a line that does not parse
	// is a response and a broadcast spliced together.
	type result struct {
		lines   int
		broken  string
		gotBig  bool
		readErr error
	}
	done := make(chan result, 1)
	go func() {
		r := bufio.NewReaderSize(conn, 64*1024)
		res := result{}
		for {
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				res.lines++
				var m message
				if json.Unmarshal(line, &m) != nil {
					if res.broken == "" {
						res.broken = summarise(line)
					}
				} else if len(m.Response) == payload {
					res.gotBig = true
				}
			}
			if err != nil {
				res.readErr = err
				break
			}
			if res.gotBig && res.lines >= 41 {
				break
			}
		}
		done <- res
	}()

	wg.Wait()
	res := <-done

	if res.broken != "" {
		t.Errorf("a broadcast was spliced into the middle of a response, so one "+
			"complete message is no longer one complete Write. Something now "+
			"buffers or splits the connection — a bufio.Writer around it, or a "+
			"header written separately from a body. The controller drops a line "+
			"like this SILENTLY and the Send waiting for it burns the full %v "+
			"before reporting a bare timeout.\nDamaged line: %s",
			sendTimeout, res.broken)
	}
	if !res.gotBig {
		t.Errorf("the %d-byte response never arrived intact (%d lines read, "+
			"read ended with %v)", payload, res.lines, res.readErr)
	}
}

// AND BROADCAST AGAINST ITSELF: a burst of peer events during mesh convergence
// is many broadcasters at once, with no response in the way.
func TestConcurrentBroadcastsEachArriveWhole(t *testing.T) {
	s, conn := startServer(t, func(cmd string, args []string) string { return "" })

	// Each broadcast is itself larger than a socket write, so two of them
	// overlapping is visible rather than lucky.
	body := strings.Repeat("E", 128*1024)

	const senders = 24
	var wg sync.WaitGroup
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Push(body)
		}()
	}

	type result struct {
		whole  int
		broken string
	}
	done := make(chan result, 1)
	go func() {
		r := bufio.NewReaderSize(conn, 64*1024)
		res := result{}
		for res.whole < senders {
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				var m message
				if json.Unmarshal(line, &m) != nil {
					if res.broken == "" {
						res.broken = summarise(line)
					}
				} else if m.Response == body {
					res.whole++
				}
			}
			if err != nil {
				break
			}
		}
		done <- res
	}()
	wg.Wait()
	res := <-done

	if res.broken != "" {
		t.Errorf("two broadcasts interleaved on the wire.\nDamaged line: %s", res.broken)
	}
	if res.whole != senders {
		t.Errorf("%d of %d broadcasts arrived intact", res.whole, senders)
	}
}

// summarise shows the ends of a damaged line, which is where the splice is
// visible, without printing half a megabyte into the test log.
func summarise(line []byte) string {
	const edge = 90
	s := strings.TrimRight(string(line), "\n")
	if len(s) <= 2*edge {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%q … (%d bytes) … %q", s[:edge], len(s), s[len(s)-edge:])
}

// nextSock keeps two tests in one package run from choosing the same socket.
var sockSeq uint64

func nextSock() uint64 { return atomic.AddUint64(&sockSeq, 1) }
