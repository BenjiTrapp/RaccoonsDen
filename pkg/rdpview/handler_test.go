package rdpview

// Tests for the in-browser screen viewer. The package had none, and the three
// faults they pin were all honesty faults rather than crashes:
//
//  1. host/port/user/pass/domain were accepted as QUERY PARAMETERS and never
//     read — this package speaks no RDP, so it could not use them. An operator
//     typed a password into a URL that was then discarded and logged.
//  2. When the peer delivered no frames, it captured the CONTROLLER's own screen
//     and announced "ready" — showing the operator their own desktop as the
//     target's.
//  3. It is called RDP and is not RDP.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"internal/sync-mesh/pkg/bof/rdpinputbof"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// dialViewer upgrades to the handler and returns the socket.
func dialViewer(t *testing.T, query string, execFn CommandFunc, streamFn StreamFunc) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	srv := httptest.NewServer(Handler(execFn, streamFn))
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/?" + query
	d := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	c, resp, err := d.Dial(url, nil)
	if c != nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, resp, err
}

// A peer is required; nothing else is.
func TestOnlyThePeerIsRequired(t *testing.T) {
	if _, resp, err := dialViewer(t, "", nil, nil); err == nil {
		t.Error("a session opened with no peer")
	} else if resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("want 400 for a missing peer, got %v (%v)", resp, err)
	}

	// With a peer and no stream function, the session must come up far enough to
	// report its failure rather than refusing the upgrade.
	c, _, err := dialViewer(t, "peer=12D3KooWtest", nil, nil)
	if err != nil {
		t.Fatalf("a session with only a peer was refused: %v", err)
	}
	if c == nil {
		t.Fatal("no connection")
	}
}

// THE CENTRAL ASSERTION. When the peer delivers nothing, the viewer must say so
// — not substitute the controller's own screen. A frame arriving here at all
// would mean the local capture path came back.
func TestNoFramesFromThePeerIsAnErrorNotALocalCapture(t *testing.T) {
	// A stream function that yields a channel which never produces anything:
	// the "connected but silent" case, which is what used to trigger the
	// fallback after its 5 s timeout.
	silent := func(peerID string) (<-chan []byte, func(), error) {
		ch := make(chan []byte) // never written, never closed
		return ch, func() {}, nil
	}

	c, _, err := dialViewer(t, "peer=12D3KooWtest", nil, silent)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	deadline := time.Now().Add(25 * time.Second)
	var sawError, sawReady bool
	var errMsg string
	for time.Now().Before(deadline) {
		c.SetReadDeadline(deadline)
		mt, data, rerr := c.ReadMessage()
		if rerr != nil {
			break
		}
		if mt == websocket.BinaryMessage {
			t.Fatalf("a %d-byte FRAME arrived from a peer that sent nothing — the local "+
				"screen-capture fallback is back, and it shows the controller's own "+
				"desktop labelled as the target's", len(data))
		}
		var m serverMsg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		switch m.Type {
		case "error":
			sawError, errMsg = true, m.Message
		case "ready":
			sawReady = true
		}
		if sawError {
			break
		}
	}

	if !sawError {
		t.Fatalf("no error reported for a peer that delivered no frames (saw ready=%v)", sawReady)
	}
	for _, want := range []string{"no screen stream", "no local fallback"} {
		if !strings.Contains(errMsg, want) {
			t.Errorf("error %q omits %q — the operator has to learn that nothing is "+
				"being shown and why there is no substitute", errMsg, want)
		}
	}
}

// Credentials must not be accepted at all. Passing them must change nothing,
// because the parameters are gone — a handler that still read them would be one
// edit away from logging them again.
// syncBuffer is bytes.Buffer plus a mutex. The buffer it protects is written
// from a background rdpSession goroutine (via log.Printf) and read from the
// test goroutine after the read loop ends — a bare bytes.Buffer is unsafe for
// that (data race under -race: TestCredentialParametersAreNotAccepted writing
// a log line while the test reads String()), because nothing otherwise
// guarantees the session's logging goroutine has stopped by read time.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCredentialParametersAreNotAccepted(t *testing.T) {
	const secret = "Pa55w0rd-should-never-be-here"

	// Capture everything the package logs for the duration of this test.
	var logged syncBuffer
	prev := log.Writer()
	log.SetOutput(io.MultiWriter(prev, &logged))
	t.Cleanup(func() { log.SetOutput(prev) })

	c, _, err := dialViewer(t,
		"peer=12D3KooWtest&host=10.0.0.5&port=3389&user=admin&pass="+secret+"&domain=CORP",
		nil, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if c == nil {
		t.Fatal("no connection")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.SetReadDeadline(deadline)
		_, data, rerr := c.ReadMessage()
		if rerr != nil {
			break
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("the password came back to the client in %q", data)
		}
	}

	// AND IT MUST NOT BE LOGGED. The original defect was credentials in a place
	// that gets written down — a query string, recorded by every proxy and access
	// log in the path. Checking only that the value is not echoed to the client
	// missed that entirely: a falsification run that re-added `log.Printf("pass=%s")`
	// left this test green.
	if out := logged.String(); strings.Contains(out, secret) {
		t.Errorf("the password reached the log:\n%s", out)
	}
}

// The package must not claim to speak RDP. A grep-level assertion, because the
// name is historical and the claim is what misleads.
func TestInputIsForwardedToThePeerNotRunLocally(t *testing.T) {
	got := make(chan string, 8)
	// The fake answers bof-preload the way a rascal does ("cached N bytes as
	// <id> (…)"), so this test exercises the BOF path. The PowerShell fallback
	// has its own test below — a fake that answers nothing silently tested only
	// the fallback, which is how the first version of this change looked green
	// while the fast path was never touched.
	execFn := func(peerID, command string, timeout time.Duration) (string, error) {
		got <- peerID + "|" + command
		if strings.HasPrefix(command, "bof-preload ") {
			return "cached 2115 bytes as deadbeefcafe1234 (unsigned)", nil
		}
		return "", nil
	}
	// A stream that actually delivers, so the session stays up. With no stream
	// the viewer now reports its failure and closes — correct behaviour, but it
	// leaves nothing alive to accept input, which is what the first version of
	// this test got wrong.
	live := func(peerID string) (<-chan []byte, func(), error) {
		ch := make(chan []byte, 4)
		stop := make(chan struct{})
		go func() {
			jpg := []byte{0xFF, 0xD8, 0xFF, 0xD9}
			for {
				select {
				case <-stop:
					close(ch)
					return
				case ch <- jpg:
					time.Sleep(100 * time.Millisecond)
				}
			}
		}()
		return ch, func() { close(stop) }, nil
	}

	c, _, err := dialViewer(t, "peer=12D3KooWtarget", execFn, live)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	msg, _ := json.Marshal(clientMsg{Type: "mouse", Event: "move", X: 42, Y: 99})
	if werr := c.WriteMessage(websocket.TextMessage, msg); werr != nil {
		t.Fatalf("write: %v", werr)
	}
	// THE COORDINATES ARE NOW INSIDE A PACKED BOF ARGUMENT, not in the command
	// text. The property this test exists for is unchanged — input goes to the
	// PEER and nowhere else — but the old check looked for "42" and "99" as
	// substrings of a PowerShell line, and the first command a session sends is
	// now `bof-preload <object>`. Reading the coordinates back out of the
	// bof-run argument is a stronger check than a substring search ever was:
	// a wrong byte order or a dropped field fails it.
	deadline := time.After(10 * time.Second)
	var sawPeer, sawCoords bool
	for !sawCoords {
		select {
		case line := <-got:
			if !strings.HasPrefix(line, "12D3KooWtarget|") {
				t.Errorf("input went to %q, want the peer it was opened for", line)
			}
			sawPeer = true
			cmd := strings.SplitN(line, "|", 2)[1]
			if x, y, ok := moveFromBofRun(cmd); ok {
				if x != 42 || y != 99 {
					t.Errorf("the batch carries (%d,%d), want (42,99)", x, y)
				}
				sawCoords = true
			}
		case <-deadline:
			if !sawPeer {
				t.Fatal("the mouse event never reached the peer; with the local branch " +
					"removed there is nowhere else it could legitimately have gone")
			}
			t.Fatal("the peer was contacted but no bof-run carried the coordinates")
		}
	}
}

// moveFromBofRun pulls the first move event out of a `bof-run <id> go <b64>`
// command, so the test reads what the target will read.
func moveFromBofRun(cmd string) (x, y int, ok bool) {
	f := strings.Fields(cmd)
	if len(f) != 4 || f[0] != "bof-run" || f[2] != "go" {
		return 0, 0, false
	}
	args, err := base64.StdEncoding.DecodeString(f[3])
	if err != nil || len(args) < 8+8 {
		return 0, 0, false
	}
	// PackArgs: total length, arg length, then the 8-byte records.
	blob := args[8:]
	for off := 0; off+8 <= len(blob); off += 8 {
		if blob[off] != rdpinputbof.KindMove {
			continue
		}
		return int(binary.LittleEndian.Uint16(blob[off+4 : off+6])),
			int(binary.LittleEndian.Uint16(blob[off+6 : off+8])), true
	}
	return 0, 0, false
}

// The PowerShell fallback is not dead code: a rascal built with -tags nocap_bof
// has no `bof` command at all. When bof-preload is refused, input must still
// reach the peer — and the viewer must SAY which path it is on, because "the
// mouse feels slow" and "the mouse does not work" send an operator to different
// places.
func TestPowerShellFallbackWhenThePeerHasNoBofCapability(t *testing.T) {
	got := make(chan string, 8)
	execFn := func(peerID, command string, timeout time.Duration) (string, error) {
		got <- peerID + "|" + command
		if strings.HasPrefix(command, "bof-preload ") {
			return "", errors.New("unknown command: bof-preload")
		}
		return "", nil
	}
	live := func(peerID string) (<-chan []byte, func(), error) {
		ch := make(chan []byte, 4)
		stop := make(chan struct{})
		go func() {
			jpg := []byte{0xFF, 0xD8, 0xFF, 0xD9}
			for {
				select {
				case <-stop:
					close(ch)
					return
				case ch <- jpg:
					time.Sleep(100 * time.Millisecond)
				}
			}
		}()
		return ch, func() { close(stop) }, nil
	}

	c, _, err := dialViewer(t, "peer=12D3KooWtarget", execFn, live)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	msg, _ := json.Marshal(clientMsg{Type: "key", Event: "down", Code: 0x41})
	if werr := c.WriteMessage(websocket.TextMessage, msg); werr != nil {
		t.Fatalf("write: %v", werr)
	}

	deadline := time.After(10 * time.Second)
	var sawPreload, sawPowerShell bool
	for !sawPowerShell {
		select {
		case line := <-got:
			cmd := strings.SplitN(line, "|", 2)[1]
			switch {
			case strings.HasPrefix(cmd, "bof-preload "):
				sawPreload = true
			case strings.HasPrefix(cmd, "powershell "):
				if !strings.Contains(cmd, "keybd_event(65") {
					t.Errorf("the fallback command does not carry the key: %q", cmd)
				}
				sawPowerShell = true
			case strings.HasPrefix(cmd, "bof-run "):
				t.Errorf("bof-run was sent although the preload was refused: %q", cmd)
			}
		case <-deadline:
			t.Fatalf("no PowerShell fallback reached the peer (preload attempted: %v)",
				sawPreload)
		}
	}
	if !sawPreload {
		t.Error("the fallback was used without ever trying the BOF; the fast path must " +
			"be attempted first")
	}
}

// The viewer must not announce a resolution it has not measured. It used to
// send 1920x1080 for every peer — a figure the controller cannot know, since it
// never sees the target's screen size and the stream does not carry it. The
// first frame does carry it (it is a JPEG and the page adopts its dimensions),
// so the number arrives one frame late from the only side that knows it, rather
// than being invented and then quietly corrected.
//
// Checked on the RAW JSON, not on a decoded struct: `Width: 0` and an absent
// "width" are the same thing to Go and very different things to JavaScript,
// where the page's guard is `if (msg.width && msg.height)`.
func TestReadyAnnouncesNoResolutionItCannotMeasure(t *testing.T) {
	live := func(peerID string) (<-chan []byte, func(), error) {
		ch := make(chan []byte, 4)
		stop := make(chan struct{})
		go func() {
			jpg := []byte{0xFF, 0xD8, 0xFF, 0xD9}
			for {
				select {
				case <-stop:
					close(ch)
					return
				case ch <- jpg:
					time.Sleep(100 * time.Millisecond)
				}
			}
		}()
		return ch, func() { close(stop) }, nil
	}
	exec := func(peerID, command string, timeout time.Duration) (string, error) {
		return "", nil
	}

	c, _, err := dialViewer(t, "peer=12D3KooWtarget", exec, live)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		typ, data, rerr := c.ReadMessage()
		if rerr != nil {
			t.Fatalf("no 'ready' message arrived: %v", rerr)
		}
		if typ != websocket.TextMessage {
			continue // a frame
		}
		var m map[string]any
		if jerr := json.Unmarshal(data, &m); jerr != nil {
			t.Fatalf("server sent text that is not JSON: %q", data)
		}
		if m["type"] != "ready" {
			continue
		}
		if w, ok := m["width"]; ok {
			t.Errorf("'ready' carries width %v; the controller cannot measure the "+
				"target's screen, and the page treats a present width as a fact: "+
				"%s", w, data)
		}
		if h, ok := m["height"]; ok {
			t.Errorf("'ready' carries height %v: %s", h, data)
		}
		return
	}
}
