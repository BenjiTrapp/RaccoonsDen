// Package rdpview serves the in-browser "screen view": it streams the target's
// screen to the operator's browser and forwards keyboard/mouse events back.
//
// IT IS NOT RDP, AND THE NAME IS HISTORICAL. There is no RDP anywhere in this
// package — no T.125/X.224, no client library, no connection to 3389. Frames
// come from pkg/screen over the mesh (screenshots), and input goes back as
// synthetic events. The viewer is therefore an alternative to VNC for a peer
// that cannot run the VNC BOF, not a remote-desktop protocol client.
//
// For a real RDP session use the separate "RDP Connect" action, which launches
// mstsc/xfreerdp ON THE TARGET for lateral movement; and for a proper
// interactive desktop prefer pkg/vncview, which speaks RFB.
//
// Two things were removed rather than left looking functional:
//
//   - THE CREDENTIALS. host/port/user/pass/domain were accepted as QUERY
//     PARAMETERS and never read — they could not be, since nothing here speaks
//     RDP. So an operator typed a password into a URL that this package ignored
//     and that any proxy or access log would record. Dead parameters are bad;
//     dead parameters carrying secrets are a disclosure for nothing.
//   - THE LOCAL FALLBACK. When the P2P stream failed or timed out after 5 s,
//     this captured the CONTROLLER's own screen and sent it with a plain
//     "ready" — so the operator was shown their own desktop labelled as the
//     target's, with nothing to distinguish the two. That is the worst failure
//     available to a remote-desktop viewer, and it is now an error instead.
package rdpview

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"

	"internal/sync-mesh/pkg/bof/rdpinputbof"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

type CommandFunc func(peerID, command string, timeout time.Duration) (string, error)

type StreamFunc func(peerID string) (<-chan []byte, func(), error)

type clientMsg struct {
	Type   string `json:"type"`
	Event  string `json:"event"`
	X      int    `json:"x"`
	Y      int    `json:"y"`
	Button int    `json:"button"`
	Delta  int    `json:"delta"`
	Code   int    `json:"code"`
	Key    string `json:"key"`
}

type serverMsg struct {
	Type    string `json:"type"`
	Width   int    `json:"width,omitempty"`
	Height  int    `json:"height,omitempty"`
	Message string `json:"message,omitempty"`
}

func Handler(execFn CommandFunc, streamFn StreamFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		peerID := r.URL.Query().Get("peer")
		if peerID == "" {
			http.Error(w, "missing peer", 400)
			return
		}
		// host/port/user/pass/domain used to be read here and were never used.
		// They are deliberately not accepted any more: see the package comment.
		// If a real RDP client is ever added, credentials belong in a POST body
		// or a short-lived session token, never in a URL.

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("[rdpview] upgrade error: %v", err)
			return
		}
		defer conn.Close()

		session := &rdpSession{
			conn:     conn,
			execFn:   execFn,
			streamFn: streamFn,
			peerID:   peerID,
			done:     make(chan struct{}),
		}
		// The sender is created here and not lazily on the first event: a nil
		// sender swallows input SILENTLY, which is the one failure mode a viewer
		// must not have. It reports which delivery path it ended up on through
		// the same status channel the rest of the session uses.
		session.input = newInputSender(execFn, peerID, func(msg string) {
			log.Printf("[rdpview] %s", msg)
			// Type "input", NOT "status". The viewer's "status" branch sets the
			// connection pill to "connecting" and rewrites the overlay text —
			// correct while the session is coming up, wrong for a message that
			// arrives AFTER "ready". Reusing it would have made a live session
			// read as reconnecting every time the input path was decided.
			session.sendJSON(serverMsg{Type: "input", Message: msg})
		})
		defer session.input.close()

		session.run()
	}
}

type rdpSession struct {
	conn     *websocket.Conn
	execFn   CommandFunc
	streamFn StreamFunc
	peerID   string
	done     chan struct{}
	mu       sync.Mutex

	// input delivers pointer and keyboard events. It batches them, sends each
	// batch to the implant as ONE in-process SendInput via a BOF, and keeps the
	// old PowerShell path only for a rascal built without the bof capability.
	// See input.go — the ordering guarantee is the part that was broken before.
	input *inputSender
}

func (s *rdpSession) sendJSON(msg serverMsg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn.WriteJSON(msg)
}

func (s *rdpSession) run() {
	go s.readInput()

	// Try P2P streaming with a timeout so we don't block forever
	if s.streamFn != nil {
		type streamResult struct {
			ch      <-chan []byte
			cleanup func()
			err     error
		}
		ch := make(chan streamResult, 1)
		go func() {
			frameCh, cleanup, err := s.streamFn(s.peerID)
			ch <- streamResult{frameCh, cleanup, err}
		}()

		select {
		case res := <-ch:
			if res.err == nil {
				log.Printf("[rdpview] streaming via P2P from %s", s.peerID)
				// NO RESOLUTION. This used to announce 1920x1080 for every peer,
				// measured from nothing: the controller cannot see the target's
				// screen size and the stream does not carry it. The first frame
				// does — it is a JPEG, and the viewer resizes its canvas to the
				// image it actually received — so the number now arrives from the
				// only side that knows it, one frame late, instead of being
				// invented and then quietly corrected.
				s.sendJSON(serverMsg{Type: "ready"})
				if s.streamFromAgent(res.ch, res.cleanup) {
					return
				}
				log.Printf("[rdpview] %s delivered no frames; there is no local fallback", s.peerID)
			} else {
				log.Printf("[rdpview] P2P stream from %s failed: %v; there is no local fallback",
					s.peerID, res.err)
			}
		case <-time.After(5 * time.Second):
			log.Printf("[rdpview] no stream from %s within 5s; there is no local fallback", s.peerID)
		case <-s.done:
			return
		}
	}

	// NO LOCAL FALLBACK. This used to capture the CONTROLLER's own screen and
	// announce it as "ready" — the operator was shown their own desktop with
	// nothing saying so. A viewer that can silently display the wrong machine is
	// worse than one that reports a failure, so it reports the failure.
	s.sendJSON(serverMsg{
		Type: "error",
		Message: "no screen stream from the peer: it did not deliver frames within 5s. " +
			"The peer needs screen capture available (see `screenshot` / Preflight on " +
			"macOS, a reachable display on Linux). This viewer has no local fallback — " +
			"it would have shown the controller's own screen.",
	})
	log.Printf("[rdpview] %s: no frames from peer, refusing to substitute a local capture", s.peerID)
}

func (s *rdpSession) readInput() {
	defer close(s.done)
	for {
		_, msgBytes, err := s.conn.ReadMessage()
		if err != nil {
			return
		}
		var msg clientMsg
		if json.Unmarshal(msgBytes, &msg) != nil {
			continue
		}

		switch msg.Type {
		case "mouse":
			s.handleMouse(msg)
		case "key":
			s.handleKey(msg)
		}
	}
}

func (s *rdpSession) handleMouse(msg clientMsg) {
	if s.input == nil {
		return
	}
	switch msg.Event {
	case "move":
		s.input.enqueue(rdpinputbof.Event{
			Kind: rdpinputbof.KindMove,
			X:    clampCoord(msg.X), Y: clampCoord(msg.Y),
		})
	case "down", "up":
		// A press is preceded by a move, because the old PowerShell path set the
		// cursor position in the same script as the click and dropping that
		// would make every click land wherever the pointer happened to be.
		s.input.enqueue(rdpinputbof.Event{
			Kind: rdpinputbof.KindMove,
			X:    clampCoord(msg.X), Y: clampCoord(msg.Y),
		})
		arg := buttonArg(msg.Button)
		if msg.Event == "down" {
			arg |= 0x80
		}
		s.input.enqueue(rdpinputbof.Event{Kind: rdpinputbof.KindButton, Arg: arg})
	case "wheel":
		delta := int16(120)
		if msg.Delta < 0 {
			delta = -120
		}
		s.input.enqueue(rdpinputbof.Event{
			Kind: rdpinputbof.KindWheel,
			X:    uint16(delta),
		})
	}
}

// buttonArg maps the viewer's button number onto the BOF's encoding. The viewer
// speaks the DOM's numbering: 0 left, 1 middle, 2 right.
func buttonArg(n int) byte {
	switch n {
	case 1:
		return 1
	case 2:
		return 2
	default:
		return 0
	}
}

// clampCoord keeps a coordinate inside the 16-bit field the record carries. A
// negative or absurd coordinate from the viewer becomes an edge rather than
// wrapping around to the opposite side of the screen.
func clampCoord(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > 65535 {
		return 65535
	}
	return uint16(v)
}

func (s *rdpSession) handleKey(msg clientMsg) {
	if s.input == nil || msg.Code == 0 {
		return
	}
	var arg byte
	switch msg.Event {
	case "down":
		arg = 1
	case "up":
		arg = 0
	default:
		return
	}
	s.input.enqueue(rdpinputbof.Event{
		Kind: rdpinputbof.KindKey, Arg: arg, Code: uint16(msg.Code),
	})
}

// streamFromAgent returns true if frames were received, false if it timed out.
func (s *rdpSession) streamFromAgent(frameCh <-chan []byte, cleanup func()) bool {
	defer cleanup()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	got := false

	for {
		select {
		case <-s.done:
			return got
		case <-timeout.C:
			if !got {
				log.Printf("[rdpview] no frames from P2P after 5s, giving up")
				return false
			}
		case frame, ok := <-frameCh:
			if !ok {
				return got
			}
			if !got {
				got = true
				timeout.Stop()
			}
			s.mu.Lock()
			err := s.conn.WriteMessage(websocket.BinaryMessage, frame)
			s.mu.Unlock()
			if err != nil {
				return got
			}
		}
	}
}
