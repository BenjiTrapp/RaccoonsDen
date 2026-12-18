// Package vncview provides an interactive, in-browser VNC viewer for the
// controller — the VNC analogue of pkg/rdpview. It bridges a browser WebSocket
// to a live RFB (VNC) session against the in-memory VNC-server BOF running on a
// rascal (see pkg/bof/vncbof and bof-src/vncserver).
//
// The controller itself is the RFB *client*. In the default "connect" (reverse
// VNC) mode it opens a short-lived TCP listener, dispatches the VNC-server BOF
// to the peer telling it to dial back to that listener, accepts the inbound RFB
// stream, performs the RFB 3.8 handshake (security "None", Raw encoding), and
// then:
//
//   - pulls full-screen framebuffer updates, converts them to JPEG, and pushes
//     each frame to the browser as a binary WebSocket message (same wire shape
//     the RDP viewer's frontend already consumes), and
//   - forwards browser keyboard/mouse events as RFB KeyEvent/PointerEvent
//     messages back over the same socket.
//
// Unlike the RDP viewer, input does not need a separate command channel: the
// RFB connection is bidirectional, so everything rides the one socket.
package vncview

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// DispatchFunc pushes the in-memory VNC-server BOF to peerID, instructing it to
// reverse-connect ("connect" mode) to host:port where the controller is
// listening. osToken is the platform token ("windows"/"linux"/"linux-arm64").
// It returns the async command id (for logging) or an error.
type DispatchFunc func(peerID, osToken, mode, host string, port int) (string, error)

// AwaitFunc waits up to timeout for the peer's asynchronous response to the
// command with the given id (the id DispatchFunc returned) and returns its raw
// text. It lets the reverse-VNC path notice a peer-side failure — e.g. "loader
// not compiled into this build" from a CGO_ENABLED=0 peer — and surface the
// real reason immediately instead of stalling on the 60s dial-back timeout.
// May be nil, in which case the session just waits for the dial-back.
type AwaitFunc func(cmdID string, timeout time.Duration) (string, error)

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

// Handler returns the /ws/vnc WebSocket handler. dispatch may be nil, in which
// case only "bind" mode (dial an already-listening target) is available.
func Handler(dispatch DispatchFunc, await AwaitFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		peerID := q.Get("peer")
		if peerID == "" {
			http.Error(w, "missing peer", http.StatusBadRequest)
			return
		}
		// AN ABSENT PLATFORM IS NOT "linux/x64". It used to default to "linux",
		// which the controller then resolved to linux/x64 — so any client that
		// omitted the parameter dispatched the x86-64 object. Against the arm64
		// demo target that produced "BOF is not aarch64 (machine=62), but host is
		// arm64": an honest error from the BOF about a request the controller
		// should never have built. The parameter is required now, and the refusal
		// lists what is accepted.
		osTok := q.Get("os")
		if osTok == "" {
			http.Error(w, "missing os: pass os=linux | linux-arm64 | windows "+
				"(the architecture cannot be guessed — defaulting to x86-64 sent the "+
				"wrong object to arm64 peers)", http.StatusBadRequest)
			return
		}
		mode := q.Get("mode")
		if mode != "bind" {
			mode = "connect"
		}
		port, _ := strconv.Atoi(q.Get("port"))

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("[vncview] upgrade error: %v", err)
			return
		}
		defer conn.Close()

		s := &vncSession{
			ws:       conn,
			dispatch: dispatch,
			await:    await,
			peerID:   peerID,
			osTok:    osTok,
			mode:     mode,
			host:     q.Get("host"),
			port:     port,
			done:     make(chan struct{}),
		}
		s.run()
	}
}

type vncSession struct {
	ws       *websocket.Conn
	dispatch DispatchFunc
	await    AwaitFunc
	peerID   string
	osTok    string
	mode     string
	host     string
	port     int

	done      chan struct{}
	closeOnce sync.Once

	conn  net.Conn
	wmu   sync.Mutex // guards writes to the RFB socket
	wsmu  sync.Mutex // guards writes to the browser WebSocket
	ready int32      // atomic: 1 once the RFB session can accept input

	fbW, fbH int
	img      *image.RGBA
	jpegBuf  bytes.Buffer
	// sentFrame records that the client has an image, so a no-change update can
	// be dropped. Without it the very first update — which may legitimately
	// carry no rectangles — would leave the viewer blank.
	sentFrame bool

	btnMu   sync.Mutex
	btnMask int
}

func (s *vncSession) finish() { s.closeOnce.Do(func() { close(s.done) }) }

func (s *vncSession) run() {
	// The WS read pump handles input and, crucially, notices when the operator
	// closes the viewer so we can abort a pending Accept().
	go s.readWS()

	if !s.establish() {
		s.finish()
		return
	}
	defer s.conn.Close()

	if err := s.handshake(); err != nil {
		s.sendError("RFB handshake failed: " + err.Error())
		s.finish()
		return
	}
	atomic.StoreInt32(&s.ready, 1)
	s.sendJSON(serverMsg{Type: "ready", Width: s.fbW, Height: s.fbH})
	log.Printf("[vncview] RFB session up for %s (%dx%d)", s.peerID, s.fbW, s.fbH)

	s.frameLoop()
	s.sendJSON(serverMsg{Type: "closed"})
	s.finish()
}

// establish obtains the RFB socket, either by dialing a listening target
// ("bind") or by listening + dispatching the BOF to dial back ("connect").
func (s *vncSession) establish() bool {
	if s.mode == "bind" {
		if s.host == "" {
			s.sendError("bind mode needs a target host")
			return false
		}
		addr := net.JoinHostPort(s.host, strconv.Itoa(s.portOr(5900)))
		s.sendStatus("Connecting to " + addr)
		c, err := net.DialTimeout("tcp", addr, 15*time.Second)
		if err != nil {
			s.sendError("connect to " + addr + " failed: " + err.Error())
			return false
		}
		s.conn = c
		return true
	}

	// connect (reverse VNC): listen locally, tell the BOF to dial back.
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", s.port))
	if err != nil {
		// A previous session may still hold the requested fixed port — its 60s
		// dial-back wait keeps the listener bound until it returns, so a second
		// attempt hits "address already in use". The dial-back port is
		// propagated to the BOF dynamically (actualPort, below), so fall back to
		// an ephemeral port rather than failing the whole session.
		var eErr error
		if ln, eErr = net.Listen("tcp", ":0"); eErr != nil {
			s.sendError("listen failed: " + err.Error())
			return false
		}
	}
	defer ln.Close()
	actualPort := ln.Addr().(*net.TCPAddr).Port

	dialHost := s.host
	if dialHost == "" {
		dialHost = outboundIP()
	}

	if s.dispatch == nil {
		s.sendError("no BOF dispatcher configured")
		return false
	}
	s.sendStatus(fmt.Sprintf("Deploying in-memory VNC server → dial back to %s:%d", dialHost, actualPort))
	cmdID, err := s.dispatch(s.peerID, s.osTok, "connect", dialHost, actualPort)
	if err != nil {
		s.sendError("deploy VNC-server BOF: " + err.Error())
		return false
	}
	s.sendStatus(fmt.Sprintf("Waiting for reverse VNC on :%d …", actualPort))

	type acc struct {
		c   net.Conn
		err error
	}
	ch := make(chan acc, 1)
	go func() { c, e := ln.Accept(); ch <- acc{c, e} }()

	// In parallel, watch for the peer's async response to the BOF dispatch. A
	// healthy connect-mode VNC server dials back rather than replying, so an
	// early error-shaped response ("loader not compiled", unsupported platform,
	// object rejected …) means the deploy failed — surface the real reason at
	// once instead of stalling for the full dial-back timeout.
	perr := make(chan string, 1)
	if s.await != nil && cmdID != "" {
		go func() {
			if resp, e := s.await(cmdID, 55*time.Second); e == nil {
				if msg := bofFailureReason(resp); msg != "" {
					perr <- msg
				}
			}
		}()
	}

	select {
	case a := <-ch:
		if a.err != nil {
			s.sendError("accept failed: " + a.err.Error())
			return false
		}
		s.conn = a.c
		return true
	case msg := <-perr:
		s.sendError("target could not start the VNC server: " + msg)
		return false
	case <-time.After(60 * time.Second):
		s.sendError("timed out waiting for the target to connect back (is the ELF/COFF loader present and a graphical session reachable?)")
		return false
	case <-s.done:
		return false
	}
}

// bofFailureReason extracts a human-readable error from a peer's async BOF
// response when that response indicates the deploy failed (loader missing,
// unsupported platform, object rejected, …). It returns "" for anything that
// is not clearly a failure so a benign status line never aborts a session that
// is about to succeed via the dial-back.
func bofFailureReason(resp string) string {
	t := strings.TrimSpace(resp)
	if t == "" {
		return ""
	}
	low := strings.ToLower(t)
	for _, sig := range []string{
		"not compiled",   // CGO_ENABLED=0 build: loader stub replies this
		"loader",         // other loader-side rejections
		"unsupported",    // unsupported platform/arch
		"no direct-exec", // execbof/COFF rest-gap
		"error:",         // generic command-error prefix
		"failed",
		"cannot",
	} {
		if strings.Contains(low, sig) {
			// Drop a leading "error:" so the UI message isn't doubled up.
			return strings.TrimSpace(strings.TrimPrefix(t, "error:"))
		}
	}
	return ""
}

func (s *vncSession) portOr(def int) int {
	if s.port <= 0 || s.port > 65535 {
		return def
	}
	return s.port
}

// ---- RFB 3.8 client -------------------------------------------------------

// Bounds on everything the peer declares a length for. In connect mode the
// controller opens a TCP listener and accepts the first inbound connection with
// security "None", so these numbers protect the operator's own console from
// whoever reaches that port — not just from a misbehaving rascal.
const (
	maxReasonLen   = 4 << 10 // a human-readable reject message
	maxDesktopName = 1 << 16 // RFB desktop names are short; this is generous

	// Frame pacing. Measured on the demo target: a full-framebuffer JPEG encode
	// plus the RFB read costs ~28 ms, so the old fixed 150 ms sleep was the rate
	// limit rather than the pipeline. 70 ms when pixels arrived gives ~10 fps
	// while something is happening; 300 ms when nothing did keeps an idle
	// session at ~3 polls/s with no encode and no send at all.
	frameBusyPace = 70 * time.Millisecond
	frameIdlePace = 300 * time.Millisecond
)

// sanitiseReason keeps a peer-supplied string printable. It lands in a log line
// and in the operator's browser; the browser escapes it (escHtml), but a reject
// message full of control bytes can still wreck a terminal.
func sanitiseReason(b []byte) string {
	out := make([]rune, 0, len(b))
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\t':
			out = append(out, ' ')
		case r < 0x20 || r == 0x7f:
			out = append(out, '.')
		default:
			out = append(out, r)
		}
	}
	return strings.TrimSpace(string(out))
}

func (s *vncSession) handshake() error {
	c := s.conn
	buf := make([]byte, 32)

	// 1. ProtocolVersion — server sends first; echo it back.
	if _, err := io.ReadFull(c, buf[:12]); err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	if _, err := c.Write([]byte("RFB 003.008\n")); err != nil {
		return err
	}

	// 2. Security types.
	if _, err := io.ReadFull(c, buf[:1]); err != nil {
		return fmt.Errorf("read sec count: %w", err)
	}
	nsec := int(buf[0])
	if nsec == 0 {
		// Failure: u32 reason length + reason string.
		if _, err := io.ReadFull(c, buf[:4]); err == nil {
			rl := int(binary.BigEndian.Uint32(buf[:4]))
			// A DECLARED LENGTH IS AN ALLOCATION REQUEST, and this one arrives
			// before anything has been authenticated: in connect mode the
			// controller LISTENS, so whoever reaches that port is the "server".
			// The previous version allocated the u32 verbatim — up to 4 GiB on
			// the operator's own console, from a reject message.
			if rl > maxReasonLen {
				rl = maxReasonLen
			}
			reason := make([]byte, rl)
			n, rerr := io.ReadFull(c, reason)
			// A short read used to leave the tail as NULs inside the message.
			reason = reason[:n]
			if rerr != nil && n == 0 {
				return fmt.Errorf("server rejected connection (reason unreadable: %v)", rerr)
			}
			return fmt.Errorf("server rejected: %s", sanitiseReason(reason))
		}
		return fmt.Errorf("server rejected connection")
	}
	types := make([]byte, nsec)
	if _, err := io.ReadFull(c, types); err != nil {
		return err
	}
	hasNone := false
	for _, t := range types {
		if t == 1 {
			hasNone = true
		}
	}
	if !hasNone {
		return fmt.Errorf("server offers no 'None' security type")
	}
	if _, err := c.Write([]byte{1}); err != nil { // choose None
		return err
	}

	// 3. SecurityResult.
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return fmt.Errorf("read sec result: %w", err)
	}
	if binary.BigEndian.Uint32(buf[:4]) != 0 {
		return fmt.Errorf("security handshake failed")
	}

	// 4. ClientInit (shared = 1).
	if _, err := c.Write([]byte{1}); err != nil {
		return err
	}

	// 5. ServerInit: width(2) height(2) pixfmt(16) name-len(4) name.
	if _, err := io.ReadFull(c, buf[:24]); err != nil {
		return fmt.Errorf("read serverinit: %w", err)
	}
	s.fbW = int(binary.BigEndian.Uint16(buf[0:2]))
	s.fbH = int(binary.BigEndian.Uint16(buf[2:4]))
	if s.fbW <= 0 || s.fbH <= 0 || s.fbW > 8192 || s.fbH > 8192 {
		return fmt.Errorf("bogus framebuffer geometry %dx%d", s.fbW, s.fbH)
	}
	nameLen := int64(binary.BigEndian.Uint32(buf[20:24]))
	// The desktop name is read and thrown away, so it never needed a buffer at
	// all — and `make([]byte, nameLen)` on a u32 was a 4 GiB allocation waiting
	// for a hostile or broken server. Discarded through a bounded copy instead.
	if nameLen > 0 {
		if nameLen > maxDesktopName {
			return fmt.Errorf("absurd desktop-name length %d", nameLen)
		}
		if _, err := io.CopyN(io.Discard, c, nameLen); err != nil {
			return err
		}
	}

	// 6. SetPixelFormat — pin 32bpp BGRX (little-endian), matching the server's
	// native output so per-pixel packing is a straight copy.
	spf := make([]byte, 20)
	spf[0] = 0 // message type
	spf[4] = 32
	spf[5] = 24
	spf[6] = 0 // big-endian flag
	spf[7] = 1 // true-colour
	binary.BigEndian.PutUint16(spf[8:], 255)
	binary.BigEndian.PutUint16(spf[10:], 255)
	binary.BigEndian.PutUint16(spf[12:], 255)
	spf[14] = 16 // red shift
	spf[15] = 8  // green shift
	spf[16] = 0  // blue shift
	if _, err := c.Write(spf); err != nil {
		return err
	}

	// 7. SetEncodings — Raw (0) only.
	if _, err := c.Write([]byte{2, 0, 0, 1, 0, 0, 0, 0}); err != nil {
		return err
	}

	s.img = image.NewRGBA(image.Rect(0, 0, s.fbW, s.fbH))
	return nil
}

func (s *vncSession) frameLoop() {
	req := make([]byte, 10)
	req[0] = 3 // FramebufferUpdateRequest
	req[1] = 1 // incremental
	binary.BigEndian.PutUint16(req[6:], uint16(s.fbW))
	binary.BigEndian.PutUint16(req[8:], uint16(s.fbH))

	for {
		select {
		case <-s.done:
			return
		default:
		}
		if err := s.writeConn(req); err != nil {
			return
		}
		jpg, err := s.readFrame()
		if err != nil {
			log.Printf("[vncview] frame read: %v", err)
			return
		}
		if jpg != nil {
			if err := s.sendBinary(jpg); err != nil {
				return
			}
		}
		// ADAPTIVE PACE. A fixed 150 ms meant ~6 fps whether or not anything was
		// happening: too slow to follow a drag, and a constant 30 KB/frame of
		// nothing while idle. Now an update that carried pixels is followed
		// quickly (the desktop is active, so responsiveness is what matters) and
		// an empty one backs off (nothing to see, so the poll should be cheap).
		// Both ends are bounded so neither a busy nor an idle session can run
		// away.
		if jpg != nil {
			time.Sleep(frameBusyPace)
		} else {
			time.Sleep(frameIdlePace)
		}
	}
}

// readFrame reads one FramebufferUpdate, blits its Raw rectangles into the
// persistent framebuffer, and returns a JPEG snapshot — or (nil, nil) when the
// update carried nothing, so the caller sends nothing.
//
// IT USED TO ENCODE AND RETURN A FRAME UNCONDITIONALLY. An incremental
// FramebufferUpdateRequest answered with zero rectangles means "nothing
// changed", and this VNC server answers promptly rather than blocking, so an
// idle desktop produced a full-framebuffer JPEG encode and a ~30 KB WebSocket
// send every 150 ms for no new pixels. Measured on the demo target (1280x800,
// xeyes/xclock/xlogo): 253 frames and 7.8 MB in 45 s, almost all of it a clock
// hand moving. frameLoop already guarded on `jpg != nil`; the guard simply never
// fired.
func (s *vncSession) readFrame() ([]byte, error) {
	c := s.conn
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("unexpected server message type %d", hdr[0])
	}
	nrects := int(binary.BigEndian.Uint16(hdr[2:4]))
	blitted := 0
	for i := 0; i < nrects; i++ {
		var rh [12]byte
		if _, err := io.ReadFull(c, rh[:]); err != nil {
			return nil, err
		}
		x := int(binary.BigEndian.Uint16(rh[0:2]))
		y := int(binary.BigEndian.Uint16(rh[2:4]))
		w := int(binary.BigEndian.Uint16(rh[4:6]))
		h := int(binary.BigEndian.Uint16(rh[6:8]))
		enc := int32(binary.BigEndian.Uint32(rh[8:12]))
		if enc != 0 {
			return nil, fmt.Errorf("unsupported encoding %d (only Raw)", enc)
		}
		if w == 0 || h == 0 {
			continue
		}
		// THE RECTANGLE MUST FIT THE FRAMEBUFFER WE NEGOTIATED. w and h are u16
		// straight off the wire, so `make([]byte, w*h*4)` was an allocation of
		// up to 65535*65535*4 = 17 GB — per rectangle, and a server may claim
		// 65535 of them. The geometry check at ServerInit bounded the
		// framebuffer but nothing bounded the rectangles inside it.
		//
		// Refused rather than clamped: RFB rectangles lie within the
		// framebuffer, so one that does not is a broken or hostile peer, and
		// silently trimming it would hide which.
		if x+w > s.fbW || y+h > s.fbH {
			return nil, fmt.Errorf("rectangle %dx%d at %d,%d is outside the %dx%d framebuffer",
				w, h, x, y, s.fbW, s.fbH)
		}
		raw := make([]byte, w*h*4)
		if _, err := io.ReadFull(c, raw); err != nil {
			return nil, err
		}
		s.blit(raw, x, y, w, h)
		blitted++
	}

	// Nothing arrived: do not re-encode an image the client already has. The
	// first frame is always sent, because the client has nothing to show yet.
	if blitted == 0 && s.sentFrame {
		return nil, nil
	}

	s.jpegBuf.Reset()
	if err := jpeg.Encode(&s.jpegBuf, s.img, &jpeg.Options{Quality: 60}); err != nil {
		return nil, err
	}
	// Copy out — the buffer is reused next frame.
	out := make([]byte, s.jpegBuf.Len())
	copy(out, s.jpegBuf.Bytes())
	s.sentFrame = true
	return out, nil
}

// blit converts a BGRX rectangle to the RGBA framebuffer.
func (s *vncSession) blit(raw []byte, x, y, w, h int) {
	for row := 0; row < h; row++ {
		dy := y + row
		if dy < 0 || dy >= s.fbH {
			continue
		}
		srow := row * w * 4
		for col := 0; col < w; col++ {
			dx := x + col
			if dx < 0 || dx >= s.fbW {
				continue
			}
			si := srow + col*4
			di := s.img.PixOffset(dx, dy)
			s.img.Pix[di+0] = raw[si+2] // R
			s.img.Pix[di+1] = raw[si+1] // G
			s.img.Pix[di+2] = raw[si+0] // B
			s.img.Pix[di+3] = 255
		}
	}
}

// ---- input pump -----------------------------------------------------------

func (s *vncSession) readWS() {
	for {
		_, data, err := s.ws.ReadMessage()
		if err != nil {
			s.finish()
			return
		}
		var m clientMsg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if atomic.LoadInt32(&s.ready) == 0 {
			continue
		}
		switch m.Type {
		case "mouse":
			s.handleMouse(m)
		case "key":
			s.handleKey(m)
		}
	}
}

func buttonBit(b int) int {
	switch b {
	case 0:
		return 1 // left
	case 1:
		return 2 // middle
	case 2:
		return 4 // right
	}
	return 0
}

func (s *vncSession) handleMouse(m clientMsg) {
	s.btnMu.Lock()
	switch m.Event {
	case "down":
		s.btnMask |= buttonBit(m.Button)
	case "up":
		s.btnMask &^= buttonBit(m.Button)
	}
	mask := s.btnMask
	s.btnMu.Unlock()

	x := clampCoord(m.X, s.fbW)
	y := clampCoord(m.Y, s.fbH)

	if m.Event == "wheel" {
		wheel := 8 // button 4 = wheel up
		if m.Delta < 0 {
			wheel = 16 // button 5 = wheel down
		}
		s.sendPointer(mask|wheel, x, y)
		s.sendPointer(mask, x, y)
		return
	}
	s.sendPointer(mask, x, y)
}

func (s *vncSession) sendPointer(mask, x, y int) {
	b := make([]byte, 6)
	b[0] = 5 // PointerEvent
	b[1] = byte(mask)
	binary.BigEndian.PutUint16(b[2:], uint16(x))
	binary.BigEndian.PutUint16(b[4:], uint16(y))
	s.writeConn(b)
}

func (s *vncSession) handleKey(m clientMsg) {
	ks := keysym(m)
	if ks == 0 {
		return
	}
	b := make([]byte, 8)
	b[0] = 4 // KeyEvent
	if m.Event == "down" {
		b[1] = 1
	}
	binary.BigEndian.PutUint32(b[4:], ks)
	s.writeConn(b)
}

// keysym maps a browser key event to an X11 keysym (what RFB carries).
func keysym(m clientMsg) uint32 {
	if len(m.Key) == 1 {
		r := m.Key[0]
		if r >= 0x20 && r < 0x7f {
			return uint32(r)
		}
	}
	switch m.Code {
	case 8:
		return 0xFF08 // BackSpace
	case 9:
		return 0xFF09 // Tab
	case 13:
		return 0xFF0D // Return
	case 16:
		return 0xFFE1 // Shift
	case 17:
		return 0xFFE3 // Control
	case 18:
		return 0xFFE9 // Alt
	case 20:
		return 0xFFE5 // Caps_Lock
	case 27:
		return 0xFF1B // Escape
	case 32:
		return 0x20 // space
	case 33:
		return 0xFF55 // Page_Up
	case 34:
		return 0xFF56 // Page_Down
	case 35:
		return 0xFF57 // End
	case 36:
		return 0xFF50 // Home
	case 37:
		return 0xFF51 // Left
	case 38:
		return 0xFF52 // Up
	case 39:
		return 0xFF53 // Right
	case 40:
		return 0xFF54 // Down
	case 45:
		return 0xFF63 // Insert
	case 46:
		return 0xFFFF // Delete
	case 91, 92:
		return 0xFFEB // Super
	}
	if m.Code >= 112 && m.Code <= 123 {
		return 0xFFBE + uint32(m.Code-112) // F1..F12
	}
	if len(m.Key) == 1 {
		return uint32(m.Key[0])
	}
	return 0
}

func clampCoord(v, max int) int {
	if v < 0 {
		return 0
	}
	if max > 0 && v >= max {
		return max - 1
	}
	return v
}

// ---- socket / websocket write helpers -------------------------------------

func (s *vncSession) writeConn(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.conn == nil {
		return fmt.Errorf("no connection")
	}
	_, err := s.conn.Write(b)
	return err
}

func (s *vncSession) sendJSON(m serverMsg) {
	s.wsmu.Lock()
	defer s.wsmu.Unlock()
	s.ws.WriteJSON(m)
}

func (s *vncSession) sendBinary(b []byte) error {
	s.wsmu.Lock()
	defer s.wsmu.Unlock()
	return s.ws.WriteMessage(websocket.BinaryMessage, b)
}

func (s *vncSession) sendError(msg string) {
	log.Printf("[vncview] %s: %s", s.peerID, msg)
	s.sendJSON(serverMsg{Type: "error", Message: msg})
}

func (s *vncSession) sendStatus(msg string) {
	s.sendJSON(serverMsg{Type: "status", Message: msg})
}

// outboundIP returns the controller's primary outbound IPv4 (used as the
// default reverse-VNC dial-back host). Falls back to 127.0.0.1.
func outboundIP() string {
	c, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return "127.0.0.1"
}
