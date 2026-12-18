// Package rdpclient is the operator-side viewer for pkg/rdp: a real RDP session
// rendered in the browser.
//
// WHAT IT REPLACES. pkg/rdpview streams screenshots and sends input back as
// PowerShell — it speaks no RDP at all, and its package comment says so. This
// package drives pkg/rdp, which implements the protocol: X.224, CredSSP/NLA,
// MCS, the capability exchange and interleaved-RLE bitmap updates.
//
// WHAT TRAVELS TO THE BROWSER. Changed 64x64 tiles as PNG, each with its
// position, over one WebSocket. Not the whole desktop per frame: the server
// already sends tiles, and re-sending the lot would be 2 MB a frame for a
// blinking cursor.
//
// WHAT COMES BACK. Pointer and key events, translated to RDP input PDUs. A
// character goes as a Unicode event rather than a scancode, because a scancode
// is a key POSITION and the server applies its own layout — sending "z" as a
// scancode types "y" on a German host.
package rdpclient

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/rdp"

	"github.com/gorilla/websocket"
)

// Frame kinds on the wire to the browser. The first byte of every binary message
// says which it is, so the browser never has to guess from the length.
const (
	msgTile  = 1 // u8 kind, u16 x, u16 y, u16 w, u16 h, PNG bytes
	msgHello = 2 // u8 kind, u16 width, u16 height
	msgStats = 3 // u8 kind, then JSON
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 64 * 1024,
	CheckOrigin: func(r *http.Request) bool {
		// The console serves this on loopback and authenticates the operator at
		// the page, not here. Stated rather than silently permissive.
		return true
	},
}

// Config is what the handler needs to open a session.
type Config struct {
	Addr     string
	Domain   string
	Username string
	Password string
	Width    uint16
	Height   uint16

	// FrameInterval bounds how often tiles are flushed to the browser. The
	// server can emit hundreds of tiles a second during a window drag; sending
	// each one as its own WebSocket message makes the browser the bottleneck.
	FrameInterval time.Duration

	// RunLocal executes an operator-local command on the operator's own rascal
	// and returns its output. It is how this package reaches a host that only a
	// PEER can see.
	//
	// WHY A HOOK. The viewer runs inside the controller, which is not a mesh
	// node: it drives the operator's rascal over a control socket. So "RDP
	// through the mesh" is not a dial option — it is `forward start … <peer>`
	// on that rascal and then a local port. The controller owns that exchange
	// (and audits it), so it passes the ability in rather than this package
	// reimplementing it.
	//
	// Nil means no mesh path: a `peer` parameter is then REFUSED rather than
	// silently ignored, because ignoring it would connect somewhere the operator
	// did not ask for.
	RunLocal func(cmd string, timeout time.Duration) (string, error)
}

// Handler serves one RDP session per WebSocket connection.
type Handler struct {
	cfg Config
}

func NewHandler(cfg Config) *Handler {
	if cfg.FrameInterval == 0 {
		cfg.FrameInterval = 50 * time.Millisecond
	}
	if cfg.Width == 0 {
		cfg.Width = 1280
	}
	if cfg.Height == 0 {
		cfg.Height = 800
	}
	return &Handler{cfg: cfg}
}

// ServeWS upgrades the request and runs a session.
//
// Query parameters override the configured target, so one route can serve
// several hosts. Credentials are accepted here and NOT retained: they go into
// the CredSSP exchange and are never written anywhere. (pkg/rdpview used to
// accept credentials as URL parameters and then DISCARD them, producing a login
// prompt the operator had apparently already answered — the opposite failure.)
func (h *Handler) ServeWS(w http.ResponseWriter, r *http.Request) {
	cfg := h.cfg
	q := r.URL.Query()
	if v := q.Get("addr"); v != "" {
		cfg.Addr = v
	}
	if v := q.Get("user"); v != "" {
		cfg.Username = v
	}
	if v := q.Get("domain"); v != "" {
		cfg.Domain = v
	}
	if v := q.Get("pass"); v != "" {
		cfg.Password = v
	}
	if v := q.Get("w"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 640 && n <= 4096 {
			cfg.Width = uint16(n)
		}
	}
	if v := q.Get("h"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 480 && n <= 2160 {
			cfg.Height = uint16(n)
		}
	}
	viaPeer := q.Get("peer")
	if viaPeer != "" && cfg.RunLocal == nil {
		http.Error(w, "this console cannot open a mesh forward (no local rascal wired), so "+
			"`peer` cannot be honoured; drop it and connect to a reachable host, or start "+
			"`forward` yourself and point the viewer at the local port",
			http.StatusBadRequest)
		return
	}
	if cfg.Addr == "" {
		http.Error(w, "addr is required (host:port)", http.StatusBadRequest)
		return
	}
	if cfg.Username == "" {
		// REFUSED RATHER THAN ATTEMPTED. A session without credentials reaches
		// the NLA stage and is rejected there, and the operator sees a protocol
		// error instead of "you did not say who you are".
		http.Error(w, "user is required: NLA authenticates before any picture exists",
			http.StatusBadRequest)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	s := &session{conn: conn, cfg: cfg, viaPeer: viaPeer}
	s.run()
}

type session struct {
	conn    *websocket.Conn
	cfg     Config
	viaPeer string

	// forwardPort is the local port a mesh forward opened for this session, and
	// 0 when the target was dialled directly. It is torn down on the way out:
	// a forward left behind would hold a port and a circuit for a session that
	// no longer exists.
	forwardPort int

	writeMu sync.Mutex
	client  *rdp.Client

	// transport is the thing whose Close unblocks a read that is waiting on an
	// idle desktop. It is an interface so the shutdown path can be tested
	// without a server.
	transport io.Closer

	stop     chan struct{}
	stopOnce sync.Once
}

// shutdown ends the session exactly once.
//
// IT CLOSES THE TRANSPORT, not just the channel. Run() checks the channel
// between PDUs and otherwise blocks in a read with no deadline — which is
// correct, because an idle remote desktop sends nothing and a deadline there
// would kill the session. The consequence is that closing the browser tab could
// not interrupt it: the WebSocket reader noticed, closed the channel, and Run
// stayed blocked for ever. The RDP session AND the mesh forward it had opened
// stayed alive, which `forward status` still reported as "1 conns (1 active)"
// long after the operator had gone.
func (s *session) shutdown() {
	s.stopOnce.Do(func() {
		if s.stop != nil {
			close(s.stop)
		}
		if s.transport != nil {
			_ = s.transport.Close()
		}
	})
}

// openMeshForward asks the operator's rascal for a forward to the target through
// viaPeer and returns the local address to dial.
//
// THE PORT IS CHOSEN HERE, BEFORE THE COMMAND IS SENT, and that is the whole
// point. The command also accepts `--port any`, which is what an operator should
// use — but a caller that learns the port only from the REPLY loses it when the
// reply is late, and the forward then leaks. That happened: the viewer reported
// "failed: timeout" while `forward status` showed a live forward on port 41219
// that nothing would ever stop, because the only record of it had been the
// answer that never arrived.
//
// Picking the port locally is sound because the controller and the operator's
// rascal are the SAME machine — they talk over a unix socket. The bind-and-close
// race is microseconds wide, and if something takes the port in between, the
// command refuses by name and this retries.
func (s *session) openMeshForward() (string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		port, perr := freeLocalPort()
		if perr != nil {
			return "", fmt.Errorf("cannot find a free local port for the mesh forward: %w", perr)
		}
		// Recorded BEFORE the command is sent, so the teardown can stop it even
		// if the answer never comes.
		s.forwardPort = port

		cmd := fmt.Sprintf("forward start %s %s --port %d", s.cfg.Addr, s.viaPeer, port)
		out, err := s.cfg.RunLocal(cmd, 30*time.Second)
		if err != nil {
			return "", fmt.Errorf("opening a mesh forward through %.16s… failed: %w (a forward "+
				"on 127.0.0.1:%d may exist — `forward status` lists it)", s.viaPeer, err, port)
		}
		if strings.Contains(out, "already forwards to") {
			// Something took the port between the probe and the command. Try
			// another one rather than failing on a collision that will not repeat.
			lastErr = fmt.Errorf("%s", strings.TrimSpace(firstLine(out)))
			s.forwardPort = 0
			continue
		}
		if !strings.Contains(out, fmt.Sprintf("127.0.0.1:%d", port)) {
			s.forwardPort = 0
			return "", fmt.Errorf("the forward did not confirm 127.0.0.1:%d. It said: %s",
				port, strings.TrimSpace(firstLine(out)))
		}
		return fmt.Sprintf("127.0.0.1:%d", port), nil
	}
	return "", fmt.Errorf("could not claim a local port for the mesh forward after three "+
		"attempts: %v", lastErr)
}

// freeLocalPort asks the kernel for a port and gives it straight back, so the
// number is known before anything is told to bind it.
func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	_, p, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(p)
}

func (s *session) closeMeshForward() {
	if s.forwardPort == 0 || s.cfg.RunLocal == nil {
		return
	}
	// Best effort: the session is already over, and a failure here must not
	// replace the reason it ended.
	_, _ = s.cfg.RunLocal(fmt.Sprintf("forward stop %d", s.forwardPort), 15*time.Second)
	s.forwardPort = 0
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func (s *session) sendErr(msg string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.WriteJSON(map[string]string{"error": msg})
}

func (s *session) run() {
	defer s.closeMeshForward()

	dialAddr := s.cfg.Addr
	if s.viaPeer != "" {
		s.writeMu.Lock()
		_ = s.conn.WriteJSON(map[string]any{"stage": "forward", "peer": s.viaPeer})
		s.writeMu.Unlock()
		local, ferr := s.openMeshForward()
		if ferr != nil {
			s.sendErr(ferr.Error())
			return
		}
		dialAddr = local
	}

	c, err := rdp.Dial(rdp.Config{
		Addr:     dialAddr,
		Domain:   s.cfg.Domain,
		Username: s.cfg.Username,
		Password: s.cfg.Password,
		Width:    s.cfg.Width,
		Height:   s.cfg.Height,
		Timeout:  20 * time.Second,
	})
	if err != nil {
		s.sendErr(err.Error())
		return
	}
	defer c.Close()
	s.client = c
	s.transport = c

	// The certificate fingerprint is reported BEFORE the credentials are used,
	// because an RDP certificate is self-signed and comparing the fingerprint
	// with the previous session is the only check available.
	//
	// nla reports whether CredSSP will actually run, because it changes where
	// the operator's password goes and that is not a detail: with NLA the
	// credentials are consumed by the CredSSP exchange before a desktop exists;
	// without it they travel in the Client Info PDU, inside TLS but to a server
	// whose self-signed certificate nobody verified.
	nla := c.CredSSPSelected()
	s.writeMu.Lock()
	_ = s.conn.WriteJSON(map[string]any{
		"stage":       "tls",
		"tls":         c.TLSVersion(),
		"fingerprint": c.ServerCertFingerprint(),
		"nla":         nla,
	})
	s.writeMu.Unlock()

	// CredSSP runs only if the SERVER chose it.
	//
	// WHY THIS IS CONDITIONAL. Dial deliberately offers protocolHybrid|protocolSSL
	// and records what came back, because (its own words) "a host that has NLA
	// disabled answers protocolSSL and the CredSSP stage must then be skipped".
	// Calling Authenticate() unconditionally threw that away: it returns a hard
	// error for a non-Hybrid session, so every server with NLA off — xrdp and
	// most other Linux RDP servers by default, and any Windows host where
	// "Require NLA" is unticked — failed the session with "there is nothing to
	// authenticate at this layer" while pkg/rdp was perfectly able to continue.
	// Found by pointing the viewer at a real xrdp container (demos/rdp-mesh):
	// skipping the stage, everything after it worked unchanged — Connect,
	// Activate, a 1024x768 desktop and 96 rects of pixels.
	if nla {
		if err := c.Authenticate(); err != nil {
			s.sendErr(err.Error())
			return
		}
	}
	if err := c.Connect(); err != nil {
		s.sendErr(err.Error())
		return
	}
	if err := c.Activate(); err != nil {
		s.sendErr(err.Error())
		return
	}

	w, h := c.DesktopSize()
	hello := make([]byte, 5)
	hello[0] = msgHello
	binary.BigEndian.PutUint16(hello[1:], uint16(w))
	binary.BigEndian.PutUint16(hello[3:], uint16(h))
	s.writeMu.Lock()
	_ = s.conn.WriteMessage(websocket.BinaryMessage, hello)
	s.writeMu.Unlock()

	s.stop = make(chan struct{})
	go s.readInput(s.shutdown)
	go s.flushTiles(s.stop)

	// Ask for the first full frame: an idle desktop sends nothing, and a viewer
	// that only waits shows black and cannot tell that from a broken decoder.
	if err := c.RefreshAll(); err != nil {
		s.sendErr(err.Error())
		return
	}

	err = c.Run(s.stop)
	s.shutdown()
	if err != nil {
		s.sendErr(err.Error())
	}
}

// flushTiles pushes changed regions at a bounded rate.
func (s *session) flushTiles(stop <-chan struct{}) {
	t := time.NewTicker(s.cfg.FrameInterval)
	defer t.Stop()
	fb := s.client.Framebuffer()
	var buf bytes.Buffer

	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if fb == nil {
			continue
		}
		for _, r := range fb.TakeDirty() {
			img := fb.SubRGBA(rdp.Rect(r))
			if img == nil {
				continue
			}
			buf.Reset()
			// PNG rather than JPEG: a desktop is text and flat colour, where PNG
			// is both smaller and lossless. JPEG would blur exactly the pixels an
			// operator reads.
			if err := png.Encode(&buf, img); err != nil {
				continue
			}
			msg := make([]byte, 9, 9+buf.Len())
			msg[0] = msgTile
			binary.BigEndian.PutUint16(msg[1:], uint16(r.X))
			binary.BigEndian.PutUint16(msg[3:], uint16(r.Y))
			binary.BigEndian.PutUint16(msg[5:], uint16(r.W))
			binary.BigEndian.PutUint16(msg[7:], uint16(r.H))
			msg = append(msg, buf.Bytes()...)

			s.writeMu.Lock()
			err := s.conn.WriteMessage(websocket.BinaryMessage, msg)
			s.writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}
}

// inputMsg is what the browser sends.
type inputMsg struct {
	Type     string `json:"type"` // "pointer", "key", "text", "refresh"
	X        int    `json:"x"`
	Y        int    `json:"y"`
	Buttons  int    `json:"buttons"` // bitmask: 1 left, 2 right, 4 middle
	Down     bool   `json:"down"`
	Wheel    int    `json:"wheel"`
	Scancode int    `json:"scancode"`
	Extended bool   `json:"extended"`
	Text     string `json:"text"`
}

func (s *session) readInput(shut func()) {
	defer shut()
	for {
		_, data, err := s.conn.ReadMessage()
		if err != nil {
			return
		}
		var m inputMsg
		if err := json.Unmarshal(data, &m); err != nil {
			continue
		}
		if err := s.apply(m); err != nil {
			s.sendErr(err.Error())
			return
		}
	}
}

func (s *session) apply(m inputMsg) error {
	c := s.client
	switch m.Type {
	case "pointer":
		var flags uint16
		if m.Wheel != 0 {
			flags = rdp.PtrWheel | uint16(abs(m.Wheel)&0xFF)
			if m.Wheel < 0 {
				flags |= rdp.PtrWheelNegative
			}
			return c.Pointer(flags, uint16(m.X), uint16(m.Y))
		}
		switch m.Buttons {
		case 0:
			flags = rdp.PtrMove
		case 1:
			flags = rdp.PtrButton1
		case 2:
			flags = rdp.PtrButton2
		case 4:
			flags = rdp.PtrButton3
		default:
			flags = rdp.PtrMove
		}
		if m.Buttons != 0 && m.Down {
			flags |= rdp.PtrDown
		}
		return c.Pointer(flags, uint16(m.X), uint16(m.Y))

	case "key":
		return c.Key(uint16(m.Scancode), m.Down, m.Extended)

	case "text":
		// Typed characters go as Unicode events, so the server's keyboard layout
		// does not rewrite them.
		return c.Type(m.Text, 0)

	case "refresh":
		return c.RefreshAll()

	default:
		return fmt.Errorf("unknown input type %q", m.Type)
	}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
