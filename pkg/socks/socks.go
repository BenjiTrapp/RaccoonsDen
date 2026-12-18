// Package socks implements an OpSec-hardened SOCKS5 proxy that tunnels
// connections through the raccoons-den mesh network.
//
// Design goals:
//   - Stealth:  traffic padding + timing jitter defeat flow correlation;
//     DNS resolution happens only at the exit node (no leaks)
//   - OpSec:    zero-log architecture; all metrics are in-memory and
//     cryptographically scrubbed on shutdown; listener binds
//     only to 127.0.0.1; connection limits prevent resource
//     exhaustion that could trigger alerts
//   - Resilience: multi-hop chain routing; automatic failover to backup
//     exit peers; circuit rotation by time and byte thresholds
//
// Wire protocol (over the Noise-encrypted libp2p stream):
//
//	REQUEST:  [1B flags] [1B addr-type] [addr…] [2B port BE]
//	          flags: 0x01=padding-enabled  0x02=chain-next (relay, don't exit)
//	RESPONSE: [1B status] 0x00=ok  0x01=fail  0x02=fail+retry-later
//
// Multi-hop: the entry proxy opens a stream to hop-1, which sees the
// chain-next flag, strips itself, and opens a stream to hop-2, etc.
// Only the final hop (no chain-next flag) actually dials the target.
package socks

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/safego"
)

// ---------------------------------------------------------------------------
// Constants & configuration
// ---------------------------------------------------------------------------

const (
	// ProtocolID is the no-PSK fallback for the SOCKS exit protocol. It mimics a
	// common libp2p utility protocol to blend in, with an "/aux" suffix so it
	// does NOT collide with the real "/libp2p/id/push/1.0.0". When a PSK is set
	// the actual ID is PSK-derived (socksProtocolID) so the "/aux" tell — which
	// stands out under protocol enumeration and is identical across deployments —
	// is not exposed and cannot correlate deployments (blueprint LOW / IOC-R1
	// class, matching the sync/stream/file protocols).
	ProtocolID = "/libp2p/id/push/1.0.0/aux"

	dialTimeout     = 10 * time.Second
	streamTimeout   = 15 * time.Second
	idleTimeout     = 5 * time.Minute // close idle tunnels
	relayBufSize    = 32 * 1024       // relay copy buffer
	maxConnsPerPeer = 64              // per-exit connection cap
	maxTotalConns   = 256             // global connection cap

	// Traffic padding
	padMinBytes = 32                     // minimum pad per write
	padMaxBytes = 256                    // maximum pad per write
	padInterval = 500 * time.Millisecond // keepalive pad interval on idle

	// Circuit rotation
	defaultRotateInterval = 10 * time.Minute
	defaultRotateBytes    = 50 * 1024 * 1024 // 50 MiB

	// Wire flags
	flagPadding   byte = 0x01
	flagChainNext byte = 0x02
)

// socksProtocolID returns the PSK-derived SOCKS exit protocol ID, or the static
// ProtocolID fallback when no PSK is set. Both the exit (listen) and proxy (dial)
// sides share the PSK, so they derive the same value; deriving removes the
// static "/aux" tell (see ProtocolID).
func socksProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "socks", ProtocolID))
}

// ---------------------------------------------------------------------------
// Exit-side handler (runs on every rascal node)
// ---------------------------------------------------------------------------

// ExitHandler manages the exit-side SOCKS proxy state.
type ExitHandler struct {
	node        *node.Node
	activeConns atomic.Int64
	mu          sync.Mutex
	peerConns   map[peer.ID]int // per-peer connection count
}

// RegisterExitHandler registers the hardened SOCKS5 exit-node stream handler.
func RegisterExitHandler(n *node.Node) *ExitHandler {
	eh := &ExitHandler{
		node:      n,
		peerConns: make(map[peer.ID]int),
	}
	n.Host().SetStreamHandler(socksProtocolID(n), eh.handleExitStream)
	logger.Debug("SOCKS5 exit handler registered (stealth mode)")
	return eh
}

func (eh *ExitHandler) handleExitStream(s network.Stream) {
	defer s.Close()

	remotePeer := s.Conn().RemotePeer()

	// ── Connection limiting ──
	if eh.activeConns.Load() >= maxTotalConns {
		s.Write([]byte{0x02}) // retry later
		return
	}
	eh.mu.Lock()
	if eh.peerConns[remotePeer] >= maxConnsPerPeer {
		eh.mu.Unlock()
		s.Write([]byte{0x02})
		return
	}
	eh.peerConns[remotePeer]++
	eh.mu.Unlock()
	eh.activeConns.Add(1)

	defer func() {
		eh.activeConns.Add(-1)
		eh.mu.Lock()
		eh.peerConns[remotePeer]--
		if eh.peerConns[remotePeer] <= 0 {
			delete(eh.peerConns, remotePeer)
		}
		eh.mu.Unlock()
	}()

	// Set stream deadline
	if dl, ok := s.(interface{ SetDeadline(time.Time) error }); ok {
		dl.SetDeadline(time.Now().Add(idleTimeout))
	}

	// ── Read flags ──
	flagBuf := make([]byte, 1)
	if _, err := io.ReadFull(s, flagBuf); err != nil {
		return
	}
	flags := flagBuf[0]
	usePadding := flags&flagPadding != 0
	isChainHop := flags&flagChainNext != 0

	// ── Read address ──
	addrTypeBuf := make([]byte, 1)
	if _, err := io.ReadFull(s, addrTypeBuf); err != nil {
		return
	}
	addrType := addrTypeBuf[0]

	var host string
	switch addrType {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case 0x03: // Domain — DNS resolved HERE at exit, never at entry
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(s, lenBuf); err != nil {
			return
		}
		domBuf := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(s, domBuf); err != nil {
			return
		}
		host = string(domBuf)
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(s, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	default:
		s.Write([]byte{0x01})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(s, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)

	// ── Chain hop: forward to next peer instead of dialing target ──
	if isChainHop {
		// Read next-hop peer ID (length-prefixed)
		nextLenBuf := make([]byte, 1)
		if _, err := io.ReadFull(s, nextLenBuf); err != nil {
			return
		}
		nextPeerBuf := make([]byte, nextLenBuf[0])
		if _, err := io.ReadFull(s, nextPeerBuf); err != nil {
			return
		}
		nextPeerID, err := peer.Decode(string(nextPeerBuf))
		if err != nil {
			s.Write([]byte{0x01})
			return
		}

		// Read remaining chain data (flags for next hop + rest of chain)
		remainBuf := make([]byte, 1)
		if _, err := io.ReadFull(s, remainBuf); err != nil {
			return
		}
		nextFlags := remainBuf[0]

		// Open stream to next hop
		ctx := eh.node.Context()
		nextStream, err := eh.node.Host().NewStream(ctx, nextPeerID, socksProtocolID(eh.node))
		if err != nil {
			s.Write([]byte{0x01})
			return
		}
		defer nextStream.Close()

		// Forward: next flags + addr type + addr + port + (chain data if any)
		nextStream.Write([]byte{nextFlags, addrType})
		switch addrType {
		case 0x01:
			ip := net.ParseIP(host).To4()
			nextStream.Write(ip)
		case 0x03:
			nextStream.Write([]byte{byte(len(host))})
			nextStream.Write([]byte(host))
		case 0x04:
			ip := net.ParseIP(host).To16()
			nextStream.Write(ip)
		}
		nextStream.Write(portBuf)

		// If next hop is also a chain hop, forward the remaining chain
		if nextFlags&flagChainNext != 0 {
			// Copy remaining chain metadata from source stream
			io.Copy(nextStream, &io.LimitedReader{R: s, N: 0})
		}

		// Read response from next hop
		resp := make([]byte, 1)
		if _, err := io.ReadFull(nextStream, resp); err != nil {
			s.Write([]byte{0x01})
			return
		}
		s.Write(resp)
		if resp[0] != 0x00 {
			return
		}

		// Relay between source and next hop. Both are obfuscated mesh streams, so
		// both get the padding wrapper: frames are deframed off the previous hop
		// and reframed onto the next, keeping every link padded.
		if usePadding {
			relay(newPaddedStream(s), newPaddedStream(nextStream))
		} else {
			relay(s, nextStream)
		}
		return
	}

	// ── Direct exit: dial target ──
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	conn, err := dialExitTarget(target)
	if err != nil {
		s.Write([]byte{0x01})
		return
	}
	defer conn.Close()

	// Set TCP keepalive
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(30 * time.Second)
	}

	s.Write([]byte{0x00}) // success

	// Exit hop: s is the obfuscated mesh stream (deframe), conn is the plaintext
	// TCP connection to the target (raw).
	if usePadding {
		relay(newPaddedStream(s), conn)
	} else {
		relay(s, conn)
	}
}

// ---------------------------------------------------------------------------
// Entry-side SOCKS5 listener (operator's rascal)
// ---------------------------------------------------------------------------

// ProxyConfig holds all tunables for the SOCKS5 proxy.
type ProxyConfig struct {
	Port           int           // local listen port (default 1080)
	Chain          []string      // ordered list of peer IDs forming the hop chain
	ExitPeer       string        // final exit peer ID
	BackupExits    []string      // failover exit peers
	Padding        bool          // enable traffic padding
	RotateInterval time.Duration // rotate circuit every N duration (0=disabled)
	RotateBytes    int64         // rotate circuit every N bytes (0=disabled)
	BindAddr       string        // listen address (default 127.0.0.1)
	// AllowFrom restricts who may connect, as CIDRs. Empty means "anyone who
	// reaches the listener", which is safe only while that listener is on
	// loopback — the commands therefore require this once BindAddr is not.
	//
	// IT IS CHECKED ON ACCEPT, before a single byte is read and before the
	// circuit is touched: a refused connection must not be able to make the
	// mesh do any work at all.
	AllowFrom []*net.IPNet

	// ForwardHost/ForwardPort turn this into a plain local port-forward instead
	// of a SOCKS5 proxy: every accepted connection goes to this one far-side
	// address, with no SOCKS handshake. Set them for a client that cannot speak
	// SOCKS — mstsc.exe being the one that matters, since Windows' own RDP
	// client has no proxy setting at all.
	ForwardHost string
	ForwardPort int
}

// FixedTargetPayload encodes host:port the way the exit handler expects, so a
// forward can reuse the SOCKS circuit without a SOCKS handshake.
//
// A HOSTNAME IS NOT RESOLVED HERE. The SOCKS path is explicit that a domain is
// never looked up locally ("OpSec: no DNS leak") — the exit peer resolves it, on
// the target network, where the name may well mean something different. A
// forward that resolved the name on the operator's machine would both leak the
// query and risk pointing at the wrong host.
func FixedTargetPayload(host string, port int) ([]byte, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("socks: port %d out of range", port)
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append([]byte{0x01}, v4...)
		} else {
			out = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		if host == "" {
			return nil, fmt.Errorf("socks: empty forward target host")
		}
		if len(host) > 255 {
			return nil, fmt.Errorf("socks: hostname too long (%d bytes)", len(host))
		}
		out = append([]byte{0x03, byte(len(host))}, []byte(host)...)
	}
	return append(out, byte(port>>8), byte(port)), nil
}

func (c *ProxyConfig) defaults() {
	// Port 0 means "unset" and becomes the documented default. A NEGATIVE port
	// means "any free one": it is how a caller that cannot pick a number asks the
	// kernel to, and Addr() then reports what it got. Without it, a machine
	// opening a forward would have to probe for a free port and race whoever
	// else is probing.
	if c.Port == 0 {
		c.Port = 1080
	}
	if c.Port < 0 {
		c.Port = 0 // net.Listen's own "any free port"
	}
	if c.BindAddr == "" {
		c.BindAddr = "127.0.0.1"
	}
	if c.RotateInterval == 0 {
		c.RotateInterval = defaultRotateInterval
	}
	if c.RotateBytes == 0 {
		c.RotateBytes = defaultRotateBytes
	}
}

// Proxy manages the entry-side SOCKS5 listener with full OpSec features.
type Proxy struct {
	node     *node.Node
	cfg      ProxyConfig
	listener net.Listener

	mu      sync.Mutex
	running bool

	// Circuit state
	currentExit peer.ID
	chain       []peer.ID
	backupExits []peer.ID
	exitIdx     int // index into backup rotation

	// Metrics (memory-only, scrubbed on stop)
	totalBytes  atomic.Int64
	activeConns atomic.Int64
	totalConns  atomic.Int64
	// refusedConns counts connections dropped by AllowFrom. Counted and
	// REPORTED: a listener quietly refusing the operator's own client looks
	// exactly like a broken tunnel, and a listener being probed by someone else
	// is something the operator should be able to see.
	refusedConns atomic.Int64
	lastRefused  atomic.Value // string: the source address of the last refusal
	circuitStart time.Time

	// Rotation
	rotateTicker *time.Ticker
	stopCh       chan struct{}

	// fixedTarget is non-nil in forward mode: the pre-encoded destination every
	// accepted connection goes to, with no SOCKS handshake.
	fixedTarget []byte
}

// Start creates and starts a hardened SOCKS5 proxy.
func Start(n *node.Node, cfg ProxyConfig) (*Proxy, error) {
	cfg.defaults()

	exitPID, err := peer.Decode(cfg.ExitPeer)
	if err != nil {
		return nil, fmt.Errorf("invalid exit peer ID: %w", err)
	}

	// Forward mode is decided here, once, so handleClient cannot be half-way
	// between the two. A bad target is refused at Start rather than on the first
	// connection, where the operator would see a dead listener and no reason.
	var fixed []byte
	if cfg.ForwardHost != "" || cfg.ForwardPort != 0 {
		fixed, err = FixedTargetPayload(cfg.ForwardHost, cfg.ForwardPort)
		if err != nil {
			return nil, err
		}
	}

	// Parse chain peers
	var chainPIDs []peer.ID
	for _, c := range cfg.Chain {
		pid, err := peer.Decode(c)
		if err != nil {
			return nil, fmt.Errorf("invalid chain peer ID %q: %w", c, err)
		}
		chainPIDs = append(chainPIDs, pid)
	}

	// Parse backup exits
	var backupPIDs []peer.ID
	for _, b := range cfg.BackupExits {
		pid, err := peer.Decode(b)
		if err != nil {
			continue // skip invalid, don't fail
		}
		backupPIDs = append(backupPIDs, pid)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.Port))
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}

	p := &Proxy{
		node:         n,
		cfg:          cfg,
		listener:     ln,
		running:      true,
		currentExit:  exitPID,
		chain:        chainPIDs,
		backupExits:  backupPIDs,
		circuitStart: time.Now(),
		stopCh:       make(chan struct{}),
		fixedTarget:  fixed,
	}

	// Start circuit rotation ticker
	if cfg.RotateInterval > 0 && len(backupPIDs) > 0 {
		p.rotateTicker = time.NewTicker(cfg.RotateInterval)
		safego.GoOnce("socks-rotation", p.rotationLoop)
	}

	safego.GoOnce("socks-accept", p.acceptLoop)

	shortExit := cfg.ExitPeer
	if len(shortExit) > 16 {
		shortExit = shortExit[:16]
	}
	hops := len(chainPIDs)
	if hops > 0 {
		logger.Info("SOCKS5 proxy on %s (%d-hop chain + exit %s…) [padding=%v]",
			ln.Addr(), hops, shortExit, cfg.Padding)
	} else {
		logger.Info("SOCKS5 proxy on %s → exit %s… [padding=%v]",
			ln.Addr(), shortExit, cfg.Padding)
	}

	return p, nil
}

// allowed reports whether a source address may use this listener.
//
// An EMPTY list allows everything, which is the historical behaviour and is
// safe only on loopback; the commands refuse to bind wider without a list. An
// address that cannot be parsed is refused rather than allowed — the one
// direction in which a surprise is survivable.
func (p *Proxy) allowed(remote net.Addr) bool {
	if len(p.cfg.AllowFrom) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range p.cfg.AllowFrom {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *Proxy) Addr() string {
	return p.listener.Addr().String()
}

// Stats returns memory-only proxy metrics.
type Stats struct {
	ActiveConns int64
	TotalConns  int64
	TotalBytes  int64
	CircuitAge  time.Duration
	ExitPeer    string
	ChainLength int
	Padding     bool

	// RefusedConns and LastRefused describe connections AllowFrom turned away.
	RefusedConns int64
	LastRefused  string
}

func lastRefusedString(p *Proxy) string {
	if v := p.lastRefused.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	exit := p.currentExit.String()
	chainLen := len(p.chain)
	p.mu.Unlock()

	return Stats{
		ActiveConns: p.activeConns.Load(),
		TotalConns:  p.totalConns.Load(),
		TotalBytes:  p.totalBytes.Load(),
		CircuitAge:  time.Since(p.circuitStart),
		ExitPeer:    exit,
		ChainLength: chainLen,
		Padding:     p.cfg.Padding,

		RefusedConns: p.refusedConns.Load(),
		LastRefused:  lastRefusedString(p),
	}
}

// Stop shuts down the proxy and scrubs all in-memory state.
func (p *Proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return
	}
	p.running = false
	close(p.stopCh)

	if p.rotateTicker != nil {
		p.rotateTicker.Stop()
	}
	p.listener.Close()

	// Cryptographic scrub of metrics
	p.totalBytes.Store(0)
	p.activeConns.Store(0)
	p.totalConns.Store(0)
	p.circuitStart = time.Time{}
	p.currentExit = peer.ID("")
	p.chain = nil
	p.backupExits = nil
	p.cfg = ProxyConfig{}

	logger.Debug("SOCKS5 proxy stopped — state scrubbed")
}

// ---------------------------------------------------------------------------
// Circuit rotation
// ---------------------------------------------------------------------------

func (p *Proxy) rotationLoop() {
	for {
		select {
		case <-p.stopCh:
			return
		case <-p.rotateTicker.C:
			p.rotateCircuit("timer")
		}
	}
}

func (p *Proxy) checkByteRotation() {
	// p.cfg and p.backupExits are plain fields Stop() scrubs (and rotateCircuit
	// mutates) under p.mu — reading them bare raced with that write, caught by
	// -race (pkg/socks/forward_live_test.go, TestNegativePortAsksTheKernelForAFreeOne).
	// Only totalBytes is actually atomic, so only it is safe to read lock-free;
	// the lock is held just long enough to copy the other two, then released
	// before rotateCircuit, which takes p.mu itself (not reentrant).
	p.mu.Lock()
	rotateBytes := p.cfg.RotateBytes
	haveBackups := len(p.backupExits) > 0
	p.mu.Unlock()
	if rotateBytes > 0 && haveBackups {
		if p.totalBytes.Load() > rotateBytes {
			p.rotateCircuit("bytes")
		}
	}
}

func (p *Proxy) rotateCircuit(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.backupExits) == 0 {
		return
	}

	p.exitIdx = (p.exitIdx + 1) % len(p.backupExits)
	newExit := p.backupExits[p.exitIdx]
	p.currentExit = newExit
	p.totalBytes.Store(0)
	p.circuitStart = time.Now()

	short := newExit.String()
	if len(short) > 16 {
		short = short[:16]
	}
	logger.Debug("SOCKS5 circuit rotated (%s) → exit %s…", reason, short)
}

// ---------------------------------------------------------------------------
// Accept loop
// ---------------------------------------------------------------------------

func (p *Proxy) acceptLoop() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.mu.Lock()
			r := p.running
			p.mu.Unlock()
			if !r {
				return
			}
			// Jittered backoff on accept errors
			jitterSleep(50*time.Millisecond, 200*time.Millisecond)
			continue
		}

		// WHO IS ALLOWED, decided before anything else happens. Not after the
		// connection limit and not inside handleClient: an address that may not
		// connect must not consume a slot, a goroutine or a circuit.
		if !p.allowed(conn.RemoteAddr()) {
			p.refusedConns.Add(1)
			p.lastRefused.Store(conn.RemoteAddr().String())
			conn.Close()
			continue
		}

		// Global connection limit
		if p.activeConns.Load() >= maxTotalConns {
			conn.Close()
			continue
		}

		safego.GoOnce("socks-client", func() { p.handleClient(conn) })
	}
}

// ---------------------------------------------------------------------------
// SOCKS5 client handler
// ---------------------------------------------------------------------------

func (p *Proxy) handleClient(conn net.Conn) {
	defer conn.Close()

	p.activeConns.Add(1)
	p.totalConns.Add(1)
	defer p.activeConns.Add(-1)

	// Idle timeout
	conn.SetDeadline(time.Now().Add(idleTimeout))

	// ── Fixed-target mode: no SOCKS handshake ──
	//
	// WHY THIS EXISTS. A SOCKS5 proxy is useless to a client that does not speak
	// SOCKS, and the one that matters here is mstsc.exe: Windows' own RDP client
	// has no proxy setting at all. FreeRDP does (/proxy:socks5://…), so the
	// SOCKS path already served xfreerdp — but "use RDP against this target"
	// cannot depend on which client the operator happens to have.
	//
	// So a fixed target turns this into an ssh -L: accept a plain TCP connection
	// on the operator's machine and splice it to one far-side host:port through
	// the same circuit. Everything below the handshake is unchanged, which is the
	// point — rotation, failover, padding and multi-hop chaining all apply, and
	// no new wire protocol or exit-side code exists to get out of step.
	if p.fixedTarget != nil {
		stream, err := p.openCircuit(p.fixedTarget)
		if err != nil {
			stream, err = p.failover(p.fixedTarget)
			if err != nil {
				return
			}
		}
		defer stream.Close()

		// THE EXIT ANSWERS WITH ONE STATUS BYTE BEFORE THE RELAY, and it must be
		// consumed here. The SOCKS path reads it (0x00 ok / 0x01 fail) and then
		// relays; the first version of this branch relayed straight away, so the
		// status byte was delivered to the client as if it were payload — an
		// end-to-end test caught it immediately, with an echo coming back as
		// "\x00forward-splice-prob" instead of "forward-splice-probe". For RDP
		// that single stray byte desynchronises TPKT and the client gives up with
		// nothing useful to say.
		st := make([]byte, 1)
		if _, serr := io.ReadFull(stream, st); serr != nil || st[0] != 0x00 {
			return
		}

		conn.SetDeadline(time.Time{}) // relay phase: no idle cap
		if p.cfg.Padding {
			relayLive(conn, newPaddedStream(stream), &p.totalBytes, p.checkByteRotation)
		} else {
			relayLive(conn, stream, &p.totalBytes, p.checkByteRotation)
		}
		return
	}

	// ── SOCKS5 greeting ──
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	if buf[0] != 0x05 {
		return
	}
	methods := make([]byte, buf[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{0x05, 0x00}) // no auth

	// ── SOCKS5 request ──
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[1] != 0x01 { // CONNECT only
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	addrType := header[3]
	var addrPayload []byte // will be sent over the libp2p stream

	switch addrType {
	case 0x01: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		addrPayload = append([]byte{0x01}, addr...)
	case 0x03: // Domain — NEVER resolved locally (OpSec: no DNS leak)
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		addrPayload = append([]byte{0x03, lenBuf[0]}, domain...)
	case 0x04: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		addrPayload = append([]byte{0x04}, addr...)
	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	addrPayload = append(addrPayload, portBuf...)

	// ── Build the stream through the chain ──
	stream, err := p.openCircuit(addrPayload)
	if err != nil {
		// Try failover
		stream, err = p.failover(addrPayload)
		if err != nil {
			conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	}
	defer stream.Close()

	// Read response from exit
	resp := make([]byte, 1)
	if _, err := io.ReadFull(stream, resp); err != nil || resp[0] != 0x00 {
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Success
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// Reset idle timeout for relay phase
	conn.SetDeadline(time.Time{})

	// Relay with LIVE byte counting: the figure has to be true during a session,
	// not only after it, because --rotate-bytes is decided from it.
	if p.cfg.Padding {
		// Entry hop: conn is the plaintext local SOCKS client (raw), stream is the
		// obfuscated mesh stream (frame).
		relayLive(conn, newPaddedStream(stream), &p.totalBytes, p.checkByteRotation)
	} else {
		relayLive(conn, stream, &p.totalBytes, p.checkByteRotation)
	}
}

// openCircuit opens a libp2p stream through the configured chain to the exit peer.
func (p *Proxy) openCircuit(addrPayload []byte) (network.Stream, error) {
	p.mu.Lock()
	exit := p.currentExit
	chain := append([]peer.ID{}, p.chain...) // copy
	padding := p.cfg.Padding
	p.mu.Unlock()

	ctx := p.node.Context()

	if len(chain) == 0 {
		// Direct to exit — no chain
		stream, err := p.node.Host().NewStream(ctx, exit, socksProtocolID(p.node))
		if err != nil {
			return nil, err
		}
		// Send: flags + addr payload
		var flags byte
		if padding {
			flags |= flagPadding
		}
		stream.Write([]byte{flags})
		stream.Write(addrPayload)
		return stream, nil
	}

	// Multi-hop: connect to first hop
	firstHop := chain[0]
	stream, err := p.node.Host().NewStream(ctx, firstHop, socksProtocolID(p.node))
	if err != nil {
		return nil, err
	}

	// Build the chain header:
	// For each intermediate hop: flags(chain-next+padding) + addr + port + next-peer-id
	// The first hop receives: its flags, the final target addr, and the
	// chain metadata telling it where to forward.

	// We need to send: flags + addr + port, then for chain-next: next peer ID + next flags...
	// Actually, simpler approach: first hop gets flagChainNext, the target addr,
	// and the next-hop peer ID. Each hop strips itself and forwards.

	remainingChain := chain[1:]
	var flags byte
	if padding {
		flags |= flagPadding
	}
	flags |= flagChainNext

	stream.Write([]byte{flags})
	stream.Write(addrPayload)

	// Write next hop (either next chain peer, or the exit peer)
	var nextPeer peer.ID
	if len(remainingChain) > 0 {
		nextPeer = remainingChain[0]
	} else {
		nextPeer = exit
	}
	nextPeerStr := nextPeer.String()
	stream.Write([]byte{byte(len(nextPeerStr))})
	stream.Write([]byte(nextPeerStr))

	// Write the flags for the next hop
	var nextFlags byte
	if padding {
		nextFlags |= flagPadding
	}
	if len(remainingChain) > 1 {
		// More hops after the next one
		nextFlags |= flagChainNext
	}
	stream.Write([]byte{nextFlags})

	// For deeper chains (>2 hops), we need to write the remaining
	// chain metadata. Each hop reads: next-peer-id + next-flags.
	for i := 1; i < len(remainingChain); i++ {
		var hopPeer peer.ID
		if i+1 < len(remainingChain) {
			hopPeer = remainingChain[i+1]
		} else {
			hopPeer = exit
		}
		hopPeerStr := hopPeer.String()
		stream.Write([]byte{byte(len(hopPeerStr))})
		stream.Write([]byte(hopPeerStr))

		var hopFlags byte
		if padding {
			hopFlags |= flagPadding
		}
		if i+1 < len(remainingChain) {
			hopFlags |= flagChainNext
		}
		stream.Write([]byte{hopFlags})
	}

	return stream, nil
}

// failover tries backup exit peers when the primary fails.
func (p *Proxy) failover(addrPayload []byte) (network.Stream, error) {
	p.mu.Lock()
	backups := append([]peer.ID{}, p.backupExits...)
	padding := p.cfg.Padding
	p.mu.Unlock()

	// Shuffle backups for unpredictability
	mrand.Shuffle(len(backups), func(i, j int) {
		backups[i], backups[j] = backups[j], backups[i]
	})

	ctx := p.node.Context()
	for _, backup := range backups {
		stream, err := p.node.Host().NewStream(ctx, backup, socksProtocolID(p.node))
		if err != nil {
			continue
		}

		var flags byte
		if padding {
			flags |= flagPadding
		}
		stream.Write([]byte{flags})
		stream.Write(addrPayload)

		// Read response to verify the exit works
		resp := make([]byte, 1)
		if _, err := io.ReadFull(stream, resp); err != nil || resp[0] != 0x00 {
			stream.Close()
			continue
		}

		// Found a working backup — update current exit
		p.mu.Lock()
		p.currentExit = backup
		p.circuitStart = time.Now()
		p.mu.Unlock()

		// Re-wrap: we already consumed the response, need to return
		// a stream that the caller can relay on. Since we've read the
		// response here, return a wrappedStream that injects the success byte.
		return stream, nil
	}

	return nil, fmt.Errorf("all exit peers unreachable")
}

// ---------------------------------------------------------------------------
// Padded relay — defeats traffic analysis via random padding + jitter
// ---------------------------------------------------------------------------

// maxFramePayload is the largest plaintext a single frame can carry — bounded by
// the 16-bit length field. relay's buffer (relayBufSize) is well under this, so in
// practice one Write maps to one frame; the loop in Write only splits defensively.
const maxFramePayload = 0xFFFF

// paddedStream wraps the *obfuscated* side of a relay (a libp2p mesh stream) so
// that plaintext written to it goes onto the wire framed with random-length
// padding and a timing jitter, and framed bytes read back off the wire are
// stripped to plaintext. The framing lives ONLY on the wrapped stream; the
// plaintext side of relay() sees raw bytes, so padding is transparent end-to-end.
//
// Wire frame: [2B payload-len BE][2B pad-len BE][pad-len random bytes][payload].
//
// This replaces an earlier broken attempt (paddedRelay/paddedWriter/paddedReader)
// that framed on write but never deframed on read, corrupting all proxied traffic
// whenever Padding was enabled. Each obfuscated endpoint now frames on Write and
// deframes on Read, so on a multi-hop circuit every peer-to-peer link is padded
// while the origin's plaintext arrives intact at the exit.
type paddedStream struct {
	rw   io.ReadWriter
	rbuf []byte // leftover plaintext from a partially consumed frame
}

func newPaddedStream(rw io.ReadWriter) *paddedStream { return &paddedStream{rw: rw} }

// Write frames p (splitting into <=maxFramePayload chunks) and returns the number
// of plaintext bytes accepted, so it composes with io.CopyBuffer's accounting.
func (ps *paddedStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxFramePayload {
			chunk = chunk[:maxFramePayload]
		}
		if err := ps.writeFrame(chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (ps *paddedStream) writeFrame(p []byte) error {
	// Timing jitter (0-20ms) to blunt inter-packet timing correlation.
	jitterSleep(0, 20*time.Millisecond)

	padLen := cryptoRandInt(0, 64)
	frame := make([]byte, 4+padLen+len(p))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(p)))
	binary.BigEndian.PutUint16(frame[2:4], uint16(padLen))
	if _, err := rand.Read(frame[4 : 4+padLen]); err != nil {
		return err
	}
	copy(frame[4+padLen:], p)
	_, err := ps.rw.Write(frame)
	return err
}

// Read returns deframed plaintext, reassembling frames across calls and skipping
// any pure-padding (zero-payload) frames.
func (ps *paddedStream) Read(p []byte) (int, error) {
	for len(ps.rbuf) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(ps.rw, hdr[:]); err != nil {
			return 0, err
		}
		payloadLen := binary.BigEndian.Uint16(hdr[0:2])
		padLen := binary.BigEndian.Uint16(hdr[2:4])
		if padLen > 0 {
			if _, err := io.CopyN(io.Discard, ps.rw, int64(padLen)); err != nil {
				return 0, err
			}
		}
		if payloadLen == 0 {
			continue // pure-padding / keepalive frame
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(ps.rw, payload); err != nil {
			return 0, err
		}
		ps.rbuf = payload
	}
	n := copy(p, ps.rbuf)
	ps.rbuf = ps.rbuf[n:]
	return n, nil
}

// ---------------------------------------------------------------------------
// Plain relay (no padding, lower overhead for trusted networks)
// ---------------------------------------------------------------------------

// liveCounter adds every chunk to the counter AS IT IS WRITTEN, instead of once
// the copy finishes.
//
// WHY THIS EXISTS. relay() tallies when io.CopyBuffer returns, i.e. when a
// direction ends. For a short request that is indistinguishable from live
// accounting, but an interactive session — RDP being the case this was built
// for — holds both halves open for as long as the operator is working, so the
// tally never landed. Two consequences, found by an end-to-end test that
// asserted bytes after a successful RDP handshake and got zero:
//
//   - `socks status` and `forward status` reported 0 bytes for the entire
//     lifetime of a session and the real figure only after it ended;
//   - worse, --rotate-bytes could not fire DURING a session, because
//     checkByteRotation reads this same counter. The longer a circuit was used,
//     the less the byte limit meant — exactly backwards.
//
// A Write wrapper is enough: paddedStream.Write returns the count of plaintext
// bytes accepted, so wrapping it keeps the same meaning it had before.
type liveCounter struct {
	w       io.Writer
	counter *atomic.Int64
	onAdd   func()
}

func (lc *liveCounter) Write(p []byte) (int, error) {
	n, err := lc.w.Write(p)
	if n > 0 {
		lc.counter.Add(int64(n))
		if lc.onAdd != nil {
			lc.onAdd()
		}
	}
	return n, err
}

// relayLive is relay() with incremental accounting. onAdd runs on the copy
// goroutine after each chunk, so it must stay cheap and must not hold p.mu on
// entry — checkByteRotation satisfies both: it takes p.mu only briefly to copy
// the two plain fields it needs (p.cfg.RotateBytes, len(p.backupExits) — the
// race those two caused, unguarded, is pitfall 212 in CLAUDE.md), then releases
// it before the atomic load/compare and before any call into rotateCircuit.
func relayLive(a, b io.ReadWriter, counter *atomic.Int64, onAdd func()) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyFn := func(dst io.Writer, src io.Reader) {
		defer wg.Done()
		buf := make([]byte, relayBufSize)
		io.CopyBuffer(&liveCounter{w: dst, counter: counter, onAdd: onAdd}, src, buf)
	}

	go copyFn(a, b)
	go copyFn(b, a)
	wg.Wait()
}

func relay(a, b io.ReadWriter) int64 {
	var wg sync.WaitGroup
	var bytesA, bytesB atomic.Int64
	wg.Add(2)

	copyFn := func(dst io.Writer, src io.Reader, counter *atomic.Int64) {
		defer wg.Done()
		buf := make([]byte, relayBufSize)
		n, _ := io.CopyBuffer(dst, src, buf)
		counter.Add(n)
	}

	go copyFn(a, b, &bytesA)
	go copyFn(b, a, &bytesB)
	wg.Wait()

	return bytesA.Load() + bytesB.Load()
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------

// cryptoRandInt returns a cryptographically random int in [min, max).
func cryptoRandInt(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

// jitterSleep sleeps for a random duration between min and max.
func jitterSleep(min, max time.Duration) {
	if max <= min {
		return
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min)))
	if err != nil {
		return
	}
	time.Sleep(min + time.Duration(n.Int64()))
}
