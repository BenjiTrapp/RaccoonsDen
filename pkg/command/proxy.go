//go:build !nocap_tap

package command

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"internal/sync-mesh/pkg/logger"
	"internal/sync-mesh/pkg/node"
	"internal/sync-mesh/pkg/relay"
	"internal/sync-mesh/pkg/scope"
	"internal/sync-mesh/pkg/via"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// proxy is an on-target, loopback-only forward MITM proxy. It is the second
// producer for the operator's TLS-intercept card (the first is the in-process
// preload hook in intercept.go). A client on the target is pointed at the proxy
// (HTTP_PROXY / HTTPS_PROXY); its flows are decoded and streamed up the SAME
// mesh relay as the intercept capability, so they land in the same viewer card.
//
// It speaks the identical opaque TLS1 wire the preload agent speaks — encoded
// here by a small rascal-safe encoder that mirrors payloads/tlscapture/protocol.h
// (a KAT in proxy_test.go locks the byte layout). pkg/tlsview (the decoder + UI)
// stays controller-only and is NOT imported here.
//
// OPSEC posture (operator-confirmed default):
//   - Default-deny scope (host/CIDR allowlist, --scope is mandatory).
//   - Plaintext HTTP to in-scope hosts is forwarded and captured.
//   - HTTPS to in-scope hosts is a blind CONNECT tunnel unless --allow-decrypt,
//     which mints leaf certs from a generic (non-attributing) corporate-proxy CA
//     the operator must import into the client — the honest, unavoidable caveat.
//   - Out-of-scope hosts are forwarded transparently but NEVER captured, keeping
//     the blast radius tight (P5) without breaking the client's other browsing.
//
// The proxy does NOT honor downward RULES/RESOLVE frames (tamper + interactive
// hold live on the preload path); it reads past them to keep the duplex stream
// healthy. It DOES honor one downward frame — REPLAY (the Repeater): resend an
// operator-edited request through this session's upstream-dial path and stream
// the response back up as a fresh flow, re-validated against --scope on-target.

// ---- rascal-safe TLS1 encoder (mirror of protocol.h; no pkg/tlsview import) ----

const (
	proxyWireVersion = 1
	// Frame types (enum tlsi_frame_type).
	frameHello    = 1
	frameConnOpen = 2
	frameData     = 3
	// frameReplay (server->agent) is the Repeater send: resend an
	// (operator-edited) request to a target host:port and stream the response
	// back up as ordinary CONN_OPEN/DATA. Mirrors wire.TypeReplay; decoded by
	// decodeReplay below (no pkg/tlsview import).
	frameReplay = 10
	// replayFlagTLS (bit 0 of a REPLAY payload's flags) selects a TLS upstream.
	// Mirrors wire.ReplayFlagTLS.
	replayFlagTLS = 0x0001
	// Directions (enum tlsi_direction).
	dirOut = 0
	dirIn  = 1
	// EngineUnknown (enum tlsi_engine); the proxy is not a hooked TLS library.
	engineUnknown = 0
	// proxyMaxDownFrame bounds a single downward frame (a REPLAY request), so a
	// malformed length cannot make us allocate without limit.
	proxyMaxDownFrame = 2 << 20 // 2 MiB
	// proxyReplayIdle is how long a Repeater response read waits for more bytes
	// before returning what it has (also bounded by proxyMaxCapture in size).
	proxyReplayIdle = 3 * time.Second
	// replayMarker labels the client-side address of a Repeater-originated flow so
	// the viewer can distinguish a resent request from a live captured one.
	replayMarker = "repeater"
)

// proxyWireMagic is the neutral "TLS1" frame magic — a sanctioned on-wire
// string (see the OPSEC allowlist), not a framework attribution.
var proxyWireMagic = [4]byte{'T', 'L', 'S', '1'}

// wbuf is a tiny little-endian payload builder used by the frame encoders.
type wbuf struct{ b []byte }

func (w *wbuf) u8(v uint8)   { w.b = append(w.b, v) }
func (w *wbuf) pad(n int)    { w.b = append(w.b, make([]byte, n)...) }
func (w *wbuf) u16(v uint16) { w.b = binary.LittleEndian.AppendUint16(w.b, v) }
func (w *wbuf) u32(v uint32) { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *wbuf) u64(v uint64) { w.b = binary.LittleEndian.AppendUint64(w.b, v) }
func (w *wbuf) str(s string) {
	w.u16(uint16(len(s)))
	w.b = append(w.b, s...)
}

// encodeFrame wraps payload in the 12-byte TLS1 envelope.
func encodeFrame(t uint8, flags uint16, payload []byte) []byte {
	out := make([]byte, 12+len(payload))
	copy(out[0:4], proxyWireMagic[:])
	out[4] = proxyWireVersion
	out[5] = t
	binary.LittleEndian.PutUint16(out[6:8], flags)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(payload)))
	copy(out[12:], payload)
	return out
}

// encodeHello builds a HELLO frame. Layout mirrors DecodeHello.
func encodeHello(pid, caps uint32, bootNS uint64, process, hostname, engines, token string) []byte {
	var w wbuf
	w.u32(pid)
	w.u32(1) // agent version
	w.u32(caps)
	w.u64(bootNS)
	w.str(process)
	w.str(hostname)
	w.str(engines)
	w.str(token)
	return encodeFrame(frameHello, 0, w.b)
}

// encodeConnOpen builds a CONN_OPEN frame. Layout mirrors DecodeConnOpen.
func encodeConnOpen(connID uint64, pid uint32, engine uint8, ts uint64, local, remote, sni, alpn string) []byte {
	var w wbuf
	w.u64(connID)
	w.u32(pid)
	w.u8(engine)
	w.pad(3)
	w.u64(ts)
	w.str(local)
	w.str(remote)
	w.str(sni)
	w.str(alpn)
	return encodeFrame(frameConnOpen, 0, w.b)
}

// encodeData builds a DATA frame carrying captured plaintext. The proxy never
// pre-transforms bytes, so origLen and ruleCount are always zero. Layout mirrors
// DecodeData.
func encodeData(connID uint64, pid, tid uint32, dir, engine uint8, ts, seq uint64, data []byte) []byte {
	var w wbuf
	w.u64(connID)
	w.u32(pid)
	w.u32(tid)
	w.u8(dir)
	w.u8(engine)
	w.pad(2)
	w.u64(ts)
	w.u64(seq)
	w.u32(0)                 // origLen (no pre-tamper original)
	w.u32(uint32(len(data))) // dataLen
	w.u8(0)                  // ruleCount
	w.pad(3)
	w.b = append(w.b, data...)
	return encodeFrame(frameData, 0, w.b)
}

// ---- proxy command ----

const (
	// proxyMaxConns bounds concurrent client connections (flood guard).
	proxyMaxConns = 256
	// proxyMaxCapture caps how many bytes of one request/response we stream up,
	// so a large transfer cannot produce an unbounded frame. The client still
	// receives every byte; only the captured copy is truncated.
	proxyMaxCapture = 1 << 20 // 1 MiB
)

// ProxyCommand runs on the TARGET. One session per operator (source) peer.
type ProxyCommand struct {
	node     *node.Node
	mu       sync.Mutex
	sessions map[string]*proxySession
}

func NewProxyCommand(n *node.Node) *ProxyCommand {
	return &ProxyCommand{node: n, sessions: make(map[string]*proxySession)}
}

func (c *ProxyCommand) Name() string { return "proxy" }
func (c *ProxyCommand) Description() string {
	return "On-target loopback forward MITM proxy; streams flows into the TLS-intercept card (start|stop|status|ca)"
}

func (c *ProxyCommand) Execute(ctx context.Context, rawArgs string) (string, error) {
	sourcePeer, _ := ctx.Value("source_peer").(string)
	fields := strings.Fields(rawArgs)
	if len(fields) == 0 {
		return "", fmt.Errorf("usage: proxy <start|stop|status|ca> ...")
	}

	switch fields[0] {
	case "start":
		if sourcePeer == "" {
			return "", fmt.Errorf("proxy: no source peer (who should receive the stream?)")
		}
		opts, err := parseProxyStart(fields[1:])
		if err != nil {
			return "", err
		}
		if c.node == nil {
			return "", fmt.Errorf("proxy: no mesh node context")
		}
		c.stop(sourcePeer) // one session per operator

		sessCtx, cancel := context.WithCancel(c.node.Context())
		sess, status, err := startProxySession(sessCtx, c.node, sourcePeer, opts)
		if err != nil {
			cancel()
			return "", err
		}
		sess.cancel = cancel
		c.mu.Lock()
		c.sessions[sourcePeer] = sess
		c.mu.Unlock()
		return status, nil

	case "stop":
		if c.stop(sourcePeer) {
			return "proxy stopped", nil
		}
		return "no active proxy session", nil

	case "status":
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.sessions) == 0 {
			return "no active proxy sessions", nil
		}
		var b strings.Builder
		for op, s := range c.sessions {
			fmt.Fprintf(&b, "%s\t%s\tscope=%s decrypt=%t flows=%d\t%s ago\n",
				op, s.addr, strings.Join(s.scopeEntries, ","), s.decrypt,
				s.flows.Load(), time.Since(s.started).Round(time.Second))
		}
		return strings.TrimRight(b.String(), "\n"), nil

	case "ca":
		c.mu.Lock()
		s := c.sessions[sourcePeer]
		c.mu.Unlock()
		if s == nil {
			return "no active proxy session — start one with --allow-decrypt first", nil
		}
		if len(s.caPEM) == 0 {
			return "proxy: CA unavailable", nil
		}
		return string(s.caPEM), nil

	default:
		return "", fmt.Errorf("usage: proxy <start|stop|status|ca> ...")
	}
}

func (c *ProxyCommand) stop(sourcePeer string) bool {
	c.mu.Lock()
	s, ok := c.sessions[sourcePeer]
	if ok {
		delete(c.sessions, sourcePeer)
	}
	c.mu.Unlock()
	if ok {
		s.cancel()
	}
	return ok
}

// Stop lets the IPC layer cancel a session out-of-band (parallels intercept).
func (c *ProxyCommand) Stop(sourcePeer string) { c.stop(sourcePeer) }

// RestGaps honestly states what the proxy does NOT do.
func (c *ProxyCommand) RestGaps() []string {
	return []string{
		"HTTPS decrypt requires the client to trust the minted CA (proxy ca → import); the proxy NEVER silently installs a trust anchor.",
		"Cert-pinned / HSTS-preloaded apps refuse the minted leaf even with the CA imported.",
		"The client must be explicitly pointed at the proxy (HTTP(S)_PROXY / system proxy); it is not transparent/inline.",
		"Downward tamper RULES and interactive HOLD are not honored on the proxy path (they live on the preload hook); such frames are read past.",
		"Out-of-scope hosts are forwarded transparently but never captured (blast-radius guard).",
		"Repeater (resend) needs an active proxy session — the preload hook cannot replay; it re-validates the target against --scope (default-deny) on the rascal, and the response read is bounded by size and an idle timeout.",
	}
}

// ---- session ----

type proxyOpts struct {
	port    int
	scope   []string
	decrypt bool
	via     string
	token   string
}

// parseProxyStart parses: [--port N] --scope host,cidr[,...] [--allow-decrypt] [--via csv] [--token T]
func parseProxyStart(args []string) (proxyOpts, error) {
	var o proxyOpts
	i := 0
	next := func(flag string) (string, error) {
		if i+1 >= len(args) {
			return "", fmt.Errorf("proxy: %s needs a value", flag)
		}
		i++
		return args[i], nil
	}
	for i < len(args) {
		switch args[i] {
		case "--port":
			v, err := next("--port")
			if err != nil {
				return o, err
			}
			p, err := strconv.Atoi(v)
			if err != nil || p < 0 || p > 65535 {
				return o, fmt.Errorf("proxy: invalid --port %q", v)
			}
			o.port = p
		case "--scope":
			v, err := next("--scope")
			if err != nil {
				return o, err
			}
			for _, e := range strings.Split(v, ",") {
				if e = strings.TrimSpace(e); e != "" {
					o.scope = append(o.scope, e)
				}
			}
		case "--allow-decrypt":
			o.decrypt = true
		case "--via":
			v, err := next("--via")
			if err != nil {
				return o, err
			}
			o.via = v
		case "--token":
			v, err := next("--token")
			if err != nil {
				return o, err
			}
			o.token = v
		default:
			return o, fmt.Errorf("proxy: unexpected token %q", args[i])
		}
		i++
	}
	if len(o.scope) == 0 {
		return o, fmt.Errorf("proxy: --scope is mandatory (default-deny); e.g. --scope 10.0.0.0/24,intranet.local")
	}
	return o, nil
}

type proxySession struct {
	node    *node.Node
	cancel  context.CancelFunc
	dialCtx context.Context

	ln           net.Listener
	addr         string
	ca           *relay.MITMCA
	caPEM        []byte
	scope        *scope.Guard
	scopeEntries []string
	decrypt      bool
	hops         []peer.ID
	started      time.Time

	sem     chan struct{}
	connSeq atomic.Uint64
	flows   atomic.Int64

	smu    sync.Mutex
	stream network.Stream

	mu     sync.Mutex
	closed bool
}

func startProxySession(ctx context.Context, n *node.Node, sourcePeer string, o proxyOpts) (*proxySession, string, error) {
	scope, err := scope.NewGuard(o.scope)
	if err != nil {
		return nil, "", fmt.Errorf("proxy: %w", err)
	}
	var hops []peer.ID
	if o.via != "" {
		hops, err = via.ParseHops(o.via)
		if err != nil {
			return nil, "", fmt.Errorf("proxy: --via: %w", err)
		}
	}
	// A fresh, generic-identity CA is minted per session so `proxy ca` can hand
	// the operator something to import even before the first HTTPS flow.
	ca, err := relay.NewMITMCA()
	if err != nil {
		return nil, "", fmt.Errorf("proxy: mint CA: %w", err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", o.port))
	if err != nil {
		return nil, "", fmt.Errorf("proxy: listen: %w", err)
	}

	target, err := n.PeerManager().ParsePeer(sourcePeer)
	if err != nil {
		ln.Close()
		return nil, "", fmt.Errorf("proxy: bad operator peer: %w", err)
	}
	dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
	stream, err := n.Host().NewStream(dctx, target, interceptProtocolID(n))
	dcancel()
	if err != nil {
		ln.Close()
		return nil, "", fmt.Errorf("proxy: open relay stream: %w", err)
	}

	s := &proxySession{
		node:         n,
		dialCtx:      ctx,
		ln:           ln,
		addr:         ln.Addr().String(),
		ca:           ca,
		caPEM:        ca.CACertPEM(),
		scope:        scope,
		scopeEntries: o.scope,
		decrypt:      o.decrypt,
		hops:         hops,
		started:      time.Now(),
		sem:          make(chan struct{}, proxyMaxConns),
		stream:       stream,
	}

	hostname, _ := os.Hostname()
	s.writeFrame(encodeHello(uint32(os.Getpid()), 0, uint64(time.Now().UnixNano()),
		filepath.Base(os.Args[0]), hostname, "proxy", o.token))

	go func() { <-ctx.Done(); s.shutdown() }()
	go s.drain()
	go s.serve()

	status := fmt.Sprintf("proxy listening on %s (scope=%s, decrypt=%t%s) — point the client's HTTP(S)_PROXY here",
		s.addr, strings.Join(o.scope, ","), o.decrypt, viaSuffix(o.via))
	return s, status, nil
}

func viaSuffix(v string) string {
	if v == "" {
		return ""
	}
	return ", via=" + v
}

func (s *proxySession) shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()

	if s.ln != nil {
		s.ln.Close()
	}
	s.smu.Lock()
	if s.stream != nil {
		s.stream.Reset()
		s.stream = nil
	}
	s.smu.Unlock()
	// Scrub in-memory CA material.
	s.ca = nil
	s.caPEM = nil
}

// serve accepts client connections, bounded by the flood-guard semaphore.
func (s *proxySession) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return // listener closed on teardown
		}
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.handleConn(c)
			}()
		default:
			c.Close() // too many concurrent connections
		}
	}
}

// drain reads downward frames off the relay stream. It honors exactly one type:
// REPLAY (the Repeater) — resend an operator-edited request and stream the
// response back up as a fresh flow. RULES/RESOLVE (tamper + interactive hold)
// live on the preload hook, not here, so they are decoded only far enough to
// skip their payload; reading them keeps the full-duplex stream from stalling.
func (s *proxySession) drain() {
	s.smu.Lock()
	st := s.stream
	s.smu.Unlock()
	if st == nil {
		return
	}
	hdr := make([]byte, 12)
	for {
		if _, err := io.ReadFull(st, hdr); err != nil {
			return
		}
		if hdr[0] != proxyWireMagic[0] || hdr[1] != proxyWireMagic[1] ||
			hdr[2] != proxyWireMagic[2] || hdr[3] != proxyWireMagic[3] {
			return // desync — drop the stream rather than misparse
		}
		typ := hdr[5]
		length := binary.LittleEndian.Uint32(hdr[8:12])
		if length > proxyMaxDownFrame {
			return // a malformed length must not force an unbounded alloc
		}
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(st, payload); err != nil {
				return
			}
		}
		if typ == frameReplay {
			// Run off the drain loop so a slow upstream can't wedge downward
			// reads; recover so a malformed request can never crash the rascal.
			go func(pl []byte) {
				defer func() { _ = recover() }()
				s.handleReplay(pl)
			}(payload)
		}
	}
}

// decodeReplay parses a downward REPLAY payload. Layout mirrors
// wire.EncodeReplay (controller side) exactly — bounds-checked, no pkg/tlsview
// import: port u16 | flags u16 | host_len u16 | host | data_len u32 | data.
func decodeReplay(p []byte) (host string, port uint16, flags uint16, data []byte, ok bool) {
	if len(p) < 6 {
		return
	}
	off := 0
	port = binary.LittleEndian.Uint16(p[off:])
	off += 2
	flags = binary.LittleEndian.Uint16(p[off:])
	off += 2
	hlen := int(binary.LittleEndian.Uint16(p[off:]))
	off += 2
	if off+hlen+4 > len(p) {
		return
	}
	host = string(p[off : off+hlen])
	off += hlen
	dlen := int(binary.LittleEndian.Uint32(p[off:]))
	off += 4
	if dlen < 0 || off+dlen > len(p) {
		return
	}
	data = make([]byte, dlen)
	copy(data, p[off:off+dlen])
	ok = true
	return
}

// handleReplay resends an operator-edited request to host:port and streams the
// response up as a NEW flow (client address = replayMarker, so the viewer can
// tell a resend from a live capture). The target's OWN scope guard re-validates
// (default-deny): a REPLAY cannot reach a host this session was not scoped for,
// no matter what the operator's viewer allowed.
func (s *proxySession) handleReplay(payload []byte) {
	host, port, flags, data, ok := decodeReplay(payload)
	if !ok || host == "" || port == 0 || len(data) == 0 {
		return
	}
	hostport := net.JoinHostPort(host, strconv.Itoa(int(port)))
	connID := s.nextConn()

	if !s.scope.Allows(hostport) {
		s.emitConnOpen(connID, replayMarker, hostport, "")
		s.emitData(connID, 0, dirIn, []byte("HTTP/1.1 000 Refused\r\n\r\n"+
			"repeater: "+hostport+" is out of this session's scope (default-deny)\n"))
		return
	}
	s.emitConnOpen(connID, replayMarker, hostport, host)

	var up net.Conn
	var err error
	if flags&replayFlagTLS != 0 {
		up, err = s.dialUpstreamTLS(hostport, host)
	} else {
		up, err = s.dial(hostport)
	}
	if err != nil {
		s.emitData(connID, 0, dirIn, []byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"+
			"repeater dial failed: "+err.Error()+"\n"))
		return
	}
	defer up.Close()

	// Echo the (edited) request we sent as the outbound side of the flow, capped.
	if len(data) > proxyMaxCapture {
		s.emitData(connID, 0, dirOut, data[:proxyMaxCapture])
	} else {
		s.emitData(connID, 0, dirOut, data)
	}

	_ = up.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := up.Write(data); err != nil {
		s.emitData(connID, 1, dirIn, []byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"+
			"repeater write failed: "+err.Error()+"\n"))
		return
	}
	up.SetWriteDeadline(time.Time{})

	resp := readBounded(up, proxyMaxCapture)
	s.emitData(connID, 1, dirIn, resp)
}

// readBounded reads up to max bytes, returning early once no more arrive within
// proxyReplayIdle (so a keep-alive upstream that never closes still returns
// promptly). Size- and idle-bounded — a documented Repeater rest-gap.
func readBounded(c net.Conn, max int) []byte {
	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	for out.Len() < max {
		_ = c.SetReadDeadline(time.Now().Add(proxyReplayIdle))
		n, err := c.Read(buf)
		if n > 0 {
			if room := max - out.Len(); n > room {
				n = room
			}
			out.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	return out.Bytes()
}

// writeFrame ships one opaque frame up the relay stream, serialised against
// other writers. On error the stream is dropped so later writes are no-ops.
func (s *proxySession) writeFrame(f []byte) {
	s.smu.Lock()
	defer s.smu.Unlock()
	if s.stream == nil {
		return
	}
	_ = s.stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.stream.Write(f); err != nil {
		logger.Debug("proxy: relay write failed: %v", err)
		s.stream.Reset()
		s.stream = nil
		return
	}
	s.stream.SetWriteDeadline(time.Time{})
}

func (s *proxySession) nextConn() uint64 { return s.connSeq.Add(1) }

func (s *proxySession) emitConnOpen(connID uint64, local, remote, sni string) {
	s.flows.Add(1)
	s.writeFrame(encodeConnOpen(connID, uint32(os.Getpid()), engineUnknown,
		uint64(time.Now().UnixNano()), local, remote, sni, ""))
}

func (s *proxySession) emitData(connID, seq uint64, dir uint8, data []byte) {
	s.writeFrame(encodeData(connID, uint32(os.Getpid()), 0, dir, engineUnknown,
		uint64(time.Now().UnixNano()), seq, data))
}

// dial reaches the real upstream, directly or through the mesh (--via). The
// FORWARD peer makes the real connection when hops are set.
func (s *proxySession) dial(host string) (net.Conn, error) {
	if len(s.hops) > 0 {
		return via.Dial(s.dialCtx, s.node, s.hops, host)
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	return d.DialContext(s.dialCtx, "tcp", host)
}

// handleConn reads the first request and routes CONNECT vs plain HTTP.
func (s *proxySession) handleConn(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		s.handleConnect(client, br, req)
		return
	}
	s.handleHTTP(client, br, req)
}

// handleHTTP forwards plain-HTTP proxy requests, capturing in-scope flows. It
// loops for keep-alive, dialling a fresh upstream per request.
func (s *proxySession) handleHTTP(client net.Conn, br *bufio.Reader, req *http.Request) {
	remoteAddr := client.RemoteAddr().String()
	for {
		host := hostPort(req.Host, "80")
		inScope := s.scope.Allows(host)

		up, err := s.dial(host)
		if err != nil {
			io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}

		var connID, seq uint64
		if inScope {
			connID = s.nextConn()
			s.emitConnOpen(connID, remoteAddr, req.Host, "")
		}

		// Forward request, capturing the wire bytes for in-scope flows.
		reqW := io.Writer(up)
		var reqCap capBuffer
		if inScope {
			reqW = io.MultiWriter(up, &reqCap)
		}
		if err := req.Write(reqW); err != nil {
			up.Close()
			return
		}
		if inScope {
			s.emitData(connID, seq, dirOut, reqCap.Bytes())
			seq++
		}

		ubr := bufio.NewReader(up)
		resp, err := http.ReadResponse(ubr, req)
		if err != nil {
			up.Close()
			return
		}
		respW := io.Writer(client)
		var respCap capBuffer
		if inScope {
			respW = io.MultiWriter(client, &respCap)
		}
		werr := resp.Write(respW)
		up.Close()
		if inScope {
			s.emitData(connID, seq, dirIn, respCap.Bytes())
		}
		if werr != nil || req.Close || resp.Close {
			return
		}

		// Next keep-alive request on the same client connection.
		req, err = http.ReadRequest(br)
		if err != nil {
			return
		}
	}
}

// handleConnect handles a CONNECT: MITM-decrypt for in-scope hosts when decrypt
// is enabled, otherwise a blind tunnel.
func (s *proxySession) handleConnect(client net.Conn, br *bufio.Reader, req *http.Request) {
	host := hostPort(req.Host, "443")
	inScope := s.scope.Allows(host)
	if inScope && s.decrypt {
		s.mitmConnect(client, br, host)
		return
	}
	s.blindTunnel(client, br, host, inScope)
}

// blindTunnel splices the client to the real target without decrypting. In-scope
// tunnels emit a CONN_OPEN (metadata only) so the operator sees the attempt.
func (s *proxySession) blindTunnel(client net.Conn, br *bufio.Reader, host string, inScope bool) {
	up, err := s.dial(host)
	if err != nil {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if inScope {
		cid := s.nextConn()
		s.emitConnOpen(cid, client.RemoteAddr().String(), host, "")
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, br); done <- struct{}{} }()
	go func() { io.Copy(client, up); done <- struct{}{} }()
	<-done
}

// bufConn presents a net.Conn whose Read is served from a bufio.Reader first
// (the buffered ClientHello left after the CONNECT line) then the socket.
type bufConn struct {
	r *bufio.Reader
	net.Conn
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// mitmConnect terminates the client's TLS with a minted leaf, then bridges each
// decrypted HTTP request to the real target over genuine upstream TLS.
func (s *proxySession) mitmConnect(client net.Conn, br *bufio.Reader, host string) {
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	s.smu.Lock()
	ca := s.ca
	s.smu.Unlock()
	if ca == nil {
		return
	}
	hostOnly := stripHostPort(host)
	tconn := tls.Server(&bufConn{r: br, Conn: client}, ca.ServerTLSConfig(host))
	if err := tconn.Handshake(); err != nil {
		return
	}
	defer tconn.Close()
	remoteAddr := client.RemoteAddr().String()

	cbr := bufio.NewReader(tconn)
	for {
		req, err := http.ReadRequest(cbr)
		if err != nil {
			return
		}
		up, err := s.dialUpstreamTLS(host, hostOnly)
		if err != nil {
			io.WriteString(tconn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}

		connID := s.nextConn()
		var seq uint64
		s.emitConnOpen(connID, remoteAddr, host, hostOnly)

		var reqCap capBuffer
		if err := req.Write(io.MultiWriter(up, &reqCap)); err != nil {
			up.Close()
			return
		}
		s.emitData(connID, seq, dirOut, reqCap.Bytes())
		seq++

		ubr := bufio.NewReader(up)
		resp, err := http.ReadResponse(ubr, req)
		if err != nil {
			up.Close()
			return
		}
		var respCap capBuffer
		werr := resp.Write(io.MultiWriter(tconn, &respCap))
		up.Close()
		s.emitData(connID, seq, dirIn, respCap.Bytes())
		if werr != nil || req.Close || resp.Close {
			return
		}
	}
}

// dialUpstreamTLS dials the real target (direct or via) and completes a genuine
// TLS handshake against its real certificate — the proxy does not weaken the
// upstream leg.
func (s *proxySession) dialUpstreamTLS(host, serverName string) (net.Conn, error) {
	raw, err := s.dial(host)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}

// capBuffer captures up to proxyMaxCapture bytes; further writes are counted as
// written but discarded, so the tee'd real write is never short.
type capBuffer struct {
	buf bytes.Buffer
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := proxyMaxCapture - c.buf.Len(); room > 0 {
		if len(p) <= room {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
		}
	}
	return len(p), nil
}

func (c *capBuffer) Bytes() []byte { return c.buf.Bytes() }

// hostPort returns host unchanged if it already carries a port, else appends
// ":defPort".
func hostPort(host, defPort string) string {
	if host == "" {
		return host
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, defPort)
}

// stripHostPort returns the host part of "host:port" (or the input unchanged).
func stripHostPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
