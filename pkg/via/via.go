// Package via implements generic TCP-over-libp2p forwarding so any command can
// tunnel an outbound TCP connection through one or more mesh peers instead of
// dialing the target directly.
//
// This is the transport behind the `--via <peer-id>[,<peer-id>...]` flag. A
// command running on rascal A that has no route to (say) a domain controller
// opens a stream to a peer that DOES have the route; that peer dials the target
// and bridges the two. Multiple hops chain the same way (A → B → C → target),
// mirroring the SOCKS chain in pkg/socks but with a minimal, protocol-agnostic
// framing so it carries any TCP payload (LDAP, WinRM, SMB, …).
//
//	Rascal A (no LDAP route)                Rascal B (LDAP route)
//	  ldap ... --via B                        forward handler
//	     │  NewStream(/app/via)                   │
//	     │  header{target, hops=[]}  ───────────► │  net.Dial("tcp", target)
//	     │  ◄─────────── status(0) ───────────────┤
//	     └──────────────── bytes bridged ─────────┴────────► DC:389/636
//
// OPSEC / honest trade-off: the FORWARD peer makes the real TCP connection to
// the target, so its host (and its EDR) sees the LDAP/SMB/WinRM traffic — the
// calling peer generates none. Tunneling through a host that legitimately
// speaks the target protocol (a workstation in the internal net) is quieter
// than reaching out from a DMZ box, but it is the forward peer that is exposed.
//
// SECURITY: the forward handler dials an arbitrary host:port on behalf of the
// requesting peer — the same pivot capability the SOCKS exit already grants. It
// is gated only by mesh membership: the stream rides the PSK-protected,
// libp2p-authenticated transport and the protocol ID is PSK-derived, so a
// non-member cannot reach the handler. There is deliberately NO per-peer ACL
// (documented rest-gap) — parity with pkg/socks.
package via

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"internal/sync-mesh/pkg/node"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// DefaultProtocolID is the static fallback stream protocol used when no PSK is
// configured. With a PSK the ID is derived (label "via") so it carries no
// framework-identifying literal on the wire.
const DefaultProtocolID = "/app/via/1.0.0"

const (
	// handshakeTimeout bounds the header exchange + exit dial + status byte, so
	// a dead/black-holing hop fails fast instead of hanging the command.
	handshakeTimeout = 20 * time.Second
	// maxHops caps a --via chain to a sane length (defence against a malformed
	// or looping header).
	maxHops = 8
	// maxTargetLen bounds the target "host:port" string.
	maxTargetLen = 512
	bridgeBuf    = 32 * 1024
)

// status byte written by the final (exit) hop back toward the initiator.
const (
	statusOK       byte = 0
	statusDialFail byte = 1
)

// ProtocolID returns the PSK-derived via protocol ID for this node (or the
// static default when no PSK is set). Both sides share the PSK, so both derive
// the same value.
func ProtocolID(n *node.Node) protocol.ID {
	return protocol.ID(node.DeriveProtocolID(n.Config().PSK, "via", DefaultProtocolID))
}

// RegisterForwardHandler installs the forward stream handler on the node. Call
// it once at rascal startup, alongside socks.RegisterExitHandler.
func RegisterForwardHandler(n *node.Node) {
	h := &forwarder{node: n}
	n.Host().SetStreamHandler(ProtocolID(n), h.handle)
}

type forwarder struct {
	node *node.Node
}

func (f *forwarder) handle(s network.Stream) {
	// Header read gets a deadline; a well-behaved initiator sends it immediately.
	_ = s.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(s)
	target, hops, err := readHeader(br)
	if err != nil {
		_ = s.Reset()
		return
	}

	if len(hops) > 0 {
		// Intermediate hop: forward to the next peer, bridge raw (the exit's
		// status byte and all payload flow through untouched).
		f.forward(s, br, target, hops)
		return
	}

	// Exit hop: make the real TCP connection and report status.
	conn, derr := net.DialTimeout("tcp", target, handshakeTimeout)
	if derr != nil {
		// On failure the stream carries no payload, so a short reason may follow the
		// status byte: nothing can misread it as data, and an older initiator (which
		// returns as soon as it sees a non-OK status) simply ignores the trailer.
		// Without it a dial failure is indistinguishable from a NAME-RESOLUTION
		// failure — the exact confusion that cost real debugging time when the
		// rascal's DoH resolver could not resolve a container name.
		_, _ = s.Write(append([]byte{statusDialFail}, []byte(dialFailReason(derr))...))
		_ = s.Close()
		return
	}
	if _, werr := s.Write([]byte{statusOK}); werr != nil {
		_ = conn.Close()
		_ = s.Reset()
		return
	}
	_ = s.SetDeadline(time.Time{}) // clear: the connection may be long-lived
	streamSide := &readWriter{r: br, w: s}
	bridge(streamSide, conn)
	_ = conn.Close()
	_ = s.Close()
}

// forward opens a stream to the next hop, replays the header with the remaining
// hops, and bridges the two mesh streams.
func (f *forwarder) forward(in network.Stream, inR io.Reader, target string, hops []string) {
	next, err := peer.Decode(hops[0])
	if err != nil {
		_ = in.Reset()
		return
	}
	ctx, cancel := context.WithTimeout(f.node.Context(), handshakeTimeout)
	out, err := f.node.Host().NewStream(ctx, next, ProtocolID(f.node))
	cancel()
	if err != nil {
		_ = in.Reset()
		return
	}
	if err := writeHeader(out, target, hops[1:]); err != nil {
		_ = out.Reset()
		_ = in.Reset()
		return
	}
	_ = in.SetDeadline(time.Time{})
	inSide := &readWriter{r: inR, w: in}
	bridge(inSide, out)
	_ = out.Close()
	_ = in.Close()
}

// Dial tunnels a TCP connection to target ("host:port") through the given hop
// chain and returns a net.Conn the caller uses as if it were a direct dial.
// hops must be non-empty; hops[0] is the first mesh peer contacted.
func Dial(ctx context.Context, n *node.Node, hops []peer.ID, target string) (net.Conn, error) {
	if n == nil {
		return nil, fmt.Errorf("via: nil node")
	}
	if len(hops) == 0 {
		return nil, fmt.Errorf("via: no hops")
	}
	if len(hops) > maxHops {
		return nil, fmt.Errorf("via: too many hops (%d > %d)", len(hops), maxHops)
	}
	rest := make([]string, 0, len(hops)-1)
	for _, h := range hops[1:] {
		rest = append(rest, h.String())
	}

	dctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	s, err := n.Host().NewStream(dctx, hops[0], ProtocolID(n))
	if err != nil {
		return nil, fmt.Errorf("via: open stream to %s: %w", hops[0], err)
	}
	_ = s.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := writeHeader(s, target, rest); err != nil {
		_ = s.Reset()
		return nil, fmt.Errorf("via: write header: %w", err)
	}
	var st [1]byte
	if _, err := io.ReadFull(s, st[:]); err != nil {
		_ = s.Reset()
		return nil, fmt.Errorf("via: read status: %w", err)
	}
	if st[0] != statusOK {
		// Optional, bounded reason trailer from the exit hop (see handle()). Absent
		// from older peers, in which case the message stays as it always was.
		reason := readReasonTrailer(s)
		_ = s.Reset()
		if reason != "" {
			return nil, fmt.Errorf("via: forward peer could not reach %s (%s)", target, reason)
		}
		return nil, fmt.Errorf("via: forward peer could not reach %s", target)
	}
	_ = s.SetDeadline(time.Time{})
	return &streamConn{Stream: s}, nil
}

// ParseHops turns a comma-separated "--via" value into a hop chain.
func ParseHops(csv string) ([]peer.ID, error) {
	var out []peer.ID
	start := 0
	for i := 0; i <= len(csv); i++ {
		if i == len(csv) || csv[i] == ',' {
			tok := csv[start:i]
			start = i + 1
			// trim spaces
			for len(tok) > 0 && tok[0] == ' ' {
				tok = tok[1:]
			}
			for len(tok) > 0 && tok[len(tok)-1] == ' ' {
				tok = tok[:len(tok)-1]
			}
			if tok == "" {
				continue
			}
			id, err := peer.Decode(tok)
			if err != nil {
				return nil, fmt.Errorf("via: invalid peer id %q: %w", tok, err)
			}
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("via: empty hop list")
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// wire framing:  [uvarint tlen][target][uvarint nhops]{ [uvarint hlen][hop] }
// ---------------------------------------------------------------------------

func writeHeader(w io.Writer, target string, hops []string) error {
	if len(target) > maxTargetLen {
		return fmt.Errorf("target too long")
	}
	buf := make([]byte, 0, 64)
	buf = appendStr(buf, target)
	var n [binary.MaxVarintLen64]byte
	buf = append(buf, n[:binary.PutUvarint(n[:], uint64(len(hops)))]...)
	for _, h := range hops {
		buf = appendStr(buf, h)
	}
	_, err := w.Write(buf)
	return err
}

func appendStr(buf []byte, s string) []byte {
	var n [binary.MaxVarintLen64]byte
	buf = append(buf, n[:binary.PutUvarint(n[:], uint64(len(s)))]...)
	return append(buf, s...)
}

func readHeader(r *bufio.Reader) (target string, hops []string, err error) {
	target, err = readStr(r, maxTargetLen)
	if err != nil {
		return "", nil, err
	}
	nh, err := binary.ReadUvarint(r)
	if err != nil {
		return "", nil, err
	}
	if nh > maxHops {
		return "", nil, fmt.Errorf("too many hops in header: %d", nh)
	}
	for i := uint64(0); i < nh; i++ {
		h, err := readStr(r, 256)
		if err != nil {
			return "", nil, err
		}
		hops = append(hops, h)
	}
	return target, hops, nil
}

func readStr(r *bufio.Reader, max int) (string, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return "", err
	}
	if n > uint64(max) {
		return "", fmt.Errorf("length %d exceeds max %d", n, max)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return string(b), nil
}

// bridge copies bidirectionally until either side closes, then returns.
func bridge(a, b io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() { _, _ = copyBuf(a, b); done <- struct{}{} }()
	go func() { _, _ = copyBuf(b, a); done <- struct{}{} }()
	<-done
}

func copyBuf(dst io.Writer, src io.Reader) (int64, error) {
	return io.CopyBuffer(dst, src, make([]byte, bridgeBuf))
}

// readWriter adapts a buffered reader + raw writer (a partially-consumed
// stream) into an io.ReadWriter so buffered header bytes are not lost.
type readWriter struct {
	r io.Reader
	w io.Writer
}

func (rw *readWriter) Read(p []byte) (int, error)  { return rw.r.Read(p) }
func (rw *readWriter) Write(p []byte) (int, error) { return rw.w.Write(p) }

// streamConn adapts a libp2p stream to net.Conn (streams lack Local/RemoteAddr).
type streamConn struct {
	network.Stream
}

func (c *streamConn) LocalAddr() net.Addr  { return viaAddr("libp2p-via") }
func (c *streamConn) RemoteAddr() net.Addr { return viaAddr("libp2p-via") }

type viaAddr string

func (viaAddr) Network() string  { return "libp2p-via" }
func (a viaAddr) String() string { return string(a) }

// maxReasonTrailer bounds the diagnostic trailer a forward peer may append to a
// failure status. Small on purpose: it is a hint, not a channel.
const maxReasonTrailer = 160

// dialFailReason classifies a failed exit-hop dial into a short, non-leaking
// phrase. It deliberately does NOT pass the raw error through: that can carry the
// resolver's own addresses and other host detail the operator did not ask to
// exfiltrate. The three classes are what an operator actually needs to act:
// a name that will not resolve, a port that refuses, a host that never answers.
func dialFailReason(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "server misbehaving"),
		strings.Contains(msg, "name resolution"), strings.Contains(msg, "dns"):
		// The forwarder resolves with the rascal's own resolver, which is
		// DNS-over-HTTPS by default — a public resolver cannot see internal or
		// container-local names. Use an IP, or give that peer a resolver that can.
		return "name did not resolve on the forward peer (its resolver may be DoH — try an IP)"
	case strings.Contains(msg, "refused"):
		return "connection refused"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"),
		strings.Contains(msg, "unreachable"):
		return "no route / timed out"
	default:
		return "dial failed"
	}
}

// readReasonTrailer reads the optional diagnostic text that follows a failure
// status byte, best-effort and bounded. Any error yields "" so a peer that sends
// nothing behaves exactly as before.
func readReasonTrailer(r io.Reader) string {
	buf := make([]byte, maxReasonTrailer)
	n, _ := io.ReadFull(io.LimitReader(r, maxReasonTrailer), buf)
	if n <= 0 {
		return ""
	}
	return strings.TrimSpace(string(buf[:n]))
}
