// Package parse turns per-connection plaintext byte streams into protocol
// messages.
//
// The important property here is that TLS record boundaries carry no protocol
// meaning. A single SSL_write can hold three HTTP responses, and one HTTP
// response can span forty of them. Emitting a row per record is what produces
// a log full of half-messages and bogus sizes, so instead each direction owns
// an accumulating buffer and only complete messages are emitted. Bytes that do
// not yet form a message stay buffered until the next record arrives.
package parse

import (
	"strings"
	"time"
)

// Proto labels shown in the UI.
const (
	ProtoHTTP = "http"
	ProtoH2   = "h2"
	ProtoLDAP = "ldap"
	ProtoWS   = "ws"
	ProtoData = "data"
)

// Message is one complete protocol message, or one opaque chunk when the
// stream could not be classified.
type Message struct {
	Proto   string
	Summary string
	// Raw is the exact plaintext that produced this message. For WebSocket it
	// is the reassembled and, if needed, inflated application payload.
	Raw []byte
	// Detail is a protocol-specific structure, marshalled to JSON for the UI.
	Detail any
	// Host is the best-known peer identity, e.g. an HTTP Host header.
	Host string
	// Request marks a client-to-server message, used for pairing.
	Request bool
	// PairID links a response to its request within one connection.
	PairID uint64
	TS     time.Time
}

// Conn holds both directions of one TLS connection plus the state they share,
// such as a WebSocket upgrade or the queue of unanswered HTTP requests.
type Conn struct {
	ID     uint64
	Remote string
	SNI    string
	alpn   string

	out *stream
	in  *stream

	// Set once a 101 response is seen. From then on both directions are
	// WebSocket, which is why upgrade state cannot live in a single stream.
	upgraded bool

	// permessage-deflate, as confirmed by the server's response.
	deflate          bool
	clientNoTakeover bool
	serverNoTakeover bool

	// Unanswered requests, oldest first. HTTP/1.1 pipelining is rare but
	// legal, so this is a queue rather than a single slot.
	pending  []pendingReq
	pairSeq  uint64
	hostHint string
}

type pendingReq struct {
	id      uint64
	summary string
}

type stream struct {
	dir   uint8 // wire.DirOut or wire.DirIn
	buf   []byte
	proto string // "" until classified

	httpSt httpState
	wsSt   wsState
	// h2Preface records that the client preface has been consumed, so the
	// remaining bytes are plain frames.
	h2Preface bool
	// hpack is this direction's HPACK dynamic table. It has to outlive
	// individual frames: the table is cumulative across the whole connection.
	hpack   *hpackDecoder
	h2Block h2HeaderBlock
}

func NewConn(id uint64, remote, sni string) *Conn {
	return &Conn{
		ID:     id,
		Remote: remote,
		SNI:    sni,
		out:    &stream{dir: 0},
		in:     &stream{dir: 1},
	}
}

// SetALPN records the negotiated protocol. HTTP/2 is worth knowing up front:
// the server side of a connection sends frames with no preface to sniff, so
// without ALPN its first SETTINGS frame is indistinguishable from binary junk.
func (c *Conn) SetALPN(alpn string) {
	c.alpn = alpn
	if alpn == "h2" {
		c.out.proto = ProtoH2
		c.in.proto = ProtoH2
	}
}

// Feed appends one record's plaintext and returns whatever complete messages
// became available. dirOut is true for data the process wrote.
func (c *Conn) Feed(dirOut bool, b []byte, ts time.Time) []Message {
	s := c.in
	if dirOut {
		s = c.out
	}

	s.buf = append(s.buf, b...)

	if s.proto == "" {
		s.proto = classify(s.buf, dirOut)
		if s.proto == "" {
			// Not enough bytes to tell yet. Hold unless the buffer is
			// unreasonably large, in which case treat it as opaque so we do
			// not accumulate forever.
			if len(s.buf) < 512 {
				return nil
			}
			s.proto = ProtoData
		}
	}

	// A WebSocket upgrade retargets both directions mid-connection.
	if c.upgraded {
		s.proto = ProtoWS
	}

	var out []Message
	switch s.proto {
	case ProtoHTTP:
		out = c.feedHTTP(s, dirOut, ts)
	case ProtoH2:
		out = c.feedH2(s, dirOut, ts)
	case ProtoWS:
		out = c.feedWS(s, dirOut, ts)
	case ProtoLDAP:
		out = c.feedLDAP(s, dirOut, ts)
	default:
		out = c.feedOpaque(s, dirOut, ts)
	}
	return out
}

// Flush emits whatever is left when a connection closes, so a response whose
// body ended at EOF is not lost.
func (c *Conn) Flush(ts time.Time) []Message {
	var out []Message
	for _, s := range []*stream{c.out, c.in} {
		if len(s.buf) == 0 {
			continue
		}
		dirOut := s.dir == 0
		if s.proto == ProtoHTTP {
			out = append(out, c.flushHTTP(s, dirOut, ts)...)
			continue
		}
		out = append(out, c.feedOpaque(s, dirOut, ts)...)
	}
	return out
}

func (c *Conn) feedOpaque(s *stream, dirOut bool, ts time.Time) []Message {
	if len(s.buf) == 0 {
		return nil
	}
	raw := make([]byte, len(s.buf))
	copy(raw, s.buf)
	s.buf = s.buf[:0]
	return []Message{{
		Proto:   ProtoData,
		Summary: humanBytes(len(raw)) + " bytes",
		Raw:     raw,
		Request: dirOut,
		Host:    c.hostHint,
		TS:      ts,
	}}
}

func (c *Conn) nextPairID() uint64 {
	c.pairSeq++
	return c.pairSeq
}

// classify sniffs the protocol from the first bytes of a direction. Returns ""
// when there is not yet enough evidence.
func classify(b []byte, dirOut bool) string {
	if len(b) < 4 {
		return ""
	}

	// The HTTP/2 preface has to be checked before the HTTP/1 methods, since it
	// starts with "PRI * HTTP/2.0" and would otherwise look like a request.
	if len(b) >= 4 && string(b[:4]) == "PRI " {
		if len(b) < len(h2Preface) {
			return ""
		}
		if string(b[:len(h2Preface)]) == h2Preface {
			return ProtoH2
		}
	}

	if hasHTTPPrefix(b) {
		return ProtoHTTP
	}

	// LDAP is BER: a universal SEQUENCE (0x30) wrapping an INTEGER messageID.
	if b[0] == 0x30 {
		if _, _, ok := berHeader(b); ok {
			// Check the first inner element really is an INTEGER.
			if _, hdrLen, ok2 := berHeader(b); ok2 && len(b) > hdrLen && b[hdrLen] == 0x02 {
				return ProtoLDAP
			}
		}
		// Might just be a short read of a SEQUENCE; wait for more.
		if len(b) < 8 {
			return ""
		}
	}

	return ProtoData
}

var httpMethods = []string{
	"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ",
	"PATCH ", "TRACE ", "CONNECT ", "PROPFIND ", "MKCOL ", "MOVE ",
	"LOCK ", "UNLOCK ", "REPORT ", "SEARCH ",
}

func hasHTTPPrefix(b []byte) bool {
	if len(b) >= 7 && string(b[:7]) == "HTTP/1." {
		return true
	}
	s := string(b[:min(len(b), 12)])
	for _, m := range httpMethods {
		if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// humanBytes formats a size the way the capture list shows it.
func humanBytes(n int) string {
	switch {
	case n < 1024:
		return itoa(n)
	case n < 1024*1024:
		return trimZero(float64(n)/1024) + "K"
	default:
		return trimZero(float64(n)/(1024*1024)) + "M"
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d [24]byte
	i := len(d)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		d[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		d[i] = '-'
	}
	return string(d[i:])
}

func trimZero(f float64) string {
	v := int(f*10 + 0.5)
	whole, frac := v/10, v%10
	if frac == 0 {
		return itoa(whole)
	}
	return itoa(whole) + "." + itoa(frac)
}
