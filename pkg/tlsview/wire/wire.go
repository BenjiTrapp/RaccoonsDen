// Package wire decodes frames sent by the preload agent and encodes rule
// pushes back to it. The format is documented in preload/protocol.h; this
// package is the only place in the viewer that knows about byte layout.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	HeaderLen    = 12
	ProtoVersion = 1
	MaxPayload   = 8 << 20
	// MaxReportedRules mirrors TLSI_MAX_REPORTED_RULES.
	MaxReportedRules = 8
)

var magic = [4]byte{'T', 'L', 'S', '1'}

// Frame types, mirroring enum tlsi_frame_type.
const (
	TypeHello     = 1
	TypeConnOpen  = 2
	TypeData      = 3
	TypeConnClose = 4
	TypeStats     = 5
	TypeRules     = 6
	TypePing      = 7
	// TypeHeld (agent->server) announces a segment the agent is BLOCKING on,
	// waiting for the operator to Forward/Drop/Replace it. The agent fails open
	// after TimeoutMS, so a HELD is advisory: the operator may never get to
	// resolve it before it auto-forwards.
	TypeHeld = 8
	// TypeResolve (server->agent) carries the operator's decision for a held
	// segment, keyed by HoldID.
	TypeResolve = 9
	// TypeReplay (server->agent) asks a forward-proxy agent to resend an
	// (operator-edited) request to a target host:port and stream the response
	// back up as ordinary CONN_OPEN/DATA frames — the Repeater feature. Only the
	// forward `proxy` agent honors it (it has the upstream-dial + scope path); the
	// in-process preload hook has no upstream to dial and ignores it, which the UI
	// and RestGaps() surface honestly.
	TypeReplay = 10
)

// Held-segment decisions, mirroring enum tlsi_held_decision. Sent in a RESOLVE
// payload.
const (
	HeldForward = 0 // forward the bytes the agent already has (unmodified)
	HeldReplace = 1 // forward the replacement bytes carried in the RESOLVE
	HeldDrop    = 2 // suppress the segment entirely
)

// Frame flags, mirroring TLSI_FLAG_*.
const (
	FlagModified  = 0x0001
	FlagTruncated = 0x0002
)

// Replay-frame flags (TypeReplay payload). Bit 0 selects a TLS upstream so the
// proxy agent terminates TLS to the target rather than sending plaintext.
const (
	ReplayFlagTLS = 0x0001
)

// Direction values, mirroring enum tlsi_direction.
const (
	DirOut = 0
	DirIn  = 1
)

// Engine values, mirroring enum tlsi_engine.
const (
	EngineUnknown = 0
	EngineOpenSSL = 1
	EngineGnuTLS  = 2
	EngineNSS     = 3
	EngineMbedTLS = 4
	EngineWolfSSL = 5
)

func EngineName(e uint8) string {
	switch e {
	case EngineOpenSSL:
		return "openssl"
	case EngineGnuTLS:
		return "gnutls"
	case EngineNSS:
		return "nss"
	case EngineMbedTLS:
		return "mbedtls"
	case EngineWolfSSL:
		return "wolfssl"
	default:
		return "unknown"
	}
}

// ErrDesync means the stream no longer starts on a frame boundary. It is not
// recoverable: the caller should close the connection.
var ErrDesync = errors.New("wire: stream desynchronised")

// Frame is a decoded envelope. Payload aliases the read buffer only until the
// next ReadFrame call, so decoders must copy anything they retain.
type Frame struct {
	Type    uint8
	Flags   uint16
	Payload []byte
}

// Reader decodes a sequence of frames from a connection, reusing one buffer
// across reads so a busy agent does not generate garbage per frame.
type Reader struct {
	r   io.Reader
	hdr [HeaderLen]byte
	buf []byte
}

func NewReader(r io.Reader) *Reader {
	return &Reader{r: r, buf: make([]byte, 0, 64<<10)}
}

func (rd *Reader) ReadFrame() (Frame, error) {
	if _, err := io.ReadFull(rd.r, rd.hdr[:]); err != nil {
		return Frame{}, err
	}
	if rd.hdr[0] != magic[0] || rd.hdr[1] != magic[1] ||
		rd.hdr[2] != magic[2] || rd.hdr[3] != magic[3] {
		return Frame{}, ErrDesync
	}
	if rd.hdr[4] != ProtoVersion {
		return Frame{}, fmt.Errorf("wire: unsupported protocol version %d", rd.hdr[4])
	}

	length := binary.LittleEndian.Uint32(rd.hdr[8:12])
	if length > MaxPayload {
		return Frame{}, fmt.Errorf("wire: payload %d exceeds %d", length, MaxPayload)
	}

	if cap(rd.buf) < int(length) {
		rd.buf = make([]byte, length)
	}
	rd.buf = rd.buf[:length]
	if length > 0 {
		if _, err := io.ReadFull(rd.r, rd.buf); err != nil {
			return Frame{}, err
		}
	}

	return Frame{
		Type:    rd.hdr[5],
		Flags:   binary.LittleEndian.Uint16(rd.hdr[6:8]),
		Payload: rd.buf,
	}, nil
}

// --------------------------------------------------------------- payloads

type Hello struct {
	PID      uint32
	AgentVer uint32
	Caps     uint32
	BootNS   uint64
	Process  string
	Hostname string
	Engines  string
	// Token is the shared secret from the agent's TLSI_TOKEN. Empty when unset.
	Token string
}

type ConnOpen struct {
	ConnID uint64
	PID    uint32
	Engine uint8
	TS     uint64
	Local  string
	Remote string
	SNI    string
	ALPN   string
}

type Data struct {
	ConnID uint64
	PID    uint32
	TID    uint32
	Dir    uint8
	Engine uint8
	TS     uint64
	Seq    uint64
	// Original is the pre-tamper plaintext, present only when a rule rewrote
	// or dropped this segment.
	Original []byte
	// Plaintext is what the hooked process actually saw. Empty when a drop
	// rule suppressed the segment entirely.
	Plaintext []byte
	// RuleIDs names the rules that fired, so their hit counters reflect what
	// actually happened rather than a guess from re-matching.
	RuleIDs []uint32
}

type ConnClose struct {
	ConnID   uint64
	TS       uint64
	BytesOut uint64
	BytesIn  uint64
}

type Stats struct {
	TS         uint64
	FramesSent uint64
	FramesDrop uint64
	BytesSent  uint64
	ConnsOpen  uint32
}

// Held is a segment the agent is blocking on. ConnID ties it back to a known
// ConnOpen (remote/SNI), so the payload does not carry host:port again.
type Held struct {
	HoldID    uint32
	ConnID    uint64
	PID       uint32
	TID       uint32
	Dir       uint8
	Engine    uint8
	TS        uint64
	Seq       uint64
	TimeoutMS uint32
	// Data is the plaintext the agent is about to forward (already run through
	// any HOLD rule's pre-transform). The operator edits this.
	Data []byte
}

// cursor is a bounds-checked little-endian reader. Every accessor is a no-op
// once an underflow has been recorded, so decoders can read straight through
// and check Err once at the end.
type cursor struct {
	b   []byte
	off int
	err error
}

func (c *cursor) fail() {
	if c.err == nil {
		c.err = io.ErrUnexpectedEOF
	}
}

func (c *cursor) u8() uint8 {
	if c.err != nil || c.off+1 > len(c.b) {
		c.fail()
		return 0
	}
	v := c.b[c.off]
	c.off++
	return v
}

func (c *cursor) u16() uint16 {
	if c.err != nil || c.off+2 > len(c.b) {
		c.fail()
		return 0
	}
	v := binary.LittleEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v
}

func (c *cursor) u32() uint32 {
	if c.err != nil || c.off+4 > len(c.b) {
		c.fail()
		return 0
	}
	v := binary.LittleEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v
}

func (c *cursor) u64() uint64 {
	if c.err != nil || c.off+8 > len(c.b) {
		c.fail()
		return 0
	}
	v := binary.LittleEndian.Uint64(c.b[c.off:])
	c.off += 8
	return v
}

func (c *cursor) str() string {
	n := int(c.u16())
	if c.err != nil || c.off+n > len(c.b) {
		c.fail()
		return ""
	}
	s := string(c.b[c.off : c.off+n])
	c.off += n
	return s
}

// rest copies whatever remains. Data payloads must be copied because the
// reader reuses its buffer.
func (c *cursor) rest() []byte {
	if c.err != nil {
		return nil
	}
	out := make([]byte, len(c.b)-c.off)
	copy(out, c.b[c.off:])
	c.off = len(c.b)
	return out
}

// take copies exactly n bytes. Like rest, it copies because the reader's
// buffer is reused on the next frame.
func (c *cursor) take(n int) []byte {
	if c.err != nil || n < 0 || c.off+n > len(c.b) {
		if n != 0 {
			c.fail()
		}
		return nil
	}
	if n == 0 {
		return nil
	}
	out := make([]byte, n)
	copy(out, c.b[c.off:c.off+n])
	c.off += n
	return out
}

func (c *cursor) skip(n int) {
	if c.err != nil || c.off+n > len(c.b) {
		c.fail()
		return
	}
	c.off += n
}

func DecodeHello(p []byte) (Hello, error) {
	c := &cursor{b: p}
	h := Hello{
		PID:      c.u32(),
		AgentVer: c.u32(),
		Caps:     c.u32(),
		BootNS:   c.u64(),
	}
	h.Process = c.str()
	h.Hostname = c.str()
	h.Engines = c.str()
	h.Token = c.str()
	return h, c.err
}

func DecodeConnOpen(p []byte) (ConnOpen, error) {
	c := &cursor{b: p}
	o := ConnOpen{ConnID: c.u64(), PID: c.u32(), Engine: c.u8()}
	c.skip(3)
	o.TS = c.u64()
	o.Local = c.str()
	o.Remote = c.str()
	o.SNI = c.str()
	o.ALPN = c.str()
	return o, c.err
}

func DecodeData(p []byte) (Data, error) {
	c := &cursor{b: p}
	d := Data{ConnID: c.u64(), PID: c.u32(), TID: c.u32(), Dir: c.u8(), Engine: c.u8()}
	c.skip(2)
	d.TS = c.u64()
	d.Seq = c.u64()
	origLen := int(c.u32())
	dataLen := int(c.u32())
	ruleCount := int(c.u8())
	c.skip(3)
	if ruleCount > MaxReportedRules {
		return d, fmt.Errorf("wire: %d rule ids exceeds the cap of %d",
			ruleCount, MaxReportedRules)
	}
	for i := 0; i < ruleCount && c.err == nil; i++ {
		d.RuleIDs = append(d.RuleIDs, c.u32())
	}
	d.Original = c.take(origLen)
	d.Plaintext = c.take(dataLen)
	return d, c.err
}

func DecodeConnClose(p []byte) (ConnClose, error) {
	c := &cursor{b: p}
	v := ConnClose{ConnID: c.u64(), TS: c.u64(), BytesOut: c.u64(), BytesIn: c.u64()}
	return v, c.err
}

func DecodeStats(p []byte) (Stats, error) {
	c := &cursor{b: p}
	v := Stats{TS: c.u64(), FramesSent: c.u64(), FramesDrop: c.u64(), BytesSent: c.u64()}
	v.ConnsOpen = c.u32()
	return v, c.err
}

// DecodeHeld parses a TLSI_FRAME_HELD payload. Layout (little-endian):
//
//	hold_id    u32
//	conn_id    u64
//	pid        u32
//	tid        u32
//	dir        u8
//	engine     u8
//	pad        u16
//	ts         u64
//	seq        u64
//	timeout_ms u32
//	data_len   u32
//	data       [data_len]u8
func DecodeHeld(p []byte) (Held, error) {
	c := &cursor{b: p}
	h := Held{
		HoldID: c.u32(),
		ConnID: c.u64(),
		PID:    c.u32(),
		TID:    c.u32(),
		Dir:    c.u8(),
		Engine: c.u8(),
	}
	c.skip(2)
	h.TS = c.u64()
	h.Seq = c.u64()
	h.TimeoutMS = c.u32()
	dataLen := int(c.u32())
	h.Data = c.take(dataLen)
	return h, c.err
}

// EncodeFrame builds a full 12-byte-header envelope around payload. It is the
// single place the header layout is written; per-type helpers below use it.
func EncodeFrame(t uint8, flags uint16, payload []byte) []byte {
	out := make([]byte, HeaderLen+len(payload))
	out[0], out[1], out[2], out[3] = magic[0], magic[1], magic[2], magic[3]
	out[4] = ProtoVersion
	out[5] = t
	binary.LittleEndian.PutUint16(out[6:8], flags)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(payload)))
	copy(out[HeaderLen:], payload)
	return out
}

// EncodeResolve builds a complete TLSI_FRAME_RESOLVE frame. Layout of the
// payload (little-endian):
//
//	hold_id  u32
//	decision u8   (HeldForward | HeldReplace | HeldDrop)
//	pad      u8
//	pad      u16
//	data_len u32  (replacement bytes; only meaningful for HeldReplace)
//	data     [data_len]u8
func EncodeResolve(holdID uint32, decision uint8, data []byte) []byte {
	if decision != HeldReplace {
		data = nil
	}
	payload := make([]byte, 12+len(data))
	binary.LittleEndian.PutUint32(payload[0:4], holdID)
	payload[4] = decision
	// payload[5], payload[6:8] are padding.
	binary.LittleEndian.PutUint32(payload[8:12], uint32(len(data)))
	copy(payload[12:], data)
	return EncodeFrame(TypeResolve, 0, payload)
}

// EncodeReplay builds a complete TLSI_FRAME_REPLAY frame (Repeater). Layout of
// the payload (little-endian):
//
//	port     u16
//	flags    u16  (ReplayFlagTLS selects a TLS upstream)
//	host_len u16
//	host     [host_len]u8
//	data_len u32
//	data     [data_len]u8  (the request bytes to (re)send)
//
// The rascal-side forward proxy decodes this without importing this package
// (pkg/command/proxy.go keeps its own reader), so the layout here is the single
// source of truth both sides mirror.
func EncodeReplay(host string, port uint16, flags uint16, data []byte) []byte {
	hb := []byte(host)
	payload := make([]byte, 2+2+2+len(hb)+4+len(data))
	off := 0
	binary.LittleEndian.PutUint16(payload[off:], port)
	off += 2
	binary.LittleEndian.PutUint16(payload[off:], flags)
	off += 2
	binary.LittleEndian.PutUint16(payload[off:], uint16(len(hb)))
	off += 2
	copy(payload[off:], hb)
	off += len(hb)
	binary.LittleEndian.PutUint32(payload[off:], uint32(len(data)))
	off += 4
	copy(payload[off:], data)
	return EncodeFrame(TypeReplay, 0, payload)
}
