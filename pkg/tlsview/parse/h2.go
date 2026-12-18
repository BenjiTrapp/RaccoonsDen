package parse

import (
	"encoding/binary"
	"strings"
	"time"
)

// HTTP/2 framing, RFC 9113, with HPACK header decompression per RFC 7541.
//
// Header fields are the whole point of decoding HTTP/2: on a modern HTTPS
// connection the method, path, host, cookies and status all live in HPACK, so a
// frame-level view alone still hides everything an analyst wants.

// The client connection preface that opens every HTTP/2 connection.
const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

const (
	h2FrameHeaderLen = 9
	// The default SETTINGS_MAX_FRAME_SIZE. Anything larger than the absolute
	// maximum is a sign the stream is not really HTTP/2.
	h2MaxFrameSize = 1 << 24
)

const (
	h2Data         = 0x0
	h2Headers      = 0x1
	h2Priority     = 0x2
	h2RSTStream    = 0x3
	h2Settings     = 0x4
	h2PushPromise  = 0x5
	h2Ping         = 0x6
	h2GoAway       = 0x7
	h2WindowUpdate = 0x8
	h2Continuation = 0x9
)

func h2FrameName(t byte) string {
	switch t {
	case h2Data:
		return "DATA"
	case h2Headers:
		return "HEADERS"
	case h2Priority:
		return "PRIORITY"
	case h2RSTStream:
		return "RST_STREAM"
	case h2Settings:
		return "SETTINGS"
	case h2PushPromise:
		return "PUSH_PROMISE"
	case h2Ping:
		return "PING"
	case h2GoAway:
		return "GOAWAY"
	case h2WindowUpdate:
		return "WINDOW_UPDATE"
	case h2Continuation:
		return "CONTINUATION"
	default:
		return "UNKNOWN(" + itoa(int(t)) + ")"
	}
}

var h2SettingNames = map[uint16]string{
	0x1: "HEADER_TABLE_SIZE",
	0x2: "ENABLE_PUSH",
	0x3: "MAX_CONCURRENT_STREAMS",
	0x4: "INITIAL_WINDOW_SIZE",
	0x5: "MAX_FRAME_SIZE",
	0x6: "MAX_HEADER_LIST_SIZE",
	0x8: "ENABLE_CONNECT_PROTOCOL",
}

var h2ErrorNames = map[uint32]string{
	0x0: "NO_ERROR",
	0x1: "PROTOCOL_ERROR",
	0x2: "INTERNAL_ERROR",
	0x3: "FLOW_CONTROL_ERROR",
	0x4: "SETTINGS_TIMEOUT",
	0x5: "STREAM_CLOSED",
	0x6: "FRAME_SIZE_ERROR",
	0x7: "REFUSED_STREAM",
	0x8: "CANCEL",
	0x9: "COMPRESSION_ERROR",
	0xa: "CONNECT_ERROR",
	0xb: "ENHANCE_YOUR_CALM",
	0xc: "INADEQUATE_SECURITY",
	0xd: "HTTP_1_1_REQUIRED",
}

// H2Message is the structured view of one HTTP/2 frame.
type H2Message struct {
	Frame    string      `json:"frame"`
	StreamID uint32      `json:"streamId"`
	Flags    []string    `json:"flags,omitempty"`
	Length   int         `json:"length"`
	Fields   []LDAPField `json:"fields,omitempty"`
	// Headers is the decoded header list for HEADERS and PUSH_PROMISE, once the
	// block is complete.
	Headers []Header `json:"headers,omitempty"`
	// HeaderError explains why a header block could not be decoded.
	HeaderError string `json:"headerError,omitempty"`
	// Payload is the frame body, kept for DATA and for header blocks we could
	// not decode.
	Payload     []byte `json:"payload,omitempty"`
	HeadersNote string `json:"headersNote,omitempty"`
	IsPreface   bool   `json:"isPreface,omitempty"`
	// PromisedStreamID is set on PUSH_PROMISE.
	PromisedStreamID uint32 `json:"promisedStreamId,omitempty"`
}

// h2HeaderBlock accumulates a HEADERS or PUSH_PROMISE block across the
// CONTINUATION frames that may follow it.
//
// HPACK state is shared by the whole connection in one direction, so a block
// must be decoded exactly once and in order. Decoding a partial block, or
// skipping one, corrupts the dynamic table for everything after it.
type h2HeaderBlock struct {
	active   bool
	frame    string
	streamID uint32
	promised uint32
	flags    []string
	buf      []byte
	wireLen  int
}

func h2Flags(frameType, flags byte) []string {
	var out []string
	add := func(bit byte, name string) {
		if flags&bit != 0 {
			out = append(out, name)
		}
	}
	switch frameType {
	case h2Data:
		add(0x1, "END_STREAM")
		add(0x8, "PADDED")
	case h2Headers:
		add(0x1, "END_STREAM")
		add(0x4, "END_HEADERS")
		add(0x8, "PADDED")
		add(0x20, "PRIORITY")
	case h2Settings, h2Ping:
		add(0x1, "ACK")
	case h2PushPromise:
		add(0x4, "END_HEADERS")
		add(0x8, "PADDED")
	case h2Continuation:
		add(0x4, "END_HEADERS")
	}
	return out
}

func (c *Conn) feedH2(s *stream, dirOut bool, ts time.Time) []Message {
	var out []Message

	for {
		// The preface only appears once, at the very start of the client side.
		if !s.h2Preface && dirOut && len(s.buf) >= len(h2Preface) &&
			string(s.buf[:len(h2Preface)]) == h2Preface {
			s.h2Preface = true
			out = append(out, Message{
				Proto:   ProtoH2,
				Summary: "HTTP/2 connection preface",
				Raw:     append([]byte(nil), s.buf[:len(h2Preface)]...),
				Detail:  &H2Message{Frame: "PREFACE", IsPreface: true, Length: len(h2Preface)},
				Request: dirOut,
				Host:    c.hostHint,
				TS:      ts,
			})
			s.buf = s.buf[len(h2Preface):]
			continue
		}

		if len(s.buf) < h2FrameHeaderLen {
			break
		}
		length := int(s.buf[0])<<16 | int(s.buf[1])<<8 | int(s.buf[2])
		if length > h2MaxFrameSize {
			// Not HTTP/2 after all; stop pretending.
			s.proto = ProtoData
			out = append(out, c.feedOpaque(s, dirOut, ts)...)
			break
		}
		if len(s.buf) < h2FrameHeaderLen+length {
			break // frame still arriving
		}

		frameType := s.buf[3]
		flags := s.buf[4]
		streamID := binary.BigEndian.Uint32(s.buf[5:9]) & 0x7fffffff
		body := s.buf[h2FrameHeaderLen : h2FrameHeaderLen+length]
		total := h2FrameHeaderLen + length

		hm := &H2Message{
			Frame:    h2FrameName(frameType),
			StreamID: streamID,
			Flags:    h2Flags(frameType, flags),
			Length:   length,
		}

		// Header blocks span frames, so they are assembled before decoding.
		// Everything else is self-contained.
		switch frameType {
		case h2Headers, h2PushPromise, h2Continuation:
			msg := s.assembleHeaders(c, hm, frameType, flags, streamID, body, total, dirOut, ts)
			s.buf = s.buf[total:]
			if msg != nil {
				out = append(out, *msg)
			}
			continue
		}

		decodeH2Body(hm, frameType, body)
		out = append(out, Message{
			Proto:   ProtoH2,
			Summary: h2Summary(hm),
			Raw:     append([]byte(nil), s.buf[:total]...),
			Detail:  hm,
			Request: dirOut,
			Host:    c.hostHint,
			TS:      ts,
		})
		s.buf = s.buf[total:]
	}

	if len(s.buf) == 0 {
		s.buf = s.buf[:0]
	} else {
		s.buf = append(s.buf[:0:0], s.buf...)
	}
	return out
}

func decodeH2Body(hm *H2Message, frameType byte, body []byte) {
	switch frameType {
	case h2Settings:
		for off := 0; off+6 <= len(body); off += 6 {
			id := binary.BigEndian.Uint16(body[off:])
			val := binary.BigEndian.Uint32(body[off+2:])
			name := h2SettingNames[id]
			if name == "" {
				name = "SETTING_0x" + hexString([]byte{byte(id >> 8), byte(id)}, 0)
			}
			hm.Fields = append(hm.Fields, LDAPField{name, itoa(int(val))})
		}

	case h2WindowUpdate:
		if len(body) >= 4 {
			inc := binary.BigEndian.Uint32(body) & 0x7fffffff
			hm.Fields = append(hm.Fields, LDAPField{"increment", itoa(int(inc))})
		}

	case h2RSTStream:
		if len(body) >= 4 {
			code := binary.BigEndian.Uint32(body)
			hm.Fields = append(hm.Fields, LDAPField{"error", h2ErrorLabel(code)})
		}

	case h2GoAway:
		if len(body) >= 8 {
			last := binary.BigEndian.Uint32(body) & 0x7fffffff
			code := binary.BigEndian.Uint32(body[4:])
			hm.Fields = append(hm.Fields,
				LDAPField{"lastStreamId", itoa(int(last))},
				LDAPField{"error", h2ErrorLabel(code)})
			if len(body) > 8 {
				hm.Fields = append(hm.Fields, LDAPField{"debug", printable(body[8:])})
			}
		}

	case h2Headers, h2PushPromise, h2Continuation:
		// Handled by assembleHeaders, which needs the frame flags to strip
		// padding and priority before the block reaches HPACK.

	case h2Data:
		hm.Payload = append([]byte(nil), body...)

	case h2Ping:
		if len(body) >= 8 {
			hm.Fields = append(hm.Fields, LDAPField{"opaque", hexString(body[:8], 8)})
		}
	}
}

func h2ErrorLabel(code uint32) string {
	if name, ok := h2ErrorNames[code]; ok {
		return itoa(int(code)) + " (" + name + ")"
	}
	return itoa(int(code))
}

/*
 * assembleHeaders collects a header block and decodes it once END_HEADERS
 * arrives.
 *
 * Three things have to be stripped before HPACK sees the bytes, and getting any
 * of them wrong offsets the block and corrupts the dynamic table for the rest of
 * the connection:
 *
 *   - PADDED: a pad length byte at the front and that many bytes at the back
 *   - PRIORITY on HEADERS: five bytes of stream dependency and weight
 *   - PUSH_PROMISE: four bytes naming the promised stream
 *
 * Interior frames return nil so the list shows one row per header block rather
 * than one per frame, the same reasoning as WebSocket fragments.
 */
func (s *stream) assembleHeaders(c *Conn, hm *H2Message, frameType, flags byte,
	streamID uint32, body []byte, wireLen int, dirOut bool, ts time.Time) *Message {

	padded := flags&0x8 != 0
	endHeaders := flags&0x4 != 0

	if frameType != h2Continuation {
		// A new block. An unfinished previous one means the peer violated the
		// rule that nothing may interleave, so report it rather than silently
		// splicing two blocks together.
		if s.h2Block.active {
			hm.HeaderError = "a new header block started before the previous one ended"
		}
		s.h2Block = h2HeaderBlock{
			active:   true,
			frame:    hm.Frame,
			streamID: streamID,
			flags:    hm.Flags,
		}
	} else if !s.h2Block.active {
		hm.HeaderError = "CONTINUATION without a preceding HEADERS or PUSH_PROMISE"
		hm.Payload = append([]byte(nil), body...)
		return &Message{
			Proto: ProtoH2, Summary: h2Summary(hm), Raw: append([]byte(nil), body...),
			Detail: hm, Request: dirOut, Host: c.hostHint, TS: ts,
		}
	}

	frag := body
	if padded {
		if len(frag) < 1 {
			s.h2Block.active = false
			hm.HeaderError = "PADDED frame shorter than its pad length byte"
			return s.headerFailure(c, hm, dirOut, ts)
		}
		padLen := int(frag[0])
		frag = frag[1:]
		if padLen > len(frag) {
			s.h2Block.active = false
			hm.HeaderError = "pad length exceeds the frame body"
			return s.headerFailure(c, hm, dirOut, ts)
		}
		frag = frag[:len(frag)-padLen]
	}

	if frameType == h2PushPromise {
		if len(frag) < 4 {
			s.h2Block.active = false
			hm.HeaderError = "PUSH_PROMISE shorter than its promised stream id"
			return s.headerFailure(c, hm, dirOut, ts)
		}
		s.h2Block.promised = binary.BigEndian.Uint32(frag) & 0x7fffffff
		frag = frag[4:]
	} else if frameType == h2Headers && flags&0x20 != 0 {
		if len(frag) < 5 {
			s.h2Block.active = false
			hm.HeaderError = "HEADERS with PRIORITY shorter than its priority fields"
			return s.headerFailure(c, hm, dirOut, ts)
		}
		frag = frag[5:]
	}

	s.h2Block.buf = append(s.h2Block.buf, frag...)
	s.h2Block.wireLen += wireLen

	if !endHeaders {
		return nil // wait for CONTINUATION
	}

	// Complete. Decode against this direction's dynamic table.
	if s.hpack == nil {
		s.hpack = newHPACKDecoder()
	}
	block := s.h2Block
	s.h2Block = h2HeaderBlock{}

	out := &H2Message{
		Frame:            block.frame,
		StreamID:         block.streamID,
		Flags:            block.flags,
		Length:           len(block.buf),
		PromisedStreamID: block.promised,
		HeaderError:      hm.HeaderError,
	}

	headers, err := s.hpack.Decode(block.buf)
	if err != nil {
		if out.HeaderError == "" {
			out.HeaderError = err.Error()
		}
		// Keep the compressed bytes so the Hex tab is still useful.
		out.Payload = block.buf
	}
	out.Headers = headers

	if h := headerValue(headers, ":authority"); h != "" {
		c.hostHint = h
	} else if h := headerValue(headers, "host"); h != "" {
		c.hostHint = h
	}

	return &Message{
		Proto:   ProtoH2,
		Summary: h2HeaderSummary(out),
		Raw:     block.buf,
		Detail:  out,
		Request: dirOut,
		Host:    c.hostHint,
		TS:      ts,
	}
}

func (s *stream) headerFailure(c *Conn, hm *H2Message, dirOut bool, ts time.Time) *Message {
	return &Message{
		Proto:   ProtoH2,
		Summary: h2Summary(hm),
		Raw:     nil,
		Detail:  hm,
		Request: dirOut,
		Host:    c.hostHint,
		TS:      ts,
	}
}

func headerValue(headers []Header, name string) string {
	for _, h := range headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

// h2HeaderSummary leads with the pseudo-headers, which are what identifies a
// request or a response at a glance.
func h2HeaderSummary(hm *H2Message) string {
	var sb strings.Builder
	sb.WriteString(hm.Frame)
	if hm.StreamID != 0 {
		sb.WriteString(" stream=")
		sb.WriteString(itoa(int(hm.StreamID)))
	}

	method := headerValue(hm.Headers, ":method")
	path := headerValue(hm.Headers, ":path")
	status := headerValue(hm.Headers, ":status")

	switch {
	case method != "":
		sb.WriteString("  ")
		sb.WriteString(method)
		if path != "" {
			sb.WriteString(" ")
			sb.WriteString(clip(path, 80))
		}
	case status != "":
		sb.WriteString("  ")
		sb.WriteString(status)
		if ct := headerValue(hm.Headers, "content-type"); ct != "" {
			if i := strings.IndexByte(ct, ';'); i >= 0 {
				ct = ct[:i]
			}
			sb.WriteString(" (")
			sb.WriteString(strings.TrimSpace(ct))
			sb.WriteString(")")
		}
	default:
		sb.WriteString(" ")
		sb.WriteString(humanBytes(hm.Length))
		sb.WriteString("B")
	}

	if n := len(hm.Headers); n > 0 {
		sb.WriteString("  [")
		sb.WriteString(itoa(n))
		sb.WriteString(" headers]")
	}
	if hm.HeaderError != "" {
		sb.WriteString(" [hpack: ")
		sb.WriteString(hm.HeaderError)
		sb.WriteString("]")
	}
	return sb.String()
}

func h2Summary(hm *H2Message) string {
	var sb strings.Builder
	sb.WriteString(hm.Frame)
	if hm.StreamID != 0 {
		sb.WriteString(" stream=")
		sb.WriteString(itoa(int(hm.StreamID)))
	}
	sb.WriteString(" ")
	sb.WriteString(humanBytes(hm.Length))
	sb.WriteString("B")
	if len(hm.Flags) > 0 {
		sb.WriteString(" [")
		sb.WriteString(strings.Join(hm.Flags, ","))
		sb.WriteString("]")
	}
	// Surface the most useful field inline so the list is readable without
	// opening each row.
	for _, f := range hm.Fields {
		if f.Name == "error" || f.Name == "increment" {
			sb.WriteString(" ")
			sb.WriteString(f.Name)
			sb.WriteString("=")
			sb.WriteString(f.Value)
			break
		}
	}
	return sb.String()
}
