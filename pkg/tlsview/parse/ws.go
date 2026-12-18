package parse

import (
	"encoding/binary"
	"time"
)

// WebSocket opcodes.
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// MaxWSMessage bounds a reassembled message before compression.
const MaxWSMessage = 16 << 20

// WSMessage is the structured view of one reassembled WebSocket message.
type WSMessage struct {
	Opcode string `json:"opcode"`
	// Fragments counts the frames that were joined. Anything above 1 means the
	// sender split the message, which is normal and not an error.
	Fragments  int    `json:"fragments"`
	Compressed bool   `json:"compressed"`
	Masked     bool   `json:"masked"`
	Payload    []byte `json:"payload,omitempty"`
	// PayloadLength is the reassembled, inflated length. This is the number
	// worth showing; per-frame wire sizes say nothing about the message.
	PayloadLength int  `json:"payloadLength"`
	WireLength    int  `json:"wireLength"`
	Truncated     bool `json:"truncated,omitempty"`
	// Close frame details.
	CloseCode   int    `json:"closeCode,omitempty"`
	CloseReason string `json:"closeReason,omitempty"`
	// InflateError is set when the payload claimed to be compressed but could
	// not be decoded, so the UI can say so instead of showing binary noise.
	InflateError string `json:"inflateError,omitempty"`
}

type wsState struct {
	fragging   bool
	fragOpcode byte
	fragBuf    []byte
	fragCount  int
	fragWire   int
	compressed bool
	masked     bool

	inflater *inflater
}

func opcodeName(op byte) string {
	switch op {
	case opContinuation:
		return "continuation"
	case opText:
		return "text"
	case opBinary:
		return "binary"
	case opClose:
		return "close"
	case opPing:
		return "ping"
	case opPong:
		return "pong"
	default:
		return "reserved"
	}
}

func (c *Conn) feedWS(s *stream, dirOut bool, ts time.Time) []Message {
	var out []Message

	for {
		msg, consumed, ok := c.parseWSFrame(s, dirOut, ts)
		if !ok {
			break
		}
		s.buf = s.buf[consumed:]
		if msg != nil {
			out = append(out, *msg)
		}
	}

	if len(s.buf) == 0 {
		s.buf = s.buf[:0]
	} else {
		s.buf = append(s.buf[:0:0], s.buf...)
	}
	return out
}

// parseWSFrame consumes one frame. It returns a Message only when that frame
// completed a message; interior fragments return (nil, n, true).
func (c *Conn) parseWSFrame(s *stream, dirOut bool, ts time.Time) (*Message, int, bool) {
	b := s.buf
	if len(b) < 2 {
		return nil, 0, false
	}

	fin := b[0]&0x80 != 0
	rsv1 := b[0]&0x40 != 0
	opcode := b[0] & 0x0f
	masked := b[1]&0x80 != 0
	length := uint64(b[1] & 0x7f)
	off := 2

	switch length {
	case 126:
		if len(b) < off+2 {
			return nil, 0, false
		}
		length = uint64(binary.BigEndian.Uint16(b[off:]))
		off += 2
	case 127:
		if len(b) < off+8 {
			return nil, 0, false
		}
		length = binary.BigEndian.Uint64(b[off:])
		off += 8
		if length > MaxWSMessage {
			// Refuse rather than allocate. The stream is unusable from here.
			return nil, 0, false
		}
	}

	var maskKey [4]byte
	if masked {
		if len(b) < off+4 {
			return nil, 0, false
		}
		copy(maskKey[:], b[off:off+4])
		off += 4
	}

	if uint64(len(b)) < uint64(off)+length {
		return nil, 0, false // frame still arriving
	}

	payload := append([]byte(nil), b[off:off+int(length)]...)
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	consumed := off + int(length)

	// Control frames are never fragmented and may be interleaved between the
	// fragments of a data message, so they are emitted on their own without
	// touching reassembly state.
	if opcode == opClose || opcode == opPing || opcode == opPong {
		wm := &WSMessage{
			Opcode:        opcodeName(opcode),
			Fragments:     1,
			Masked:        masked,
			PayloadLength: len(payload),
			WireLength:    consumed,
		}
		summary := "WS " + wm.Opcode
		if opcode == opClose && len(payload) >= 2 {
			wm.CloseCode = int(binary.BigEndian.Uint16(payload))
			wm.CloseReason = string(payload[2:])
			summary += " " + itoa(wm.CloseCode)
			if wm.CloseReason != "" {
				summary += " " + wm.CloseReason
			}
		} else if len(payload) > 0 {
			summary += " " + humanBytes(len(payload)) + "B"
		}
		wm.Payload = payload
		return &Message{
			Proto:   ProtoWS,
			Summary: summary,
			Raw:     payload,
			Detail:  wm,
			Request: dirOut,
			Host:    c.hostHint,
			TS:      ts,
		}, consumed, true
	}

	// Data frame: start or continue a message.
	if opcode != opContinuation {
		s.wsSt.fragging = true
		s.wsSt.fragOpcode = opcode
		s.wsSt.fragBuf = s.wsSt.fragBuf[:0]
		s.wsSt.fragCount = 0
		s.wsSt.fragWire = 0
		// Only the first frame of a message carries the compression bit.
		s.wsSt.compressed = rsv1 && c.deflate
		s.wsSt.masked = masked
	} else if !s.wsSt.fragging {
		// Continuation without a start. Treat the bytes as opaque rather than
		// guessing, and do not corrupt state for later messages.
		return &Message{
			Proto:   ProtoWS,
			Summary: "WS orphaned continuation " + humanBytes(len(payload)) + "B",
			Raw:     payload,
			Detail: &WSMessage{
				Opcode:        "continuation",
				Fragments:     1,
				PayloadLength: len(payload),
				WireLength:    consumed,
			},
			Request: dirOut,
			Host:    c.hostHint,
			TS:      ts,
		}, consumed, true
	}

	if len(s.wsSt.fragBuf)+len(payload) > MaxWSMessage {
		payload = payload[:MaxWSMessage-len(s.wsSt.fragBuf)]
	}
	s.wsSt.fragBuf = append(s.wsSt.fragBuf, payload...)
	s.wsSt.fragCount++
	s.wsSt.fragWire += consumed

	if !fin {
		// Mid-message. Emitting a row here is what produces a log full of
		// "[frag] 0B" entries, so we stay quiet until FIN.
		return nil, consumed, true
	}

	// FIN: the message is complete.
	assembled := append([]byte(nil), s.wsSt.fragBuf...)
	wm := &WSMessage{
		Opcode:     opcodeName(s.wsSt.fragOpcode),
		Fragments:  s.wsSt.fragCount,
		Compressed: s.wsSt.compressed,
		Masked:     s.wsSt.masked,
		WireLength: s.wsSt.fragWire,
	}

	if s.wsSt.compressed {
		noTakeover := c.serverNoTakeover
		if dirOut {
			noTakeover = c.clientNoTakeover
		}
		// With context takeover the decoder must survive across messages; a
		// fresh reader would lose the LZ77 window and decode everything after
		// the first message into garbage.
		if s.wsSt.inflater == nil || noTakeover {
			if s.wsSt.inflater != nil {
				s.wsSt.inflater.close()
			}
			s.wsSt.inflater = newInflater()
		}
		inflated, clipped, err := s.wsSt.inflater.inflate(assembled)
		if err != nil {
			wm.InflateError = err.Error()
			// Keep the compressed bytes so the Hex tab still shows something
			// useful for diagnosis.
		} else {
			assembled = inflated
			wm.Truncated = clipped
		}
	}

	wm.Payload = assembled
	wm.PayloadLength = len(assembled)

	summary := "WS " + wm.Opcode + " " + humanBytes(len(assembled)) + "B"
	if wm.Fragments > 1 {
		summary += " (" + itoa(wm.Fragments) + " frames)"
	}
	if wm.Compressed {
		summary += " deflate"
	}
	if wm.InflateError != "" {
		summary += " [inflate failed]"
	}

	s.wsSt.fragging = false
	s.wsSt.fragBuf = s.wsSt.fragBuf[:0]

	return &Message{
		Proto:   ProtoWS,
		Summary: summary,
		Raw:     assembled,
		Detail:  wm,
		Request: dirOut,
		Host:    c.hostHint,
		TS:      ts,
	}, consumed, true
}
