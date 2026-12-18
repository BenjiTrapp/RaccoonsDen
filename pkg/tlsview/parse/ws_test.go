package parse

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// wsFrame builds one WebSocket frame.
func wsFrame(fin bool, rsv1 bool, opcode byte, payload []byte, mask bool) []byte {
	var b []byte
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	b = append(b, b0)

	n := len(payload)
	var b1 byte
	if mask {
		b1 = 0x80
	}
	switch {
	case n < 126:
		b = append(b, b1|byte(n))
	case n < 65536:
		b = append(b, b1|126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		b = append(b, ext[:]...)
	default:
		b = append(b, b1|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		b = append(b, ext[:]...)
	}

	body := append([]byte(nil), payload...)
	if mask {
		key := [4]byte{0xde, 0xad, 0xbe, 0xef}
		b = append(b, key[:]...)
		for i := range body {
			body[i] ^= key[i%4]
		}
	}
	return append(b, body...)
}

// upgradedConn returns a Conn already past the handshake.
func upgradedConn(t *testing.T, ext string) *Conn {
	t.Helper()
	c := NewConn(1, "10.0.0.1:443", "example.test")

	req := "GET /ws HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"
	c.Feed(true, []byte(req), time.Now())

	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
		"Connection: Upgrade\r\n"
	if ext != "" {
		resp += "Sec-WebSocket-Extensions: " + ext + "\r\n"
	}
	resp += "\r\n"
	msgs := c.Feed(false, []byte(resp), time.Now())
	if len(msgs) != 1 || msgs[0].Proto != ProtoHTTP {
		t.Fatalf("expected one HTTP message for the handshake, got %d", len(msgs))
	}
	if !c.upgraded {
		t.Fatal("connection did not switch to WebSocket after a 101")
	}
	return c
}

// A message split across three frames must produce exactly one row, carrying
// the reassembled length. The regression this guards against is a log full of
// "[frag] 0B" entries, one per wire frame, where no row shows the real size.
func TestWSFragmentReassembly(t *testing.T) {
	c := upgradedConn(t, "")
	now := time.Now()

	var got []Message
	got = append(got, c.Feed(false, wsFrame(false, false, opBinary, []byte("part-one-"), false), now)...)
	got = append(got, c.Feed(false, wsFrame(false, false, opContinuation, []byte("part-two-"), false), now)...)
	if len(got) != 0 {
		t.Fatalf("interior fragments must not emit rows, got %d", len(got))
	}

	got = append(got, c.Feed(false, wsFrame(true, false, opContinuation, []byte("part-three"), false), now)...)
	if len(got) != 1 {
		t.Fatalf("expected exactly one row for the completed message, got %d", len(got))
	}

	wm, ok := got[0].Detail.(*WSMessage)
	if !ok {
		t.Fatalf("detail is %T, want *WSMessage", got[0].Detail)
	}
	if want := "part-one-part-two-part-three"; string(wm.Payload) != want {
		t.Errorf("payload = %q, want %q", wm.Payload, want)
	}
	if wm.PayloadLength != 28 {
		t.Errorf("PayloadLength = %d, want 28", wm.PayloadLength)
	}
	if wm.Fragments != 3 {
		t.Errorf("Fragments = %d, want 3", wm.Fragments)
	}
	if wm.Opcode != "binary" {
		t.Errorf("Opcode = %q, want binary", wm.Opcode)
	}
}

// Control frames are legal between the fragments of a data message and must
// not disturb reassembly.
func TestWSControlFrameInterleaved(t *testing.T) {
	c := upgradedConn(t, "")
	now := time.Now()

	c.Feed(false, wsFrame(false, false, opText, []byte("abc"), false), now)
	mid := c.Feed(false, wsFrame(true, false, opPing, []byte("hb"), false), now)
	if len(mid) != 1 || mid[0].Detail.(*WSMessage).Opcode != "ping" {
		t.Fatalf("ping should emit its own row, got %#v", mid)
	}

	done := c.Feed(false, wsFrame(true, false, opContinuation, []byte("def"), false), now)
	if len(done) != 1 {
		t.Fatalf("expected the data message to complete, got %d rows", len(done))
	}
	if p := string(done[0].Detail.(*WSMessage).Payload); p != "abcdef" {
		t.Errorf("payload = %q, want abcdef", p)
	}
}

// permessage-deflate with context takeover: the compressor keeps its LZ77
// window across messages, so the decoder must too. Recreating the decoder per
// message decodes the first message correctly and turns every later one into
// binary noise, which is exactly the failure mode that looks like a text
// encoding problem in the UI.
func TestWSPermessageDeflateContextTakeover(t *testing.T) {
	c := upgradedConn(t, "permessage-deflate")
	if !c.deflate {
		t.Fatal("permessage-deflate was not negotiated")
	}
	if c.serverNoTakeover {
		t.Fatal("server_no_context_takeover must default to off")
	}

	// One compressor for both messages, flushing between them, mirroring what
	// a real permessage-deflate endpoint does.
	var sink bytes.Buffer
	fw, err := flate.NewWriter(&sink, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}

	// Sending the same text twice makes the dependency on the shared window
	// obvious: the second payload collapses to a few bytes because the
	// compressor just back-references the first.
	//
	// The message has to be large enough that DEFLATE emits a compressed
	// block rather than a stored one, otherwise the window is never populated
	// and the test would not exercise takeover at all.
	body := strings.Repeat(`{"event":"update","seq":42,"payload":"the quick brown fox"} `, 6)
	messages := []string{body, body}

	var payloads [][]byte
	for _, m := range messages {
		sink.Reset()
		if _, err := fw.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
		if err := fw.Flush(); err != nil {
			t.Fatal(err)
		}
		// The extension strips the trailing empty stored block.
		out := sink.Bytes()
		out = bytes.TrimSuffix(out, deflateTail)
		payloads = append(payloads, append([]byte(nil), out...))
	}

	if len(payloads[1]) >= len(payloads[0]) {
		t.Fatalf("expected the second payload to reuse the window: %d vs %d",
			len(payloads[0]), len(payloads[1]))
	}

	// Establish that the second payload is genuinely undecodable on its own.
	// This is the failure the viewer used to show as unreadable text: a fresh
	// decoder per message cannot reconstruct anything after the first.
	fresh := newInflater()
	if out, _, err := fresh.inflate(payloads[1]); err == nil && string(out) == body {
		t.Fatal("second payload decoded standalone, so this test would pass even with the bug present")
	}
	fresh.close()

	now := time.Now()
	for i, p := range payloads {
		got := c.Feed(false, wsFrame(true, true, opText, p, false), now)
		if len(got) != 1 {
			t.Fatalf("message %d: expected one row, got %d", i, len(got))
		}
		wm := got[0].Detail.(*WSMessage)
		if wm.InflateError != "" {
			t.Fatalf("message %d: inflate failed: %s", i, wm.InflateError)
		}
		if !wm.Compressed {
			t.Errorf("message %d: Compressed flag not set", i)
		}
		if string(wm.Payload) != messages[i] {
			t.Errorf("message %d:\n got %q\nwant %q", i, wm.Payload, messages[i])
		}
	}
}

// With server_no_context_takeover the sender resets between messages, so the
// decoder has to as well.
func TestWSPermessageDeflateNoTakeover(t *testing.T) {
	c := upgradedConn(t, "permessage-deflate; server_no_context_takeover")
	if !c.serverNoTakeover {
		t.Fatal("server_no_context_takeover was not parsed")
	}

	now := time.Now()
	for i, text := range []string{"first message", "second message"} {
		var sink bytes.Buffer
		fw, _ := flate.NewWriter(&sink, flate.DefaultCompression)
		fw.Write([]byte(text))
		fw.Flush()
		payload := bytes.TrimSuffix(sink.Bytes(), deflateTail)

		got := c.Feed(false, wsFrame(true, true, opText, payload, false), now)
		if len(got) != 1 {
			t.Fatalf("message %d: expected one row, got %d", i, len(got))
		}
		wm := got[0].Detail.(*WSMessage)
		if wm.InflateError != "" {
			t.Fatalf("message %d: inflate failed: %s", i, wm.InflateError)
		}
		if string(wm.Payload) != text {
			t.Errorf("message %d: got %q, want %q", i, wm.Payload, text)
		}
	}
}

// Client frames are masked; the mask must be removed before anything else.
func TestWSMaskedFrame(t *testing.T) {
	c := upgradedConn(t, "")
	got := c.Feed(true, wsFrame(true, false, opText, []byte("masked payload"), true), time.Now())
	if len(got) != 1 {
		t.Fatalf("expected one row, got %d", len(got))
	}
	wm := got[0].Detail.(*WSMessage)
	if !wm.Masked {
		t.Error("Masked flag not set")
	}
	if string(wm.Payload) != "masked payload" {
		t.Errorf("payload = %q", wm.Payload)
	}
}

// A frame arriving in pieces must not emit anything until it is whole.
func TestWSPartialFrameWaits(t *testing.T) {
	c := upgradedConn(t, "")
	full := wsFrame(true, false, opText, []byte("hello world"), false)
	now := time.Now()

	if got := c.Feed(false, full[:4], now); len(got) != 0 {
		t.Fatalf("partial frame emitted %d rows", len(got))
	}
	got := c.Feed(false, full[4:], now)
	if len(got) != 1 {
		t.Fatalf("expected one row once complete, got %d", len(got))
	}
	if p := string(got[0].Detail.(*WSMessage).Payload); p != "hello world" {
		t.Errorf("payload = %q", p)
	}
}
