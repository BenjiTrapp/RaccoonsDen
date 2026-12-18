package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// frame wraps a payload in the 12-byte envelope.
func frame(t uint8, flags uint16, payload []byte) []byte {
	h := make([]byte, HeaderLen)
	copy(h, "TLS1")
	h[4] = ProtoVersion
	h[5] = t
	binary.LittleEndian.PutUint16(h[6:8], flags)
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(payload)))
	return append(h, payload...)
}

type enc struct{ b []byte }

func (e *enc) u8(v uint8)   { e.b = append(e.b, v) }
func (e *enc) u16(v uint16) { e.b = binary.LittleEndian.AppendUint16(e.b, v) }
func (e *enc) u32(v uint32) { e.b = binary.LittleEndian.AppendUint32(e.b, v) }
func (e *enc) u64(v uint64) { e.b = binary.LittleEndian.AppendUint64(e.b, v) }
func (e *enc) str(s string) {
	e.u16(uint16(len(s)))
	e.b = append(e.b, s...)
}

// dataPayload builds a DATA payload exactly as protocol.h specifies. Keeping a
// reference encoder here means a change to the layout breaks this test, rather
// than quietly breaking whichever encoder nobody remembered to update.
func dataPayload(orig, data []byte, ruleIDs []uint32) []byte {
	e := &enc{}
	e.u64(0xdeadbeef)
	e.u32(4242)
	e.u32(7)
	e.u8(DirIn)
	e.u8(EngineOpenSSL)
	e.u16(0)
	e.u64(1700000000000000000)
	e.u64(99)
	e.u32(uint32(len(orig)))
	e.u32(uint32(len(data)))
	e.u8(uint8(len(ruleIDs)))
	e.u8(0)
	e.u16(0)
	for _, id := range ruleIDs {
		e.u32(id)
	}
	e.b = append(e.b, orig...)
	e.b = append(e.b, data...)
	return e.b
}

func TestDecodeDataRoundTrip(t *testing.T) {
	orig := []byte("HTTP/1.1 200 OK\r\n\r\n203.0.113.9")
	mod := []byte("HTTP/1.1 200 OK\r\n\r\n1337 injected :D")

	d, err := DecodeData(dataPayload(orig, mod, []uint32{1, 7}))
	if err != nil {
		t.Fatalf("DecodeData: %v", err)
	}
	if d.ConnID != 0xdeadbeef || d.PID != 4242 || d.TID != 7 {
		t.Errorf("header fields wrong: %+v", d)
	}
	if d.Dir != DirIn || d.Engine != EngineOpenSSL {
		t.Errorf("dir/engine wrong: %+v", d)
	}
	if d.Seq != 99 {
		t.Errorf("Seq = %d", d.Seq)
	}
	if !bytes.Equal(d.Original, orig) {
		t.Errorf("Original = %q", d.Original)
	}
	if !bytes.Equal(d.Plaintext, mod) {
		t.Errorf("Plaintext = %q", d.Plaintext)
	}
	if len(d.RuleIDs) != 2 || d.RuleIDs[0] != 1 || d.RuleIDs[1] != 7 {
		t.Errorf("RuleIDs = %v, want [1 7]", d.RuleIDs)
	}
}

// The untampered case: no original, no rule ids, but the rule count field is
// still present. An encoder that omits it shifts every following byte, and the
// decode has to fail rather than produce plausible nonsense.
func TestDecodeDataWithoutRules(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\n\r\n")

	d, err := DecodeData(dataPayload(nil, data, nil))
	if err != nil {
		t.Fatalf("DecodeData: %v", err)
	}
	if d.Original != nil {
		t.Errorf("Original = %q, want nil", d.Original)
	}
	if !bytes.Equal(d.Plaintext, data) {
		t.Errorf("Plaintext = %q", d.Plaintext)
	}
	if len(d.RuleIDs) != 0 {
		t.Errorf("RuleIDs = %v, want none", d.RuleIDs)
	}
}

// This is the regression that motivated the test. An encoder written against the
// older layout, which had no rule count, must be rejected outright. Silently
// accepting it is what produced a viewer that greeted its agent and then
// recorded nothing at all.
func TestDecodeDataRejectsLayoutWithoutRuleCount(t *testing.T) {
	data := []byte("GET / HTTP/1.1\r\n\r\n")

	e := &enc{}
	e.u64(1)
	e.u32(1)
	e.u32(1)
	e.u8(DirOut)
	e.u8(EngineOpenSSL)
	e.u16(0)
	e.u64(1)
	e.u64(1)
	e.u32(0)
	e.u32(uint32(len(data)))
	// The four bytes of rule count and padding are missing here.
	e.b = append(e.b, data...)

	if _, err := DecodeData(e.b); err == nil {
		t.Fatal("a payload missing the rule count field was accepted; " +
			"a version skew has to be reported, not absorbed")
	}
}

func TestDecodeDataRejectsTooManyRules(t *testing.T) {
	e := &enc{}
	e.u64(1)
	e.u32(1)
	e.u32(1)
	e.u8(DirOut)
	e.u8(EngineOpenSSL)
	e.u16(0)
	e.u64(1)
	e.u64(1)
	e.u32(0)
	e.u32(0)
	e.u8(uint8(MaxReportedRules + 1))
	e.u8(0)
	e.u16(0)

	if _, err := DecodeData(e.b); err == nil {
		t.Fatalf("a rule count above %d was accepted", MaxReportedRules)
	}
}

func TestDecodeHelloAndConnOpen(t *testing.T) {
	e := &enc{}
	e.u32(1234)
	e.u32(1)
	e.u32(3)
	e.u64(555)
	e.str("curl")
	e.str("testhost")
	e.str("openssl,gnutls")
	e.str("s3cret")

	h, err := DecodeHello(e.b)
	if err != nil {
		t.Fatalf("DecodeHello: %v", err)
	}
	if h.PID != 1234 || h.Process != "curl" || h.Engines != "openssl,gnutls" {
		t.Errorf("hello = %+v", h)
	}
	if h.Token != "s3cret" {
		t.Errorf("Token = %q, want s3cret", h.Token)
	}

	e = &enc{}
	e.u64(9)
	e.u32(1234)
	e.u8(EngineOpenSSL)
	e.u8(0)
	e.u8(0)
	e.u8(0)
	e.u64(777)
	e.str("10.0.0.1:5000")
	e.str("93.184.216.34:443")
	e.str("example.com")
	e.str("h2")

	o, err := DecodeConnOpen(e.b)
	if err != nil {
		t.Fatalf("DecodeConnOpen: %v", err)
	}
	if o.ConnID != 9 || o.SNI != "example.com" || o.ALPN != "h2" {
		t.Errorf("connOpen = %+v", o)
	}
}

// An agent built before HELLO carried a token must be rejected rather than
// treated as presenting an empty one, which would look like an agent that simply
// has no secret configured and could slip past a viewer running with -no-auth
// while silently being a version mismatch.
func TestDecodeHelloRejectsLayoutWithoutToken(t *testing.T) {
	e := &enc{}
	e.u32(1234)
	e.u32(1)
	e.u32(3)
	e.u64(555)
	e.str("curl")
	e.str("testhost")
	e.str("openssl")
	// The token string is missing here.

	if _, err := DecodeHello(e.b); err == nil {
		t.Error("a HELLO without the token field was accepted")
	}
}

// Truncated payloads are a fact of life on a byte stream; none may panic.
func TestDecodersRejectTruncation(t *testing.T) {
	full := dataPayload([]byte("abc"), []byte("def"), []uint32{5})
	for n := 0; n < len(full); n++ {
		if _, err := DecodeData(full[:n]); err == nil {
			t.Errorf("DecodeData accepted a %d-byte prefix of a %d-byte payload",
				n, len(full))
		}
	}
}

// heldPayload builds a HELD payload exactly as protocol.h specifies. Kept as an
// independent reference encoder so a C-side layout change breaks this test
// rather than silently mis-decoding a held segment.
func heldPayload(holdID uint32, connID uint64, dir uint8, seq uint64, timeoutMS uint32, data []byte) []byte {
	e := &enc{}
	e.u32(holdID)
	e.u64(connID)
	e.u32(4242) // pid
	e.u32(7)    // tid
	e.u8(dir)
	e.u8(EngineOpenSSL)
	e.u16(0) // pad
	e.u64(1700000000000000000)
	e.u64(seq)
	e.u32(timeoutMS)
	e.u32(uint32(len(data)))
	e.b = append(e.b, data...)
	return e.b
}

func TestDecodeHeldRoundTrip(t *testing.T) {
	body := []byte("GET /secret HTTP/1.1\r\nHost: example.com\r\n\r\n")

	h, err := DecodeHeld(heldPayload(11, 0xcafe, DirOut, 42, 30000, body))
	if err != nil {
		t.Fatalf("DecodeHeld: %v", err)
	}
	if h.HoldID != 11 || h.ConnID != 0xcafe || h.Dir != DirOut {
		t.Errorf("held header wrong: %+v", h)
	}
	if h.Seq != 42 || h.TimeoutMS != 30000 || h.PID != 4242 || h.TID != 7 {
		t.Errorf("held fields wrong: %+v", h)
	}
	if !bytes.Equal(h.Data, body) {
		t.Errorf("Data = %q", h.Data)
	}
}

// A HELD that ends before its declared data length must be rejected, not
// truncated into plausible-looking bytes.
func TestDecodeHeldRejectsTruncation(t *testing.T) {
	full := heldPayload(1, 2, DirIn, 3, 1000, []byte("abcdef"))
	for n := 0; n < len(full); n++ {
		if _, err := DecodeHeld(full[:n]); err == nil {
			t.Errorf("DecodeHeld accepted a %d-byte prefix of a %d-byte payload",
				n, len(full))
		}
	}
}

// EncodeResolve must produce a frame the reader can re-frame, with the payload
// laid out exactly as the C side expects. A replacement decision carries bytes;
// forward/drop must not.
func TestEncodeResolveFrame(t *testing.T) {
	repl := []byte("forwarded, edited")
	f := EncodeResolve(77, HeldReplace, repl)

	fr, err := NewReader(bytes.NewReader(f)).ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if fr.Type != TypeResolve {
		t.Fatalf("Type = %d, want TypeResolve", fr.Type)
	}
	c := &cursor{b: fr.Payload}
	holdID := c.u32()
	decision := c.u8()
	c.skip(3)
	dataLen := int(c.u32())
	data := c.take(dataLen)
	if c.err != nil {
		t.Fatalf("resolve payload underflow: %v", c.err)
	}
	if holdID != 77 || decision != HeldReplace {
		t.Errorf("holdID/decision = %d/%d", holdID, decision)
	}
	if !bytes.Equal(data, repl) {
		t.Errorf("data = %q, want %q", data, repl)
	}

	// Forward and drop must not smuggle bytes through even if the caller passes
	// some (the agent already holds the originals).
	for _, dec := range []uint8{HeldForward, HeldDrop} {
		f := EncodeResolve(1, dec, []byte("should be dropped"))
		fr, err := NewReader(bytes.NewReader(f)).ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		c := &cursor{b: fr.Payload}
		_ = c.u32()
		_ = c.u8()
		c.skip(3)
		if n := int(c.u32()); n != 0 {
			t.Errorf("decision %d carried %d data bytes, want 0", dec, n)
		}
	}
}

func TestEncodeReplayFrame(t *testing.T) {
	body := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	f := EncodeReplay("example.test", 443, ReplayFlagTLS, body)

	fr, err := NewReader(bytes.NewReader(f)).ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if fr.Type != TypeReplay {
		t.Fatalf("Type = %d, want TypeReplay", fr.Type)
	}

	// Independent reference-decoder locking the byte layout the rascal-safe
	// decodeReplay (pkg/command) must mirror: port u16 | flags u16 | host_len
	// u16 | host | data_len u32 | data.
	c := &cursor{b: fr.Payload}
	port := c.u16()
	flags := c.u16()
	hlen := int(c.u16())
	host := string(c.take(hlen))
	dlen := int(c.u32())
	data := c.take(dlen)
	if c.err != nil {
		t.Fatalf("replay payload underflow: %v", c.err)
	}
	if port != 443 || flags != ReplayFlagTLS || host != "example.test" {
		t.Errorf("port/flags/host = %d/%d/%q", port, flags, host)
	}
	if !bytes.Equal(data, body) {
		t.Errorf("data = %q, want %q", data, body)
	}
}

func TestReadFrameRejectsBadMagicAndVersion(t *testing.T) {
	good := frame(TypePing, 0, nil)

	bad := append([]byte(nil), good...)
	bad[0] = 'X'
	if _, err := NewReader(bytes.NewReader(bad)).ReadFrame(); err != ErrDesync {
		t.Errorf("bad magic gave %v, want ErrDesync", err)
	}

	bad = append([]byte(nil), good...)
	bad[4] = 99
	if _, err := NewReader(bytes.NewReader(bad)).ReadFrame(); err == nil {
		t.Error("an unsupported protocol version was accepted")
	}
}

func TestReadFrameRejectsOversizedPayload(t *testing.T) {
	h := make([]byte, HeaderLen)
	copy(h, "TLS1")
	h[4] = ProtoVersion
	h[5] = TypeData
	binary.LittleEndian.PutUint32(h[8:12], MaxPayload+1)

	if _, err := NewReader(bytes.NewReader(h)).ReadFrame(); err == nil {
		t.Error("an oversized payload length was accepted")
	}
}
