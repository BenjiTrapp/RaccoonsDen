package parse

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

func h2Frame(frameType, flags byte, streamID uint32, body []byte) []byte {
	out := []byte{byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)),
		frameType, flags}
	out = binary.BigEndian.AppendUint32(out, streamID&0x7fffffff)
	return append(out, body...)
}

// Real-world HTTPS is mostly HTTP/2, and its framing is binary. Without this
// path a whole connection reads as anonymous "N bytes" rows, which is what
// a capture of example.com actually produced before h2 was handled.
func TestH2PrefaceAndSettings(t *testing.T) {
	c := NewConn(1, "93.184.216.34:443", "example.com")
	now := time.Now()

	settings := []byte{}
	settings = binary.BigEndian.AppendUint16(settings, 0x3) // MAX_CONCURRENT_STREAMS
	settings = binary.BigEndian.AppendUint32(settings, 100)
	settings = binary.BigEndian.AppendUint16(settings, 0x4) // INITIAL_WINDOW_SIZE
	settings = binary.BigEndian.AppendUint32(settings, 65535)

	// Exactly what curl sends: preface immediately followed by SETTINGS.
	first := append([]byte(h2Preface), h2Frame(h2Settings, 0, 0, settings)...)
	rows := c.Feed(true, first, now)
	if len(rows) != 2 {
		t.Fatalf("expected the preface and SETTINGS as two rows, got %d", len(rows))
	}

	if rows[0].Proto != ProtoH2 {
		t.Errorf("proto = %q, want h2", rows[0].Proto)
	}
	if !rows[0].Detail.(*H2Message).IsPreface {
		t.Error("first row should be the preface")
	}

	hm := rows[1].Detail.(*H2Message)
	if hm.Frame != "SETTINGS" {
		t.Errorf("frame = %q", hm.Frame)
	}
	fields := map[string]string{}
	for _, f := range hm.Fields {
		fields[f.Name] = f.Value
	}
	if fields["MAX_CONCURRENT_STREAMS"] != "100" {
		t.Errorf("MAX_CONCURRENT_STREAMS = %q", fields["MAX_CONCURRENT_STREAMS"])
	}
	if fields["INITIAL_WINDOW_SIZE"] != "65535" {
		t.Errorf("INITIAL_WINDOW_SIZE = %q", fields["INITIAL_WINDOW_SIZE"])
	}
}

// The server never sends a preface, so its side is only recognisable from the
// ALPN the handshake negotiated.
func TestH2ServerSideNeedsALPN(t *testing.T) {
	now := time.Now()
	settingsFrame := h2Frame(h2Settings, 0, 0, nil)

	// Without ALPN an empty SETTINGS frame is indistinguishable from noise.
	plain := NewConn(2, "1.2.3.4:443", "")
	rows := plain.Feed(false, append(settingsFrame, make([]byte, 600)...), now)
	if len(rows) != 1 || rows[0].Proto != ProtoData {
		t.Errorf("without ALPN this should fall back to opaque data, got %#v", rows)
	}

	// With it, the frame decodes.
	withALPN := NewConn(3, "1.2.3.4:443", "")
	withALPN.SetALPN("h2")
	rows = withALPN.Feed(false, settingsFrame, now)
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	if rows[0].Proto != ProtoH2 {
		t.Fatalf("proto = %q, want h2", rows[0].Proto)
	}
	if got := rows[0].Detail.(*H2Message).Frame; got != "SETTINGS" {
		t.Errorf("frame = %q", got)
	}
}

func TestH2FrameTypesAndFlags(t *testing.T) {
	c := NewConn(4, "1.2.3.4:443", "")
	c.SetALPN("h2")
	now := time.Now()

	var body []byte
	body = binary.BigEndian.AppendUint32(nil, 7)    // lastStreamId
	body = binary.BigEndian.AppendUint32(body, 0x2) // INTERNAL_ERROR
	body = append(body, "shutting down"...)

	frames := [][]byte{
		h2Frame(h2Headers, 0x4|0x1, 1, []byte{0x82, 0x86, 0x84}), // END_HEADERS|END_STREAM
		h2Frame(h2Data, 0x1, 1, []byte("hello h2")),
		h2Frame(h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, 32768)),
		h2Frame(h2RSTStream, 0, 3, binary.BigEndian.AppendUint32(nil, 0x8)), // CANCEL
		h2Frame(h2GoAway, 0, 0, body),
	}

	var all []byte
	for _, f := range frames {
		all = append(all, f...)
	}
	rows := c.Feed(false, all, now)
	if len(rows) != len(frames) {
		t.Fatalf("expected %d rows, got %d", len(frames), len(rows))
	}

	h := rows[0].Detail.(*H2Message)
	if h.Frame != "HEADERS" || h.StreamID != 1 {
		t.Errorf("row 0 = %s stream=%d", h.Frame, h.StreamID)
	}
	if strings.Join(h.Flags, ",") != "END_STREAM,END_HEADERS" {
		t.Errorf("flags = %v", h.Flags)
	}
	// 0x82, 0x86, 0x84 are indexed static-table entries 2, 6 and 4.
	if h.HeaderError != "" {
		t.Fatalf("HPACK failed on indexed fields: %s", h.HeaderError)
	}
	want := []Header{
		{":method", "GET"},
		{":scheme", "http"},
		{":path", "/"},
	}
	if len(h.Headers) != len(want) {
		t.Fatalf("decoded %d headers, want %d: %+v", len(h.Headers), len(want), h.Headers)
	}
	for i := range want {
		if h.Headers[i] != want[i] {
			t.Errorf("header %d = %+v, want %+v", i, h.Headers[i], want[i])
		}
	}
	if !strings.Contains(rows[0].Summary, "GET /") {
		t.Errorf("summary = %q, want the method and path inline", rows[0].Summary)
	}

	d := rows[1].Detail.(*H2Message)
	if d.Frame != "DATA" || string(d.Payload) != "hello h2" {
		t.Errorf("row 1 = %s payload=%q", d.Frame, d.Payload)
	}

	if !strings.Contains(rows[2].Summary, "increment=32768") {
		t.Errorf("WINDOW_UPDATE summary = %q", rows[2].Summary)
	}
	if !strings.Contains(rows[3].Summary, "CANCEL") {
		t.Errorf("RST_STREAM summary = %q", rows[3].Summary)
	}

	g := rows[4].Detail.(*H2Message)
	gf := map[string]string{}
	for _, f := range g.Fields {
		gf[f.Name] = f.Value
	}
	if gf["lastStreamId"] != "7" || !strings.Contains(gf["error"], "INTERNAL_ERROR") {
		t.Errorf("GOAWAY fields = %v", gf)
	}
	if gf["debug"] != "shutting down" {
		t.Errorf("GOAWAY debug = %q", gf["debug"])
	}
}

// A frame split across records must wait, like every other protocol here.
func TestH2PartialFrameWaits(t *testing.T) {
	c := NewConn(5, "1.2.3.4:443", "")
	c.SetALPN("h2")
	now := time.Now()

	f := h2Frame(h2Data, 0, 1, []byte("0123456789"))
	if rows := c.Feed(false, f[:5], now); len(rows) != 0 {
		t.Fatalf("partial frame emitted %d rows", len(rows))
	}
	rows := c.Feed(false, f[5:], now)
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	if p := string(rows[0].Detail.(*H2Message).Payload); p != "0123456789" {
		t.Errorf("payload = %q", p)
	}
}

// A header block spanning CONTINUATION frames must decode as one unit and
// produce one row. HPACK cannot decode a partial block, so emitting per frame
// would both lie about the structure and corrupt the dynamic table.
func TestH2ContinuationAssembly(t *testing.T) {
	c := NewConn(6, "1.2.3.4:443", "")
	c.SetALPN("h2")
	now := time.Now()

	var block []byte
	block = hpackIndexed(block, 2)                                     // :method GET
	block = hpackLiteralIndexed(block, "x-one", "first value", false)  // into table
	block = hpackLiteralIndexed(block, "x-two", "second value", false) // into table

	// Split the block across three frames, none of which is valid HPACK alone.
	a, b, d := block[:4], block[4:12], block[12:]

	rows := c.Feed(true, h2Frame(h2Headers, 0, 1, a), now)
	if len(rows) != 0 {
		t.Fatalf("HEADERS without END_HEADERS emitted %d rows", len(rows))
	}
	rows = c.Feed(true, h2Frame(h2Continuation, 0, 1, b), now)
	if len(rows) != 0 {
		t.Fatalf("interior CONTINUATION emitted %d rows", len(rows))
	}
	rows = c.Feed(true, h2Frame(h2Continuation, 0x4, 1, d), now)
	if len(rows) != 1 {
		t.Fatalf("expected one row once END_HEADERS arrived, got %d", len(rows))
	}

	hm := rows[0].Detail.(*H2Message)
	if hm.HeaderError != "" {
		t.Fatalf("HPACK failed on the reassembled block: %s", hm.HeaderError)
	}
	assertHeaders(t, "continuation", hm.Headers, []Header{
		{":method", "GET"},
		{"x-one", "first value"},
		{"x-two", "second value"},
	})
}

// PADDED and PRIORITY add bytes around the header block. Failing to strip them
// feeds junk to HPACK, which then desynchronises the whole connection.
func TestH2StripsPaddingAndPriority(t *testing.T) {
	now := time.Now()
	block := hpackIndexed(nil, 2) // :method GET

	t.Run("padded", func(t *testing.T) {
		c := NewConn(7, "1.2.3.4:443", "")
		c.SetALPN("h2")
		body := append([]byte{4}, block...)         // pad length 4
		body = append(body, 0x00, 0x00, 0x00, 0x00) // the padding itself
		rows := c.Feed(true, h2Frame(h2Headers, 0x4|0x8, 1, body), now)
		if len(rows) != 1 {
			t.Fatalf("expected one row, got %d", len(rows))
		}
		hm := rows[0].Detail.(*H2Message)
		if hm.HeaderError != "" {
			t.Fatalf("padding was not stripped: %s", hm.HeaderError)
		}
		assertHeaders(t, "padded", hm.Headers, []Header{{":method", "GET"}})
	})

	t.Run("priority", func(t *testing.T) {
		c := NewConn(8, "1.2.3.4:443", "")
		c.SetALPN("h2")
		body := append([]byte{0, 0, 0, 3, 16}, block...) // dependency + weight
		rows := c.Feed(true, h2Frame(h2Headers, 0x4|0x20, 1, body), now)
		if len(rows) != 1 {
			t.Fatalf("expected one row, got %d", len(rows))
		}
		hm := rows[0].Detail.(*H2Message)
		if hm.HeaderError != "" {
			t.Fatalf("priority fields were not stripped: %s", hm.HeaderError)
		}
		assertHeaders(t, "priority", hm.Headers, []Header{{":method", "GET"}})
	})

	t.Run("push promise", func(t *testing.T) {
		c := NewConn(9, "1.2.3.4:443", "")
		c.SetALPN("h2")
		body := append([]byte{0, 0, 0, 2}, block...) // promised stream 2
		rows := c.Feed(false, h2Frame(h2PushPromise, 0x4, 1, body), now)
		if len(rows) != 1 {
			t.Fatalf("expected one row, got %d", len(rows))
		}
		hm := rows[0].Detail.(*H2Message)
		if hm.HeaderError != "" {
			t.Fatalf("promised stream id was not stripped: %s", hm.HeaderError)
		}
		if hm.PromisedStreamID != 2 {
			t.Errorf("promisedStreamId = %d, want 2", hm.PromisedStreamID)
		}
		assertHeaders(t, "push promise", hm.Headers, []Header{{":method", "GET"}})
	})
}

// The dynamic table is per direction. Sharing one between them would decode
// request indexes against response entries.
func TestH2DirectionsHaveSeparateTables(t *testing.T) {
	c := NewConn(10, "1.2.3.4:443", "")
	c.SetALPN("h2")
	now := time.Now()

	// Outbound adds one entry, so dynamic index 62 exists on that side only.
	out := hpackLiteralIndexed(nil, "x-req", "req value", false)
	c.Feed(true, h2Frame(h2Headers, 0x4, 1, out), now)

	// Inbound referencing index 62 must fail, because its own table is empty.
	rows := c.Feed(false, h2Frame(h2Headers, 0x4, 1, hpackIndexed(nil, 62)), now)
	if len(rows) != 1 {
		t.Fatalf("expected one row, got %d", len(rows))
	}
	if hm := rows[0].Detail.(*H2Message); hm.HeaderError == "" {
		t.Errorf("inbound resolved an index from the outbound table: %+v", hm.Headers)
	}
}
