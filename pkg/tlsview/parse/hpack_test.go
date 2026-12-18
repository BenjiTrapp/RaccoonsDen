package parse

import "testing"

// RFC 7541 appendix C.3 walks three requests over one connection, exercising
// exactly the property that makes HPACK unforgiving: each block depends on the
// dynamic table the previous ones built.
func TestHPACKRequestSequenceFromRFC(t *testing.T) {
	d := newHPACKDecoder()

	// C.3.1
	b1 := []byte{0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
		0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d}
	got, err := d.Decode(b1)
	if err != nil {
		t.Fatalf("block 1: %v", err)
	}
	assertHeaders(t, "block 1", got, []Header{
		{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
		{":authority", "www.example.com"},
	})
	if d.size != 57 {
		t.Errorf("block 1: table size = %d, want 57", d.size)
	}

	// C.3.2: :authority now resolves from the dynamic table, which only works
	// if block 1 populated it.
	b2 := []byte{0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63,
		0x61, 0x63, 0x68, 0x65}
	got, err = d.Decode(b2)
	if err != nil {
		t.Fatalf("block 2: %v", err)
	}
	assertHeaders(t, "block 2", got, []Header{
		{":method", "GET"}, {":scheme", "http"}, {":path", "/"},
		{":authority", "www.example.com"}, {"cache-control", "no-cache"},
	})
	if d.size != 110 {
		t.Errorf("block 2: table size = %d, want 110", d.size)
	}

	// C.3.3
	b3 := []byte{0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 0x63, 0x75, 0x73, 0x74,
		0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79, 0x0c, 0x63, 0x75, 0x73, 0x74,
		0x6f, 0x6d, 0x2d, 0x76, 0x61, 0x6c, 0x75, 0x65}
	got, err = d.Decode(b3)
	if err != nil {
		t.Fatalf("block 3: %v", err)
	}
	assertHeaders(t, "block 3", got, []Header{
		{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"},
		{":authority", "www.example.com"}, {"custom-key", "custom-value"},
	})
	if d.size != 164 {
		t.Errorf("block 3: table size = %d, want 164", d.size)
	}
}

// RFC 7541 appendix C.6: Huffman-coded responses with a 256-byte table, so an
// eviction happens. Wrong eviction order shows up here as garbage.
func TestHPACKResponseSequenceWithEviction(t *testing.T) {
	d := newHPACKDecoder()
	d.maxSize = 256

	b1 := []byte{0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a,
		0x4b, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44,
		0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6,
		0x2d, 0x1b, 0xff, 0x6e, 0x91, 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63,
		0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3}
	got, err := d.Decode(b1)
	if err != nil {
		t.Fatalf("response 1: %v", err)
	}
	assertHeaders(t, "response 1", got, []Header{
		{":status", "302"},
		{"cache-control", "private"},
		{"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
		{"location", "https://www.example.com"},
	})

	b2 := []byte{0x48, 0x83, 0x64, 0x0e, 0xff, 0xc1, 0xc0, 0xbf}
	got, err = d.Decode(b2)
	if err != nil {
		t.Fatalf("response 2: %v", err)
	}
	assertHeaders(t, "response 2", got, []Header{
		{":status", "307"},
		{"cache-control", "private"},
		{"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
		{"location", "https://www.example.com"},
	})

	b3 := []byte{0x88, 0xc1, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54,
		0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0,
		0x84, 0xa6, 0x2d, 0x1b, 0xff, 0xc0, 0x5a, 0x83, 0x9b, 0xd9, 0xab,
		0x77, 0xad, 0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7, 0xb3,
		0x35, 0xdf, 0xdf, 0xcd, 0x5b, 0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08,
		0x7f, 0x36, 0x72, 0xc1, 0xab, 0x27, 0x0f, 0xb5, 0x29, 0x1f, 0x95,
		0x87, 0x31, 0x60, 0x65, 0xc0, 0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06,
		0x3d, 0x50, 0x07}
	got, err = d.Decode(b3)
	if err != nil {
		t.Fatalf("response 3: %v", err)
	}
	assertHeaders(t, "response 3", got, []Header{
		{":status", "200"},
		{"cache-control", "private"},
		{"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
		{"location", "https://www.example.com"},
		{"content-encoding", "gzip"},
		{"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
	})
	if d.size > d.maxSize {
		t.Errorf("table size %d exceeds the cap %d", d.size, d.maxSize)
	}
}

// Literals without indexing must not grow the table; that would shift every
// index in later blocks.
func TestHPACKNeverIndexedDoesNotGrowTable(t *testing.T) {
	d := newHPACKDecoder()
	if _, err := d.Decode(hpackLiteralNoIndex(nil, "x-trace", "abc123", false)); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if d.size != 0 || len(d.dyn) != 0 {
		t.Errorf("table grew to %d bytes, %d entries", d.size, len(d.dyn))
	}
}

func TestHPACKTableSizeUpdateEvicts(t *testing.T) {
	d := newHPACKDecoder()

	var b []byte
	b = hpackLiteralIndexed(b, "a-header", "some value here", false)
	b = hpackLiteralIndexed(b, "b-header", "another value", false)
	if _, err := d.Decode(b); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(d.dyn) != 2 {
		t.Fatalf("expected 2 dynamic entries, got %d", len(d.dyn))
	}

	if _, err := d.Decode(hpackTableSizeUpdate(nil, 0)); err != nil {
		t.Fatalf("size update: %v", err)
	}
	if len(d.dyn) != 0 || d.size != 0 {
		t.Errorf("after shrinking to 0: %d entries, %d bytes", len(d.dyn), d.size)
	}
}

// A bad index must latch the decoder: HPACK state carries forward, so every
// later block would otherwise decode into invented headers.
func TestHPACKBadIndexLatchesDecoder(t *testing.T) {
	d := newHPACKDecoder()

	if _, err := d.Decode(hpackIndexed(nil, 99)); err == nil {
		t.Fatal("an out-of-range index was accepted")
	}
	if !d.broken {
		t.Error("decoder was not marked broken")
	}
	if _, err := d.Decode([]byte{0x82}); err == nil {
		t.Error("decoding continued after a desync")
	}
}

func TestHPACKRejectsIndexZero(t *testing.T) {
	d := newHPACKDecoder()
	if _, err := d.Decode([]byte{0x80}); err == nil {
		t.Error("indexed field 0 was accepted; it is reserved")
	}
}

func TestHPACKHuffmanLiterals(t *testing.T) {
	d := newHPACKDecoder()

	var b []byte
	b = hpackLiteralIndexed(b, "user-agent", "Mozilla/5.0 (X11; Linux x86_64)", true)
	b = hpackLiteralIndexedName(b, 31, "text/html; charset=utf-8", true)

	got, err := d.Decode(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertHeaders(t, "huffman literals", got, []Header{
		{"user-agent", "Mozilla/5.0 (X11; Linux x86_64)"},
		{"content-type", "text/html; charset=utf-8"},
	})
}

func assertHeaders(t *testing.T, label string, got, want []Header) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d headers, want %d\n got %+v\nwant %+v",
			label, len(got), len(want), got, want)
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: header %d = %+v, want %+v", label, i, got[i], want[i])
		}
	}
}
