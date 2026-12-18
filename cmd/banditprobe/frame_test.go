package main

// Tests for the length-prefixed framing.
//
// The first test is the one that matters: it asserts that this program can read
// what this program writes. It cannot, before the fix — process() returns nil in
// four places to mean "nothing to send", both framed planes turned that into a
// 4-byte zero-length header, and readFramed in the same file refuses a zero
// length. A peer with nothing queued for it therefore received a transport
// error instead of silence, while process()'s own comment claimed the planes
// "cannot drift".
//
// There is no network and no handler here on purpose: the fault was in the
// contract between two functions, so that is what is pinned.

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// readFramedFrom lets the reader be exercised without a socket, by handing it
// one half of a net.Pipe.
func roundTrip(t *testing.T, payload []byte) ([]byte, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	go func() {
		if enc := frameReply(payload); enc != nil {
			_, _ = a.Write(enc)
		}
		_ = a.Close()
	}()
	return readFramed(b)
}

// THE CENTRAL ASSERTION. Everything the writer emits, the reader must accept.
func TestWhatIsWrittenCanBeRead(t *testing.T) {
	cases := [][]byte{
		[]byte("x"),
		[]byte("a DOWN frame"),
		bytes.Repeat([]byte{0xAB}, 1024),
		bytes.Repeat([]byte{0}, 4096), // all-zero body, not a zero LENGTH
		bytes.Repeat([]byte{0xFF}, 1<<20),
	}
	for _, p := range cases {
		got, err := roundTrip(t, p)
		if err != nil {
			t.Errorf("payload of %d bytes: %v — the writer produced something this "+
				"program cannot read", len(p), err)
			continue
		}
		if !bytes.Equal(got, p) {
			t.Errorf("payload of %d bytes came back as %d", len(p), len(got))
		}
	}
}

// "Nothing to send" must put NOTHING on the wire. A zero-length header would be
// unreadable, so the peer has to see a clean EOF instead.
func TestNothingToSendWritesNothing(t *testing.T) {
	for _, empty := range [][]byte{nil, {}} {
		if got := frameReply(empty); got != nil {
			t.Errorf("frameReply(%v) = %v, want nil: a zero-length frame is exactly what "+
				"readFramed refuses, so it must never be written", empty, got)
		}
	}
	// And the peer's read ends cleanly rather than with a framing complaint.
	_, err := roundTrip(t, nil)
	if err == nil {
		t.Fatal("reading after no reply succeeded; expected EOF")
	}
	if strings.Contains(err.Error(), "out of range") {
		t.Errorf("the peer got a FRAMING error (%v) for an ordinary empty reply; that is "+
			"the bug this test exists for — it must be a plain EOF", err)
	}
	if err != io.EOF && !strings.Contains(err.Error(), "EOF") {
		t.Errorf("err = %v, want EOF", err)
	}
}

// writeFramed must refuse an empty frame rather than emit an unreadable one.
// Refusing makes the caller decide, which is how the planes stopped drifting.
func TestWriteFramedRefusesAnEmptyFrame(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// Drain the far end. net.Pipe is unbuffered, so without a reader a write
	// blocks — and a test that fails by hanging for the whole timeout reports a
	// goroutine dump instead of a reason. Found by falsifying this very test:
	// removing the refusal made it fail after 30s instead of immediately.
	go func() { _, _ = io.Copy(io.Discard, b) }()

	done := make(chan error, 1)
	go func() { done <- writeFramed(a, nil) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("writeFramed neither returned nor refused within 5s")
	}
	if err == nil {
		t.Fatal("writeFramed accepted an empty frame; it would put a zero length on the " +
			"wire that readFramed refuses")
	}
	if !strings.Contains(err.Error(), "unreadable by the peer") {
		t.Errorf("refusal %q does not explain the consequence", err)
	}
}

// The reader's limits, which protect against a hostile or desynchronised peer:
// a declared length is an allocation request, so it is bounded, and a zero is
// refused because it carries no frame.
func TestReadFramedBoundsADeclaredLength(t *testing.T) {
	read := func(hdr []byte, body []byte) error {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		go func() {
			_, _ = a.Write(hdr)
			if len(body) > 0 {
				_, _ = a.Write(body)
			}
			_ = a.Close()
		}()
		_, err := readFramed(b)
		return err
	}

	// Zero: refused.
	if err := read([]byte{0, 0, 0, 0}, nil); err == nil ||
		!strings.Contains(err.Error(), "out of range") {
		t.Errorf("zero length gave %v, want an out-of-range refusal", err)
	}
	// One byte over the cap: refused WITHOUT allocating it.
	over := 1<<20 + 1
	hdr := []byte{byte(over), byte(over >> 8), byte(over >> 16), byte(over >> 24)}
	if err := read(hdr, nil); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("length %d gave %v, want an out-of-range refusal — a declared length is "+
			"an allocation request from an untrusted peer", over, err)
	}
	// The maximum claimed length with no body must fail on the READ, not hang
	// or succeed: a peer that lies about its length gets an error.
	maxLen := 1 << 20
	hdr = []byte{byte(maxLen), byte(maxLen >> 8), byte(maxLen >> 16), byte(maxLen >> 24)}
	if err := read(hdr, []byte("short")); err == nil {
		t.Error("a frame that declared 1 MiB and sent 5 bytes was accepted")
	}
	// A truncated header is an error, not a zero-length frame.
	if err := read([]byte{1, 0}, nil); err == nil {
		t.Error("a 2-byte header was accepted")
	}
}

// The header is little-endian, and the test states it independently of the
// implementation so a byte-order change cannot pass silently.
func TestFrameHeaderIsLittleEndian(t *testing.T) {
	payload := bytes.Repeat([]byte{7}, 0x010203)
	enc := frameReply(payload)
	if len(enc) != 4+len(payload) {
		t.Fatalf("encoded length %d, want %d", len(enc), 4+len(payload))
	}
	want := []byte{0x03, 0x02, 0x01, 0x00}
	if !bytes.Equal(enc[:4], want) {
		t.Errorf("header = %v, want %v (little-endian)", enc[:4], want)
	}
}
