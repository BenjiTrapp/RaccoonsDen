package capmod_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"internal/sync-mesh/pkg/capmod"
)

func TestFrameRoundTrip(t *testing.T) {
	for name, body := range map[string][]byte{
		"empty":           {},
		"one byte":        {0x7f},
		"exactly the cap": bytes.Repeat([]byte{0xa5}, capmod.MaxFrame),
	} {
		var buf bytes.Buffer
		if err := capmod.WriteFrame(&buf, body); err != nil {
			t.Fatalf("%s: write failed: %v", name, err)
		}
		got, err := capmod.ReadFrame(&buf)
		if err != nil {
			t.Fatalf("%s: a frame we just wrote could not be read back: %v", name, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: round trip changed the payload (%d bytes in, %d out); a module would be corrupted in transit", name, len(body), len(got))
		}
		if buf.Len() != 0 {
			t.Fatalf("%s: %d bytes left after one frame; the next frame on the stream would be misparsed", name, buf.Len())
		}
	}
}

func TestFrameWireShapeMatchesProtocol(t *testing.T) {
	var buf bytes.Buffer
	if err := capmod.WriteFrame(&buf, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("wire bytes %x, want %x: a different prefix width or endianness than pkg/protocol would be a second, incompatible framing", buf.Bytes(), want)
	}
}

func TestFramesAreSelfDelimiting(t *testing.T) {
	var buf bytes.Buffer
	for _, b := range [][]byte{[]byte("one"), {}, []byte("three")} {
		if err := capmod.WriteFrame(&buf, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"one", "", "three"} {
		got, err := capmod.ReadFrame(&buf)
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q: back-to-back frames must not bleed into each other", got, err, want)
		}
	}
}

func TestWriteRefusesOversize(t *testing.T) {
	var buf bytes.Buffer
	err := capmod.WriteFrame(&buf, make([]byte, capmod.MaxFrame+1))
	if !errors.Is(err, capmod.ErrFrameTooLarge) {
		t.Fatalf("oversize write returned %v; a frame no reader will accept was sent", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("%d bytes written before the size refusal; the peer would see a torn frame", buf.Len())
	}
}

// allocatedBy reports the bytes the heap handed out while ReadFrame consumed
// hdr (header only, no body) `runs` times, and the error from the last run.
// Bytes, not allocation counts: "allocate the claimed length, then check" adds
// about one allocation, which a count threshold cannot tell from none.
func allocatedBy(hdr []byte, runs int) (uint64, error) {
	var before, after runtime.MemStats
	var err error
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		_, err = capmod.ReadFrame(bytes.NewReader(hdr))
	}
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

func header(n uint32) []byte {
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, n)
	return hdr
}

// slack is the total bytes we tolerate across all runs of a header-only read:
// a few hundred bytes of buffer and error text per run, and far below any
// claimed length (the smallest, MaxFrame+1, is 2 MiB per run).
const slack = 64 << 10

// Review Focus 2 — a declared length must not become an allocation.
func TestReadRefusesDeclaredOversizeWithoutAllocating(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(capmod.MaxFrame+1)) // header only, no body
	_, err := capmod.ReadFrame(&buf)
	if !errors.Is(err, capmod.ErrFrameTooLarge) {
		t.Fatalf("declared-oversize frame was not refused at the header: %v", err)
	}
	got, err := allocatedBy(header(capmod.MaxFrame+1), 4)
	if !errors.Is(err, capmod.ErrFrameTooLarge) || got > slack {
		t.Fatalf("refusing a MaxFrame+1 header allocated %d bytes (err %v) over 4 runs, limit %d; the claimed length is being allocated before the cap check, so a peer can exhaust memory with headers alone", got, err, slack)
	}
}

// The refusal above is only meaningful if it is cheap: a hostile 4 GiB header
// must cost no more than the header read, and a header at the cap with no body
// must not cost the cap.
func TestHostileHeadersDoNotAllocateTheClaimedLength(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim uint32
		want  error
	}{
		{"just over the cap", capmod.MaxFrame + 1, capmod.ErrFrameTooLarge},
		{"high bit set", 0x80000000, capmod.ErrFrameTooLarge},
		{"4 GiB", 0xffffffff, capmod.ErrFrameTooLarge},
		{"exactly the cap, no body", capmod.MaxFrame, capmod.ErrShortFrame},
	} {
		got, err := allocatedBy(header(tc.claim), 4)
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: returned %v, want %v", tc.name, err, tc.want)
		}
		if got > slack {
			t.Fatalf("%s: header claiming %d bytes caused %d bytes of allocation over 4 runs (limit %d); the claimed length is being acted on, so a peer that sends only headers can exhaust memory", tc.name, tc.claim, got, slack)
		}
	}
}

func TestReadShortBody(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(100))
	buf.Write(make([]byte, 10))
	_, err := capmod.ReadFrame(&buf)
	if !errors.Is(err, capmod.ErrShortFrame) {
		t.Fatalf("truncated body returned %v; a partial module would be treated as a whole one", err)
	}
}

func TestReadShortHeader(t *testing.T) {
	_, err := capmod.ReadFrame(bytes.NewReader([]byte{0, 0}))
	if !errors.Is(err, capmod.ErrShortFrame) {
		t.Fatalf("2-byte header returned %v, want ErrShortFrame", err)
	}
}

// A clean end of stream between frames is how a peer says "done"; it must stay
// distinguishable from a frame that was cut off.
func TestReadCleanEOFIsEOF(t *testing.T) {
	_, err := capmod.ReadFrame(bytes.NewReader(nil))
	if err != io.EOF {
		t.Fatalf("empty stream returned %v, want io.EOF; the caller cannot tell 'finished' from 'truncated'", err)
	}
}

// errAfter yields data, then fails with err instead of io.EOF — the shape a
// pipe or TLS stream takes when it is cut off.
type errAfter struct {
	data []byte
	err  error
}

func (e *errAfter) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	return n, nil
}

// Header and body must classify an early end the same way; callers test for
// ErrShortFrame and would miss a raw io.ErrUnexpectedEOF.
func TestReadClassifiesUnexpectedEOFAsShortFrame(t *testing.T) {
	body := append(header(100), make([]byte, 10)...)
	for name, src := range map[string]io.Reader{
		"mid-body, ErrUnexpectedEOF":   &errAfter{body, io.ErrUnexpectedEOF},
		"mid-body, EOF":                &errAfter{body, io.EOF},
		"mid-header, ErrUnexpectedEOF": &errAfter{[]byte{0, 0}, io.ErrUnexpectedEOF},
	} {
		_, err := capmod.ReadFrame(src)
		if !errors.Is(err, capmod.ErrShortFrame) {
			t.Fatalf("%s: returned %v, want ErrShortFrame; a caller checking for truncation would treat a cut-off module as a transport fault", name, err)
		}
	}
	other := errors.New("boom")
	if _, err := capmod.ReadFrame(&errAfter{body, other}); errors.Is(err, capmod.ErrShortFrame) || !errors.Is(err, other) {
		t.Fatalf("a real transport error was returned as %v; it must pass through, not be relabelled as truncation", err)
	}
}

// An empty frame is valid, so it must complete on a synchronous pipe: a
// zero-byte body Write blocks on net.Pipe until a reader arrives, and none will.
func TestEmptyFrameCompletesOnASynchronousPipe(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	done := make(chan error, 1)
	go func() { done <- capmod.WriteFrame(c, nil) }()
	got, err := capmod.ReadFrame(s)
	if err != nil || len(got) != 0 {
		t.Fatalf("read (%q, %v)", got, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WriteFrame of an empty body hung on net.Pipe; an operator-signed empty payload could never be sent to a module")
	}
}
