package vncview

// Tests for what the RFB peer is allowed to make this process do.
//
// THE THREAT MODEL IS THE POINT. The controller is the RFB *client*, and in the
// default connect (reverse VNC) mode it opens a TCP listener on all interfaces
// and accepts the first inbound connection with security type "None" and no
// peer check. So "the server" is whoever reaches that port during its lifetime,
// not necessarily the rascal that was dispatched. Every length that peer
// declares is an allocation request against the operator's own console.
//
// Three of them were unbounded:
//
//	security-failure reason  make([]byte, u32)   up to 4 GiB
//	ServerInit desktop name  make([]byte, u32)   up to 4 GiB
//	per-rectangle pixels     make([]byte, w*h*4) up to 17 GB, 65535 times
//
// The framebuffer geometry was already capped at 8192x8192; the rectangles
// inside it were not.

import (
	"bytes"
	"encoding/binary"
	"image"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// scriptConn is a net.Conn that reads from a fixed script and swallows writes.
//
// net.Pipe was the first attempt and it does not fit: handshake() WRITES as it
// goes (it echoes the protocol version and selects the security type), so the
// far end has to be drained — but it must also reach EOF once the script runs
// out, and net.Pipe has no half-close. The result was every handshake test
// failing with "read/write on closed pipe", which says nothing about the
// property under test. A deterministic fake removes the timing from the test
// entirely.
type scriptConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *scriptConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *scriptConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *scriptConn) Close() error                     { return nil }
func (c *scriptConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (c *scriptConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (c *scriptConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptConn) SetWriteDeadline(time.Time) error { return nil }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "script" }
func (fakeAddr) String() string  { return "script" }

// feed runs fn against a session reading the given bytes. A reader that asks
// for more than the script holds sees EOF, which is what a peer that hangs up
// looks like.
func feed(t *testing.T, script []byte, fn func(*vncSession) error) error {
	t.Helper()
	s := &vncSession{conn: &scriptConn{r: bytes.NewReader(script)}, done: make(chan struct{})}
	errCh := make(chan error, 1)
	go func() { errCh <- fn(s) }()
	select {
	case err := <-errCh:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the reader neither returned nor failed within 10s — it is probably " +
			"allocating, or waiting for bytes a hostile peer will never send")
		return nil
	}
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// allocatedBy returns how many bytes fn caused to be allocated.
//
// Needed because the first version of the reason-length test did NOT test the
// thing it claimed: `make([]byte, 0xFFFFFFFF)` SUCCEEDS on a 64-bit host, the
// subsequent short read truncates the slice, and the returned error is identical
// with and without the cap. Removing the cap left the test green. The harm is
// the allocation, so the allocation is what has to be measured.
//
// TotalAlloc is cumulative and monotonic, so a GC in the middle cannot make this
// read low.
func allocatedBy(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A reject message claiming 4 GiB must not BE allocated — measured, not inferred
// from the output, which looks the same either way.
func TestSecurityFailureReasonLengthIsBounded(t *testing.T) {
	script := []byte("RFB 003.008\n")
	script = append(script, 0)                    // nsec = 0 → failure
	script = append(script, u32(0xFFFFFFFF)...)   // 4 GiB reason
	script = append(script, []byte("go away")...) // ...but only 7 bytes follow

	var err error
	used := allocatedBy(func() { err = feed(t, script, (*vncSession).handshake) })

	const budget = 16 << 20 // generous: the capped buffer is 4 KiB
	if used > budget {
		t.Errorf("the handshake allocated %.1f MiB for a reject message that declared "+
			"4 GiB and sent 7 bytes; the declared length must be capped before the "+
			"buffer is made", float64(used)/(1<<20))
	}
	if err == nil {
		t.Fatal("a rejecting server was accepted")
	}
	if !strings.Contains(err.Error(), "go away") {
		t.Errorf("err = %v, want the reason the server actually sent", err)
	}
	// It must not report an unreadable reason: 7 bytes DID arrive, and the old
	// code would have padded the rest with NULs.
	if strings.Contains(err.Error(), "\x00") {
		t.Errorf("err = %q contains NUL padding from the unsent tail", err)
	}
}

// Control bytes in a peer-supplied reject message must not reach a log line or
// a terminal intact. The browser escapes it; a terminal does not.
func TestRejectReasonIsSanitised(t *testing.T) {
	nasty := "bad\x1b[2Jthing\nnext\x07"
	script := []byte("RFB 003.008\n")
	script = append(script, 0)
	script = append(script, u32(uint32(len(nasty)))...)
	script = append(script, []byte(nasty)...)

	err := feed(t, script, (*vncSession).handshake)
	if err == nil {
		t.Fatal("expected a rejection")
	}
	for _, bad := range []string{"\x1b", "\x07", "\n"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("err = %q still carries the control byte %q", err, bad)
		}
	}
	if !strings.Contains(err.Error(), "thing") {
		t.Errorf("err = %q lost the readable part of the message", err)
	}
}

// The desktop name is read and discarded, so it never needed a buffer. An
// absurd length must be refused by name rather than allocated.
func TestAbsurdDesktopNameLengthIsRefused(t *testing.T) {
	// Walk the handshake far enough to reach ServerInit.
	script := []byte("RFB 003.008\n")
	script = append(script, 1, 1)      // one security type: None
	script = append(script, u32(0)...) // SecurityResult: OK
	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init[0:2], 1024) // width
	binary.BigEndian.PutUint16(init[2:4], 768)  // height
	binary.BigEndian.PutUint32(init[20:24], 0xFFFFFFFF)
	script = append(script, init...)

	err := feed(t, script, (*vncSession).handshake)
	if err == nil {
		t.Fatal("a 4 GiB desktop-name length was accepted")
	}
	if !strings.Contains(err.Error(), "absurd desktop-name length") {
		t.Errorf("err = %v, want the refusal to name what it refused", err)
	}
}

// The geometry cap that already existed, pinned so it cannot be loosened
// quietly: it is what bounds s.img and, now, the rectangles too.
func TestFramebufferGeometryIsBounded(t *testing.T) {
	for _, g := range []struct{ w, h uint16 }{{0, 768}, {1024, 0}, {9000, 768}, {1024, 9000}} {
		script := []byte("RFB 003.008\n")
		script = append(script, 1, 1)
		script = append(script, u32(0)...)
		init := make([]byte, 24)
		binary.BigEndian.PutUint16(init[0:2], g.w)
		binary.BigEndian.PutUint16(init[2:4], g.h)
		script = append(script, init...)

		err := feed(t, script, (*vncSession).handshake)
		if err == nil || !strings.Contains(err.Error(), "bogus framebuffer geometry") {
			t.Errorf("geometry %dx%d gave %v, want a refusal", g.w, g.h, err)
		}
	}
}

// newSession returns a session with a negotiated framebuffer, ready for
// readFrame.
func newSession(t *testing.T, fbW, fbH int, script []byte) (*vncSession, func()) {
	t.Helper()
	s := &vncSession{
		conn: &scriptConn{r: bytes.NewReader(script)},
		fbW:  fbW, fbH: fbH,
		done: make(chan struct{}),
	}
	s.img = image.NewRGBA(image.Rect(0, 0, fbW, fbH))
	return s, func() {}
}

// rectUpdate builds a FramebufferUpdate with one Raw rectangle of the declared
// geometry, sending only payload bytes (so a lying length shows up as EOF
// rather than as a successful read).
func rectUpdate(x, y, w, h uint16, payload []byte) []byte {
	msg := []byte{0, 0}
	msg = append(msg, 0, 1) // one rectangle
	rh := make([]byte, 12)
	binary.BigEndian.PutUint16(rh[0:2], x)
	binary.BigEndian.PutUint16(rh[2:4], y)
	binary.BigEndian.PutUint16(rh[4:6], w)
	binary.BigEndian.PutUint16(rh[6:8], h)
	binary.BigEndian.PutUint32(rh[8:12], 0) // Raw
	msg = append(msg, rh...)
	return append(msg, payload...)
}

// THE CENTRAL ASSERTION. A rectangle larger than the negotiated framebuffer must
// be refused before its pixels are allocated. 65535x65535x4 is 17 GB, and the
// server may claim 65535 such rectangles in one update.
func TestAnOversizedRectangleIsRefusedNotAllocated(t *testing.T) {
	cases := []struct{ x, y, w, h uint16 }{
		{0, 0, 65535, 65535}, // the maximum lie
		{0, 0, 2000, 768},    // wider than the framebuffer
		{0, 0, 1024, 2000},   // taller
		{1000, 0, 100, 10},   // fits in size but runs off the right edge
		{0, 700, 10, 100},    // runs off the bottom
	}
	for _, c := range cases {
		s, done := newSession(t, 1024, 768, rectUpdate(c.x, c.y, c.w, c.h, nil))
		var err error
		used := allocatedBy(func() { _, err = s.readFrame() })

		// The buffer is made BEFORE the pixels are read, so an unbounded version
		// allocates first and only then discovers there is nothing to fill it
		// with. Measuring is the only way to see that: without the bound the
		// call still ends in an error, just 17 GB later.
		const budget = 16 << 20
		if used > budget {
			t.Errorf("rect %dx%d allocated %.1f MiB (declared %d pixel bytes) inside a "+
				"1024x768 framebuffer", c.w, c.h, float64(used)/(1<<20),
				int(c.w)*int(c.h)*4)
		}
		if err == nil {
			t.Errorf("rect %dx%d at %d,%d was accepted", c.w, c.h, c.x, c.y)
		} else if !strings.Contains(err.Error(), "outside the") {
			t.Errorf("rect %dx%d at %d,%d gave %v, want a geometry refusal",
				c.w, c.h, c.x, c.y, err)
		}
		done()
	}
}

// And a rectangle that DOES fit is still processed, so the bound did not break
// the ordinary path.
func TestAFittingRectangleIsBlittedAndEncoded(t *testing.T) {
	const w, h = 8, 4
	payload := bytes.Repeat([]byte{0x10, 0x20, 0x30, 0x00}, w*h) // BGRX
	s, done := newSession(t, 64, 32, rectUpdate(2, 1, w, h, payload))
	defer done()

	jpg, err := s.readFrame()
	if err != nil {
		t.Fatalf("a %dx%d rectangle inside a 64x32 framebuffer was refused: %v", w, h, err)
	}
	if len(jpg) == 0 {
		t.Fatal("no JPEG produced")
	}
	if !bytes.HasPrefix(jpg, []byte{0xFF, 0xD8}) {
		t.Errorf("output is not a JPEG (starts %x)", jpg[:2])
	}
	// The blit must have landed where it was told, and the channel order must be
	// BGRX→RGB rather than a straight copy.
	at := s.img.RGBAAt(2, 1)
	if at.R != 0x30 || at.G != 0x20 || at.B != 0x10 || at.A != 255 {
		t.Errorf("pixel at (2,1) = %+v, want R=0x30 G=0x20 B=0x10 A=255 (BGRX source)", at)
	}
	if untouched := s.img.RGBAAt(0, 0); untouched.A != 0 {
		t.Errorf("pixel outside the rectangle was written: %+v", untouched)
	}
}

// A server that declares a plausible rectangle and then sends fewer bytes must
// produce an error, not a half-filled frame presented as real.
func TestATruncatedRectangleIsAnError(t *testing.T) {
	s, done := newSession(t, 64, 32, rectUpdate(0, 0, 16, 16, []byte("short")))
	defer done()
	if _, err := s.readFrame(); err == nil {
		t.Error("a rectangle that declared 1024 bytes and sent 5 was accepted")
	}
}

// Non-Raw encodings are refused by name: the viewer only implements Raw, and
// silently treating an unknown encoding as Raw would read the wrong byte count
// and desynchronise the stream.
func TestOnlyRawEncodingIsAccepted(t *testing.T) {
	msg := []byte{0, 0, 0, 1}
	rh := make([]byte, 12)
	binary.BigEndian.PutUint16(rh[4:6], 16)
	binary.BigEndian.PutUint16(rh[6:8], 16)
	binary.BigEndian.PutUint32(rh[8:12], 5) // Hextile
	msg = append(msg, rh...)

	s, done := newSession(t, 64, 32, msg)
	defer done()
	_, err := s.readFrame()
	if err == nil || !strings.Contains(err.Error(), "unsupported encoding") {
		t.Errorf("err = %v, want an unsupported-encoding refusal", err)
	}
}

// A message type other than FramebufferUpdate must be refused rather than
// misparsed as one.
func TestUnexpectedServerMessageIsRefused(t *testing.T) {
	s, done := newSession(t, 64, 32, []byte{3, 0, 0, 0}) // ServerCutText
	defer done()
	_, err := s.readFrame()
	if err == nil || !strings.Contains(err.Error(), "unexpected server message type") {
		t.Errorf("err = %v, want a message-type refusal", err)
	}
}

// A zero-rectangle FramebufferUpdate means "nothing changed" and must produce
// NO frame. frameLoop always had the `jpg != nil` guard, but readFrame encoded
// and returned a picture unconditionally, so the guard never fired — and the
// BOF never sent an empty update anyway, because it answered every request with
// one full-screen rectangle regardless of the incremental flag. Both halves are
// fixed; this pins the client half.
func TestAnEmptyUpdateProducesNoFrame(t *testing.T) {
	empty := []byte{0, 0, 0, 0} // FramebufferUpdate, 0 rectangles

	// Before the client has anything to show, even an empty update must yield a
	// frame — otherwise the viewer stays blank waiting for motion.
	s, done := newSession(t, 64, 32, empty)
	defer done()
	first, err := s.readFrame()
	if err != nil {
		t.Fatalf("first empty update: %v", err)
	}
	if first == nil {
		t.Error("the FIRST update produced no frame; the viewer would show nothing " +
			"until something on the target moved")
	}

	// Once a frame has been sent, an empty update must cost nothing.
	s2, done2 := newSession(t, 64, 32, append(append([]byte{}, empty...), empty...))
	defer done2()
	s2.sentFrame = true
	for i := 0; i < 2; i++ {
		jpg, err := s2.readFrame()
		if err != nil {
			t.Fatalf("empty update %d: %v", i, err)
		}
		if jpg != nil {
			t.Errorf("empty update %d produced %d bytes; an idle desktop must not be "+
				"re-encoded and re-sent", i, len(jpg))
		}
	}
}

// A rectangle whose geometry is legal but whose size is zero is skipped, and on
// its own that must not count as a change either.
func TestZeroSizedRectanglesAreNotAChange(t *testing.T) {
	s, done := newSession(t, 64, 32, rectUpdate(0, 0, 0, 0, nil))
	defer done()
	s.sentFrame = true
	jpg, err := s.readFrame()
	if err != nil {
		t.Fatalf("zero-sized rectangle: %v", err)
	}
	if jpg != nil {
		t.Errorf("a 0x0 rectangle produced a %d-byte frame; nothing was blitted, so "+
			"nothing changed", len(jpg))
	}
}
