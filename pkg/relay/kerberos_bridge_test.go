package relay

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeKrbTarget records the token it was asked to relay and returns a preset err.
type fakeKrbTarget struct {
	mu     sync.Mutex
	token  []byte
	closed bool
	err    error
}

func (f *fakeKrbTarget) RelayAPReq(tok []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token = append([]byte{}, tok...)
	return f.err
}
func (f *fakeKrbTarget) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func buildKrbFrame(spn string, token []byte) []byte {
	out := append([]byte{}, krbFrameMagic...)
	out = append(out, krbFrameVersion)
	var s [2]byte
	binary.BigEndian.PutUint16(s[:], uint16(len(spn)))
	out = append(out, s[0], s[1])
	out = append(out, []byte(spn)...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(token)))
	out = append(out, l[:]...)
	return append(out, token...)
}

func TestReadKrbFrameRoundTrip(t *testing.T) {
	tok := []byte{0x6e, 0x04, 0xde, 0xad, 0xbe, 0xef}
	frame := buildKrbFrame("cifs/dc01.corp.local", tok)
	capt, err := readKrbFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("readKrbFrame: %v", err)
	}
	if capt.SPN != "cifs/dc01.corp.local" {
		t.Fatalf("SPN = %q", capt.SPN)
	}
	if !bytes.Equal(capt.Token, tok) {
		t.Fatalf("token mismatch")
	}
}

func TestReadKrbFrameRejectsBadMagicAndZeroToken(t *testing.T) {
	if _, err := readKrbFrame(bytes.NewReader([]byte("XXXX\x01"))); err == nil {
		t.Fatalf("expected bad-magic error")
	}
	if _, err := readKrbFrame(bytes.NewReader(buildKrbFrame("x", nil))); err == nil {
		t.Fatalf("expected zero-token error")
	}
}

func TestKerberosBridgeEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	target := &fakeKrbTarget{}
	var factoryCalls int
	var mu sync.Mutex
	b := NewKerberosBridge(ln, func() (KerberosTarget, error) {
		mu.Lock()
		factoryCalls++
		mu.Unlock()
		return target, nil
	}, nil)
	go b.Serve()
	defer b.Close()

	tok := gssKerberosAPReq(fakeAPReq())
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildKrbFrame("host/dc01", tok)); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	// Read the status frame the bridge writes back.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 7)
	if _, err := readFull(conn, hdr); err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !bytes.Equal(hdr[:4], krbStatusMagic) {
		t.Fatalf("status magic = %q", hdr[:4])
	}
	if hdr[4] != 0x00 {
		t.Fatalf("status = %d, want 0 (ok)", hdr[4])
	}

	// The target must have received exactly the token we sent.
	target.mu.Lock()
	defer target.mu.Unlock()
	if !bytes.Equal(target.token, tok) {
		t.Fatalf("target did not receive the captured token")
	}
	if !target.closed {
		t.Fatalf("target not closed after one-shot relay")
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	got := 0
	for got < len(b) {
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}
