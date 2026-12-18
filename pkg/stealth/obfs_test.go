package stealth

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestObfsKeyDeterministic(t *testing.T) {
	k1 := ObfsKey("test-psk")
	k2 := ObfsKey("test-psk")
	if !bytes.Equal(k1, k2) {
		t.Fatal("ObfsKey not deterministic")
	}
}

func TestObfsKeyDomainSeparation(t *testing.T) {
	obfs := ObfsKey("same-key")
	knock := KnockKey("same-key")
	if bytes.Equal(obfs, knock) {
		t.Fatal("ObfsKey collides with KnockKey")
	}
}

func TestObfsRoundTrip(t *testing.T) {
	key := ObfsKey("test-roundtrip")
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 2)
	var serverConn net.Conn

	go func() {
		sc, err := WrapObfsServer(server, key)
		if err != nil {
			errCh <- err
			return
		}
		serverConn = sc
		errCh <- nil
	}()

	cc, err := WrapObfsClient(client, key)
	if err != nil {
		t.Fatalf("WrapObfsClient: %v", err)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("WrapObfsServer: %v", err)
	}

	msg := []byte("hello from client")
	go func() {
		cc.Write(msg)
	}()

	buf := make([]byte, 64)
	n, err := serverConn.Read(buf)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("got %q, want %q", buf[:n], msg)
	}

	reply := []byte("hello from server")
	go func() {
		serverConn.Write(reply)
	}()

	n, err = cc.Read(buf)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("got %q, want %q", buf[:n], reply)
	}
}

func TestObfsLargePayload(t *testing.T) {
	key := ObfsKey("large-payload")
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payload := make([]byte, 64*1024)
	rand.Read(payload)

	errCh := make(chan error, 1)
	var serverConn net.Conn

	go func() {
		sc, err := WrapObfsServer(server, key)
		if err != nil {
			errCh <- err
			return
		}
		serverConn = sc
		errCh <- nil
	}()

	cc, err := WrapObfsClient(client, key)
	if err != nil {
		t.Fatalf("WrapObfsClient: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WrapObfsServer: %v", err)
	}

	go func() {
		cc.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("large payload mismatch")
	}
}

func TestObfsWrongKey(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	errCh := make(chan error, 1)
	var serverConn net.Conn

	go func() {
		sc, err := WrapObfsServer(server, ObfsKey("server-key"))
		if err != nil {
			errCh <- err
			return
		}
		serverConn = sc
		errCh <- nil
	}()

	cc, err := WrapObfsClient(client, ObfsKey("client-key"))
	if err != nil {
		t.Fatalf("WrapObfsClient: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WrapObfsServer: %v", err)
	}

	msg := []byte("this should be garbled")
	go func() {
		cc.Write(msg)
	}()

	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(serverConn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if bytes.Equal(buf, msg) {
		t.Fatal("mismatched keys should produce garbled output")
	}
}

func TestObfsWireOpaque(t *testing.T) {
	key := ObfsKey("opaque-test")
	client, server := net.Pipe()

	tap := &tapConn{Conn: client}

	errCh := make(chan error, 1)
	go func() {
		_, err := WrapObfsServer(server, key)
		errCh <- err
	}()

	cc, err := WrapObfsClient(tap, key)
	if err != nil {
		t.Fatalf("WrapObfsClient: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WrapObfsServer: %v", err)
	}

	pattern := []byte("/multistream/1.0.0\n")
	go func() { cc.Write(pattern) }()

	time.Sleep(50 * time.Millisecond)

	wire := tap.Written()
	if bytes.Contains(wire, pattern) {
		t.Fatal("wire data contains cleartext /multistream/1.0.0 pattern")
	}
}

// tapConn records all bytes written through it. Writes happen on a background
// goroutine (see TestObfsWireOpaque) while the test reads the tap on the main
// goroutine, so the recorded buffer is guarded by a mutex.
type tapConn struct {
	net.Conn
	mu      sync.Mutex
	written []byte
}

func (t *tapConn) Write(b []byte) (int, error) {
	t.mu.Lock()
	t.written = append(t.written, b...)
	t.mu.Unlock()
	return t.Conn.Write(b)
}

func (t *tapConn) Written() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.written...)
}
