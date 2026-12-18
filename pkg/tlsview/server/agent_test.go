package server

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"internal/sync-mesh/pkg/tlsview/auth"
	"internal/sync-mesh/pkg/tlsview/rules"
	"internal/sync-mesh/pkg/tlsview/store"
	"internal/sync-mesh/pkg/tlsview/wire"
)

func newTestHub(t *testing.T, token string) (*AgentHub, *store.Store, string) {
	t.Helper()

	st := store.New(0)
	rs := rules.NewSet()
	guard, err := auth.New(token == "", token, "")
	if err != nil {
		t.Fatal(err)
	}
	hub := NewAgentHub(st, rs, guard)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = hub.Listen(ln) }()
	t.Cleanup(func() { ln.Close() })

	return hub, st, ln.Addr().String()
}

func frameBytes(t uint8, payload []byte) []byte {
	h := make([]byte, wire.HeaderLen)
	copy(h, "TLS1")
	h[4] = wire.ProtoVersion
	h[5] = t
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

func helloPayload(token string) []byte {
	e := &enc{}
	e.u32(4242)
	e.u32(1)
	e.u32(3)
	e.u64(uint64(time.Now().UnixNano()))
	e.str("probe")
	e.str("testhost")
	e.str("openssl")
	e.str(token)
	return e.b
}

func dataPayload(connID uint64, body []byte) []byte {
	e := &enc{}
	e.u64(connID)
	e.u32(4242)
	e.u32(1)
	e.u8(wire.DirOut)
	e.u8(wire.EngineOpenSSL)
	e.u16(0)
	e.u64(uint64(time.Now().UnixNano()))
	e.u64(1)
	e.u32(0)
	e.u32(uint32(len(body)))
	e.u8(0)
	e.u8(0)
	e.u16(0)
	e.b = append(e.b, body...)
	return e.b
}

/*
 * The bypass this guards against: the token was only checked when a HELLO
 * arrived, so a client that simply never sent one could push DATA frames
 * straight into the store. It surfaced in practice because a rejected agent
 * reconnects and replays its queue, putting CONN_OPEN and DATA ahead of the new
 * HELLO on the wire.
 */
func TestDataBeforeHelloIsRefused(t *testing.T) {
	_, st, addr := newTestHub(t, "the-token")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	body := []byte("GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := conn.Write(frameBytes(wire.TypeData, dataPayload(1, body))); err != nil {
		t.Fatal(err)
	}

	// The server must close on us rather than accept the frame.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("expected the server to close the connection, read gave %v", err)
	}

	if n := len(st.Rows("", 0)); n != 0 {
		t.Errorf("%d captures were stored without authentication", n)
	}
	if n := len(st.Sessions()); n != 0 {
		t.Errorf("%d sessions were created without authentication", n)
	}
}

func TestConnOpenBeforeHelloIsRefused(t *testing.T) {
	_, st, addr := newTestHub(t, "the-token")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	e := &enc{}
	e.u64(1)
	e.u32(4242)
	e.u8(wire.EngineOpenSSL)
	e.u8(0)
	e.u8(0)
	e.u8(0)
	e.u64(uint64(time.Now().UnixNano()))
	e.str("127.0.0.1:1")
	e.str("10.0.0.1:443")
	e.str("example.test")
	e.str("")

	if _, err := conn.Write(frameBytes(wire.TypeConnOpen, e.b)); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("expected the connection to be closed, read gave %v", err)
	}
	if n := len(st.Sessions()); n != 0 {
		t.Errorf("%d sessions were created without authentication", n)
	}
}

func TestHelloWithWrongTokenStoresNothing(t *testing.T) {
	_, st, addr := newTestHub(t, "the-token")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write(frameBytes(wire.TypeHello, helloPayload("wrong"))); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("expected the connection to be closed, read gave %v", err)
	}
	if n := len(st.Sessions()); n != 0 {
		t.Errorf("a rejected agent created %d sessions", n)
	}
}

func TestHelloWithCorrectTokenThenDataIsStored(t *testing.T) {
	_, st, addr := newTestHub(t, "the-token")

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write(frameBytes(wire.TypeHello, helloPayload("the-token"))); err != nil {
		t.Fatal(err)
	}
	body := []byte("GET /ok HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := conn.Write(frameBytes(wire.TypeData, dataPayload(1, body))); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(st.Rows("", 0)) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	rows := st.Rows("", 0)
	if len(rows) != 1 {
		t.Fatalf("expected one capture, got %d", len(rows))
	}
	if rows[0].Summary != "GET /ok" {
		t.Errorf("summary = %q", rows[0].Summary)
	}
}
