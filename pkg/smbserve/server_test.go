package smbserve

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ── in-process SMB2 client (test-only) ──

type testClient struct {
	t         *testing.T
	conn      net.Conn
	msgID     uint64
	treeID    uint32
	sessionID uint64
}

func (c *testClient) send(cmd uint16, body []byte) {
	c.t.Helper()
	h := make([]byte, smb2HeaderLen)
	copy(h[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(h[4:6], smb2HeaderLen)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint64(h[24:32], c.msgID)
	binary.LittleEndian.PutUint32(h[36:40], c.treeID)
	binary.LittleEndian.PutUint64(h[40:48], c.sessionID)
	c.msgID++
	if err := writeNetBIOS(c.conn, append(h, body...)); err != nil {
		c.t.Fatalf("send cmd %#x: %v", cmd, err)
	}
}

func (c *testClient) recv() (status uint32, body []byte, full []byte) {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	msg, err := readNetBIOS(c.conn)
	if err != nil {
		c.t.Fatalf("recv: %v", err)
	}
	if len(msg) < smb2HeaderLen {
		c.t.Fatalf("short response: %d bytes", len(msg))
	}
	status = binary.LittleEndian.Uint32(msg[8:12])
	return status, msg[smb2HeaderLen:], msg
}

func ntlmMsg(msgType uint32) []byte {
	b := make([]byte, 32)
	copy(b[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:12], msgType)
	return b
}

// handshake drives NEGOTIATE + SESSION_SETUP (both rounds) + TREE_CONNECT.
func (c *testClient) handshake() {
	c.t.Helper()

	// NEGOTIATE (body ignored by the server).
	neg := make([]byte, 36)
	binary.LittleEndian.PutUint16(neg[0:2], 36)
	c.send(smb2CmdNegotiate, neg)
	if st, _, _ := c.recv(); st != statusSuccess {
		c.t.Fatalf("NEGOTIATE status = %#x", st)
	}

	// SESSION_SETUP round 1 (Type-1) → MORE_PROCESSING.
	c.send(smb2CmdSessionSetup, sessionSetupBody(ntlmMsg(ntlmMsgNegotiate)))
	st, _, full := c.recv()
	if st != statusMoreProcessing {
		c.t.Fatalf("SESSION_SETUP round 1 status = %#x, want MORE_PROCESSING", st)
	}
	c.sessionID = binary.LittleEndian.Uint64(full[40:48])
	if c.sessionID == 0 {
		c.t.Fatal("server did not assign a SessionId")
	}

	// SESSION_SETUP round 2 (Type-3) → SUCCESS (guest).
	c.send(smb2CmdSessionSetup, sessionSetupBody(ntlmMsg(ntlmMsgAuthenticate)))
	st, body, _ := c.recv()
	if st != statusSuccess {
		c.t.Fatalf("SESSION_SETUP round 2 status = %#x", st)
	}
	if flags := binary.LittleEndian.Uint16(body[2:4]); flags&smb2SessionFlagIsGuest == 0 {
		c.t.Errorf("SessionFlags = %#x, want IS_GUEST set", flags)
	}

	// TREE_CONNECT.
	c.send(smb2CmdTreeConnect, treeConnectBody(`\\server\share`))
	st, _, full = c.recv()
	if st != statusSuccess {
		c.t.Fatalf("TREE_CONNECT status = %#x", st)
	}
	c.treeID = binary.LittleEndian.Uint32(full[36:40])
}

func sessionSetupBody(secbuf []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25) // StructureSize
	binary.LittleEndian.PutUint16(body[12:14], smb2HeaderLen+24)
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(secbuf)))
	return append(body, secbuf...)
}

func treeConnectBody(path string) []byte {
	pathU16 := utf16le(path)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9)
	binary.LittleEndian.PutUint16(body[4:6], smb2HeaderLen+8) // PathOffset
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(pathU16)))
	return append(body, pathU16...)
}

// create opens name and returns (status, fileID, endOfFile).
func (c *testClient) create(name string) (uint32, [16]byte, uint64) {
	c.t.Helper()
	nameU16 := utf16le(name)
	body := make([]byte, 56)
	binary.LittleEndian.PutUint16(body[0:2], 57)                 // StructureSize
	binary.LittleEndian.PutUint32(body[24:28], 0x00000001)       // DesiredAccess FILE_READ_DATA
	binary.LittleEndian.PutUint32(body[36:40], 1)                // CreateDisposition FILE_OPEN
	binary.LittleEndian.PutUint16(body[44:46], smb2HeaderLen+56) // NameOffset
	binary.LittleEndian.PutUint16(body[46:48], uint16(len(nameU16)))
	body = append(body, nameU16...)
	c.send(smb2CmdCreate, body)

	st, respBody, _ := c.recv()
	var id [16]byte
	var eof uint64
	if st == statusSuccess {
		copy(id[:], respBody[64:80])
		eof = binary.LittleEndian.Uint64(respBody[48:56])
	}
	return st, id, eof
}

func (c *testClient) read(id [16]byte, offset uint64, length uint32) (uint32, []byte) {
	c.t.Helper()
	body := make([]byte, 49)
	binary.LittleEndian.PutUint16(body[0:2], 49)
	binary.LittleEndian.PutUint32(body[4:8], length)
	binary.LittleEndian.PutUint64(body[8:16], offset)
	copy(body[16:32], id[:])
	c.send(smb2CmdRead, body)

	st, respBody, full := c.recv()
	if st != statusSuccess {
		return st, nil
	}
	dataOff := int(respBody[2]) // from header start
	dataLen := int(binary.LittleEndian.Uint32(respBody[4:8]))
	if dataOff+dataLen > len(full) {
		c.t.Fatalf("READ data out of range: off=%d len=%d msg=%d", dataOff, dataLen, len(full))
	}
	return st, full[dataOff : dataOff+dataLen]
}

func (c *testClient) queryDir(id [16]byte) (uint32, []byte) {
	c.t.Helper()
	pattern := utf16le("*")
	body := make([]byte, 32)
	binary.LittleEndian.PutUint16(body[0:2], 33)
	body[2] = fileIDBothDirectoryInformation
	copy(body[8:24], id[:])
	binary.LittleEndian.PutUint16(body[24:26], smb2HeaderLen+32) // FileNameOffset
	binary.LittleEndian.PutUint16(body[26:28], uint16(len(pattern)))
	binary.LittleEndian.PutUint32(body[28:32], 65536) // OutputBufferLength
	body = append(body, pattern...)
	c.send(smb2CmdQueryDirectory, body)

	st, respBody, full := c.recv()
	if st != statusSuccess {
		return st, nil
	}
	bufOff := int(binary.LittleEndian.Uint16(respBody[2:4]))
	bufLen := int(binary.LittleEndian.Uint32(respBody[4:8]))
	if bufOff+bufLen > len(full) {
		c.t.Fatalf("QUERY_DIRECTORY buffer out of range")
	}
	return st, full[bufOff : bufOff+bufLen]
}

// parseDirNames walks a FileIdBothDirectoryInformation buffer and returns names.
func parseDirNames(buf []byte) []string {
	const fixed = 104
	var names []string
	pos := 0
	for pos+fixed <= len(buf) {
		nameLen := int(binary.LittleEndian.Uint32(buf[pos+60 : pos+64]))
		if pos+fixed+nameLen > len(buf) {
			break
		}
		name, _ := decodeUTF16le(buf[pos+fixed : pos+fixed+nameLen])
		names = append(names, name)
		next := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		if next == 0 {
			break
		}
		pos += next
	}
	return names
}

// ── test harness ──

func startServer(t *testing.T, root string) (*Server, *testClient) {
	t.Helper()
	srv, err := NewServer(root, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { nc.Close() })
	return srv, &testClient{t: t, conn: nc}
}

func TestServer_ReadFile_EndToEnd(t *testing.T) {
	root := t.TempDir()
	content := []byte("raccoon payload bytes — the .app executable stand-in\n")
	if err := os.WriteFile(filepath.Join(root, "run.bin"), content, 0o644); err != nil {
		t.Fatal(err)
	}

	_, c := startServer(t, root)
	c.handshake()

	st, id, eof := c.create("run.bin")
	if st != statusSuccess {
		t.Fatalf("CREATE run.bin status = %#x", st)
	}
	if eof != uint64(len(content)) {
		t.Errorf("EndOfFile = %d, want %d", eof, len(content))
	}

	st, got := c.read(id, 0, uint32(len(content)))
	if st != statusSuccess {
		t.Fatalf("READ status = %#x", st)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("READ returned %q, want %q", got, content)
	}
}

func TestServer_QueryDirectory(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "Contents")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Info.plist"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "MacOS"), []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, c := startServer(t, root)
	c.handshake()

	// Open the share root (empty name) and enumerate it.
	st, id, _ := c.create("")
	if st != statusSuccess {
		t.Fatalf("CREATE root status = %#x", st)
	}
	st, buf := c.queryDir(id)
	if st != statusSuccess {
		t.Fatalf("QUERY_DIRECTORY status = %#x", st)
	}
	names := parseDirNames(buf)
	want := map[string]bool{"Info.plist": false, "Contents": false}
	for _, n := range names {
		if _, ok := want[n]; ok {
			want[n] = true
		}
	}
	for n, seen := range want {
		if !seen {
			t.Errorf("directory listing missing %q (got %v)", n, names)
		}
	}

	// Second QUERY_DIRECTORY on the same handle → NO_MORE_FILES (single-shot).
	st, _ = c.queryDir(id)
	if st != statusNoMoreFiles {
		t.Errorf("second QUERY_DIRECTORY status = %#x, want NO_MORE_FILES", st)
	}
}

func TestServer_PathTraversalRefused(t *testing.T) {
	root := t.TempDir()
	// A secret one level ABOVE the export root must be unreachable.
	if err := os.WriteFile(filepath.Join(root, "..", "smbserve_secret.txt"), []byte("nope"), 0o644); err == nil {
		t.Cleanup(func() { os.Remove(filepath.Join(root, "..", "smbserve_secret.txt")) })
	}

	_, c := startServer(t, root)
	c.handshake()

	for _, name := range []string{
		`..\smbserve_secret.txt`,
		`..\..\etc\passwd`,
		`\windows\system32`,
		`../../../etc/hosts`,
	} {
		st, _, _ := c.create(name)
		if st == statusSuccess {
			t.Errorf("CREATE %q unexpectedly succeeded (traversal not refused)", name)
		}
	}
}

func TestServer_UnknownCommandNotSupported(t *testing.T) {
	root := t.TempDir()
	_, c := startServer(t, root)
	c.handshake()

	// SMB2 IOCTL (0x000B) is not serviced.
	c.send(0x000B, make([]byte, 8))
	st, _, _ := c.recv()
	if st != statusNotSupported {
		t.Errorf("unknown command status = %#x, want NOT_SUPPORTED", st)
	}
}

func TestServer_MalformedInputNoPanic(t *testing.T) {
	root := t.TempDir()
	srv, err := NewServer(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	// A valid SMB2 header claiming a command, but with a truncated/empty body,
	// must not panic the handler goroutine — the server either errors or drops.
	for _, cmd := range []uint16{
		smb2CmdSessionSetup, smb2CmdCreate, smb2CmdRead,
		smb2CmdQueryDirectory, smb2CmdQueryInfo, smb2CmdClose,
	} {
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		h := make([]byte, smb2HeaderLen)
		copy(h[0:4], smb2ProtocolID)
		binary.LittleEndian.PutUint16(h[12:14], cmd)
		_ = writeNetBIOS(nc, h) // header only, zero body
		_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
		// We don't care about the reply (error or none); we care that the server
		// stays alive. Read once, ignore result.
		_, _ = readNetBIOS(nc)
		nc.Close()
	}

	// Server must still accept new connections after the malformed barrage.
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("server died after malformed input: %v", err)
	}
	c := &testClient{t: t, conn: nc}
	defer nc.Close()
	neg := make([]byte, 36)
	binary.LittleEndian.PutUint16(neg[0:2], 36)
	c.send(smb2CmdNegotiate, neg)
	if st, _, _ := c.recv(); st != statusSuccess {
		t.Errorf("post-malformed NEGOTIATE status = %#x", st)
	}
	_ = io.Discard
}
