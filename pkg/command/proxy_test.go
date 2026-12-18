//go:build !nocap_tap

package command

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The proxy emits the same opaque TLS1 wire the preload agent emits, but encodes
// it here (rascal-safe, no pkg/tlsview import). These KATs pin the exact byte
// layout against hand-computed golden frames, so any drift from
// payloads/tlscapture/protocol.h (and pkg/tlsview/wire) is caught at build time
// rather than as a silent decode failure in the operator's card.

func TestEncodeDataGolden(t *testing.T) {
	// encodeData(connID=1, pid=0x11223344, tid=0, dir=out, engine=unknown,
	//            ts=0, seq=0, data="hi")
	got := encodeData(1, 0x11223344, 0, dirOut, engineUnknown, 0, 0, []byte("hi"))
	want := []byte{
		// --- 12-byte header ---
		'T', 'L', 'S', '1', // magic
		0x01,       // version
		0x03,       // type = frameData
		0x00, 0x00, // flags
		0x32, 0x00, 0x00, 0x00, // payload length = 50
		// --- payload ---
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // connID = 1
		0x44, 0x33, 0x22, 0x11, // pid = 0x11223344 (LE)
		0x00, 0x00, 0x00, 0x00, // tid = 0
		0x00,       // dir = out
		0x00,       // engine = unknown
		0x00, 0x00, // pad(2)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ts = 0
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // seq = 0
		0x00, 0x00, 0x00, 0x00, // origLen = 0
		0x02, 0x00, 0x00, 0x00, // dataLen = 2
		0x00,             // ruleCount = 0
		0x00, 0x00, 0x00, // pad(3)
		'h', 'i', // data
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encodeData golden mismatch:\n got  %x\n want %x", got, want)
	}
}

func TestEncodeHelloGolden(t *testing.T) {
	// encodeHello(pid=1, caps=0, bootNS=0, process="p", hostname="h",
	//             engines="proxy", token="")
	got := encodeHello(1, 0, 0, "p", "h", "proxy", "")
	want := []byte{
		// --- 12-byte header ---
		'T', 'L', 'S', '1',
		0x01,       // version
		0x01,       // type = frameHello
		0x00, 0x00, // flags
		0x23, 0x00, 0x00, 0x00, // payload length = 35
		// --- payload ---
		0x01, 0x00, 0x00, 0x00, // pid = 1
		0x01, 0x00, 0x00, 0x00, // agent version = 1
		0x00, 0x00, 0x00, 0x00, // caps = 0
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // bootNS = 0
		0x01, 0x00, 'p', // process "p"
		0x01, 0x00, 'h', // hostname "h"
		0x05, 0x00, 'p', 'r', 'o', 'x', 'y', // engines "proxy"
		0x00, 0x00, // token "" (u16 len = 0)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encodeHello golden mismatch:\n got  %x\n want %x", got, want)
	}
}

func TestEncodeConnOpenGolden(t *testing.T) {
	// encodeConnOpen(connID=1, pid=1, engine=unknown, ts=0, local="a",
	//                remote="b", sni="", alpn="")
	got := encodeConnOpen(1, 1, engineUnknown, 0, "a", "b", "", "")
	want := []byte{
		'T', 'L', 'S', '1',
		0x01,       // version
		0x02,       // type = frameConnOpen
		0x00, 0x00, // flags
		0x22, 0x00, 0x00, 0x00, // payload length = 34
		// --- payload ---
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // connID = 1
		0x01, 0x00, 0x00, 0x00, // pid = 1
		0x00,             // engine = unknown
		0x00, 0x00, 0x00, // pad(3)
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ts = 0
		0x01, 0x00, 'a', // local "a"
		0x01, 0x00, 'b', // remote "b"
		0x00, 0x00, // sni ""
		0x00, 0x00, // alpn ""
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encodeConnOpen golden mismatch:\n got  %x\n want %x", got, want)
	}
}

func TestParseProxyStart(t *testing.T) {
	// --scope is mandatory (default-deny).
	if _, err := parseProxyStart([]string{"--port", "8080"}); err == nil {
		t.Fatal("expected error when --scope is omitted")
	}

	o, err := parseProxyStart([]string{
		"--port", "8888", "--scope", "10.0.0.0/24, intranet.local ",
		"--allow-decrypt", "--via", "peerA,peerB", "--token", "sekret",
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if o.port != 8888 || !o.decrypt || o.via != "peerA,peerB" || o.token != "sekret" {
		t.Fatalf("bad opts: %+v", o)
	}
	if len(o.scope) != 2 || o.scope[0] != "10.0.0.0/24" || o.scope[1] != "intranet.local" {
		t.Fatalf("scope not trimmed/split: %v", o.scope)
	}

	if _, err := parseProxyStart([]string{"--scope", "x", "--port", "notanint"}); err == nil {
		t.Fatal("expected error for non-numeric --port")
	}
	if _, err := parseProxyStart([]string{"--scope", "x", "--bogus"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

// replayPayload hand-builds a downward REPLAY payload with the exact layout
// wire.EncodeReplay emits (the controller side), so decodeReplay is pinned to
// the same bytes without importing pkg/tlsview.
func replayPayload(host string, port, flags uint16, data []byte) []byte {
	hb := []byte(host)
	p := make([]byte, 0, 2+2+2+len(hb)+4+len(data))
	p = binary.LittleEndian.AppendUint16(p, port)
	p = binary.LittleEndian.AppendUint16(p, flags)
	p = binary.LittleEndian.AppendUint16(p, uint16(len(hb)))
	p = append(p, hb...)
	p = binary.LittleEndian.AppendUint32(p, uint32(len(data)))
	p = append(p, data...)
	return p
}

func TestDecodeReplayRoundTrip(t *testing.T) {
	body := []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
	host, port, flags, data, ok := decodeReplay(replayPayload("example.test", 443, replayFlagTLS, body))
	if !ok {
		t.Fatal("decodeReplay rejected a well-formed payload")
	}
	if host != "example.test" || port != 443 || flags != replayFlagTLS {
		t.Errorf("host/port/flags = %q/%d/%d", host, port, flags)
	}
	if !bytes.Equal(data, body) {
		t.Errorf("data = %q, want %q", data, body)
	}
}

func TestDecodeReplayRejectsTruncation(t *testing.T) {
	full := replayPayload("h", 80, 0, []byte("x"))
	// Every strict prefix (except an exact frame) must be rejected, never panic.
	for n := 0; n < len(full); n++ {
		if _, _, _, _, ok := decodeReplay(full[:n]); ok {
			t.Errorf("decodeReplay accepted a %d-byte truncation", n)
		}
	}
	if _, _, _, _, ok := decodeReplay(full); !ok {
		t.Fatal("decodeReplay rejected the full payload")
	}
}

func TestCapBufferTruncates(t *testing.T) {
	var c capBuffer
	big := bytes.Repeat([]byte{'x'}, proxyMaxCapture+100)
	n, err := c.Write(big)
	if err != nil || n != len(big) {
		t.Fatalf("Write must report all bytes accepted: n=%d err=%v", n, err)
	}
	if c.buf.Len() != proxyMaxCapture {
		t.Fatalf("capture not capped: got %d want %d", c.buf.Len(), proxyMaxCapture)
	}
}
