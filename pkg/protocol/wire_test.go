package protocol

import (
	"strings"
	"testing"
)

func TestWire_Roundtrip_AllTypes(t *testing.T) {
	types := []MessageType{MsgTypeCommand, MsgTypeResponse, MsgTypePing, MsgTypePong, MsgTypeTopoReq, MsgTypeTopoRes, MsgTypeRotate}
	for _, mt := range types {
		m := &Message{
			Type:      mt,
			ID:        "id-123",
			Source:    "src",
			Target:    "tgt",
			Payload:   "test-payload",
			Timestamp: 1700000000,
			TTL:       8,
			Visited:   []string{"src", "hop1"},
		}
		data, err := marshalBinary(m)
		if err != nil {
			t.Fatalf("marshalBinary(%v): %v", mt, err)
		}
		got, err := unmarshalBinary(data)
		if err != nil {
			t.Fatalf("unmarshalBinary(%v): %v", mt, err)
		}
		if got.Type != mt {
			t.Errorf("type = %v, want %v", got.Type, mt)
		}
		if got.ID != m.ID || got.Source != m.Source || got.Target != m.Target {
			t.Errorf("field mismatch for %v", mt)
		}
		if got.Payload != m.Payload {
			t.Errorf("payload = %q, want %q", got.Payload, m.Payload)
		}
		if got.TTL != m.TTL || got.Timestamp != m.Timestamp {
			t.Errorf("TTL/Timestamp mismatch for %v", mt)
		}
		if len(got.Visited) != 2 || got.Visited[0] != "src" || got.Visited[1] != "hop1" {
			t.Errorf("visited = %v, want [src hop1]", got.Visited)
		}
	}
}

func TestWire_WithSignature(t *testing.T) {
	m := &Message{
		Type: MsgTypeCommand, ID: "x", Source: "s", Target: "t",
		Payload: "p", Timestamp: 1, TTL: 5, Signature: "sig-abc",
		Visited: []string{"s"},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if got.Signature != "sig-abc" {
		t.Errorf("signature = %q, want sig-abc", got.Signature)
	}
}

func TestWire_WithCmdID(t *testing.T) {
	m := &Message{
		Type: MsgTypeResponse, ID: "x", Source: "s", Target: "t",
		Payload: "result", Timestamp: 1, TTL: 5, CmdID: "cmd-42",
		Visited: []string{"s"},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if got.CmdID != "cmd-42" {
		t.Errorf("CmdID = %q, want cmd-42", got.CmdID)
	}
}

func TestWire_WithBothFlags(t *testing.T) {
	m := &Message{
		Type: MsgTypeCommand, ID: "x", Source: "s", Target: "t",
		Payload: "p", Timestamp: 1, TTL: 5,
		CmdID: "cmd-1", Signature: "sig-1",
		Visited: []string{"s"},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if got.CmdID != "cmd-1" || got.Signature != "sig-1" {
		t.Errorf("CmdID=%q Signature=%q, want cmd-1/sig-1", got.CmdID, got.Signature)
	}
}

func TestWire_EmptyVisited(t *testing.T) {
	m := &Message{
		Type: MsgTypePing, ID: "x", Source: "s", Target: "*",
		Payload: "", Timestamp: 1, TTL: 10,
		Visited: []string{},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if len(got.Visited) != 0 {
		t.Errorf("visited = %v, want empty", got.Visited)
	}
}

func TestWire_LargePayload(t *testing.T) {
	payload := strings.Repeat("A", 100_000)
	m := &Message{
		Type: MsgTypeResponse, ID: "x", Source: "s", Target: "t",
		Payload: payload, Timestamp: 1, TTL: 5,
		Visited: []string{"s"},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if got.Payload != payload {
		t.Error("large payload roundtrip failed")
	}
}

func TestWire_BinaryPayload(t *testing.T) {
	payload := string([]byte{0x00, 0x01, 0x0A, 0xFF, 0xFE})
	m := &Message{
		Type: MsgTypeCommand, ID: "x", Source: "s", Target: "t",
		Payload: payload, Timestamp: 1, TTL: 5,
		Visited: []string{"s"},
	}
	data, err := marshalBinary(m)
	if err != nil {
		t.Fatalf("marshalBinary: %v", err)
	}
	got, err := unmarshalBinary(data)
	if err != nil {
		t.Fatalf("unmarshalBinary: %v", err)
	}
	if got.Payload != payload {
		t.Error("binary payload roundtrip failed")
	}
}

func TestWire_Unmarshal_TooShort(t *testing.T) {
	_, err := unmarshalBinary([]byte{1, 2})
	if err == nil {
		t.Error("expected error for too-short data")
	}
}

func TestWire_Unmarshal_BadVersion(t *testing.T) {
	data := make([]byte, 20)
	data[0] = 42
	_, err := unmarshalBinary(data)
	if err == nil {
		t.Error("expected error for bad version")
	}
}

func TestWire_MsgTypeToWire_Roundtrip(t *testing.T) {
	types := []MessageType{MsgTypeCommand, MsgTypeResponse, MsgTypePing, MsgTypePong, MsgTypeTopoReq, MsgTypeTopoRes, MsgTypeRotate}
	for _, mt := range types {
		b := msgTypeToWire(mt)
		got := wireToMsgType(b)
		if got != mt {
			t.Errorf("wireToMsgType(msgTypeToWire(%v)) = %v", mt, got)
		}
	}
}

func TestWire_MsgTypeToWire_Unknown(t *testing.T) {
	b := msgTypeToWire(MessageType("unknown"))
	if b != 0xFF {
		t.Errorf("unknown type -> %d, want 0xFF", b)
	}
}
