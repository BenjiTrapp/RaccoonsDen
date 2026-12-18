package protocol

import (
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// ---------------------------------------------------------------------------
// randStr
// ---------------------------------------------------------------------------

func TestRandStr_Length(t *testing.T) {
	for _, n := range []int{0, 1, 6, 20} {
		s := randStr(n)
		if len(s) != n {
			t.Errorf("randStr(%d) returned length %d", n, len(s))
		}
	}
}

func TestRandStr_ActuallyRandom(t *testing.T) {
	// The old bug always produced "aaaaaa". Generate several strings and
	// verify they are not all identical.
	seen := make(map[string]bool)
	for i := 0; i < 20; i++ {
		seen[randStr(6)] = true
	}
	if len(seen) < 2 {
		t.Fatalf("randStr produced the same string 20 times: %v", seen)
	}
}

func TestRandStr_ValidChars(t *testing.T) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	s := randStr(100)
	for _, c := range s {
		found := false
		for _, valid := range chars {
			if c == valid {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("randStr produced invalid character: %c", c)
		}
	}
}

// ---------------------------------------------------------------------------
// generateID
// ---------------------------------------------------------------------------

func TestGenerateID_Unique(t *testing.T) {
	ids := make(map[string]bool)
	for i := 0; i < 100; i++ {
		id := generateID()
		if ids[id] {
			t.Fatalf("generateID collision: %s", id)
		}
		ids[id] = true
	}
}

func TestGenerateID_Format(t *testing.T) {
	id := generateID()
	// Should be timestamp (14 chars) + random suffix (6 chars) = 20 chars
	if len(id) != 20 {
		t.Errorf("expected generateID length 20, got %d: %q", len(id), id)
	}
}

// ---------------------------------------------------------------------------
// NewCorrelationID (OPSEC: opaque broadcast correlation token, blueprint TEIL 1)
// ---------------------------------------------------------------------------

func TestNewCorrelationID_Unique(t *testing.T) {
	ids := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		id := NewCorrelationID()
		if ids[id] {
			t.Fatalf("NewCorrelationID collision: %s", id)
		}
		ids[id] = true
	}
}

func TestNewCorrelationID_OpaqueHex(t *testing.T) {
	id := NewCorrelationID()
	// 16 random bytes -> 32 hex chars.
	if len(id) != 32 {
		t.Errorf("expected 32 hex chars, got %d: %q", len(id), id)
	}
	for _, c := range id {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("non-hex char %q in %q", c, id)
		}
	}
	// The whole point of the fix: no framework-identifying prefix on the wire.
	// The old forms were "radar-<unixnano>" / "topo-<unixnano>".
	for _, bad := range []string{"radar", "topo", "sync", "-"} {
		if strings.Contains(id, bad) {
			t.Errorf("correlation id %q must not contain framework marker %q", id, bad)
		}
	}
}

// ---------------------------------------------------------------------------
// NewMessage
// ---------------------------------------------------------------------------

func TestNewMessage_Fields(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")

	if msg.Type != MsgTypeCommand {
		t.Errorf("Type = %v, want command", msg.Type)
	}
	if msg.Source != "src" {
		t.Errorf("Source = %v, want src", msg.Source)
	}
	if msg.Target != "tgt" {
		t.Errorf("Target = %v, want tgt", msg.Target)
	}
	if msg.Payload != "whoami" {
		t.Errorf("Payload = %v, want whoami", msg.Payload)
	}
	if msg.TTL != 10 {
		t.Errorf("TTL = %d, want 10", msg.TTL)
	}
	if len(msg.Visited) != 1 || msg.Visited[0] != "src" {
		t.Errorf("Visited = %v, want [src]", msg.Visited)
	}
	if msg.ID == "" {
		t.Error("ID should not be empty")
	}
	if msg.CmdID != "" {
		t.Errorf("CmdID should be empty for new message, got %q", msg.CmdID)
	}
}

func TestNewMessage_TimestampRecent(t *testing.T) {
	before := time.Now().Unix()
	msg := NewMessage(MsgTypePing, "a", "b", "")
	after := time.Now().Unix()

	if msg.Timestamp < before || msg.Timestamp > after {
		t.Errorf("Timestamp %d not between %d and %d", msg.Timestamp, before, after)
	}
}

// ---------------------------------------------------------------------------
// Marshal / Unmarshal roundtrip
// ---------------------------------------------------------------------------

func TestMarshalUnmarshal_Roundtrip(t *testing.T) {
	original := NewMessage(MsgTypeCommand, "src123", "tgt456", "ls -la")
	original.CmdID = "cmd-abc"

	data, err := original.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}

	decoded, err := UnmarshalMessage(data)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}

	if decoded.Type != original.Type {
		t.Errorf("Type mismatch: %v != %v", decoded.Type, original.Type)
	}
	if decoded.ID != original.ID {
		t.Errorf("ID mismatch")
	}
	if decoded.CmdID != original.CmdID {
		t.Errorf("CmdID mismatch: %q != %q", decoded.CmdID, original.CmdID)
	}
	if decoded.Source != original.Source {
		t.Errorf("Source mismatch")
	}
	if decoded.Target != original.Target {
		t.Errorf("Target mismatch")
	}
	if decoded.Payload != original.Payload {
		t.Errorf("Payload mismatch")
	}
	if decoded.TTL != original.TTL {
		t.Errorf("TTL mismatch")
	}
	if decoded.Timestamp != original.Timestamp {
		t.Errorf("Timestamp mismatch")
	}
}

func TestMarshalUnmarshal_CmdID_OmitEmpty(t *testing.T) {
	msg := NewMessage(MsgTypePong, "a", "b", "")
	data, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	decoded, err := UnmarshalMessage(data)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if decoded.CmdID != "" {
		t.Errorf("CmdID should be empty, got %q", decoded.CmdID)
	}
}

func TestUnmarshalMessage_InvalidData(t *testing.T) {
	_, err := UnmarshalMessage([]byte("not valid binary"))
	if err == nil {
		t.Error("expected error for invalid binary data")
	}
}

// ---------------------------------------------------------------------------
// Visited tracking
// ---------------------------------------------------------------------------

func TestAddVisited(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "cmd")
	initial := len(msg.Visited)
	initialTTL := msg.TTL

	// Use a fake peer ID (real peer IDs are multihash-encoded)
	fakeID := peer.ID("fake-node-1")
	msg.AddVisited(fakeID)

	if len(msg.Visited) != initial+1 {
		t.Errorf("Visited length = %d, want %d", len(msg.Visited), initial+1)
	}
	if msg.TTL != initialTTL-1 {
		t.Errorf("TTL = %d, want %d", msg.TTL, initialTTL-1)
	}
}

func TestHasVisited(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "cmd")
	fakeID := peer.ID("fake-node-1")

	if msg.HasVisited(fakeID) {
		t.Error("should not have visited fake-node-1 yet")
	}

	msg.AddVisited(fakeID)

	if !msg.HasVisited(fakeID) {
		t.Error("should have visited fake-node-1 after AddVisited")
	}
}

// ---------------------------------------------------------------------------
// MessageType.String
// ---------------------------------------------------------------------------

func TestMessageType_String(t *testing.T) {
	tests := []struct {
		mt   MessageType
		want string
	}{
		{MsgTypeCommand, "c"},
		{MsgTypeResponse, "r"},
		{MsgTypePing, "p"},
		{MsgTypePong, "q"},
		{MsgTypeTopoReq, "t"},
		{MsgTypeTopoRes, "u"},
	}
	for _, tt := range tests {
		if got := tt.mt.String(); got != tt.want {
			t.Errorf("MessageType(%q).String() = %q, want %q", tt.mt, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// SignableContent
// ---------------------------------------------------------------------------

func TestSignableContent_Deterministic(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	c1 := msg.SignableContent()
	c2 := msg.SignableContent()

	if string(c1) != string(c2) {
		t.Error("SignableContent should be deterministic")
	}
}

func TestSignableContent_ExcludesVisitedAndSignature(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "whoami")
	before := string(msg.SignableContent())

	msg.AddVisited(peer.ID("hop1"))
	msg.Signature = "fakesig"
	after := string(msg.SignableContent())

	if before != after {
		t.Error("SignableContent should not change when Visited or Signature changes")
	}
}

// ---------------------------------------------------------------------------
// TTL exhaustion
// ---------------------------------------------------------------------------

func TestTTL_Exhaustion(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "cmd")
	for i := 0; i < 10; i++ {
		msg.AddVisited(peer.ID("hop-" + string(rune('a'+i))))
	}
	if msg.TTL != 0 {
		t.Errorf("TTL = %d after 10 hops, want 0", msg.TTL)
	}
}

func TestTTL_GoesNegative(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "src", "tgt", "cmd")
	for i := 0; i < 12; i++ {
		msg.AddVisited(peer.ID("hop-" + string(rune('a'+i))))
	}
	if msg.TTL >= 0 {
		t.Errorf("TTL = %d after 12 hops, should be negative", msg.TTL)
	}
}

// ---------------------------------------------------------------------------
// Unmarshal edge cases
// ---------------------------------------------------------------------------

func TestUnmarshalMessage_EmptyPayload(t *testing.T) {
	msg := NewMessage(MsgTypePing, "a", "*", "")
	data, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	decoded, err := UnmarshalMessage(data)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if decoded.Payload != "" {
		t.Errorf("Payload = %q, want empty", decoded.Payload)
	}
}

func TestUnmarshalMessage_TruncatedData(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "a", "b", "test")
	data, _ := msg.Marshal()
	_, err := UnmarshalMessage(data[:8])
	if err == nil {
		t.Error("expected error for truncated binary data")
	}
}

func TestUnmarshalMessage_EmptyBytes(t *testing.T) {
	_, err := UnmarshalMessage([]byte{})
	if err == nil {
		t.Error("expected error for empty bytes")
	}
}

func TestUnmarshalMessage_AllMessageTypes(t *testing.T) {
	types := []MessageType{MsgTypeCommand, MsgTypeResponse, MsgTypePing, MsgTypePong, MsgTypeTopoReq, MsgTypeTopoRes}
	for _, mt := range types {
		msg := NewMessage(mt, "src", "tgt", "payload")
		data, err := msg.Marshal()
		if err != nil {
			t.Fatalf("Marshal(%s) error: %v", mt, err)
		}
		decoded, err := UnmarshalMessage(data)
		if err != nil {
			t.Fatalf("Unmarshal(%s) error: %v", mt, err)
		}
		if decoded.Type != mt {
			t.Errorf("Type = %v, want %v", decoded.Type, mt)
		}
	}
}

// ---------------------------------------------------------------------------
// Marshal produces valid binary wire format
// ---------------------------------------------------------------------------

func TestMarshal_BinaryRoundtrip_SpecialChars(t *testing.T) {
	msg := NewMessage(MsgTypeResponse, "src", "tgt", "payload with \"quotes\" and \\backslash and \x00 nulls")
	data, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	decoded, err := UnmarshalMessage(data)
	if err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if decoded.Payload != msg.Payload {
		t.Errorf("Payload mismatch after roundtrip with special chars")
	}
}

func TestMarshal_BinaryVersionByte(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "a", "b", "test")
	data, err := msg.Marshal()
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	if data[0] != 1 {
		t.Errorf("wire version = %d, want 1", data[0])
	}
}

func TestUnmarshal_UnsupportedVersion(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "a", "b", "test")
	data, _ := msg.Marshal()
	data[0] = 99
	_, err := UnmarshalMessage(data)
	if err == nil {
		t.Error("expected error for unsupported wire version")
	}
}

// ---------------------------------------------------------------------------
// HasVisited with source
// ---------------------------------------------------------------------------

func TestVisited_SourceInList(t *testing.T) {
	msg := NewMessage(MsgTypeCommand, "source-node", "tgt", "cmd")
	if len(msg.Visited) < 1 || msg.Visited[0] != "source-node" {
		t.Errorf("source should be first in Visited, got %v", msg.Visited)
	}
}
