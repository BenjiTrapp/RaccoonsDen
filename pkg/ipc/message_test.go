package ipc

import (
	"encoding/json"
	"testing"
)

func TestMessage_JSONRoundtrip(t *testing.T) {
	msg := message{
		Cmd:      "peers",
		Args:     []string{"--verbose"},
		Response: "peer1, peer2",
		CmdID:    "cmd-123",
		IsAsync:  true,
		Event:    "peer_connected",
		Data:     "12D3KooW...",
	}

	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}

	var decoded message
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}

	if decoded.Cmd != msg.Cmd {
		t.Errorf("Cmd = %q, want %q", decoded.Cmd, msg.Cmd)
	}
	if len(decoded.Args) != 1 || decoded.Args[0] != "--verbose" {
		t.Errorf("Args = %v, want [--verbose]", decoded.Args)
	}
	if decoded.Response != msg.Response {
		t.Errorf("Response = %q, want %q", decoded.Response, msg.Response)
	}
	if decoded.CmdID != msg.CmdID {
		t.Errorf("CmdID = %q, want %q", decoded.CmdID, msg.CmdID)
	}
	if decoded.IsAsync != msg.IsAsync {
		t.Errorf("IsAsync = %v, want %v", decoded.IsAsync, msg.IsAsync)
	}
	if decoded.Event != msg.Event {
		t.Errorf("Event = %q, want %q", decoded.Event, msg.Event)
	}
	if decoded.Data != msg.Data {
		t.Errorf("Data = %q, want %q", decoded.Data, msg.Data)
	}
}

func TestMessage_OmitEmpty(t *testing.T) {
	msg := message{Cmd: "peers"}
	data, _ := json.Marshal(msg)

	var raw map[string]interface{}
	json.Unmarshal(data, &raw)

	for _, key := range []string{"args", "response", "cmd_id", "async", "event", "data"} {
		if _, exists := raw[key]; exists {
			t.Errorf("key %q should be omitted when empty", key)
		}
	}
}

func TestMessage_EmptyArgs(t *testing.T) {
	msg := message{Cmd: "help"}
	data, _ := json.Marshal(msg)

	var decoded message
	json.Unmarshal(data, &decoded)

	if decoded.Args != nil {
		t.Errorf("Args should be nil when omitted, got %v", decoded.Args)
	}
}

func TestMessage_NilVsEmptyArgs(t *testing.T) {
	msg := message{Cmd: "test", Args: []string{}}
	data, _ := json.Marshal(msg)

	var raw map[string]interface{}
	json.Unmarshal(data, &raw)

	if _, exists := raw["args"]; exists {
		arr := raw["args"].([]interface{})
		if len(arr) != 0 {
			t.Error("empty Args should marshal as empty array or be omitted")
		}
	}
}
