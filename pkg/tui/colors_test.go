package tui

import (
	"strings"
	"testing"
)

func TestC_WrapsWithColor(t *testing.T) {
	result := C(Red, "hello")
	if result != Red+"hello"+Reset {
		t.Errorf("C(Red, hello) = %q", result)
	}
}

func TestC_EmptyText(t *testing.T) {
	result := C(Blue, "")
	if result != Blue+Reset {
		t.Errorf("C(Blue, '') = %q", result)
	}
}

func TestTag_Format(t *testing.T) {
	result := Tag("OK", Green)
	expected := Green + Bold + "[OK]" + Reset
	if result != expected {
		t.Errorf("Tag(OK, Green) = %q, want %q", result, expected)
	}
}

func TestOk(t *testing.T) {
	result := Ok("done")
	if !strings.Contains(result, "✓") {
		t.Error("Ok should contain checkmark")
	}
	if !strings.Contains(result, "done") {
		t.Error("Ok should contain text")
	}
	if !strings.HasPrefix(result, Green) {
		t.Error("Ok should start with Green")
	}
	if !strings.HasSuffix(result, Reset) {
		t.Error("Ok should end with Reset")
	}
}

func TestErr(t *testing.T) {
	result := Err("fail")
	if !strings.Contains(result, "✗") {
		t.Error("Err should contain cross mark")
	}
	if !strings.Contains(result, "fail") {
		t.Error("Err should contain text")
	}
	if !strings.HasPrefix(result, Red) {
		t.Error("Err should start with Red")
	}
}

func TestWarn(t *testing.T) {
	result := Warn("careful")
	if !strings.Contains(result, "⚠") {
		t.Error("Warn should contain warning symbol")
	}
	if !strings.Contains(result, "careful") {
		t.Error("Warn should contain text")
	}
	if !strings.HasPrefix(result, Yellow) {
		t.Error("Warn should start with Yellow")
	}
}

func TestInfo(t *testing.T) {
	result := Info("note")
	if !strings.Contains(result, "note") {
		t.Error("Info should contain text")
	}
	if !strings.HasPrefix(result, Cyan) {
		t.Error("Info should start with Cyan")
	}
}

func TestPeer_ShortID(t *testing.T) {
	result := Peer("short")
	expected := BrightCyan + "short" + Reset
	if result != expected {
		t.Errorf("Peer(short) = %q, want %q", result, expected)
	}
}

func TestPeer_LongID(t *testing.T) {
	id := "12D3KooWAbCdEfGhIjKlMnOp"
	result := Peer(id)
	if !strings.HasPrefix(result, BrightCyan+id[:16]) {
		t.Error("Peer should highlight first 16 chars with BrightCyan")
	}
	if !strings.Contains(result, Dim+id[16:]) {
		t.Error("Peer should dim remaining chars")
	}
	if !strings.HasSuffix(result, Reset) {
		t.Error("Peer should end with Reset")
	}
}

func TestPeer_Exactly16(t *testing.T) {
	id := "1234567890123456"
	result := Peer(id)
	expected := BrightCyan + id + Reset
	if result != expected {
		t.Errorf("Peer(16 chars) = %q, want %q", result, expected)
	}
}

func TestCmd(t *testing.T) {
	result := Cmd("whoami")
	expected := BrightCyan + "whoami" + Reset
	if result != expected {
		t.Errorf("Cmd(whoami) = %q, want %q", result, expected)
	}
}

func TestDesc(t *testing.T) {
	result := Desc("description")
	expected := Gray + "description" + Reset
	if result != expected {
		t.Errorf("Desc = %q, want %q", result, expected)
	}
}

func TestHeader(t *testing.T) {
	result := Header("Title")
	expected := Bold + BrightWhite + "Title" + Reset
	if result != expected {
		t.Errorf("Header = %q, want %q", result, expected)
	}
}

func TestSection_ContainsText(t *testing.T) {
	result := Section("Commands")
	if !strings.Contains(result, "Commands") {
		t.Error("Section should contain text")
	}
	if !strings.Contains(result, "─") {
		t.Error("Section should contain horizontal rule chars")
	}
}

func TestTable_Format(t *testing.T) {
	result := Table("Peer ID:", "12D3KooW...")
	if !strings.Contains(result, "Peer ID:") {
		t.Error("Table should contain label")
	}
	if !strings.Contains(result, "12D3KooW...") {
		t.Error("Table should contain value")
	}
}

func TestAllFunctions_EndWithReset(t *testing.T) {
	cases := []struct {
		name   string
		result string
	}{
		{"C", C(Red, "x")},
		{"Tag", Tag("x", Red)},
		{"Ok", Ok("x")},
		{"Err", Err("x")},
		{"Warn", Warn("x")},
		{"Info", Info("x")},
		{"Peer_short", Peer("x")},
		{"Peer_long", Peer("12345678901234567")},
		{"Cmd", Cmd("x")},
		{"Desc", Desc("x")},
		{"Header", Header("x")},
	}
	for _, tc := range cases {
		if !strings.HasSuffix(tc.result, Reset) {
			t.Errorf("%s does not end with Reset", tc.name)
		}
	}
}
