package ipc

import (
	"testing"
)

// ---------------------------------------------------------------------------
// ParseInput
// ---------------------------------------------------------------------------

func TestParseInput_SimpleCommand(t *testing.T) {
	cmd, args := ParseInput("peers")
	if cmd != "peers" {
		t.Errorf("cmd = %q, want %q", cmd, "peers")
	}
	if len(args) != 0 {
		t.Errorf("args = %v, want empty", args)
	}
}

func TestParseInput_CommandWithArgs(t *testing.T) {
	cmd, args := ParseInput("send peer123 whoami")
	if cmd != "send" {
		t.Errorf("cmd = %q, want %q", cmd, "send")
	}
	if len(args) != 2 || args[0] != "peer123" || args[1] != "whoami" {
		t.Errorf("args = %v, want [peer123 whoami]", args)
	}
}

func TestParseInput_EmptyString(t *testing.T) {
	cmd, args := ParseInput("")
	if cmd != "" {
		t.Errorf("cmd = %q, want empty", cmd)
	}
	if args != nil {
		t.Errorf("args = %v, want nil", args)
	}
}

func TestParseInput_WhitespaceOnly(t *testing.T) {
	cmd, args := ParseInput("   ")
	if cmd != "" {
		t.Errorf("cmd = %q, want empty", cmd)
	}
	if args != nil {
		t.Errorf("args = %v, want nil", args)
	}
}

func TestParseInput_ExtraSpaces(t *testing.T) {
	cmd, args := ParseInput("  sign    key123   ")
	if cmd != "sign" {
		t.Errorf("cmd = %q, want %q", cmd, "sign")
	}
	if len(args) != 1 || args[0] != "key123" {
		t.Errorf("args = %v, want [key123]", args)
	}
}

func TestParseInput_DoubleQuotes(t *testing.T) {
	cmd, args := ParseInput(`send peer1 "hello world"`)
	if cmd != "send" {
		t.Errorf("cmd = %q, want %q", cmd, "send")
	}
	if len(args) != 2 {
		t.Fatalf("args len = %d, want 2", len(args))
	}
	if args[0] != "peer1" {
		t.Errorf("args[0] = %q, want %q", args[0], "peer1")
	}
	if args[1] != "hello world" {
		t.Errorf("args[1] = %q, want %q", args[1], "hello world")
	}
}

func TestParseInput_SingleQuotes(t *testing.T) {
	cmd, args := ParseInput("exec 'ls -la /tmp'")
	if cmd != "exec" {
		t.Errorf("cmd = %q, want %q", cmd, "exec")
	}
	if len(args) != 1 || args[0] != "ls -la /tmp" {
		t.Errorf("args = %v, want [ls -la /tmp]", args)
	}
}

func TestParseInput_Tabs(t *testing.T) {
	cmd, args := ParseInput("send\tpeer1\tcommand")
	if cmd != "send" {
		t.Errorf("cmd = %q, want %q", cmd, "send")
	}
	if len(args) != 2 || args[0] != "peer1" || args[1] != "command" {
		t.Errorf("args = %v, want [peer1 command]", args)
	}
}

func TestParseInput_MixedQuotes(t *testing.T) {
	cmd, args := ParseInput(`send "peer one" 'arg two'`)
	if cmd != "send" {
		t.Errorf("cmd = %q, want %q", cmd, "send")
	}
	if len(args) != 2 {
		t.Fatalf("args len = %d, want 2", len(args))
	}
	if args[0] != "peer one" {
		t.Errorf("args[0] = %q, want %q", args[0], "peer one")
	}
	if args[1] != "arg two" {
		t.Errorf("args[1] = %q, want %q", args[1], "arg two")
	}
}

func TestSocketPath_NoFingerprint(t *testing.T) {
	if SocketPath == "/tmp/raccoons-den-rascal.sock" {
		t.Error("SocketPath should not be the old fingerprint")
	}
	if SocketPath == "" {
		t.Error("SocketPath should not be empty")
	}
}

func TestParseInput_SingleWord(t *testing.T) {
	cmd, args := ParseInput("help")
	if cmd != "help" {
		t.Errorf("cmd = %q, want %q", cmd, "help")
	}
	if len(args) != 0 {
		t.Errorf("args = %v, want empty", args)
	}
}

func TestParseInput_QuotedEmpty(t *testing.T) {
	cmd, args := ParseInput(`send ""`)
	if cmd != "send" {
		t.Errorf("cmd = %q, want %q", cmd, "send")
	}
	// Empty quoted string should not produce an arg
	if len(args) != 0 {
		t.Errorf("args = %v, want empty (empty quotes)", args)
	}
}
