package teamsc2

import (
	"errors"
	"testing"
)

func TestEncodeDecodeCommand(t *testing.T) {
	const psk = "mesh-psk"
	in := Command{OpID: "12D3KooWabc", CmdID: "deadbeef", Cmd: "ipconfig /all"}

	payload, err := EncodeCommand(in, psk)
	if err != nil {
		t.Fatalf("EncodeCommand: %v", err)
	}
	out, err := DecodeCommand(payload, psk)
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip mismatch: got %+v want %+v", out, in)
	}
}

func TestDecodeCommandWrongPSK(t *testing.T) {
	payload, _ := EncodeCommand(Command{OpID: "x", CmdID: "y", Cmd: "z"}, "psk-a")
	if _, err := DecodeCommand(payload, "psk-b"); !errors.Is(err, ErrNotCommand) {
		t.Fatalf("got %v want ErrNotCommand", err)
	}
}

func TestDecodeCommandRejectsEmptyCmd(t *testing.T) {
	// A well-sealed envelope with no command must be rejected (not our command).
	payload, err := EncodeCommand(Command{OpID: "op", CmdID: "id", Cmd: ""}, "psk")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCommand(payload, "psk"); !errors.Is(err, ErrNotCommand) {
		t.Fatalf("empty cmd: got %v want ErrNotCommand", err)
	}
}

func TestDecodeCommandRejectsNonEnvelope(t *testing.T) {
	// Sealed plaintext that is valid GCM but not a JSON envelope => ErrNotCommand.
	sealed, err := Seal([]byte("just some sealed text, not json"), "psk")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCommand(sealed, "psk"); !errors.Is(err, ErrNotCommand) {
		t.Fatalf("non-envelope: got %v want ErrNotCommand", err)
	}
}
