package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// buildNTLM builds a minimal but structurally valid NTLMSSP message of the
// given type. For a Type-2 (challenge) it embeds an 8-byte server challenge at
// the canonical offset so ServerChallenge can round-trip it.
func buildNTLM(msgType uint32, challenge []byte) []byte {
	// Header is signature(8) + type(4). Type-2 needs bytes out to offset 32
	// (target-name fields + flags + the 8-byte challenge at offset 24).
	size := 12
	if msgType == MsgChallenge {
		size = 32
	}
	b := make([]byte, size)
	copy(b, ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:12], msgType)
	if msgType == MsgChallenge && challenge != nil {
		copy(b[serverChallengeOffset:serverChallengeOffset+8], challenge)
	}
	return b
}

func TestIsNTLMSSP(t *testing.T) {
	if !IsNTLMSSP(buildNTLM(MsgNegotiate, nil)) {
		t.Fatal("valid NTLMSSP not recognized")
	}
	if IsNTLMSSP([]byte("GET / HTTP/1.1")) {
		t.Fatal("non-NTLM bytes misclassified as NTLMSSP")
	}
	if IsNTLMSSP(nil) {
		t.Fatal("nil misclassified as NTLMSSP")
	}
	if IsNTLMSSP([]byte("NTLMSSP")) { // 7 bytes, missing trailing NUL
		t.Fatal("short signature misclassified")
	}
}

func TestMessageType(t *testing.T) {
	for _, want := range []uint32{MsgNegotiate, MsgChallenge, MsgAuthenticate} {
		got, err := MessageType(buildNTLM(want, nil))
		if err != nil {
			t.Fatalf("MessageType(%d): %v", want, err)
		}
		if got != want {
			t.Fatalf("MessageType = %d, want %d", got, want)
		}
	}

	if _, err := MessageType([]byte("not ntlm at all")); !errors.Is(err, ErrNotNTLM) {
		t.Fatalf("expected ErrNotNTLM, got %v", err)
	}
	if _, err := MessageType(ntlmSignature); !errors.Is(err, ErrShortMessage) {
		t.Fatalf("expected ErrShortMessage for header-only, got %v", err)
	}
}

func TestServerChallenge(t *testing.T) {
	want := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	c, err := ServerChallenge(buildNTLM(MsgChallenge, want))
	if err != nil {
		t.Fatalf("ServerChallenge: %v", err)
	}
	if !bytes.Equal(c[:], want) {
		t.Fatalf("challenge = %x, want %x", c, want)
	}

	// A too-short "Type-2" must error rather than panic on the slice.
	if _, err := ServerChallenge(buildNTLM(MsgChallenge, nil)[:serverChallengeOffset+2]); !errors.Is(err, ErrShortMessage) {
		t.Fatalf("expected ErrShortMessage for truncated Type-2, got %v", err)
	}
}

func TestClassifyExpect(t *testing.T) {
	if err := classifyExpect(buildNTLM(MsgNegotiate, nil), MsgNegotiate); err != nil {
		t.Fatalf("classifyExpect matching type: %v", err)
	}
	if err := classifyExpect(buildNTLM(MsgAuthenticate, nil), MsgNegotiate); err == nil {
		t.Fatal("classifyExpect accepted wrong message type")
	}
	if err := classifyExpect([]byte("not an ntlmssp blob at all"), MsgNegotiate); !errors.Is(err, ErrNotNTLM) {
		t.Fatalf("expected ErrNotNTLM, got %v", err)
	}
}
