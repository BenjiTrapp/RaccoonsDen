package relay

import (
	"errors"
	"testing"
)

// clientNegTokenInit builds the GSSAPI-wrapped NegTokenInit a client sends in
// the first SESSION_SETUP, carrying the NTLM Type-1 as the mechToken.
func clientNegTokenInit(type1 []byte) []byte {
	mechTypes := derTLV(0x30, oidNTLMSSP)
	mechCtx := derTLV(0xA0, mechTypes)
	mechToken := derTLV(0xA2, derTLV(0x04, type1))
	initSeq := derTLV(0x30, append(append([]byte{}, mechCtx...), mechToken...))
	negInit := derTLV(0xA0, initSeq)
	inner := append(append([]byte{}, oidSPNEGO...), negInit...)
	return derTLV(0x60, inner)
}

func TestSPNEGOExtractFromNegTokenInit(t *testing.T) {
	type1 := buildNTLM(MsgNegotiate, nil)
	buf := clientNegTokenInit(type1)

	got, err := spnegoExtractNTLM(buf)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !bytesEqual(got, type1) {
		t.Fatalf("extracted Type-1 mismatch: got %x want %x", got, type1)
	}
}

func TestSPNEGOExtractFromNegTokenResp(t *testing.T) {
	type3 := buildNTLM(MsgAuthenticate, nil)
	// A client Type-3 arrives inside a NegTokenResp responseToken.
	buf := spnegoNegTokenResp(spnegoAcceptIncomplete, false, type3)

	got, err := spnegoExtractNTLM(buf)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if !bytesEqual(got, type3) {
		t.Fatalf("extracted Type-3 mismatch")
	}
}

func TestSPNEGOServerChallengeRoundTrip(t *testing.T) {
	// The server wraps the target's Type-2 in a NegTokenResp; a victim then
	// unwraps it to recover the challenge.
	type2 := buildNTLM(MsgChallenge, []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04})
	buf := spnegoNegTokenResp(spnegoAcceptIncomplete, true, type2)

	got, err := spnegoExtractNTLM(buf)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	c, err := ServerChallenge(got)
	if err != nil {
		t.Fatalf("server challenge: %v", err)
	}
	want := [8]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}
	if c != want {
		t.Fatalf("challenge mismatch: got %x want %x", c, want)
	}
}

func TestSPNEGOExtractBareNTLM(t *testing.T) {
	// A bare NTLM blob (no SPNEGO wrapper) must pass through unchanged.
	type1 := buildNTLM(MsgNegotiate, nil)
	got, err := spnegoExtractNTLM(type1)
	if err != nil || !bytesEqual(got, type1) {
		t.Fatalf("bare NTLM passthrough failed: %v", err)
	}
}

func TestSPNEGOExtractNoToken(t *testing.T) {
	// A well-formed SPNEGO init advertising the mech but with no NTLM token.
	buf := spnegoNegTokenInit()
	if _, err := spnegoExtractNTLM(buf); !errors.Is(err, ErrNoNTLMToken) {
		t.Fatalf("expected ErrNoNTLMToken, got %v", err)
	}
}

func TestDERLongLength(t *testing.T) {
	// A definite length > 127 must round-trip through the long-form encoder and
	// the TLV reader.
	big := make([]byte, 300)
	for i := range big {
		big[i] = byte(i)
	}
	tlv := derTLV(0x04, big)
	tag, content, rest, err := readTLV(tlv)
	if err != nil {
		t.Fatalf("readTLV: %v", err)
	}
	if tag != 0x04 || len(content) != 300 || len(rest) != 0 {
		t.Fatalf("long-form TLV round-trip failed: tag=%x len=%d rest=%d", tag, len(content), len(rest))
	}
}
