package smbserve

import "encoding/binary"

// Self-contained SPNEGO (RFC 4178) + NTLMSSP encoders — just enough for a
// server to advertise NTLM in the NEGOTIATE response, hand back a Type-2
// CHALLENGE in the first SESSION_SETUP round, and accept-complete the second.
// This mirrors pkg/relay/spnego.go but is duplicated here so smbserve does not
// depend on package relay. We do NOT validate the client's Type-1/Type-3 beyond
// classifying the NTLMSSP message type: this is a GUEST server (see REST-GAPS in
// server.go) — it authenticates nobody and grants read-only guest access.

var (
	oidSPNEGO  = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLMSSP = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

	ntlmSignature = []byte("NTLMSSP\x00")
)

const (
	ntlmMsgNegotiate    uint32 = 1
	ntlmMsgChallenge    uint32 = 2
	ntlmMsgAuthenticate uint32 = 3

	spnegoAcceptCompleted  = 0
	spnegoAcceptIncomplete = 1
)

// ── DER ──

func derLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n & 0xff)}, b...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, derLength(len(content))...)
	return append(out, content...)
}

func readTLV(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	l := int(b[1])
	i := 2
	if l&0x80 != 0 {
		nbytes := l & 0x7f
		if nbytes == 0 || nbytes > 4 || 2+nbytes > len(b) {
			return 0, nil, nil, false
		}
		l = 0
		for j := 0; j < nbytes; j++ {
			l = l<<8 | int(b[2+j])
		}
		i = 2 + nbytes
	}
	if l < 0 || i+l > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[i : i+l], b[i+l:], true
}

// ── NTLM classification ──

func isNTLMSSP(b []byte) bool {
	return len(b) >= len(ntlmSignature) && string(b[:len(ntlmSignature)]) == string(ntlmSignature)
}

// ntlmMessageType returns the NTLMSSP message type (1/2/3), or 0 if the blob is
// not a well-formed NTLM message.
func ntlmMessageType(b []byte) uint32 {
	if len(b) < 12 || !isNTLMSSP(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[8:12])
}

// scanNTLM walks a DER structure and returns the first OCTET STRING carrying the
// NTLMSSP signature; also accepts a bare NTLM blob.
func scanNTLM(b []byte) []byte {
	if isNTLMSSP(b) {
		return b
	}
	for len(b) > 0 {
		tag, content, rest, ok := readTLV(b)
		if !ok {
			return nil
		}
		if tag == 0x04 && isNTLMSSP(content) {
			return content
		}
		if tag&0x20 != 0 { // constructed — recurse
			if tok := scanNTLM(content); tok != nil {
				return tok
			}
		}
		b = rest
	}
	return nil
}

// ── SPNEGO server tokens ──

// spnegoNegTokenInit builds the NEGOTIATE-response security buffer: a
// GSSAPI-wrapped NegTokenInit advertising NTLMSSP as the only mechanism.
func spnegoNegTokenInit() []byte {
	mechTypes := derTLV(0x30, oidNTLMSSP)
	mechCtx := derTLV(0xA0, mechTypes)
	initSeq := derTLV(0x30, mechCtx)
	negInit := derTLV(0xA0, initSeq)
	inner := append(append([]byte{}, oidSPNEGO...), negInit...)
	return derTLV(0x60, inner)
}

// spnegoNegTokenResp wraps a server NTLM token (the Type-2 challenge) in a
// NegTokenResp. token==nil produces a bare state token (the final accept).
func spnegoNegTokenResp(negState byte, includeMech bool, token []byte) []byte {
	var seq []byte
	seq = append(seq, derTLV(0xA0, derTLV(0x0A, []byte{negState}))...) // [0] negState
	if includeMech {
		seq = append(seq, derTLV(0xA1, oidNTLMSSP)...) // [1] supportedMech
	}
	if token != nil {
		seq = append(seq, derTLV(0xA2, derTLV(0x04, token))...) // [2] responseToken
	}
	return derTLV(0xA1, derTLV(0x30, seq))
}

// buildNTLMChallenge builds a minimal but well-formed NTLMSSP Type-2 CHALLENGE
// message with a fixed server challenge. Layout: signature(8) + type(4) +
// TargetNameFields(8) + NegotiateFlags(4) + ServerChallenge(8) + Reserved(8) +
// TargetInfoFields(8) + Version(8). We advertise no target name / target info
// (their length/offset fields are zeroed) — a guest server needs no NTLMv2
// target info, and the client's Type-3 is accepted unconditionally.
func buildNTLMChallenge() []byte {
	const (
		negUnicode    = 0x00000001
		negNTLM       = 0x00000200
		negTargetInfo = 0x00800000
		reqTarget     = 0x00000004
	)
	msg := make([]byte, 56)
	copy(msg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:12], ntlmMsgChallenge)
	// TargetNameFields [12:20] = 0 (no target name).
	binary.LittleEndian.PutUint32(msg[20:24], negUnicode|negNTLM|reqTarget)
	// ServerChallenge [24:32] — a fixed, obviously-server nonce. Guest auth does
	// not verify the response, so the exact value is immaterial.
	copy(msg[24:32], []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})
	// Reserved [32:40] = 0, TargetInfoFields [40:48] = 0, Version [48:56] = 0.
	return msg
}
