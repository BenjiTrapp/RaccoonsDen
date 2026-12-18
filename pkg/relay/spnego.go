package relay

import "errors"

// Minimal SPNEGO (RFC 4178) codec, sufficient to carry NTLMSSP as the sole
// mechanism through an SMB2 SESSION_SETUP exchange. This is the *verifiable*
// heart of the SMB2 capture front-end: it is pure-Go DER with no external
// dependency and is unit-tested in isolation. Two directions are needed:
//
//   - EXTRACT: pull the raw NTLM blob (Type-1 / Type-3) out of the client's
//     GSS token (a NegTokenInit for the first SESSION_SETUP, a NegTokenResp for
//     the second). We do this by walking the DER and returning the first OCTET
//     STRING that carries the "NTLMSSP\0" signature — robust to the structural
//     differences between init/resp and to optional fields we don't care about.
//   - WRAP: build the server side — a NegTokenInit that advertises NTLMSSP in
//     the NEGOTIATE response, and a NegTokenResp that carries the target's
//     Type-2 challenge back in the SESSION_SETUP response.
//
// We intentionally do NOT implement full GSS mechanism negotiation, mechListMIC
// validation, or multi-mech fallback: NTLM is the only mechanism we relay, and
// full negotiation correctness is part of the documented Windows-interop
// rest-gap (see smb2_capture.go).
var (
	// SPNEGO OID 1.3.6.1.5.5.2, encoded as a complete OID TLV (tag 0x06).
	oidSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	// NTLMSSP OID 1.3.6.1.4.1.311.2.2.10, complete OID TLV.
	oidNTLMSSP = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// SPNEGO negState values (RFC 4178).
const (
	spnegoAcceptCompleted  = 0
	spnegoAcceptIncomplete = 1
)

// ErrNoNTLMToken is returned when a security buffer carries no NTLMSSP blob.
var ErrNoNTLMToken = errors.New("relay: no NTLMSSP token in SPNEGO buffer")

// derLength encodes a DER definite length.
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

// derTLV builds a DER tag-length-value.
func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, derLength(len(content))...)
	return append(out, content...)
}

// readTLV parses one DER element, returning its tag, content, and the remaining
// bytes after it.
func readTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("relay: DER truncated")
	}
	tag = b[0]
	l := int(b[1])
	i := 2
	if l&0x80 != 0 { // long form
		nbytes := l & 0x7f
		if nbytes == 0 || nbytes > 4 || 2+nbytes > len(b) {
			return 0, nil, nil, errors.New("relay: DER bad length")
		}
		l = 0
		for j := 0; j < nbytes; j++ {
			l = l<<8 | int(b[2+j])
		}
		i = 2 + nbytes
	}
	if l < 0 || i+l > len(b) {
		return 0, nil, nil, errors.New("relay: DER length overruns buffer")
	}
	return tag, b[i : i+l], b[i+l:], nil
}

// spnegoExtractNTLM returns the raw NTLM message carried inside a GSS/SPNEGO
// security buffer. It also accepts a bare NTLM blob (no wrapper), which some
// clients/tools send once the mechanism has been pinned.
func spnegoExtractNTLM(buf []byte) ([]byte, error) {
	if IsNTLMSSP(buf) {
		return buf, nil
	}
	if tok := scanNTLM(buf); tok != nil {
		return tok, nil
	}
	return nil, ErrNoNTLMToken
}

// scanNTLM walks the DER structure and returns the content of the first
// primitive OCTET STRING that begins with the NTLMSSP signature.
func scanNTLM(b []byte) []byte {
	for len(b) > 0 {
		tag, content, rest, err := readTLV(b)
		if err != nil {
			return nil
		}
		if tag == 0x04 && IsNTLMSSP(content) { // OCTET STRING carrying NTLM
			return content
		}
		if tag&0x20 != 0 { // constructed — recurse (SEQUENCE / context / GSS wrapper)
			if tok := scanNTLM(content); tok != nil {
				return tok
			}
		}
		b = rest
	}
	return nil
}

// spnegoNegTokenInit builds the server's NEGOTIATE-response security buffer: a
// GSSAPI-wrapped NegTokenInit advertising NTLMSSP as the only supported mech.
func spnegoNegTokenInit() []byte {
	mechTypes := derTLV(0x30, oidNTLMSSP) // MechTypeList ::= SEQUENCE OF OID
	mechCtx := derTLV(0xA0, mechTypes)    // [0] mechTypes
	initSeq := derTLV(0x30, mechCtx)      // NegTokenInit ::= SEQUENCE
	negInit := derTLV(0xA0, initSeq)      // [0] negTokenInit
	inner := append(append([]byte{}, oidSPNEGO...), negInit...)
	return derTLV(0x60, inner) // [APPLICATION 0] IMPLICIT SEQUENCE
}

// spnegoClientInit builds the CLIENT's initial GSS token: a NegTokenInit that
// advertises NTLMSSP and carries the Type-1 as the mechToken. This is what the
// LDAP relay target sends in the first SASL GSS-SPNEGO bind. (The SMB2 capture
// side only ever RECEIVES these; the LDAP target is the first place we produce
// one.)
func spnegoClientInit(token []byte) []byte {
	mechTypes := derTLV(0x30, oidNTLMSSP)        // MechTypeList ::= SEQUENCE OF OID
	mechCtx := derTLV(0xA0, mechTypes)           // [0] mechTypes
	mechTok := derTLV(0xA2, derTLV(0x04, token)) // [2] mechToken OCTET STRING
	initSeq := derTLV(0x30, append(mechCtx, mechTok...))
	negInit := derTLV(0xA0, initSeq) // [0] negTokenInit
	inner := append(append([]byte{}, oidSPNEGO...), negInit...)
	return derTLV(0x60, inner) // [APPLICATION 0] IMPLICIT SEQUENCE
}

// spnegoClientResp wraps the client's Type-3 in a NegTokenResp carrying only the
// responseToken (clients omit negState). Servers unwrap it with scanNTLM.
func spnegoClientResp(token []byte) []byte {
	seq := derTLV(0xA2, derTLV(0x04, token)) // [2] responseToken
	return derTLV(0xA1, derTLV(0x30, seq))   // [1] negTokenResp
}

// spnegoNegTokenResp wraps a server NTLM token (the Type-2 challenge) in a
// NegTokenResp. When token is nil it is a bare state token (used for the final
// accept-completed response after the victim's Type-3 has been captured).
func spnegoNegTokenResp(negState byte, includeMech bool, token []byte) []byte {
	var seq []byte
	// [0] negState ENUMERATED
	seq = append(seq, derTLV(0xA0, derTLV(0x0A, []byte{negState}))...)
	if includeMech {
		seq = append(seq, derTLV(0xA1, oidNTLMSSP)...) // [1] supportedMech
	}
	if token != nil {
		seq = append(seq, derTLV(0xA2, derTLV(0x04, token))...) // [2] responseToken
	}
	respSeq := derTLV(0x30, seq)
	return derTLV(0xA1, respSeq) // [1] negTokenResp
}
