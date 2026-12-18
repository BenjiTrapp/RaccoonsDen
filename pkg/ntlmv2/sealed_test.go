package ntlmv2

import (
	"encoding/binary"
	"testing"
	"time"
)

// NegotiateFlags sits at offset 60 of an AUTHENTICATE_MESSAGE, in BOTH builders.
//
// WHY THIS IS PINNED. The six field descriptors occupy 12..60 — eight bytes each
// — and the last of them is EncryptedRandomSessionKeyFields. Writing the flags at
// 56 lands inside that descriptor's offset field and leaves the real flags
// field ZERO.
//
// That survived for years because a server which has just issued the challenge
// remembers the flags it negotiated. It broke the moment something needed the
// server to READ them: CredSSP derives its sealing keys from this field, and with
// it zero Windows refused the token with SEC_E_INVALID_TOKEN and logged an event
// 4625 whose TargetUserName was EMPTY — without NEGOTIATE_UNICODE it had read the
// UTF-16 username as OEM bytes.
func TestNegotiateFlagsAreAtOffset60(t *testing.T) {
	ch := &Challenge{
		TargetName: "SRV",
		Flags: flagNegotiateUnicode | flagNegotiateNTLM | flagNegotiateExtendedSessionSec |
			flagNegotiateTargetInfo | flagNegotiate128 | flagNegotiate56,
		TargetInfo: []byte{0, 0, 0, 0},
	}
	creds := Credentials{User: "tdc", Password: "tdc"}

	// ── the plain path ──
	base, err := Authenticate(creds, ch, [8]byte{}, time.Time{})
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	m := base.Authenticate
	if len(m) < 64 {
		t.Fatalf("AUTHENTICATE_MESSAGE is %d bytes, shorter than its fixed header", len(m))
	}
	flags := binary.LittleEndian.Uint32(m[60:])
	if flags&flagNegotiateUnicode == 0 {
		t.Errorf("NegotiateFlags at offset 60 = %#08x and does not carry NEGOTIATE_UNICODE; "+
			"the field was written somewhere else and a server that reads it sees zero", flags)
	}
	// The EncryptedRandomSessionKey descriptor must be intact: its length is zero
	// here, and a stray flags write would have put a non-zero value in its offset.
	if n := binary.LittleEndian.Uint16(m[52:]); n != 0 {
		t.Errorf("EncryptedRandomSessionKeyFields.Len = %d, want 0 for the plain path", n)
	}

	// ── the sealed path ──
	sealed, err := AuthenticateSealed(creds, ch, [8]byte{}, [16]byte{}, time.Time{},
		SealOptions{})
	if err != nil {
		t.Fatalf("AuthenticateSealed: %v", err)
	}
	sm := sealed.Authenticate
	sf := binary.LittleEndian.Uint32(sm[60:])
	for name, bit := range map[string]uint32{
		"NEGOTIATE_UNICODE":  flagNegotiateUnicode,
		"NEGOTIATE_SEAL":     FlagNegotiateSeal,
		"NEGOTIATE_SIGN":     FlagNegotiateSign,
		"NEGOTIATE_KEY_EXCH": FlagNegotiateKeyExch,
	} {
		if sf&bit == 0 {
			t.Errorf("sealed flags at offset 60 = %#08x and lack %s; CredSSP derives its "+
				"sealing keys from this field", sf, name)
		}
	}
	// With key exchange the session key IS present, so its descriptor must say 16.
	if n := binary.LittleEndian.Uint16(sm[52:]); n != 16 {
		t.Errorf("EncryptedRandomSessionKeyFields.Len = %d, want 16 — the descriptor was "+
			"overwritten by something", n)
	}
}
