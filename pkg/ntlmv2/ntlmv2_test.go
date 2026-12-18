package ntlmv2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// ── Known-Answer Tests against the OFFICIAL MS-NLMP §4.2.4 vectors ───────────
//
// MS-NLMP publishes a complete worked NTLMv2 example with fixed inputs (user
// "User", domain "Domain", password "Password", server challenge 0123456789abcdef,
// client challenge aaaaaaaaaaaaaaaa, timestamp 0). Because Authenticate takes the
// client challenge and the timestamp as parameters, the entire computation is
// deterministic and can be pinned to those published values.
//
// This is the only honest way to verify a credential primitive without a live
// domain: if NTProofStr and SessionBaseKey match the spec, the key schedule, the
// UTF-16 encoding, the upper-casing rule and the blob layout are all correct.
// A regression here means every PtH authentication silently fails (or worse,
// succeeds against the wrong key), so these vectors must never be "fixed" by
// regenerating them.

const (
	katUser     = "User"
	katDomain   = "Domain"
	katPassword = "Password"

	katNTHash         = "a4f49c406510bdcab6824ee7c30fd852" // MD4(UTF16LE("Password")) — NTOWFv1
	katResponseKeyNT  = "0c868a403bfd7a93a3001ef22ef02e3f" // NTOWFv2
	katNTProofStr     = "68cd0ab851e51c96aabc927bebef6a1c"
	katSessionBaseKey = "8de40ccadbc14a82f15cb0ad0de95ca3"

	// The CHALLENGE_MESSAGE's TargetInfo AV_PAIR list from the spec example:
	// MsvAvNbDomainName "Domain", MsvAvNbComputerName "Server", MsvAvEOL.
	katTargetInfo = "02000c0044006f006d00610069006e00" +
		"01000c0053006500720076006500720000000000"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestKAT_NTHashFromPassword(t *testing.T) {
	got := hex.EncodeToString(NTHashFromPassword(katPassword))
	if got != katNTHash {
		t.Fatalf("NTOWFv1 = %s, want MS-NLMP %s", got, katNTHash)
	}
}

func TestKAT_ResponseKeyNT(t *testing.T) {
	// NOTE the asymmetry the spec mandates: the USER is upper-cased, the DOMAIN is
	// not. Getting this wrong still produces a plausible-looking 16-byte key that
	// never authenticates — exactly why this vector matters.
	got := hex.EncodeToString(responseKeyNT(mustHex(t, katNTHash), katUser, katDomain))
	if got != katResponseKeyNT {
		t.Fatalf("NTOWFv2 = %s, want MS-NLMP %s", got, katResponseKeyNT)
	}
	if lower := hex.EncodeToString(responseKeyNT(mustHex(t, katNTHash), katUser, strings.ToUpper(katDomain))); lower == katResponseKeyNT {
		t.Error("upper-casing the domain produced the same key — the test cannot detect that bug")
	}
}

// katChallenge builds the CHALLENGE_MESSAGE of the spec example.
func katChallenge(t *testing.T) *Challenge {
	t.Helper()
	return &Challenge{
		ServerChallenge: [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		TargetName:      katDomain,
		TargetInfo:      mustHex(t, katTargetInfo),
		Flags:           flagNegotiateUnicode | flagRequestTarget | flagNegotiateNTLM | flagNegotiateTargetInfo | flagNegotiateExtendedSessionSec,
	}
}

func TestKAT_AuthenticateFromPassword(t *testing.T) {
	var cc [8]byte
	for i := range cc {
		cc[i] = 0xaa
	}
	resp, err := Authenticate(Credentials{User: katUser, Domain: katDomain, Password: katPassword},
		katChallenge(t), cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(resp.NTProofStr); got != katNTProofStr {
		t.Errorf("NTProofStr = %s, want MS-NLMP %s", got, katNTProofStr)
	}
	if got := hex.EncodeToString(resp.SessionBaseKey); got != katSessionBaseKey {
		t.Errorf("SessionBaseKey = %s, want MS-NLMP %s", got, katSessionBaseKey)
	}
}

// The whole point of the package: a bare NT hash must produce byte-identical
// output to the password path. If these two ever diverge, pass-the-hash is broken.
func TestKAT_PassTheHashEqualsPassword(t *testing.T) {
	var cc [8]byte
	for i := range cc {
		cc[i] = 0xaa
	}
	ch := katChallenge(t)
	withPass, err := Authenticate(Credentials{User: katUser, Domain: katDomain, Password: katPassword}, ch, cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	withHash, err := Authenticate(Credentials{User: katUser, Domain: katDomain, NTHash: mustHex(t, katNTHash)}, ch, cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withPass.Authenticate, withHash.Authenticate) {
		t.Fatal("pass-the-hash produced a different AUTHENTICATE message than the password path")
	}
	if !bytes.Equal(withPass.NTProofStr, withHash.NTProofStr) {
		t.Fatal("pass-the-hash produced a different NTProofStr")
	}
}

// ── message encoding / decoding ──────────────────────────────────────────────

func TestNegotiateMessageShape(t *testing.T) {
	b := Negotiate()
	if len(b) != 32 {
		t.Fatalf("negotiate is %d bytes, want 32", len(b))
	}
	if !bytes.Equal(b[:8], []byte("NTLMSSP\x00")) {
		t.Error("missing NTLMSSP signature")
	}
	if mt := binary.LittleEndian.Uint32(b[8:12]); mt != 1 {
		t.Errorf("MessageType = %d, want 1", mt)
	}
	flags := binary.LittleEndian.Uint32(b[12:16])
	for name, f := range map[string]uint32{
		"UNICODE":                   flagNegotiateUnicode,
		"NTLM":                      flagNegotiateNTLM,
		"EXTENDED_SESSION_SECURITY": flagNegotiateExtendedSessionSec,
	} {
		if flags&f == 0 {
			t.Errorf("negotiate flags missing %s", name)
		}
	}
	// We must NOT ask for sealing: this package does authentication only, and
	// claiming SEAL would make a server expect an encrypted session we cannot
	// provide.
	const flagNegotiateSeal = 0x00000020
	if flags&flagNegotiateSeal != 0 {
		t.Error("negotiate flags claim SEAL, which this package does not implement")
	}
}

func TestParseChallenge_RoundTripAndBounds(t *testing.T) {
	ch := katChallenge(t)
	raw := encodeChallengeForTest(t, ch)
	got, err := ParseChallenge(raw)
	if err != nil {
		t.Fatalf("ParseChallenge: %v", err)
	}
	if got.ServerChallenge != ch.ServerChallenge {
		t.Errorf("server challenge = %x, want %x", got.ServerChallenge, ch.ServerChallenge)
	}
	if got.TargetName != katDomain {
		t.Errorf("target name = %q, want %q", got.TargetName, katDomain)
	}
	if !bytes.Equal(got.TargetInfo, ch.TargetInfo) {
		t.Errorf("target info round-trip mismatch")
	}

	// A malformed token must be an error, never a panic — it arrives from the
	// network, over an unauthenticated channel, from a host we are attacking.
	for name, bad := range map[string][]byte{
		"empty":        {},
		"short":        raw[:20],
		"bad sig":      append([]byte("NOTNTLM\x00"), raw[8:]...),
		"wrong type":   wrongType(raw),
		"bogus offset": bogusOffset(raw),
	} {
		if _, err := ParseChallenge(bad); err == nil {
			t.Errorf("%s: ParseChallenge accepted a malformed token", name)
		}
	}
}

func TestAuthenticateMessageLayout(t *testing.T) {
	var cc [8]byte
	resp, err := Authenticate(Credentials{User: katUser, Domain: katDomain, NTHash: mustHex(t, katNTHash),
		Workstation: "WS01"}, katChallenge(t), cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	m := resp.Authenticate
	if len(m) < 64 {
		t.Fatalf("authenticate is %d bytes, want >= 64", len(m))
	}
	if mt := binary.LittleEndian.Uint32(m[8:12]); mt != 3 {
		t.Fatalf("MessageType = %d, want 3", mt)
	}
	// Every descriptor must point inside the message.
	for _, off := range []int{12, 20, 28, 36, 44, 52} {
		n := int(binary.LittleEndian.Uint16(m[off:]))
		start := int(binary.LittleEndian.Uint32(m[off+4:]))
		if n > 0 && start+n > len(m) {
			t.Errorf("descriptor at %d points outside the message ([%d,%d), len %d)", off, start, start+n, len(m))
		}
	}
	// The NT response must begin with NTProofStr — that is what the server checks.
	ntLen := int(binary.LittleEndian.Uint16(m[20:]))
	ntOff := int(binary.LittleEndian.Uint32(m[24:]))
	if ntLen < 16 || !bytes.Equal(m[ntOff:ntOff+16], resp.NTProofStr) {
		t.Error("NtChallengeResponse does not start with NTProofStr")
	}
	// No key exchange is negotiated, so the session-key field must be empty.
	if n := binary.LittleEndian.Uint16(m[52:]); n != 0 {
		t.Errorf("EncryptedRandomSessionKey length = %d, want 0 (no key exchange)", n)
	}
	// The user name is sent as UTF-16LE.
	uLen := int(binary.LittleEndian.Uint16(m[36:]))
	uOff := int(binary.LittleEndian.Uint32(m[40:]))
	if got := fromUTF16LE(m[uOff : uOff+uLen]); got != katUser {
		t.Errorf("user name = %q, want %q", got, katUser)
	}
}

func TestCredentialsValidate(t *testing.T) {
	cases := map[string]struct {
		c  Credentials
		ok bool
	}{
		"password":   {Credentials{User: "u", Password: "p"}, true},
		"hash":       {Credentials{User: "u", NTHash: make([]byte, 16)}, true},
		"no user":    {Credentials{Password: "p"}, false},
		"no secret":  {Credentials{User: "u"}, false},
		"short hash": {Credentials{User: "u", NTHash: make([]byte, 8)}, false},
		"long hash":  {Credentials{User: "u", NTHash: make([]byte, 32)}, false},
	}
	for name, c := range cases {
		err := c.c.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%s: Validate() err = %v, want ok=%v", name, err, c.ok)
		}
	}
}

// Falling back to the server-announced target name when no domain is given is what
// a Windows client does; it changes the response key, so it is worth pinning.
func TestDomainDefaultsToTargetName(t *testing.T) {
	var cc [8]byte
	ch := katChallenge(t)
	withExplicit, err := Authenticate(Credentials{User: katUser, Domain: katDomain, NTHash: mustHex(t, katNTHash)}, ch, cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	withDefault, err := Authenticate(Credentials{User: katUser, NTHash: mustHex(t, katNTHash)}, ch, cc, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withExplicit.NTProofStr, withDefault.NTProofStr) {
		t.Error("an empty domain should fall back to the challenge's target name")
	}
}

func TestFiletimeEncoding(t *testing.T) {
	// Zero time must encode as eight zero bytes (what the MS-NLMP vectors use).
	if got := appendFiletime(nil, time.Time{}); !bytes.Equal(got, make([]byte, 8)) {
		t.Errorf("zero time encoded as %x, want 8 zero bytes", got)
	}
	// 1601-01-01 is the FILETIME epoch; 1970 must land on the known delta.
	got := binary.LittleEndian.Uint64(appendFiletime(nil, time.Unix(0, 0)))
	if got != 116444736000000000 {
		t.Errorf("unix epoch as FILETIME = %d, want 116444736000000000", got)
	}
}

// ── helpers that build deliberately malformed / synthetic tokens ─────────────

func encodeChallengeForTest(t *testing.T, ch *Challenge) []byte {
	t.Helper()
	name := utf16le(ch.TargetName)
	const hdr = 48
	b := make([]byte, hdr)
	copy(b, []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(b[8:], 2)
	binary.LittleEndian.PutUint32(b[20:], ch.Flags)
	copy(b[24:32], ch.ServerChallenge[:])
	// TargetName descriptor at 12, TargetInfo descriptor at 40.
	binary.LittleEndian.PutUint16(b[12:], uint16(len(name)))
	binary.LittleEndian.PutUint16(b[14:], uint16(len(name)))
	binary.LittleEndian.PutUint32(b[16:], hdr)
	binary.LittleEndian.PutUint16(b[40:], uint16(len(ch.TargetInfo)))
	binary.LittleEndian.PutUint16(b[42:], uint16(len(ch.TargetInfo)))
	binary.LittleEndian.PutUint32(b[44:], uint32(hdr+len(name)))
	return append(append(b, name...), ch.TargetInfo...)
}

func wrongType(raw []byte) []byte {
	b := append([]byte{}, raw...)
	binary.LittleEndian.PutUint32(b[8:], 3)
	return b
}

func bogusOffset(raw []byte) []byte {
	b := append([]byte{}, raw...)
	binary.LittleEndian.PutUint32(b[16:], 0xffffff) // target name offset far past the end
	return b
}
