// Package ntlmv2 implements the CLIENT half of NTLMv2 authentication (MS-NLMP)
// with one specific capability the stock Go options lack: authenticating from an
// **NT hash alone** — pass-the-hash.
//
// Why this exists. The WinRM client's NTLM backend (github.com/Azure/go-ntlmssp,
// via github.com/masterzen/winrm) derives the response key from a *plaintext
// password*: it computes NTOWFv2 = HMAC-MD5(MD4(UTF16LE(password)), …) internally
// and offers no way to inject MD4(password) directly. That made WinRM
// password-only while the SMB client (go-smb2's NTLMInitiator, which takes a
// `Hash []byte`) has always supported PtH — a documented rest-gap and an odd
// asymmetry for a lateral-movement toolkit. This package closes it.
//
// Scope, deliberately narrow:
//
//   - NTLMv2 only. NTLMv1 is not implemented and will not be: it is broken and
//     disabled on any estate worth testing.
//   - Authentication only. No signing (MIC), no sealing, no key exchange: the
//     transport that uses this is HTTPS/HTTP, which does not need NTLM's own
//     integrity layer, and negotiating SIGN/SEAL would only add failure modes.
//     SessionBaseKey is computed and exposed because it is cheap and a future
//     signing path would need it — nothing here consumes it.
//   - No SPNEGO wrapper. Windows accepts a raw NTLMSSP token under both the
//     `NTLM` and `Negotiate` HTTP schemes (it sniffs the "NTLMSSP\0" signature),
//     which is what the HTTP negotiator in this package relies on.
//
// Everything in this file is pure and deterministic given a client challenge and
// timestamp, which is what makes it verifiable offline against the official
// MS-NLMP §4.2.4 test vectors (see ntlmv2_test.go).
package ntlmv2

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // MD4 is mandated by MS-NLMP
)

// Negotiate flags (MS-NLMP 2.2.2.5). Only the ones this package sets or reads.
const (
	flagNegotiateUnicode            uint32 = 0x00000001
	flagRequestTarget               uint32 = 0x00000002
	flagNegotiateNTLM               uint32 = 0x00000200
	flagNegotiateAlwaysSign         uint32 = 0x00008000
	flagNegotiateExtendedSessionSec uint32 = 0x00080000
	flagNegotiateTargetInfo         uint32 = 0x00800000
	flagNegotiate128                uint32 = 0x20000000
	flagNegotiate56                 uint32 = 0x80000000
)

// clientFlags is what the NEGOTIATE message advertises: Unicode, ask for the
// target name, NTLM(v2) with extended session security. No SIGN/SEAL/KEY_EXCH —
// see the package doc.
const clientFlags = flagNegotiateUnicode |
	flagRequestTarget |
	flagNegotiateNTLM |
	flagNegotiateAlwaysSign |
	flagNegotiateExtendedSessionSec |
	flagNegotiate128 |
	flagNegotiate56

var signature = []byte("NTLMSSP\x00")

// NTHashLen is the length of an NT hash (MD4 of the UTF-16LE password).
const NTHashLen = 16

// Credentials carry what the client authenticates with. Exactly one of Password
// or NTHash must be set; NTHash is the pass-the-hash path.
//
// NTHash is NEVER logged or formatted by this package: it is the credential
// itself, equivalent to the password for authentication purposes.
type Credentials struct {
	User     string
	Domain   string
	Password string
	NTHash   []byte // 16 bytes (MD4 of UTF16LE(password)); takes precedence
	// Workstation is cosmetic for authentication but shows up in server-side
	// logs. Empty sends an empty field rather than inventing a plausible name —
	// the caller decides what to blend in as.
	Workstation string
}

// Validate checks the credential shape without touching the secret material.
func (c Credentials) Validate() error {
	if strings.TrimSpace(c.User) == "" {
		return fmt.Errorf("ntlmv2: empty user")
	}
	if len(c.NTHash) == 0 && c.Password == "" {
		return fmt.Errorf("ntlmv2: neither password nor NT hash supplied")
	}
	if len(c.NTHash) != 0 && len(c.NTHash) != NTHashLen {
		return fmt.Errorf("ntlmv2: NT hash must be %d bytes, got %d", NTHashLen, len(c.NTHash))
	}
	return nil
}

// NTHashFromPassword computes the NT hash, MD4(UTF16LE(password)) — "NTOWFv1" in
// MS-NLMP terms. It exists so a password and a hash take the exact same code path
// from NTOWFv2 onwards: one implementation, one set of tests.
func NTHashFromPassword(password string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return h.Sum(nil)
}

// responseKeyNT computes NTOWFv2 = HMAC_MD5(NTHash, UTF16LE(UPPER(user) + domain))
// (MS-NLMP 3.3.2). The domain is NOT upper-cased — only the user is, which is a
// classic implementation trap.
func responseKeyNT(ntHash []byte, user, domain string) []byte {
	m := hmac.New(md5.New, ntHash)
	m.Write(utf16le(strings.ToUpper(user) + domain))
	return m.Sum(nil)
}

// Challenge is the parsed CHALLENGE_MESSAGE (type 2) the server returns.
type Challenge struct {
	ServerChallenge [8]byte
	TargetName      string
	TargetInfo      []byte // raw AV_PAIR list; fed verbatim into the response blob
	Flags           uint32
}

// Negotiate builds the NEGOTIATE_MESSAGE (type 1).
func Negotiate() []byte {
	b := make([]byte, 32)
	copy(b, signature)
	binary.LittleEndian.PutUint32(b[8:], 1) // MessageType
	binary.LittleEndian.PutUint32(b[12:], clientFlags)
	// Domain (16:24) and Workstation (24:32) fields stay zero: supplying them in
	// the negotiate step is optional and servers ignore them.
	return b
}

// ParseChallenge decodes a CHALLENGE_MESSAGE. It validates the signature, the
// message type and every payload offset, so a malformed or truncated token is a
// clean error instead of a panic.
func ParseChallenge(b []byte) (*Challenge, error) {
	if len(b) < 48 {
		return nil, fmt.Errorf("ntlmv2: challenge too short (%d bytes, need >= 48)", len(b))
	}
	if !bytes.Equal(b[:8], signature) {
		return nil, fmt.Errorf("ntlmv2: bad NTLMSSP signature")
	}
	if mt := binary.LittleEndian.Uint32(b[8:12]); mt != 2 {
		return nil, fmt.Errorf("ntlmv2: expected CHALLENGE (type 2), got type %d", mt)
	}
	c := &Challenge{Flags: binary.LittleEndian.Uint32(b[20:24])}
	copy(c.ServerChallenge[:], b[24:32])

	name, err := readField(b, 12)
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: target name: %w", err)
	}
	if c.Flags&flagNegotiateUnicode != 0 {
		c.TargetName = fromUTF16LE(name)
	} else {
		c.TargetName = string(name)
	}

	// TargetInfo lives at offset 40 and only exists when the server says so.
	if c.Flags&flagNegotiateTargetInfo != 0 {
		ti, err := readField(b, 40)
		if err != nil {
			return nil, fmt.Errorf("ntlmv2: target info: %w", err)
		}
		c.TargetInfo = ti
	}
	return c, nil
}

// readField reads a (len, maxlen, offset) descriptor at off and returns the slice
// it points at, bounds-checked.
func readField(b []byte, off int) ([]byte, error) {
	if off+8 > len(b) {
		return nil, fmt.Errorf("descriptor at %d out of range", off)
	}
	n := int(binary.LittleEndian.Uint16(b[off : off+2]))
	start := int(binary.LittleEndian.Uint32(b[off+4 : off+8]))
	if n == 0 {
		return nil, nil
	}
	if start < 0 || start+n > len(b) {
		return nil, fmt.Errorf("payload [%d,%d) out of range (len %d)", start, start+n, len(b))
	}
	return b[start : start+n], nil
}

// Response holds the computed NTLMv2 material for one authentication.
type Response struct {
	Authenticate   []byte // the AUTHENTICATE_MESSAGE (type 3) to send
	NTProofStr     []byte // 16 bytes; the value a server recomputes to verify
	SessionBaseKey []byte // 16 bytes; unused here (no signing/sealing)
}

// Authenticate computes the AUTHENTICATE_MESSAGE for the given challenge.
//
// clientChallenge and now are parameters rather than generated internally so the
// whole computation is deterministic and can be pinned to the MS-NLMP test
// vectors. Production callers use AuthenticateRandom.
func Authenticate(creds Credentials, ch *Challenge, clientChallenge [8]byte, now time.Time) (*Response, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	ntHash := creds.NTHash
	if len(ntHash) == 0 {
		ntHash = NTHashFromPassword(creds.Password)
	}
	// The domain the response is keyed to: an explicit one wins, otherwise the
	// target name the server announced (what a Windows client does).
	domain := creds.Domain
	if domain == "" {
		domain = ch.TargetName
	}
	keyNT := responseKeyNT(ntHash, creds.User, domain)

	// temp = Responserversion(1) || HiResponserversion(1) || Z(6) || Time(8) ||
	//        ClientChallenge(8) || Z(4) || TargetInfo || Z(4)   (MS-NLMP 3.3.2)
	temp := make([]byte, 0, 28+len(ch.TargetInfo)+4)
	temp = append(temp, 0x01, 0x01, 0, 0, 0, 0, 0, 0)
	temp = appendFiletime(temp, now)
	temp = append(temp, clientChallenge[:]...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, ch.TargetInfo...)
	temp = append(temp, 0, 0, 0, 0)

	m := hmac.New(md5.New, keyNT)
	m.Write(ch.ServerChallenge[:])
	m.Write(temp)
	ntProof := m.Sum(nil)

	ntResponse := append(append([]byte{}, ntProof...), temp...)

	// LMv2 = HMAC_MD5(keyNT, ServerChallenge || ClientChallenge) || ClientChallenge
	lm := hmac.New(md5.New, keyNT)
	lm.Write(ch.ServerChallenge[:])
	lm.Write(clientChallenge[:])
	lmResponse := append(lm.Sum(nil), clientChallenge[:]...)

	sk := hmac.New(md5.New, keyNT)
	sk.Write(ntProof)
	sessionBaseKey := sk.Sum(nil)

	msg := buildAuthenticate(creds, domain, lmResponse, ntResponse, ch.Flags)
	return &Response{
		Authenticate:   msg,
		NTProofStr:     ntProof,
		SessionBaseKey: sessionBaseKey,
	}, nil
}

// AuthenticateRandom is Authenticate with a crypto/rand client challenge and the
// current time — the production entry point.
func AuthenticateRandom(creds Credentials, ch *Challenge) (*Response, error) {
	var cc [8]byte
	if _, err := rand.Read(cc[:]); err != nil {
		return nil, fmt.Errorf("ntlmv2: client challenge: %w", err)
	}
	return Authenticate(creds, ch, cc, time.Now())
}

// buildAuthenticate lays out the AUTHENTICATE_MESSAGE (MS-NLMP 2.2.1.3). The
// fixed header is 64 bytes (no Version, no MIC — neither is negotiated), followed
// by the payloads in the canonical order.
func buildAuthenticate(creds Credentials, domain string, lmResp, ntResp []byte, serverFlags uint32) []byte {
	user := utf16le(creds.User)
	dom := utf16le(domain)
	ws := utf16le(creds.Workstation)

	const hdr = 64
	payload := make([]byte, 0, len(lmResp)+len(ntResp)+len(dom)+len(user)+len(ws))
	b := make([]byte, hdr)
	copy(b, signature)
	binary.LittleEndian.PutUint32(b[8:], 3) // MessageType

	put := func(descOff int, data []byte) {
		off := hdr + len(payload)
		binary.LittleEndian.PutUint16(b[descOff:], uint16(len(data)))
		binary.LittleEndian.PutUint16(b[descOff+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(b[descOff+4:], uint32(off))
		payload = append(payload, data...)
	}
	put(12, lmResp) // LmChallengeResponse
	put(20, ntResp) // NtChallengeResponse
	put(28, dom)    // DomainName
	put(36, user)   // UserName
	put(44, ws)     // Workstation
	put(52, nil)    // EncryptedRandomSessionKey — empty, no key exchange

	// Echo the flags we actually support, intersected with what the server
	// offered, so we never claim a capability the server did not advertise.
	//
	// NEGOTIATE_FLAGS SITS AT OFFSET 60, NOT 56. The six field descriptors occupy
	// 12..60 — eight bytes each — and the last of them is
	// EncryptedRandomSessionKeyFields. Writing at 56 lands inside that
	// descriptor's OFFSET and leaves the real flags field zero.
	//
	// It worked anyway for years, because a server that has just issued the
	// challenge remembers the flags it negotiated and does not need the client to
	// repeat them. It stopped working the moment a caller needed the server to
	// READ them: CredSSP derives its sealing keys from the authenticate message's
	// flags, and with the field zero Windows refused the token with
	// SEC_E_INVALID_TOKEN and an event 4625 whose TargetUserName was EMPTY — no
	// NEGOTIATE_UNICODE, so it had parsed the UTF-16 username as OEM bytes.
	//
	// Verified not to regress the path that did work: WinRM pass-the-hash against
	// a live Windows 11 host returns the same identity before and after.
	binary.LittleEndian.PutUint32(b[60:], clientFlags&(serverFlags|flagNegotiateExtendedSessionSec))
	return append(b, payload...)
}

// appendFiletime appends t as a Windows FILETIME (100ns ticks since 1601-01-01,
// little-endian). A zero time encodes as eight zero bytes, which is what the
// MS-NLMP test vectors use.
func appendFiletime(dst []byte, t time.Time) []byte {
	var ticks uint64
	if !t.IsZero() {
		const epochDelta = 116444736000000000 // 1601→1970 in 100ns ticks
		ticks = uint64(t.UTC().UnixNano()/100) + epochDelta
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], ticks)
	return append(dst, b[:]...)
}

// utf16le encodes s as UTF-16LE without a BOM — the only string encoding NTLM
// uses once Unicode is negotiated.
func utf16le(s string) []byte {
	if s == "" {
		return nil
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u))
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[2*i:], r)
	}
	return out
}

// fromUTF16LE is the inverse, tolerating an odd trailing byte rather than failing.
func fromUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}
