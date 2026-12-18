package ntlmv2

// Sealing, key exchange and the MIC: what an authentication-only NTLM client
// does not need and CredSSP cannot work without.
//
// WHY THIS IS A SEPARATE FILE AND NOT A CHANGE TO ntlmv2.go. The existing
// Authenticate path is pinned to the MS-NLMP test vectors and is used by
// pkg/relay, pkg/smbserve and the HTTP client. CredSSP (MS-CSSP) needs three
// things none of them do:
//
//   - NEGOTIATE_SEAL/SIGN, because the public-key binding and the credentials
//     themselves travel inside a GSS wrap;
//   - NEGOTIATE_KEY_EXCH, so the session key is the client's random one rather
//     than the NTLMv2 base key;
//   - a Version field and a MIC, which modern Windows wants in an NTLM
//     exchange it is going to derive keys from.
//
// Changing the shared flags would alter every one of those callers' wire bytes
// for no benefit to them, so the capability is additive and opt-in.

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"fmt"
	"time"
)

const (
	FlagNegotiateSign    uint32 = 0x00000010
	FlagNegotiateSeal    uint32 = 0x00000020
	FlagNegotiateKeyExch uint32 = 0x40000000
	FlagNegotiateVersion uint32 = 0x02000000
)

// SealOptions asks for the extras CredSSP needs.
type SealOptions struct {
	// NegotiateMessage and ChallengeMessage are the two preceding messages,
	// verbatim. They are required for the MIC, which is an HMAC over all three
	// messages in order — without them a MIC cannot be computed, so asking for
	// one without them is an error rather than a silently absent MIC.
	NegotiateMessage []byte
	ChallengeMessage []byte

	// OSVersion is the 8-byte VERSION field (major, minor, build LE, 3 zero
	// bytes, NTLM revision 15). It is sent because a MIC is only meaningful in a
	// message that declares a version.
	OSVersion [8]byte

	// WithMIC adds the 16-byte MIC. Windows accepts a CredSSP NTLM exchange
	// without one, which is why this is a switch and not an assumption: the
	// measurement is recorded in docs/E2E_TESTLOG.md rather than guessed.
	WithMIC bool
}

// DefaultOSVersion is what this client reports: Windows 10/11 build 19041,
// NTLM revision 15. A version field has to say something, and claiming a
// current, extremely common build is the quietest available answer.
var DefaultOSVersion = [8]byte{10, 0, 0x41, 0x4A, 0, 0, 0, 15}

// NegotiateSealed builds a NEGOTIATE_MESSAGE that advertises signing, sealing and
// key exchange, with the Version field present.
//
// WHY A SECOND NEGOTIATE EXISTS. The plain Negotiate() advertises
// authentication only, and a CredSSP server answered it with a TLS "internal
// error" — not a CredSSP error code, not a close: an alert, at the first
// message. CredSSP is defined over a confidentiality-capable context (MS-CSSP
// 3.1.5 seals the public-key binding), so a context that cannot seal is refused
// before the exchange begins.
func NegotiateSealed() []byte {
	flags := clientFlags | FlagNegotiateSign | FlagNegotiateSeal |
		FlagNegotiateKeyExch | FlagNegotiateVersion
	b := make([]byte, 40)
	copy(b, signature)
	binary.LittleEndian.PutUint32(b[8:], 1) // MessageType
	binary.LittleEndian.PutUint32(b[12:], flags)
	// Domain (16:24) and Workstation (24:32) stay zero; the Version field at 32
	// is what the added flag promises.
	copy(b[32:40], DefaultOSVersion[:])
	return b
}

// SealedResponse is an AUTHENTICATE_MESSAGE plus the keys a caller needs to seal
// and sign with.
type SealedResponse struct {
	Authenticate []byte
	NTProofStr   []byte

	// ExportedSessionKey is the key everything else is derived from. With
	// NEGOTIATE_KEY_EXCH it is a fresh random key (sent to the server encrypted
	// with the NTLMv2 base key); without it, it IS the base key.
	ExportedSessionKey []byte

	ClientSigningKey []byte
	ClientSealingKey []byte
	ServerSigningKey []byte
	ServerSealingKey []byte

	Flags uint32
}

// AuthenticateSealed computes an AUTHENTICATE_MESSAGE that negotiates signing,
// sealing and key exchange, and derives the four directional keys.
//
// clientChallenge, sessionKey and now are parameters so the whole computation is
// deterministic and testable; AuthenticateSealedRandom is the production entry.
func AuthenticateSealed(creds Credentials, ch *Challenge, clientChallenge [8]byte,
	sessionKey [16]byte, now time.Time, opts SealOptions) (*SealedResponse, error) {

	if opts.WithMIC && (len(opts.NegotiateMessage) == 0 || len(opts.ChallengeMessage) == 0) {
		return nil, fmt.Errorf("ntlmv2: a MIC covers all three messages, so the negotiate " +
			"and challenge bytes are required")
	}

	// The NTLMv2 response itself is identical to the authentication-only case,
	// so it is computed by the same code — there is exactly one implementation of
	// the NTLMv2 proof in this tree.
	base, err := Authenticate(creds, ch, clientChallenge, now)
	if err != nil {
		return nil, err
	}

	// KeyExchangeKey is the session base key for NTLMv2 (MS-NLMP 3.4.5.1).
	keyExchangeKey := base.SessionBaseKey

	flags := clientFlags | FlagNegotiateSign | FlagNegotiateSeal | FlagNegotiateKeyExch
	if opts.WithMIC {
		flags |= FlagNegotiateVersion
	}
	// Intersect with what the server offered, but keep the three we are adding:
	// a server that did not advertise sealing still has to accept it here,
	// because CredSSP is defined in terms of a sealed context.
	flags = (flags & (ch.Flags | FlagNegotiateSign | FlagNegotiateSeal |
		FlagNegotiateKeyExch | FlagNegotiateVersion | flagNegotiateExtendedSessionSec))

	exported := sessionKey[:]
	rc4h, err := rc4.NewCipher(keyExchangeKey)
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: key exchange cipher: %w", err)
	}
	encryptedSessionKey := make([]byte, 16)
	rc4h.XORKeyStream(encryptedSessionKey, exported)

	msg, micOffset := buildAuthenticateSealed(creds, ch, base, flags, encryptedSessionKey, opts)

	if opts.WithMIC {
		m := hmac.New(md5.New, exported)
		m.Write(opts.NegotiateMessage)
		m.Write(opts.ChallengeMessage)
		m.Write(msg) // the MIC field is zero at this point, as required
		copy(msg[micOffset:micOffset+16], m.Sum(nil))
	}

	return &SealedResponse{
		Authenticate:       msg,
		NTProofStr:         base.NTProofStr,
		ExportedSessionKey: exported,
		ClientSigningKey:   deriveKey(exported, "session key to client-to-server signing key magic constant\x00"),
		ClientSealingKey:   deriveKey(exported, "session key to client-to-server sealing key magic constant\x00"),
		ServerSigningKey:   deriveKey(exported, "session key to server-to-client signing key magic constant\x00"),
		ServerSealingKey:   deriveKey(exported, "session key to server-to-client sealing key magic constant\x00"),
		Flags:              flags,
	}, nil
}

// AuthenticateSealedRandom is AuthenticateSealed with a fresh client challenge
// and session key.
func AuthenticateSealedRandom(creds Credentials, ch *Challenge, opts SealOptions) (*SealedResponse, error) {
	var cc [8]byte
	var sk [16]byte
	if _, err := rand.Read(cc[:]); err != nil {
		return nil, fmt.Errorf("ntlmv2: client challenge: %w", err)
	}
	if _, err := rand.Read(sk[:]); err != nil {
		return nil, fmt.Errorf("ntlmv2: session key: %w", err)
	}
	return AuthenticateSealed(creds, ch, cc, sk, time.Now(), opts)
}

// deriveKey is the MD5-of-key-plus-magic-constant derivation of MS-NLMP 3.4.5.2.
func deriveKey(exported []byte, magic string) []byte {
	h := md5.New()
	h.Write(exported)
	h.Write([]byte(magic))
	return h.Sum(nil)
}

// buildAuthenticateSealed lays out an AUTHENTICATE_MESSAGE with the optional
// Version and MIC fields present, and returns the offset of the MIC so the
// caller can patch it after the message exists (the MIC covers the message it
// sits inside, with its own bytes zero).
func buildAuthenticateSealed(creds Credentials, ch *Challenge, base *Response,
	flags uint32, encSessionKey []byte, opts SealOptions) ([]byte, int) {

	domain := creds.Domain
	if domain == "" {
		domain = ch.TargetName
	}
	user := utf16le(creds.User)
	dom := utf16le(domain)
	ws := utf16le(creds.Workstation)

	// NTLMv2 and LMv2 responses are recomputed from the shared implementation's
	// output: NtChallengeResponse is NTProofStr||temp, and the base message
	// carries both, so they are read back out of it rather than duplicated here.
	ntResp, lmResp := responsesFrom(base)

	hdr := 64
	if flags&FlagNegotiateVersion != 0 {
		hdr += 8 // Version
	}
	micOffset := -1
	if opts.WithMIC {
		micOffset = hdr
		hdr += 16
	}

	b := make([]byte, hdr)
	copy(b, signature)
	binary.LittleEndian.PutUint32(b[8:], 3) // MessageType

	var payload []byte
	put := func(descOff int, data []byte) {
		off := hdr + len(payload)
		binary.LittleEndian.PutUint16(b[descOff:], uint16(len(data)))
		binary.LittleEndian.PutUint16(b[descOff+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(b[descOff+4:], uint32(off))
		payload = append(payload, data...)
	}
	put(12, lmResp)
	put(20, ntResp)
	put(28, dom)
	put(36, user)
	put(44, ws)
	put(52, encSessionKey)
	// NegotiateFlags live at offset 60, not 56: the six field descriptors occupy
	// 12..60 (eight bytes each) and the last of them is
	// EncryptedRandomSessionKeyFields. Writing at 56 puts the flags inside that
	// descriptor's offset and leaves the real flags field ZERO — see the comment
	// on the same line in ntlmv2.go, which had exactly that bug.
	binary.LittleEndian.PutUint32(b[60:], flags)
	if flags&FlagNegotiateVersion != 0 {
		v := opts.OSVersion
		if v == ([8]byte{}) {
			v = DefaultOSVersion
		}
		copy(b[64:72], v[:])
	}
	return append(b, payload...), micOffset
}

// responsesFrom extracts the NT and LM challenge responses from a message the
// shared Authenticate built, so the NTLMv2 proof has one implementation.
func responsesFrom(base *Response) (ntResp, lmResp []byte) {
	m := base.Authenticate
	read := func(descOff int) []byte {
		if len(m) < descOff+8 {
			return nil
		}
		n := int(binary.LittleEndian.Uint16(m[descOff:]))
		off := int(binary.LittleEndian.Uint32(m[descOff+4:]))
		if off < 0 || n < 0 || off+n > len(m) {
			return nil
		}
		return m[off : off+n]
	}
	return read(20), read(12)
}

// ---------------------------------------------------------------------------
// GSS sealing (MS-NLMP 3.4.4.2 with extended session security)
// ---------------------------------------------------------------------------

// Sealer encrypts and signs messages for one direction of an NTLM context.
//
// THE RC4 STREAM IS CONTINUOUS and shared between the payload and the checksum,
// in that order. Getting the order wrong, or re-keying per message, produces a
// token the server rejects with no explanation beyond a closed connection —
// which is why the sequence is spelled out here rather than inferred.
type Sealer struct {
	signingKey []byte
	handle     *rc4.Cipher
	seq        uint32
}

// NewSealer builds a sealer for one direction.
func NewSealer(signingKey, sealingKey []byte) (*Sealer, error) {
	h, err := rc4.NewCipher(sealingKey)
	if err != nil {
		return nil, fmt.Errorf("ntlmv2: sealing cipher: %w", err)
	}
	return &Sealer{signingKey: signingKey, handle: h}, nil
}

// Wrap returns signature||ciphertext for plaintext, and advances the sequence.
func (s *Sealer) Wrap(plaintext []byte) []byte {
	var seqBuf [4]byte
	binary.LittleEndian.PutUint32(seqBuf[:], s.seq)

	ciphertext := make([]byte, len(plaintext))
	s.handle.XORKeyStream(ciphertext, plaintext)

	m := hmac.New(md5.New, s.signingKey)
	m.Write(seqBuf[:])
	m.Write(plaintext)
	checksum := m.Sum(nil)[:8]

	// With KEY_EXCH the checksum is encrypted with the SAME, already-advanced
	// stream.
	sealed := make([]byte, 8)
	s.handle.XORKeyStream(sealed, checksum)

	out := make([]byte, 0, 16+len(ciphertext))
	out = append(out, 0x01, 0x00, 0x00, 0x00) // version
	out = append(out, sealed...)
	out = append(out, seqBuf[:]...)
	out = append(out, ciphertext...)
	s.seq++
	return out
}

// Unwrap verifies and decrypts a signature||ciphertext token.
func (s *Sealer) Unwrap(token []byte) ([]byte, error) {
	if len(token) < 16 {
		return nil, fmt.Errorf("ntlmv2: sealed token is %d bytes, shorter than its signature", len(token))
	}
	ciphertext := token[16:]
	plaintext := make([]byte, len(ciphertext))
	s.handle.XORKeyStream(plaintext, ciphertext)

	seq := token[12:16]
	m := hmac.New(md5.New, s.signingKey)
	m.Write(seq)
	m.Write(plaintext)
	want := m.Sum(nil)[:8]
	got := make([]byte, 8)
	s.handle.XORKeyStream(got, token[4:12])
	if !hmac.Equal(want, got) {
		return nil, fmt.Errorf("ntlmv2: sealed token signature does not verify — the " +
			"context keys or the sequence are out of step")
	}
	s.seq++
	return plaintext, nil
}
