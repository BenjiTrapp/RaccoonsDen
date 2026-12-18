package protocol

// Per-direct-stream forward secrecy (blueprint v4-10.3).
//
// The mesh PSK envelope (see envelope.go) protects direct-stream payloads with
// a *static* PSK-derived key. That gives confidentiality, but NOT forward
// secrecy: an adversary who records ciphertext today and compromises the PSK
// later can decrypt every past direct-stream payload. This layer closes that
// gap for the point-to-point direct stream.
//
// On every direct stream both peers run a fresh ephemeral X25519 handshake
// (an unauthenticated NN-style exchange), derive a per-stream ChaCha20-Poly1305
// session key from the Diffie-Hellman secret, and encrypt the payload under it.
// Because the ephemeral private keys never leave memory and are discarded when
// the stream closes, a later PSK compromise cannot recover the DH secret and so
// cannot decrypt captured payloads — that is the forward-secrecy guarantee.
//
// AUTHENTICATION / threat model — stated honestly:
//   - The handshake frames themselves travel INSIDE the existing PSK envelope
//     (sealWire/openWire) and the libp2p transport already runs an
//     authenticated Noise XX handshake over static peer keys. So the ephemeral
//     exchange is confidential + PSK-authenticated + peer-authenticated; an
//     off-path or non-PSK attacker cannot inject or read it. The PSK is also
//     mixed into the session-key HKDF salt as belt-and-suspenders binding.
//   - This is NOT a defence against a malicious PSK holder — any peer that
//     knows the mesh PSK is already trusted in this model. FS narrows the
//     window of a *future* key compromise, it does not add a new trust tier.
//   - Because each direct stream is single-use (one payload per stream, with
//     responses returning on their own stream), a fresh ephemeral handshake per
//     stream is effectively per-MESSAGE forward secrecy. A cross-message
//     symmetric ratchet would add nothing here, so none is implemented; within
//     a stream, frames advance a per-direction nonce counter under the session
//     AEAD (so the layer is correct even if a stream ever carries >1 frame).
//
// INTEROP: FS is a mesh-wide capability, like the PSK/KDF-salt invariant — all
// peers must run with --fs for direct streams to negotiate it. An FS-enabled
// responder stays backward-compatible with a legacy initiator (it recognises a
// non-FS first frame by the absence of the fsMagic prefix and treats it as an
// ordinary message). The reverse (FS initiator → legacy responder) fails the
// handshake and Send() falls back to the PSK envelope over GossipSub — a
// documented, honest degradation, not a silent break.
//
// REST-GAP (PSK rotation): the session-key salt is derived from the *current*
// mesh PSK. The PSK-envelope layer (rotation.go) tolerates a rotation grace
// window by keeping the outgoing key openable; this FS layer does NOT carry that
// grace — it binds to whatever PSK each side holds at handshake time. During the
// brief window where one peer has rotated and the other has not, a direct-stream
// FS handshake still completes (the X25519 exchange does not depend on the PSK)
// but the two sides derive different session keys, so the responder's payload
// open fails and that one direct message is dropped rather than delivered over
// the outgoing key. Rotation is a rare, operator-initiated event and direct
// sends are best-effort (Send() also has a GossipSub path for the non-FS case),
// so this is accepted and documented rather than papered over.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"internal/sync-mesh/pkg/keyderiv"
)

const (
	fsVersion  byte = 1
	fsPubLen        = 32 // X25519 public key length
	fsRoleInit      = 0
	fsRoleResp      = 1
	// fsHandshakeLen is the fixed plaintext length of a handshake frame:
	// magic(3) | version(1) | role(1) | ephemeralPub(32).
	fsHandshakeLen = 3 + 1 + 1 + fsPubLen
	// fsInfoLabel binds the derived session key to this protocol + version and
	// (via the appended ephemeral publics) to the specific handshake transcript.
	fsInfoLabel = "sync-mesh/fs-session/v1"
	// fsSaltLabel derives the PSK-bound HKDF salt (keyderiv label).
	fsSaltLabel = "fs-handshake"
)

// fsMagic prefixes an FS handshake frame so a responder can distinguish it from
// a marshaled Message. A wire-encoded Message always starts with wireVersion
// (0x01); fsMagic[0] is 0xF5, so the two can never collide.
var fsMagic = [3]byte{0xF5, 'F', 'S'}

var (
	errFSShort   = errors.New("fs: handshake frame too short")
	errFSMagic   = errors.New("fs: bad handshake magic")
	errFSVersion = errors.New("fs: unsupported handshake version")
	errFSRole    = errors.New("fs: unexpected handshake role")
	errFSZeroKey = errors.New("fs: peer sent all-zero ephemeral key")
)

// fsSession is the per-stream AEAD context established by the handshake. Nonces
// are deterministic (direction byte + monotonic counter) so they are never
// transmitted; the two directions use distinct direction bytes so they can
// never reuse a (key, nonce) pair.
type fsSession struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	initiator bool
	sendCtr   uint64
	recvCtr   uint64
}

func newFSSession(key []byte, initiator bool) (*fsSession, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &fsSession{aead: aead, initiator: initiator}, nil
}

// fsNonce builds a 12-byte nonce: [direction(1)][zero(3)][counter(8, big-endian)].
func fsNonce(dir byte, ctr uint64) []byte {
	var n [chacha20poly1305.NonceSize]byte // 12 bytes
	n[0] = dir
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n[:]
}

func (s *fsSession) sendDir() byte {
	if s.initiator {
		return fsRoleInit
	}
	return fsRoleResp
}

func (s *fsSession) recvDir() byte {
	if s.initiator {
		return fsRoleResp
	}
	return fsRoleInit
}

// seal encrypts one outbound frame under the session key.
func (s *fsSession) seal(plaintext []byte) []byte {
	nonce := fsNonce(s.sendDir(), s.sendCtr)
	s.sendCtr++
	return s.aead.Seal(nil, nonce, plaintext, nil)
}

// open decrypts one inbound frame.
func (s *fsSession) open(ciphertext []byte) ([]byte, error) {
	nonce := fsNonce(s.recvDir(), s.recvCtr)
	out, err := s.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	s.recvCtr++
	return out, nil
}

// fsGenEphemeral generates a fresh X25519 keypair for a single stream.
func fsGenEphemeral() (priv, pub [32]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, priv[:]); err != nil {
		return
	}
	// curve25519.X25519 clamps the scalar internally; ScalarBaseMult expects a
	// pre-clamped scalar, so derive the public via X25519 against the basepoint.
	var p []byte
	p, err = curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	copy(pub[:], p)
	return
}

// fsMarshalHandshake builds the plaintext handshake frame for the given role.
func fsMarshalHandshake(role byte, pub [32]byte) []byte {
	out := make([]byte, 0, fsHandshakeLen)
	out = append(out, fsMagic[:]...)
	out = append(out, fsVersion, role)
	out = append(out, pub[:]...)
	return out
}

// isFSHandshake reports whether an opened frame carries the FS handshake magic.
func isFSHandshake(data []byte) bool {
	return len(data) >= 3 && data[0] == fsMagic[0] && data[1] == fsMagic[1] && data[2] == fsMagic[2]
}

// fsParseHandshake validates a handshake frame and returns (role, peerEphemeralPub).
func fsParseHandshake(data []byte) (byte, [32]byte, error) {
	var pub [32]byte
	if len(data) < fsHandshakeLen {
		return 0, pub, errFSShort
	}
	if !isFSHandshake(data) {
		return 0, pub, errFSMagic
	}
	if data[3] != fsVersion {
		return 0, pub, errFSVersion
	}
	role := data[4]
	copy(pub[:], data[5:5+fsPubLen])
	// Reject a low-order/all-zero public key (would force the DH secret to a
	// known constant). A full small-subgroup check is unnecessary on X25519,
	// but the all-zero point is the cheap, universally-rejected case.
	var zero [32]byte
	if subtle.ConstantTimeCompare(pub[:], zero[:]) == 1 {
		return 0, pub, errFSZeroKey
	}
	return role, pub, nil
}

// deriveFSSessionKey mixes the X25519 secret with the PSK (as HKDF salt) and the
// full handshake transcript (both ephemeral publics, in fixed initiator→
// responder order) to yield the per-stream ChaCha20-Poly1305 key.
func deriveFSSessionKey(psk string, dhSecret, initPub, respPub []byte) ([]byte, error) {
	salt := keyderiv.Key32(psk, fsSaltLabel)
	info := make([]byte, 0, len(fsInfoLabel)+2*fsPubLen)
	info = append(info, []byte(fsInfoLabel)...)
	info = append(info, initPub...)
	info = append(info, respPub...)
	r := hkdf.New(sha256.New, dhSecret, salt[:], info)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// fsClientHandshake runs the initiator side of the ephemeral handshake on an
// already-open stream. sealFrame/openFrame apply the PSK envelope + framing so
// this function stays transport-agnostic and unit-testable.
func fsClientHandshake(
	psk string,
	writeFrame func([]byte) error,
	readFrame func() ([]byte, error),
) (*fsSession, error) {
	return fsClientHandshakeKeyed(psk, fsGenEphemeral, writeFrame, readFrame)
}

// fsClientHandshakeKeyed is fsClientHandshake with the source of the ephemeral
// keypair supplied, so the conformance vectors can run this very code with fixed
// keys. Production reaches it only through fsClientHandshake and fsGenEphemeral.
func fsClientHandshakeKeyed(
	psk string,
	genEphemeral func() (priv, pub [32]byte, err error),
	writeFrame func([]byte) error,
	readFrame func() ([]byte, error),
) (*fsSession, error) {
	priv, pub, err := genEphemeral()
	if err != nil {
		return nil, err
	}
	if err := writeFrame(fsMarshalHandshake(fsRoleInit, pub)); err != nil {
		return nil, err
	}
	resp, err := readFrame()
	if err != nil {
		return nil, err
	}
	role, respPub, err := fsParseHandshake(resp)
	if err != nil {
		return nil, err
	}
	if role != fsRoleResp {
		return nil, errFSRole
	}
	secret, err := curve25519.X25519(priv[:], respPub[:])
	if err != nil {
		return nil, err
	}
	key, err := deriveFSSessionKey(psk, secret, pub[:], respPub[:])
	if err != nil {
		return nil, err
	}
	return newFSSession(key, true)
}

// fsServerHandshake runs the responder side. The initiator's handshake frame has
// already been read and PSK-opened by the caller (firstFrame); this function
// completes the exchange by writing the responder's ephemeral public key.
func fsServerHandshake(
	psk string,
	firstFrame []byte,
	writeFrame func([]byte) error,
) (*fsSession, error) {
	return fsServerHandshakeKeyed(psk, firstFrame, fsGenEphemeral, writeFrame)
}

// fsServerHandshakeKeyed is fsServerHandshake with the source of the ephemeral
// keypair supplied, for the same reason as fsClientHandshakeKeyed. The keypair is
// still drawn only after the first frame has parsed and its role checked.
func fsServerHandshakeKeyed(
	psk string,
	firstFrame []byte,
	genEphemeral func() (priv, pub [32]byte, err error),
	writeFrame func([]byte) error,
) (*fsSession, error) {
	role, initPub, err := fsParseHandshake(firstFrame)
	if err != nil {
		return nil, err
	}
	if role != fsRoleInit {
		return nil, errFSRole
	}
	priv, pub, err := genEphemeral()
	if err != nil {
		return nil, err
	}
	if err := writeFrame(fsMarshalHandshake(fsRoleResp, pub)); err != nil {
		return nil, err
	}
	secret, err := curve25519.X25519(priv[:], initPub[:])
	if err != nil {
		return nil, err
	}
	key, err := deriveFSSessionKey(psk, secret, initPub[:], pub[:])
	if err != nil {
		return nil, err
	}
	return newFSSession(key, false)
}
