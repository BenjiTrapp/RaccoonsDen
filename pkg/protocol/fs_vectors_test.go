package protocol

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"internal/sync-mesh/pkg/keyderiv"
)

// The conformance vectors for the per-stream ephemeral key agreement (fs.go).
//
// A Rust core completes the same handshake, and it is written by someone who has
// this file and not this conversation. The Go side emits the vectors and both
// implementations are checked against the FILE, never against each other
// (pkg/corecfg/testdata, pkg/command/testdata, pkg/protocol/testdata/signed-vectors.json,
// pkg/stealth/testdata and core-rs/testdata/keyderiv-vectors.json are the precedents).
//
// HOW THE EXPECTATIONS ARE MADE. A key agreement is symmetric by construction, so
// a pair of implementations that both swap the roles, both reverse the order of
// the two publics in the HKDF info, or both start the counter at 1 agree with
// each other perfectly and with nothing else. Every transcript therefore fixes
// both ephemeral private keys and pins BOTH sides' frames, the DH secret, the
// HKDF intermediates, the key and the AEAD bytes each side puts on the wire. The
// emitter runs the REAL handshake (fsClientHandshakeKeyed / fsServerHandshakeKeyed)
// and checks it against a reference written out again below (refSessionKey,
// refNonce, a hand-rolled HKDF), so a bug in fs.go is not pinned as the contract;
// the verdict of every refusal case is declared by hand beside its frame.
//
// Regenerate with: go test ./pkg/protocol/ -run TestFSVectorsFileIsCurrent -update
// then refresh the crate's copy with:
//
//	cp pkg/protocol/testdata/fs-vectors.json core-rs/testdata/fs-vectors.json
//
// (-update is the flag signed_vectors_test.go defines; a package can define it
// once. Only the test selected by -run writes.)

var updateFSVectors = updateSignedVectors

const fsVectorsPath = "testdata/fs-vectors.json"

const regenerateFS = "go test ./pkg/protocol/ -run TestFSVectorsFileIsCurrent -update && " +
	"cp pkg/protocol/testdata/fs-vectors.json core-rs/testdata/fs-vectors.json"

const fsVectorsNote = "Conformance vectors for the per-stream ephemeral key agreement (pkg/protocol/fs.go): the 37-byte " +
	"handshake frame, the session key, and the ChaCha20-Poly1305 session. Emitted by Go and checked against by Go and by " +
	"core-rs; this file is the contract and prose is not.\n\n" +
	"THE TRAP. The session key is FULL HKDF-SHA256, Extract THEN Expand: the PRK is HMAC(salt, dh_secret) and the key is " +
	"Expand(PRK, info). pkg/keyderiv, by contrast, is Expand ONLY, and a port that carries that habit across derives " +
	"expand_only_key_hex instead of session_key_hex: a plausible key that matches nothing. Both are in the file so the " +
	"difference is checkable. The salt is keyderiv.Key32(psk, \"fs-handshake\"); info is the label, then the INITIATOR's public, " +
	"then the RESPONDER's, whichever side is computing it.\n\n" +
	"WHAT THE FILE PINS. handshakes: complete transcripts with BOTH ephemeral private keys fixed (they are throwaway test " +
	"keys: an implementation must never hard-code one, and a fixed key is exactly what a test seam may accept and production " +
	"must not): the two frames, the DH secret, the salt, the PRK, the info, the key, and the sealed messages in both " +
	"directions. One transcript swaps the two private keys, so the same DH secret is derived but with the info in the other " +
	"order, and one changes only the PSK. nonces: the 12 bytes for a direction and a counter, including counters above 2^32. " +
	"cases: what each side does with a frame it is handed, accepted or refused, with the local cause and, for an accepted " +
	"one, the frame it answers with and the first bytes it seals. recognition: which opened frames carry the magic. " +
	"sequences: what a session does with a ciphertext delivered out of order, twice, or to the wrong side. The refusal " +
	"causes are for whoever runs the mesh and never for anything that leaves the process.\n\n" +
	"WHAT THE FILE DELIBERATELY DOES NOT DEFINE. (1) Randomness: a real ephemeral key is 32 fresh random bytes per stream " +
	"and per side and is discarded with the stream; that is what forward secrecy IS. (2) Authentication: the exchange is " +
	"unauthenticated by itself. The frames travel inside the PSK envelope (sealWire/openWire) and the transport already " +
	"authenticates the peer; the PSK enters the salt only as binding. A composition that sends these frames in the clear " +
	"has a handshake anyone can man-in-the-middle; do not add an authentication step Go does not have, and do not drop " +
	"the envelope either. (3) The envelope and the framing around the 37 bytes. (4) The fallback: a responder tells a " +
	"legacy initiator by the ABSENCE of the magic (recognition) and handles the frame as an ordinary message; an FS initiator " +
	"talking to a legacy responder fails the handshake and the caller falls back to the PSK envelope. Neither is a property " +
	"of the key agreement. (5) PSK rotation: both sides bind the PSK they hold at handshake time, so across a rotation the " +
	"handshake completes and the keys differ; the first open fails. (6) Which side speaks first: the initiator sends, the " +
	"responder answers, and nothing is sent by a responder that refused.\n\n" +
	"WHERE GO IS NOT THE REQUIREMENT. frame_divergences: Go ignores any bytes after the 37th; a conforming implementation " +
	"refuses a frame that is not exactly 37 bytes, because the frame is fixed length and a trailing byte is a free, " +
	"unauthenticated channel. counter_divergence: Go's 64-bit counters wrap silently, which reuses a (key, nonce) pair at " +
	"message 2^64; a conforming implementation refuses to seal or open once the counter is exhausted. cases with " +
	"go_wrote_frame_hex: when the peer's public is a low-order point Go has ALREADY written its own ephemeral public to the " +
	"stream when the DH fails, so a prober learns a responder's key from a refusal; a conforming implementation emits " +
	"nothing for a handshake it refuses. Whoever composes a responder from the cases alone and writes first reproduces that. " +
	"The all-zero public is refused at parse in Go; the other low-order points (u = 1, the order-8 points, p-1) pass parse " +
	"and are refused only because the DH output is all zero, which a port must check too (cause low_order_point). The file " +
	"pins the all-zero public and these three and does not claim a full small-subgroup check, which X25519 does not need."

type fsVecConstants struct {
	HandshakeLen  int    `json:"handshake_len"`
	MagicHex      string `json:"magic_hex"`
	Version       int    `json:"version"`
	RoleInitiator int    `json:"role_initiator"`
	RoleResponder int    `json:"role_responder"`
	PublicKeyLen  int    `json:"public_key_len"`
	SaltLabel     string `json:"salt_label"`
	InfoLabel     string `json:"info_label"`
	KeyLen        int    `json:"key_len"`
	NonceLen      int    `json:"nonce_len"`
	TagLen        int    `json:"tag_len"`
}

type fsVecMessage struct {
	From          string `json:"from"`
	Counter       uint64 `json:"counter"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

type fsVecHandshake struct {
	Name             string         `json:"name"`
	Why              string         `json:"why"`
	PSK              string         `json:"psk"`
	InitPrivHex      string         `json:"initiator_private_hex"`
	RespPrivHex      string         `json:"responder_private_hex"`
	InitPubHex       string         `json:"initiator_public_hex"`
	RespPubHex       string         `json:"responder_public_hex"`
	InitFrameHex     string         `json:"initiator_frame_hex"`
	RespFrameHex     string         `json:"responder_frame_hex"`
	SaltHex          string         `json:"salt_hex"`
	DHSecretHex      string         `json:"dh_secret_hex"`
	PRKHex           string         `json:"prk_hex"`
	InfoHex          string         `json:"info_hex"`
	SessionKeyHex    string         `json:"session_key_hex"`
	ExpandOnlyKeyHex string         `json:"expand_only_key_hex"`
	Messages         []fsVecMessage `json:"messages"`
}

type fsVecNonce struct {
	Direction int    `json:"direction"`
	Counter   uint64 `json:"counter"`
	NonceHex  string `json:"nonce_hex"`
}

// fsVecCase is one frame handed to one side. Side "responder" is handed the
// initiator's first frame; side "initiator" is handed the responder's answer.
type fsVecCase struct {
	Name     string `json:"name"`
	Why      string `json:"why"`
	Side     string `json:"side"`
	PSK      string `json:"psk"`
	PrivHex  string `json:"private_hex"`
	FrameHex string `json:"frame_hex"`
	// Want is "accepted" or "refused"; Cause is the local reason for a refusal and
	// one of length, magic, version, zero_key, role, low_order_point.
	Want  string `json:"want"`
	Cause string `json:"cause,omitempty"`
	// For an accepted case: the frame this side answers with (a responder only),
	// and a probe sealed as this side's first message, which pins the key.
	AnswerFrameHex      string `json:"answer_frame_hex,omitempty"`
	ProbePlaintextHex   string `json:"probe_plaintext_hex,omitempty"`
	ProbeCiphertextHex  string `json:"probe_ciphertext_hex,omitempty"`
	SessionKeyHex       string `json:"session_key_hex,omitempty"`
	GoWroteFrameHex     string `json:"go_wrote_frame_hex,omitempty"`
	GoWroteFrameWhy     string `json:"go_wrote_frame_why,omitempty"`
	RequiresNoAnswerOut bool   `json:"requires_no_frame_emitted,omitempty"`
}

type fsVecFrameDivergence struct {
	Name         string `json:"name"`
	Why          string `json:"why"`
	Side         string `json:"side"`
	PSK          string `json:"psk"`
	PrivHex      string `json:"private_hex"`
	FrameHex     string `json:"frame_hex"`
	GoWant       string `json:"go"`
	Want         string `json:"want"`
	Cause        string `json:"cause"`
	GoProbeCTHex string `json:"go_probe_ciphertext_hex"`
}

type fsVecRecognition struct {
	Name        string `json:"name"`
	Why         string `json:"why"`
	DataHex     string `json:"data_hex"`
	IsHandshake bool   `json:"is_handshake"`
}

type fsVecSeqStep struct {
	CiphertextHex string `json:"ciphertext_hex"`
	Want          string `json:"want"` // "opened" or "refused"
	PlaintextHex  string `json:"plaintext_hex,omitempty"`
}

// fsVecSequence is run against a FRESH session of the named side of the named
// handshake.
type fsVecSequence struct {
	Name      string         `json:"name"`
	Why       string         `json:"why"`
	Handshake string         `json:"handshake"`
	Side      string         `json:"side"`
	Steps     []fsVecSeqStep `json:"steps"`
}

type fsVecCounterDivergence struct {
	Why                string `json:"why"`
	Handshake          string `json:"handshake"`
	Side               string `json:"side"`
	PlaintextHex       string `json:"plaintext_hex"`
	FirstCiphertextHex string `json:"first_ciphertext_hex"`
	GoWrapsToCounter   uint64 `json:"go_wraps_to_counter"`
	GoWrappedCTHex     string `json:"go_ciphertext_after_the_last_counter_hex"`
	Want               string `json:"want"`
}

type fsVectorFile struct {
	Note               string                 `json:"note"`
	Constants          fsVecConstants         `json:"constants"`
	Handshakes         []fsVecHandshake       `json:"handshakes"`
	Nonces             []fsVecNonce           `json:"nonces"`
	Cases              []fsVecCase            `json:"cases"`
	Recognition        []fsVecRecognition     `json:"recognition"`
	Sequences          []fsVecSequence        `json:"sequences"`
	FrameDivergences   []fsVecFrameDivergence `json:"frame_divergences"`
	CounterDivergences fsVecCounterDivergence `json:"counter_divergence"`
}

const (
	fsVecPSK      = "fs-vectors-psk"
	fsVecOtherPSK = "fs-vectors-other-psk"
)

// ---- reference implementation: the contract written out a second time --------

func refPub(priv [32]byte) [32]byte {
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	var out [32]byte
	copy(out[:], p)
	return out
}

func refHMAC(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// refPRK, refSessionKey and refExpandOnlyKey are RFC 5869 by hand: one block of
// output is all a 32-byte key needs.
func refPRK(salt, secret []byte) []byte { return refHMAC(salt, secret) }

func refInfo(initPub, respPub []byte) []byte {
	info := []byte("sync-mesh/fs-session/v1")
	info = append(info, initPub...)
	return append(info, respPub...)
}

func refSessionKey(psk string, secret, initPub, respPub []byte) (salt, prk, info, key []byte) {
	s := keyderiv.Key32(psk, "fs-handshake")
	salt = s[:]
	prk = refPRK(salt, secret)
	info = refInfo(initPub, respPub)
	key = refHMAC(prk, append(append([]byte(nil), info...), 0x01))
	return
}

func refExpandOnlyKey(secret, initPub, respPub []byte) []byte {
	return refHMAC(secret, append(refInfo(initPub, respPub), 0x01))
}

func refNonce(dir byte, ctr uint64) []byte {
	n := make([]byte, 12)
	n[0] = dir
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

func refSeal(t *testing.T, key []byte, dir byte, ctr uint64, pt []byte) []byte {
	t.Helper()
	a, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return a.Seal(nil, refNonce(dir, ctr), pt, nil)
}

func fixedEphemeral(priv [32]byte) func() ([32]byte, [32]byte, error) {
	return func() ([32]byte, [32]byte, error) { return priv, refPub(priv), nil }
}

func fsCause(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errFSShort):
		return "length"
	case errors.Is(err, errFSMagic):
		return "magic"
	case errors.Is(err, errFSVersion):
		return "version"
	case errors.Is(err, errFSZeroKey):
		return "zero_key"
	case errors.Is(err, errFSRole):
		return "role"
	case strings.Contains(err.Error(), "low order"):
		return "low_order_point"
	}
	return "unclassified: " + err.Error()
}

func fixed32(t *testing.T, b []byte) [32]byte {
	t.Helper()
	if len(b) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

// runFSCase hands one frame to one side of the REAL handshake, with the side's
// ephemeral private key fixed, and reports what it did.
func runFSCase(t *testing.T, side, psk string, priv [32]byte, frame []byte) (sess *fsSession, wrote [][]byte, err error) {
	t.Helper()
	write := func(b []byte) error { wrote = append(wrote, append([]byte(nil), b...)); return nil }
	switch side {
	case "responder":
		sess, err = fsServerHandshakeKeyed(psk, frame, fixedEphemeral(priv), write)
	case "initiator":
		sess, err = fsClientHandshakeKeyed(psk, fixedEphemeral(priv), write,
			func() ([]byte, error) { return frame, nil })
	default:
		t.Fatalf("unknown side %q", side)
	}
	return
}

func seqBytes(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// ---- the emitter -----------------------------------------------------------

func buildFSVectors(t *testing.T) fsVectorFile {
	t.Helper()
	privA := fixed32(t, seqBytes(0x10, 32))
	privB := fixed32(t, seqBytes(0x80, 32))
	pubA, pubB := refPub(privA), refPub(privB)

	f := fsVectorFile{
		Note: fsVectorsNote,
		Constants: fsVecConstants{
			HandshakeLen: 37, MagicHex: "f54653", Version: 1, RoleInitiator: 0, RoleResponder: 1,
			PublicKeyLen: 32, SaltLabel: "fs-handshake", InfoLabel: "sync-mesh/fs-session/v1",
			KeyLen: 32, NonceLen: 12, TagLen: 16,
		},
	}
	if fsHandshakeLen != f.Constants.HandshakeLen || fsVersion != 1 || fsRoleInit != 0 || fsRoleResp != 1 ||
		fsSaltLabel != f.Constants.SaltLabel || fsInfoLabel != f.Constants.InfoLabel {
		t.Fatal("the constants the file declares are not the code's")
	}

	// ---- handshakes
	handshake := func(name, why, psk string, ip, rp [32]byte) *fsVecHandshake {
		ipub, rpub := refPub(ip), refPub(rp)
		var initFrame, respFrame []byte
		var srv *fsSession
		cli, err := fsClientHandshakeKeyed(psk, fixedEphemeral(ip),
			func(b []byte) error { initFrame = append([]byte(nil), b...); return nil },
			func() ([]byte, error) {
				var serr error
				srv, serr = fsServerHandshakeKeyed(psk, initFrame, fixedEphemeral(rp),
					func(b []byte) error { respFrame = append([]byte(nil), b...); return nil })
				if serr != nil {
					return nil, serr
				}
				return respFrame, nil
			})
		if err != nil {
			t.Fatalf("%s: the real handshake failed: %v", name, err)
		}
		secret, err := curve25519.X25519(ip[:], rpub[:])
		if err != nil {
			t.Fatal(err)
		}
		salt, prk, info, key := refSessionKey(psk, secret, ipub[:], rpub[:])
		if !bytes.Equal(initFrame, append([]byte{0xF5, 'F', 'S', 1, 0}, ipub[:]...)) ||
			!bytes.Equal(respFrame, append([]byte{0xF5, 'F', 'S', 1, 1}, rpub[:]...)) {
			t.Fatalf("%s: the frames are not magic|version|role|public", name)
		}
		h := &fsVecHandshake{
			Name: name, Why: why, PSK: psk,
			InitPrivHex: hx(ip[:]), RespPrivHex: hx(rp[:]), InitPubHex: hx(ipub[:]), RespPubHex: hx(rpub[:]),
			InitFrameHex: hx(initFrame), RespFrameHex: hx(respFrame),
			SaltHex: hx(salt), DHSecretHex: hx(secret), PRKHex: hx(prk), InfoHex: hx(info),
			SessionKeyHex: hx(key), ExpandOnlyKeyHex: hx(refExpandOnlyKey(secret, ipub[:], rpub[:])),
		}
		// What each side seals is checked against the AEAD written out by hand,
		// then opened by the OTHER side, so neither a pair that seals garbage nor
		// a pair that opens it can produce the file.
		send := func(from string, s, peer *fsSession, dir byte, ctr uint64, pt []byte) {
			ct := s.seal(pt)
			want := refSeal(t, key, dir, ctr, pt)
			if !bytes.Equal(ct, want) {
				t.Fatalf("%s: %s message %d: the real session's bytes differ from ChaCha20-Poly1305 under "+
					"the reference key and nonce", name, from, ctr)
			}
			got, oerr := peer.open(ct)
			if oerr != nil || !bytes.Equal(got, pt) {
				t.Fatalf("%s: %s message %d did not open on the other side (%v)", name, from, ctr, oerr)
			}
			h.Messages = append(h.Messages, fsVecMessage{From: from, Counter: ctr, PlaintextHex: hx(pt),
				NonceHex: hx(refNonce(dir, ctr)), CiphertextHex: hx(ct)})
		}
		send("initiator", cli, srv, 0, 0, []byte("first from the initiator"))
		send("initiator", cli, srv, 0, 1, []byte{})
		send("responder", srv, cli, 1, 0, []byte("first from the responder"))
		send("responder", srv, cli, 1, 1, seqBytes(0x40, 33))
		return h
	}
	typical := handshake("typical", "an ordinary exchange: the initiator holds key A, the responder key B. Each direction's two messages show the "+
		"counter starting at 0 and rising by one, the direction byte, and that a message is empty-plaintext-safe (a bare 16-byte tag)",
		fsVecPSK, privA, privB)
	samePSKSwapped := handshake("private_keys_swapped", "the SAME two ephemeral keys with the roles exchanged: the DH secret is identical to typical's "+
		"but the initiator's public now comes first in info, so the key differs. An implementation that puts 'mine' before 'theirs', "+
		"or sorts the publics, derives the typical key on one of the two sides and cannot interoperate",
		fsVecPSK, privB, privA)
	otherPSK := handshake("other_psk_same_keys", "the SAME ephemeral keys as typical under another PSK: the frames and the DH secret are "+
		"unchanged and only the key moves, which is the PSK binding in the salt",
		fsVecOtherPSK, privA, privB)
	f.Handshakes = []fsVecHandshake{*typical, *samePSKSwapped, *otherPSK}
	if typical.DHSecretHex != samePSKSwapped.DHSecretHex || typical.SessionKeyHex == samePSKSwapped.SessionKeyHex ||
		typical.SessionKeyHex == otherPSK.SessionKeyHex || typical.SessionKeyHex == typical.ExpandOnlyKeyHex {
		t.Fatal("the transcripts do not isolate what they are meant to: the swap must keep the secret and change the key, " +
			"the PSK must change the key, and Extract-then-Expand must differ from Expand-only")
	}

	// ---- nonces
	for _, c := range []uint64{0, 1, 255, 256, 1<<32 - 1, 1 << 32, 0x0102030405060708, math.MaxUint64} {
		for _, d := range []byte{0, 1} {
			got := fsNonce(d, c)
			if !bytes.Equal(got, refNonce(d, c)) {
				t.Fatalf("fsNonce(%d, %d) = %x, reference %x", d, c, got, refNonce(d, c))
			}
			f.Nonces = append(f.Nonces, fsVecNonce{Direction: int(d), Counter: c, NonceHex: hx(got)})
		}
	}

	// ---- cases
	good := func(role byte, pub [32]byte) []byte {
		return append([]byte{0xF5, 'F', 'S', 1, role}, pub[:]...)
	}
	edit := func(b []byte, i int, v byte) []byte { c := append([]byte(nil), b...); c[i] = v; return c }
	topBit := func(p [32]byte) [32]byte { p[31] |= 0x80; return p }
	u := func(b ...byte) [32]byte { var p [32]byte; copy(p[:], b); return p }
	lowOrder8 := fixed32(t, mustHex(t, "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"))
	pMinus1 := fixed32(t, mustHex(t, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))

	add := func(side, name, why string, frame []byte, want, cause string) {
		priv := privB
		if side == "initiator" {
			priv = privA
		}
		c := fsVecCase{Name: side + "_" + name, Why: why, Side: side, PSK: fsVecPSK, PrivHex: hx(priv[:]),
			FrameHex: hx(frame), Want: want, Cause: cause}
		sess, wrote, err := runFSCase(t, side, fsVecPSK, priv, frame)
		if (err == nil) != (want == "accepted") || (err != nil && fsCause(err) != cause) {
			t.Fatalf("%s: the real handshake returned %v (cause %q), the case declares %s %s: the emitter would pin "+
				"the declaration against code that does not do it", c.Name, err, fsCause(err), want, cause)
		}
		if want == "accepted" {
			// The reference, from the case's own bytes.
			peer := frame[5:37]
			own := refPub(priv)
			var ip, rp []byte
			var dir byte
			if side == "responder" {
				ip, rp, dir = peer, own[:], 1
			} else {
				ip, rp, dir = own[:], peer, 0
			}
			secret, derr := curve25519.X25519(priv[:], peer)
			if derr != nil {
				t.Fatal(derr)
			}
			_, _, _, key := refSessionKey(fsVecPSK, secret, ip, rp)
			probe := []byte("probe")
			ct := sess.seal(probe)
			if !bytes.Equal(ct, refSeal(t, key, dir, 0, probe)) {
				t.Fatalf("%s: the real session does not seal under the reference key", c.Name)
			}
			c.SessionKeyHex, c.ProbePlaintextHex, c.ProbeCiphertextHex = hx(key), hx(probe), hx(ct)
			if side == "responder" {
				if len(wrote) != 1 || !bytes.Equal(wrote[0], good(1, own)) {
					t.Fatalf("%s: the responder did not answer with its own frame", c.Name)
				}
				c.AnswerFrameHex = hx(wrote[0])
			} else if len(wrote) != 1 || !bytes.Equal(wrote[0], good(0, own)) {
				t.Fatalf("%s: the initiator did not send its own frame first", c.Name)
			}
		} else {
			// What Go put on the stream before it refused, if anything.
			switch {
			case side == "responder" && cause == "low_order_point":
				if len(wrote) != 1 {
					t.Fatalf("%s: expected Go to have written its frame before the DH failed", c.Name)
				}
				c.GoWroteFrameHex = hx(wrote[0])
				c.GoWroteFrameWhy = "Go's responder writes its own ephemeral public BEFORE it computes the DH, so this refusal has already told the peer the key"
				c.RequiresNoAnswerOut = true
			case side == "responder":
				if len(wrote) != 0 {
					t.Fatalf("%s: Go wrote %d frame(s) for a frame it refused at parse", c.Name, len(wrote))
				}
				c.RequiresNoAnswerOut = true
			}
		}
		f.Cases = append(f.Cases, c)
	}

	legacy := append([]byte{0x01}, seqBytes(0x20, 39)...)
	valid := good(0, pubA)
	resp := good(1, pubB)

	add("responder", "valid_public_with_top_bit_set", "the initiator's public with bit 255 set: X25519 masks that bit, so the DH is the same "+
		"as for the plain public, but info carries the bytes as SENT. A port that normalises the bit before building info derives another key; "+
		"one that rejects the frame refuses a peer Go accepts", good(0, topBit(pubA)), "accepted", "")
	add("responder", "short", "36 bytes: the last public-key byte is missing", valid[:36], "refused", "length")
	add("responder", "empty", "no bytes", nil, "refused", "length")
	add("responder", "magic_only", "exactly the magic: it is recognised as a handshake and is far too short to be one", valid[:3], "refused", "length")
	add("responder", "bad_magic_first_byte", "0x01 where 0xF5 should be", edit(valid, 0, 0x01), "refused", "magic")
	add("responder", "bad_magic_last_byte", "only the last magic byte differs: the whole prefix is compared, not its first byte", edit(valid, 2, 'X'), "refused", "magic")
	add("responder", "legacy_message", "40 bytes that begin like a wire Message (0x01): not a handshake, so the responder refuses it HERE and the "+
		"caller treats the frame as an ordinary message (see recognition)", legacy, "refused", "magic")
	add("responder", "version_0", "version 0", edit(valid, 3, 0), "refused", "version")
	add("responder", "version_2", "version 2: a later version is refused, not downgraded", edit(valid, 3, 2), "refused", "version")
	add("responder", "version_255", "version 255", edit(valid, 3, 0xFF), "refused", "version")
	add("responder", "zero_public", "an all-zero public key", good(0, [32]byte{}), "refused", "zero_key")
	add("responder", "role_responder", "the first frame claims to be the responder's", good(1, pubA), "refused", "role")
	add("responder", "role_2", "an unknown role: anything but 0 is refused", good(2, pubA), "refused", "role")
	add("responder", "short_beats_magic", "wrong magic AND short: the length check comes first, so the cause is length", edit(valid, 0, 0x01)[:20], "refused", "length")
	add("responder", "magic_beats_version", "wrong magic AND wrong version: magic first", edit(edit(valid, 1, 'X'), 3, 9), "refused", "magic")
	add("responder", "version_beats_zero_key", "wrong version AND an all-zero public: version first", edit(good(0, [32]byte{}), 3, 9), "refused", "version")
	add("responder", "zero_key_beats_role", "an all-zero public AND the wrong role: the key is refused first, at parse, before the role is looked at", good(1, [32]byte{}), "refused", "zero_key")
	add("responder", "low_order_u1", "u = 1 passes parse and is a low-order point: the DH is all zero, which Go's X25519 refuses", good(0, u(1)), "refused", "low_order_point")
	add("responder", "low_order_order_8", "an order-8 point", good(0, lowOrder8), "refused", "low_order_point")
	add("responder", "low_order_p_minus_1", "p-1, the order-2 point", good(0, pMinus1), "refused", "low_order_point")

	add("initiator", "valid_public_with_top_bit_set", "the responder's public with bit 255 set, the same point to X25519; info carries the bytes as received",
		good(1, topBit(pubB)), "accepted", "")
	add("initiator", "short", "36 bytes", resp[:36], "refused", "length")
	add("initiator", "bad_magic", "not a handshake frame", edit(resp, 0, 0x01), "refused", "magic")
	add("initiator", "bad_version", "version 2", edit(resp, 3, 2), "refused", "version")
	add("initiator", "zero_public", "an all-zero public key", good(1, [32]byte{}), "refused", "zero_key")
	add("initiator", "role_initiator", "the answer claims to be an initiator's frame: a reflected copy of the initiator's own first frame is refused here, "+
		"not accepted as an answer", valid, "refused", "role")
	add("initiator", "low_order_u1", "u = 1 passes parse; the DH is all zero", good(1, u(1)), "refused", "low_order_point")

	// ---- recognition
	rec := func(name, why string, data []byte, want bool) {
		if isFSHandshake(data) != want {
			t.Fatalf("recognition %s: the real isFSHandshake disagrees with the declaration", name)
		}
		f.Recognition = append(f.Recognition, fsVecRecognition{Name: name, Why: why, DataHex: hx(data), IsHandshake: want})
	}
	if wireVersion != 0x01 {
		t.Fatal("wireVersion is no longer 0x01: the magic's collision-freedom argument has changed")
	}
	rec("handshake_frame", "a complete frame", valid, true)
	rec("magic_only", "the prefix alone is enough to be treated as a handshake attempt, which then fails as too short and does not fall back to ordinary-message handling", valid[:3], true)
	rec("wire_message", "a wire Message starts with wireVersion 0x01 and is never mistaken for a handshake", legacy, false)
	rec("empty", "nothing", nil, false)
	rec("two_magic_bytes", "two of the three bytes", valid[:2], false)
	rec("wrong_third_byte", "F5 'F' 'X'", edit(valid, 2, 'X'), false)
	rec("wrong_first_byte", "01 'F' 'S'", edit(valid, 0, 0x01), false)
	rec("magic_then_anything", "the magic followed by junk: recognised; the parse then refuses it", append([]byte{0xF5, 'F', 'S'}, seqBytes(0, 10)...), true)

	// ---- sequences
	tm := typical.Messages
	ct := func(i int) string { return tm[i].CiphertextHex }
	pt := func(i int) string { return tm[i].PlaintextHex }
	seq := func(name, why, side string, steps ...fsVecSeqStep) {
		f.Sequences = append(f.Sequences, fsVecSequence{Name: name, Why: why, Handshake: "typical", Side: side, Steps: steps})
	}
	opened := func(i int) fsVecSeqStep {
		return fsVecSeqStep{CiphertextHex: ct(i), Want: "opened", PlaintextHex: pt(i)}
	}
	refused := func(i int) fsVecSeqStep { return fsVecSeqStep{CiphertextHex: ct(i), Want: "refused"} }
	// tm[0], tm[1] are the initiator's, tm[2], tm[3] the responder's.
	seq("in_order", "the initiator's two messages open in order on the responder", "responder", opened(0), opened(1))
	seq("out_of_order_is_refused_and_does_not_advance", "message 1 arrives before message 0: refused, and the failure does NOT move the "+
		"counter, so message 0 and then message 1 still open. A receiver that advances on failure can be desynchronised by one forged frame",
		"responder", refused(1), opened(0), opened(1))
	seq("a_replay_is_refused", "the same ciphertext a second time: the counter has moved on and the nonce no longer matches", "responder",
		opened(0), refused(0))
	seq("the_reflection_is_refused", "the responder's own message delivered back to the responder: the direction byte differs, so a peer that "+
		"echoes what it was sent gets nothing", "responder", refused(2), refused(3))
	seq("the_initiator_refuses_its_own_messages", "the initiator's own message delivered to the initiator: refused, then the real answer opens", "initiator",
		refused(0), opened(2), opened(3))
	tampered := mustHex(t, ct(0))
	tampered[len(tampered)-1] ^= 1
	seq("a_changed_tag_is_refused_and_does_not_advance", "the last tag bit flipped: refused, and the genuine message 0 still opens",
		"responder", fsVecSeqStep{CiphertextHex: hx(tampered), Want: "refused"}, opened(0))
	seq("truncated_below_the_tag_is_refused", "fewer than 16 bytes cannot hold a tag", "responder",
		fsVecSeqStep{CiphertextHex: hx(mustHex(t, ct(0))[:15]), Want: "refused"}, opened(0))

	// ---- frame divergences
	div := func(side, name, why string, frame []byte) {
		priv := privB
		if side == "initiator" {
			priv = privA
		}
		sess, _, err := runFSCase(t, side, fsVecPSK, priv, frame)
		if err != nil {
			t.Fatalf("%s: Go refuses this, so it is not a divergence: %v", name, err)
		}
		f.FrameDivergences = append(f.FrameDivergences, fsVecFrameDivergence{Name: side + "_" + name, Why: why, Side: side,
			PSK: fsVecPSK, PrivHex: hx(priv[:]), FrameHex: hx(frame), GoWant: "accepted", Want: "refused", Cause: "length",
			GoProbeCTHex: hx(sess.seal([]byte("probe")))})
	}
	div("responder", "trailing_byte", "a valid first frame plus one byte: Go reads the first 37 and ignores the rest. The frame is fixed-length "+
		"and what follows it is not covered by anything", append(append([]byte(nil), valid...), 0xAA))
	div("initiator", "trailing_byte", "the same for the answer", append(append([]byte(nil), resp...), 0xAA))

	// ---- counter divergence
	{
		key, _ := hex.DecodeString(typical.SessionKeyHex)
		s, err := newFSSession(key, true)
		if err != nil {
			t.Fatal(err)
		}
		s.sendCtr = math.MaxUint64
		plain := []byte("wraps")
		last := s.seal(plain)
		wrapped := s.seal(plain)
		if s.sendCtr != 1 || !bytes.Equal(last, refSeal(t, key, 0, math.MaxUint64, plain)) ||
			!bytes.Equal(wrapped, refSeal(t, key, 0, 0, plain)) {
			t.Fatal("the counter no longer wraps the way the file says Go's does")
		}
		f.CounterDivergences = fsVecCounterDivergence{
			Why: "after sealing at counter 2^64-1 Go's counter wraps to 0, so the next message is sealed under the nonce of message 0: the " +
				"same (key, nonce) pair twice, which ChaCha20-Poly1305 does not survive. 2^64 messages on one stream is not reachable " +
				"in practice, which is why Go leaves it; a port has no reason to inherit it",
			Handshake: "typical", Side: "initiator", PlaintextHex: hx(plain),
			FirstCiphertextHex: hx(refSeal(t, key, 0, 0, plain)), GoWrapsToCounter: 0, GoWrappedCTHex: hx(wrapped),
			Want: "refuse to seal once the next counter would be 2^64 (and refuse to open at it)",
		}
	}
	return f
}

func renderFSVectors(t *testing.T) []byte {
	t.Helper()
	enc, err := json.MarshalIndent(buildFSVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	return append(enc, '\n')
}

func TestFSVectorsFileIsCurrent(t *testing.T) {
	want := renderFSVectors(t)

	if *updateFSVectors {
		if err := os.MkdirAll(filepath.Dir(fsVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(fsVectorsPath, want, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now copy it for the crate: cp pkg/protocol/testdata/fs-vectors.json core-rs/testdata/fs-vectors.json", fsVectorsPath, len(want))
		return
	}

	have, err := os.ReadFile(fsVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: %s", fsVectorsPath, err, regenerateFS)
	}
	if !bytes.Equal(have, want) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so a second-language "+
			"peer would be built against a handshake this one no longer speaks. Regenerate with: %s",
			fsVectorsPath, regenerateFS)
	}
}

func loadFSVectors(t *testing.T) fsVectorFile {
	t.Helper()
	raw, err := os.ReadFile(fsVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: %s", fsVectorsPath, err, regenerateFS)
	}
	var f fsVectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("%s does not parse: %v", fsVectorsPath, err)
	}
	return f
}

// TestFSVectorsAreSatisfiedByThisImplementation replays the COMMITTED file against
// the real handshake, so a bug in the emitter is not pinned as the contract.
func TestFSVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	f := loadFSVectors(t)
	c := f.Constants
	if c.HandshakeLen != fsHandshakeLen || c.Version != int(fsVersion) || c.RoleInitiator != fsRoleInit ||
		c.RoleResponder != fsRoleResp || c.PublicKeyLen != fsPubLen || c.SaltLabel != fsSaltLabel ||
		c.InfoLabel != fsInfoLabel || c.MagicHex != hx(fsMagic[:]) || c.KeyLen != chacha20poly1305.KeySize ||
		c.NonceLen != chacha20poly1305.NonceSize || c.TagLen != chacha20poly1305.Overhead {
		t.Errorf("the file's constants %+v differ from the code's", c)
	}
	if len(f.Handshakes) != 3 || len(f.Nonces) != 16 || len(f.Cases) != 27 || len(f.Recognition) != 8 ||
		len(f.Sequences) != 7 || len(f.FrameDivergences) != 2 {
		t.Fatalf("the file is not what the emitter makes (handshakes=%d nonces=%d cases=%d recognition=%d "+
			"sequences=%d divergences=%d); it makes 3/16/27/8/7/2, and a replay of a section "+
			"that quietly lost rows passes", len(f.Handshakes), len(f.Nonces),
			len(f.Cases), len(f.Recognition), len(f.Sequences), len(f.FrameDivergences))
	}

	byName := map[string]fsVecHandshake{}
	for _, h := range f.Handshakes {
		byName[h.Name] = h
		ip, rp := fixed32(t, mustHex(t, h.InitPrivHex)), fixed32(t, mustHex(t, h.RespPrivHex))
		var initFrame, respFrame []byte
		var srv *fsSession
		cli, err := fsClientHandshakeKeyed(h.PSK, fixedEphemeral(ip),
			func(b []byte) error { initFrame = append([]byte(nil), b...); return nil },
			func() ([]byte, error) {
				var serr error
				srv, serr = fsServerHandshakeKeyed(h.PSK, initFrame, fixedEphemeral(rp),
					func(b []byte) error { respFrame = append([]byte(nil), b...); return nil })
				return respFrame, serr
			})
		if err != nil {
			t.Errorf("handshake %s: %v", h.Name, err)
			continue
		}
		if hx(initFrame) != h.InitFrameHex || hx(respFrame) != h.RespFrameHex {
			t.Errorf("handshake %s: frames %x / %x, file has %s / %s: the peer would send a frame the other side refuses",
				h.Name, initFrame, respFrame, h.InitFrameHex, h.RespFrameHex)
		}
		secret, _ := curve25519.X25519(ip[:], mustHex(t, h.RespPubHex))
		key, kerr := deriveFSSessionKey(h.PSK, secret, mustHex(t, h.InitPubHex), mustHex(t, h.RespPubHex))
		if kerr != nil || hx(key) != h.SessionKeyHex || hx(secret) != h.DHSecretHex {
			t.Errorf("handshake %s: derives key %x from secret %x, file has %s from %s: the two sides would not "+
				"agree on a session key", h.Name, key, secret, h.SessionKeyHex, h.DHSecretHex)
		}
		for _, m := range h.Messages {
			sender, receiver := cli, srv
			if m.From == "responder" {
				sender, receiver = srv, cli
			}
			if sender.sendCtr != m.Counter {
				t.Errorf("handshake %s: %s is at counter %d, the file's message is %d", h.Name, m.From, sender.sendCtr, m.Counter)
			}
			got := sender.seal(mustHex(t, m.PlaintextHex))
			if hx(got) != m.CiphertextHex {
				t.Errorf("handshake %s: %s message %d seals to %x, file has %s", h.Name, m.From, m.Counter, got, m.CiphertextHex)
			}
			pt, oerr := receiver.open(mustHex(t, m.CiphertextHex))
			if oerr != nil || hx(pt) != m.PlaintextHex {
				t.Errorf("handshake %s: the file's %s message %d does not open on the other side (%v)", h.Name, m.From, m.Counter, oerr)
			}
		}
	}

	for _, n := range f.Nonces {
		if got := fsNonce(byte(n.Direction), n.Counter); hx(got) != n.NonceHex {
			t.Errorf("nonce(dir %d, ctr %d) = %x, file has %s: the two directions would not be kept apart, or a counter would be misplaced",
				n.Direction, n.Counter, got, n.NonceHex)
		}
	}

	for _, cs := range f.Cases {
		priv := fixed32(t, mustHex(t, cs.PrivHex))
		sess, wrote, err := runFSCase(t, cs.Side, cs.PSK, priv, mustHex(t, cs.FrameHex))
		switch cs.Want {
		case "accepted":
			if err != nil {
				t.Errorf("case %s: refused (%v), the file says accepted", cs.Name, err)
				continue
			}
			if got := hx(sess.seal(mustHex(t, cs.ProbePlaintextHex))); got != cs.ProbeCiphertextHex {
				t.Errorf("case %s: seals the probe to %s, file has %s: the key is not the file's", cs.Name, got, cs.ProbeCiphertextHex)
			}
			if cs.Side == "responder" && (len(wrote) != 1 || hx(wrote[0]) != cs.AnswerFrameHex) {
				t.Errorf("case %s: the responder answers %x, file has %s", cs.Name, wrote, cs.AnswerFrameHex)
			}
		case "refused":
			if err == nil {
				t.Errorf("case %s: accepted, the file says refused (%s)", cs.Name, cs.Cause)
			} else if got := fsCause(err); got != cs.Cause {
				t.Errorf("case %s: refused as %q (%v), the file says %q", cs.Name, got, err, cs.Cause)
			}
			if cs.GoWroteFrameHex != "" && (len(wrote) != 1 || hx(wrote[0]) != cs.GoWroteFrameHex) {
				t.Errorf("case %s: the file says Go writes %s before refusing, and it wrote %x: the divergence "+
					"the file records no longer exists, or a new one has appeared", cs.Name, cs.GoWroteFrameHex, wrote)
			}
		default:
			t.Errorf("case %s: unknown want %q", cs.Name, cs.Want)
		}
	}

	for _, r := range f.Recognition {
		if got := isFSHandshake(mustHex(t, r.DataHex)); got != r.IsHandshake {
			t.Errorf("recognition %s: isFSHandshake = %v, file says %v: a legacy peer would be treated as a handshake "+
				"or a handshake handed to the message parser", r.Name, got, r.IsHandshake)
		}
	}

	for _, s := range f.Sequences {
		h := byName[s.Handshake]
		key := mustHex(t, h.SessionKeyHex)
		sess, err := newFSSession(key, s.Side == "initiator")
		if err != nil {
			t.Fatal(err)
		}
		for i, st := range s.Steps {
			pt, oerr := sess.open(mustHex(t, st.CiphertextHex))
			switch st.Want {
			case "opened":
				if oerr != nil || hx(pt) != st.PlaintextHex {
					t.Errorf("sequence %s step %d: %v / %x, the file says it opens to %s", s.Name, i, oerr, pt, st.PlaintextHex)
				}
			case "refused":
				if oerr == nil {
					t.Errorf("sequence %s step %d: opened, the file says refused", s.Name, i)
				}
			default:
				t.Errorf("sequence %s step %d: unknown want %q", s.Name, i, st.Want)
			}
		}
	}

	// A divergence records what Go does beside what is required; Go's behaviour is
	// asserted so the file cannot claim a weakness that no longer exists.
	for _, d := range f.FrameDivergences {
		sess, _, err := runFSCase(t, d.Side, d.PSK, fixed32(t, mustHex(t, d.PrivHex)), mustHex(t, d.FrameHex))
		if err != nil || d.GoWant != "accepted" {
			t.Errorf("divergence %s: Go returned %v, the file says Go %s", d.Name, err, d.GoWant)
			continue
		}
		if got := hx(sess.seal([]byte("probe"))); got != d.GoProbeCTHex {
			t.Errorf("divergence %s: Go's session seals to %s, file has %s", d.Name, got, d.GoProbeCTHex)
		}
	}
	cd := f.CounterDivergences
	key := mustHex(t, byName[cd.Handshake].SessionKeyHex)
	s, _ := newFSSession(key, cd.Side == "initiator")
	s.sendCtr = math.MaxUint64
	pt := mustHex(t, cd.PlaintextHex)
	_ = s.seal(pt)
	if got := hx(s.seal(pt)); got != cd.GoWrappedCTHex || got != cd.FirstCiphertextHex || s.sendCtr != cd.GoWrapsToCounter+1 {
		t.Errorf("counter divergence: Go no longer wraps its counter the way the file says (second seal %s)", got)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
