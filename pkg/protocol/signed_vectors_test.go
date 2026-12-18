package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/signing"
)

// The conformance vectors for "is this instruction authentic, fresh and new".
//
// A Rust core decides the same three questions, and it is written by someone who
// has this file and not this conversation. The Go side emits the vectors and
// both implementations are checked against the FILE, never against each other
// (pkg/corecfg/testdata/vectors.json, pkg/command/testdata/refusal-vectors.json
// and core-rs/testdata/keyderiv-vectors.json are the precedents).
//
// ONE FILE FOR THREE SECTIONS, because they are three halves of one decision and
// share one constant: the replay guard's ttl IS maxMessageAge ("the same window
// isExpired enforces", replayguard.go), so a file that carried the guard without
// the freshness rule could drift from it unnoticed. What the file does NOT carry
// is the three composed. Go checks them in the order duplicate, then freshness,
// then signature (handlePubSubMessage), which records an id before anything has
// proved the message genuine; the Rust core deliberately checks the signature
// first and records only what verified, so a composed vector emitted from Go's
// order would be a contract the Rust side must not follow. The composition lives
// in core-rs/tests/command_verify.rs, where it is Rust-defined and says so.
//
// Regenerate with: go test ./pkg/protocol/ -run TestSignedVectorsFileIsCurrent -update
// then refresh the crate's copy with:
//
//	cp pkg/protocol/testdata/signed-vectors.json core-rs/testdata/signed-vectors.json

var updateSignedVectors = flag.Bool("update", false, "rewrite testdata/signed-vectors.json from this implementation")

const signedVectorsPath = "testdata/signed-vectors.json"

const regenerateSigned = "go test ./pkg/protocol/ -run TestSignedVectorsFileIsCurrent -update && " +
	"cp pkg/protocol/testdata/signed-vectors.json core-rs/testdata/signed-vectors.json"

type signedVectorFile struct {
	Note                 string            `json:"note"`
	Constants            map[string]any    `json:"constants"`
	OperatorPublicKeyB64 string            `json:"operator_public_key_b64"`
	Signatures           []signatureVector `json:"signatures"`
	Freshness            []freshnessVector `json:"freshness"`
	Guard                []guardVector     `json:"guard"`
}

// vecMessage is every Message field that exists on the wire. Visited is carried
// on purpose and is NOT part of the signed bytes; a replay sets it and the
// signature must still verify.
type vecMessage struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	CmdID      string   `json:"cmd_id"`
	Source     string   `json:"source"`
	Target     string   `json:"target"`
	Payload    string   `json:"payload"`
	PayloadHex string   `json:"payload_hex,omitempty"`
	Timestamp  int64    `json:"timestamp"`
	Visited    []string `json:"visited"`
}

type signatureVector struct {
	Name        string     `json:"name"`
	Why         string     `json:"why"`
	Message     vecMessage `json:"message"`
	SignableHex string     `json:"signable_hex"`
	Signature   string     `json:"signature"`
	WantValid   bool       `json:"want_valid"`
	// CollidesWith names another vector whose message differs but whose
	// signable bytes are identical, so one signature verifies both.
	CollidesWith string `json:"collides_with,omitempty"`
}

type freshnessVector struct {
	Name        string `json:"name"`
	Why         string `json:"why"`
	Timestamp   int64  `json:"timestamp"`
	NowUnix     int64  `json:"now_unix"`
	NowNanos    int64  `json:"now_nanos"`
	WantExpired bool   `json:"want_expired"`
}

type genSpec struct {
	Prefix string `json:"prefix"`
	Count  int    `json:"count"`
}

type guardStep struct {
	AtUnix   int64    `json:"at_unix"`
	AtNanos  int64    `json:"at_nanos"`
	IDs      []string `json:"ids,omitempty"`
	Gen      *genSpec `json:"gen,omitempty"`
	WantSeen bool     `json:"want_seen"`
	WantLen  *int     `json:"want_len,omitempty"`
}

type guardVector struct {
	Name  string      `json:"name"`
	Why   string      `json:"why"`
	Steps []guardStep `json:"steps"`
}

func (m vecMessage) message() *Message {
	payload := m.Payload
	if m.PayloadHex != "" {
		b, err := hex.DecodeString(m.PayloadHex)
		if err != nil {
			panic("bad payload_hex in a vector: " + err.Error())
		}
		payload = string(b)
	}
	return &Message{
		Type:      MessageType(m.Type),
		ID:        m.ID,
		CmdID:     m.CmdID,
		Source:    m.Source,
		Target:    m.Target,
		Payload:   payload,
		Timestamp: m.Timestamp,
		Visited:   m.Visited,
	}
}

func (g guardStep) ids() []string {
	if g.Gen == nil {
		return g.IDs
	}
	out := make([]string, g.Gen.Count)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", g.Gen.Prefix, i)
	}
	return out
}

func intp(n int) *int { return &n }

// The keys are PUBLISHED test keys: derived from a fixed label so the file is
// reproducible (Ed25519 signing is deterministic), and in the open because the
// signatures in it are the point. No real build may trust them.
func vectorKey(label string) (priv ed25519.PrivateKey, pubB64, privB64 string) {
	seed := sha256.Sum256([]byte("raccoons-den signed-vectors " + label))
	priv = ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv)
}

// trustVectorOperator makes the vectors' operator key the trusted one in this
// process, so the cases below go through the real Message.VerifySignature rather
// than a re-implementation of it. The "other key" is never added.
func trustVectorOperator(t *testing.T) {
	t.Helper()
	_, pub, _ := vectorKey("operator")
	if err := signing.AddOperatorKey(pub); err != nil {
		t.Fatalf("AddOperatorKey: %v", err)
	}
}

const guardEpoch int64 = 1_800_000_000

func guardAt(t *testing.T, s guardStep) time.Time {
	t.Helper()
	return time.Unix(s.AtUnix, s.AtNanos)
}

// runGuardVector drives the REAL replayGuard with an injected clock and fails on
// the first step whose outcome differs from the vector's. Both the emitter and
// the replay use it, so the emitter cannot write down something Go does not do,
// and the replay reads the committed file instead of the emitter's own data.
func runGuardVector(t *testing.T, v guardVector) {
	t.Helper()
	g := newReplayGuard(maxMessageAge, dedupCacheSize)
	var clock time.Time
	g.now = func() time.Time { return clock }
	for i, s := range v.Steps {
		clock = guardAt(t, s)
		for _, id := range s.ids() {
			if got := g.seenBefore(id); got != s.WantSeen {
				t.Fatalf("%s step %d id %q: seenBefore = %v, the vector says %v\n  %s", v.Name, i, id, got, s.WantSeen, v.Why)
			}
		}
		if s.WantLen != nil {
			g.mu.Lock()
			n := len(g.seen)
			g.mu.Unlock()
			if n != *s.WantLen {
				t.Fatalf("%s step %d: the guard holds %d ids, the vector says %d\n  %s", v.Name, i, n, *s.WantLen, v.Why)
			}
		}
	}
}

func runFreshnessVector(t *testing.T, v freshnessVector) {
	t.Helper()
	if got := isExpiredAt(v.Timestamp, time.Unix(v.NowUnix, v.NowNanos)); got != v.WantExpired {
		t.Fatalf("%s: isExpiredAt = %v, the vector says %v\n  %s", v.Name, got, v.WantExpired, v.Why)
	}
}

func runSignatureVector(t *testing.T, v signatureVector) {
	t.Helper()
	m := v.Message.message()
	m.Signature = v.Signature
	if got := hex.EncodeToString(m.SignableContent()); got != v.SignableHex {
		t.Fatalf("%s: SignableContent = %s, the vector says %s\n  %s", v.Name, got, v.SignableHex, v.Why)
	}
	if got := m.VerifySignature(); got != v.WantValid {
		t.Fatalf("%s: VerifySignature = %v, the vector says %v\n  %s", v.Name, got, v.WantValid, v.Why)
	}
}

// ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
func groupOrder() *big.Int {
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	return l
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func buildSignedVectors(t *testing.T) signedVectorFile {
	t.Helper()
	trustVectorOperator(t)
	_, opPub, opPriv := vectorKey("operator")
	_, _, otherPriv := vectorKey("some other key")

	const (
		src = "12D3KooWSourcePeerIDxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
		tgt = "12D3KooWTargetPeerIDxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	)
	base := vecMessage{
		Type: "c", ID: "20271115080000abc123", Source: src, Target: tgt,
		Payload: "whoami", Timestamp: guardEpoch, Visited: []string{src},
	}

	sigOf := func(m vecMessage, priv string) string {
		s, err := signing.SignWithKey(m.message().SignableContent(), priv)
		if err != nil {
			t.Fatalf("signing: %v", err)
		}
		return s
	}
	vec := func(name, why string, m vecMessage, sig string, want bool) signatureVector {
		return signatureVector{
			Name: name, Why: why, Message: m,
			SignableHex: hex.EncodeToString(m.message().SignableContent()),
			Signature:   sig, WantValid: want,
		}
	}
	valid := func(name, why string, m vecMessage) signatureVector {
		return vec(name, why, m, sigOf(m, opPriv), true)
	}
	// tampered signs `base` and then changes ONE field, keeping the signature.
	baseSig := sigOf(base, opPriv)
	tampered := func(name, why string, mutate func(*vecMessage)) signatureVector {
		m := base
		m.Visited = append([]string(nil), base.Visited...)
		mutate(&m)
		return vec(name, why, m, baseSig, false)
	}

	withCmd := base
	withCmd.CmdID = "20271115075959zzz999"
	piped := base
	piped.Payload = "ps aux | grep sshd | awk '{print $2}'\nuname -a | tr -d '\\n' \u00fc\u2603"
	nonUTF8 := base
	nonUTF8.Payload = ""
	nonUTF8.PayloadHex = "ff00fe7c80"
	emptyPayload := base
	emptyPayload.Payload = ""
	tsZero := base
	tsZero.Timestamp = 0
	tsNeg := base
	tsNeg.Timestamp = -1
	tsMin := base
	tsMin.Timestamp = math.MinInt64
	tsMax := base
	tsMax.Timestamp = math.MaxInt64
	relayed := base
	relayed.Visited = []string{src, "12D3KooWRelayOnexxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "12D3KooWRelayTwoxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}

	pipeID := base
	pipeID.ID = "20271115080000|abc"
	pipeCmd := base
	pipeCmd.CmdID = "cmd|1"
	pipeSource := base
	pipeSource.Source = "src|peer"
	pipeTarget := base
	pipeTarget.Target = "tgt|peer"

	// THE SEPARATOR IS AMBIGUOUS, and that is Go's behaviour, so it is a vector:
	// two messages that differ in which field a '|' belongs to produce IDENTICAL
	// signable bytes, so one signature verifies both. Both halves of each pair
	// must be accepted by a conforming verifier. An implementation that escapes
	// '|', or refuses it in the short fields, passes every other vector here and
	// silently diverges from Go; if that stricter rule is ever adopted the
	// divergence has to be written into this file, not discovered.
	pairIDa := base
	pairIDa.ID, pairIDa.CmdID = "a|b", "c"
	pairIDb := base
	pairIDb.ID, pairIDb.CmdID = "a", "b|c"
	pairIDsig := sigOf(pairIDa, opPriv)
	collideA := vec("collision_id_cmd_id_a", "id=\"a|b\", cmd_id=\"c\" and the next vector's id=\"a\", cmd_id=\"b|c\" both sign as ...|a|b|c|.... One signature verifies both: the boundary between the dedup key and the correlation id can be moved by whoever holds a signed message that contains a '|'.", pairIDa, pairIDsig, true)
	collideA.CollidesWith = "collision_id_cmd_id_b"
	collideB := vec("collision_id_cmd_id_b", "see collision_id_cmd_id_a. The signature is the same string.", pairIDb, pairIDsig, true)
	collideB.CollidesWith = "collision_id_cmd_id_a"

	pairTa := base
	pairTa.Target, pairTa.Payload = "x|y", "z"
	pairTb := base
	pairTb.Target, pairTb.Payload = "x", "y|z"
	pairTsig := sigOf(pairTa, opPriv)
	collide2A := vec("collision_target_payload_a", "target=\"x|y\", payload=\"z\" and the next vector's target=\"x\", payload=\"y|z\" sign identically: a command can be re-addressed by moving the boundary, when its payload contains a '|'.", pairTa, pairTsig, true)
	collide2A.CollidesWith = "collision_target_payload_b"
	collide2B := vec("collision_target_payload_b", "see collision_target_payload_a. The signature is the same string.", pairTb, pairTsig, true)
	collide2B.CollidesWith = "collision_target_payload_a"

	// Signature bytes, for the encodings below.
	raw, err := base64.StdEncoding.DecodeString(baseSig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		t.Fatalf("the base signature is %d bytes (%v), want %d", len(raw), err, ed25519.SignatureSize)
	}
	// S + L: the same signature with a second encoding of the same scalar. A
	// verifier that does not require S < L accepts it, which makes every
	// signature malleable.
	s := new(big.Int).SetBytes(reverse(raw[32:]))
	s.Add(s, groupOrder())
	sPlusL := append([]byte(nil), raw[:32]...)
	sBytes := reverse(s.Bytes())
	for len(sBytes) < 32 {
		sBytes = append(sBytes, 0)
	}
	sPlusL = append(sPlusL, sBytes...)

	// The last base64 char before the "==" carries 4 padding bits that must be
	// zero in canonical output. Go's StdEncoding does not insist; set one.
	trailing := []byte(baseSig)
	lastIdx := strings.Index(baseSig, "==") - 1
	if lastIdx < 0 {
		t.Fatalf("the base signature %q has no == padding; the trailing-bits vector cannot be built", baseSig)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	pos := strings.IndexByte(alphabet, baseSig[lastIdx])
	trailing[lastIdx] = alphabet[pos|1]

	newlined := baseSig[:20] + "\n" + baseSig[20:]
	crlf := baseSig[:20] + "\r\n" + baseSig[20:]

	sigs := []signatureVector{
		valid("valid_command", "the baseline: an operator-signed command. If this fails nothing else here means anything.", base),
		valid("valid_with_cmd_id", "cmd_id is signed and sits between id and source; both empty and non-empty must reproduce the same layout.", withCmd),
		valid("valid_empty_payload", "an empty payload leaves two adjacent separators; the byte string keeps them.", emptyPayload),
		valid("valid_payload_with_pipes_newlines_and_unicode", "the payload is the one free-text field and is signed verbatim, separators and all. Nothing is escaped.", piped),
		valid("valid_payload_not_utf8", "Go strings are bytes; the wire does not require UTF-8 and the signature covers the bytes. A port that decodes the payload to text first refuses a message Go accepts (or, worse, signs a different string). payload_hex is used because JSON cannot carry these bytes.", nonUTF8),
		valid("valid_timestamp_zero", "the timestamp is rendered as a base-10 int64 with no padding: \"0\".", tsZero),
		valid("valid_timestamp_negative", "a negative timestamp renders with its minus sign: \"-1\". Signature validity does not look at freshness; that is the freshness section.", tsNeg),
		valid("valid_timestamp_min_int64", "the whole int64 range renders as itself: \"-9223372036854775808\".", tsMin),
		valid("valid_timestamp_max_int64", "\"9223372036854775807\".", tsMax),
		valid("valid_visited_is_not_signed", "the same signature as valid_command, with a relayed message's longer visited list. Visited grows at every hop, so signing it would invalidate every relayed message.", relayed),
		vec("valid_signature_with_newline_inside_the_base64", "Go's base64.StdEncoding skips \\n and \\r while decoding, so this decodes to the same 64 bytes. Accepting it is parity, and harmless: the bytes still have to verify.", base, newlined, true),
		vec("valid_signature_with_crlf_inside_the_base64", "as above, with \\r\\n.", base, crlf, true),
		vec("valid_signature_with_nonzero_trailing_base64_bits", "the unused low bits of the last data character are not required to be zero by Go's StdEncoding; this is the same 64 bytes written a second way. A stricter decoder refuses a signature Go built.", base, string(trailing), true),

		valid("valid_pipe_in_id", "the separator is NOT escaped anywhere. A '|' inside id is signed verbatim, so the field boundaries in the signed bytes are not recoverable from the bytes alone (see the collision pairs below).", pipeID),
		valid("valid_pipe_in_cmd_id", "as above, in cmd_id.", pipeCmd),
		valid("valid_pipe_in_source", "as above, in source.", pipeSource),
		valid("valid_pipe_in_target", "as above, in target.", pipeTarget),
		collideA,
		collideB,
		collide2A,
		collide2B,

		vec("empty_signature", "an unsigned message. Refused before any cryptography runs; a verifier that decodes \"\" to zero bytes and then asks the curve is relying on the curve to say no.", base, "", false),
		vec("signature_is_whitespace_only", "NOT the same as empty: it is non-empty, decodes to zero bytes and fails the length check. Locally this is a wrong signature rather than an absent one.", base, "\n", false),
		vec("signed_by_another_key", "a perfectly valid signature by a key that is not the operator's. Only the operator key is trusted.", base, sigOf(base, otherPriv), false),
		vec("signature_not_base64", "not in the base64 alphabet at all.", base, "this is !! not base64", false),
		vec("signature_without_base64_padding", "StdEncoding requires the = padding; the unpadded form is a different encoding and is refused.", base, strings.TrimRight(baseSig, "="), false),
		vec("signature_with_leading_space", "Go's Verify does not trim the signature (it does trim a configured KEY); a leading space is not in the alphabet.", base, " "+baseSig, false),
		vec("signature_63_bytes", "one byte short. Refused on length, never sent to the curve.", base, base64.StdEncoding.EncodeToString(raw[:63]), false),
		vec("signature_65_bytes", "one byte long.", base, base64.StdEncoding.EncodeToString(append(append([]byte(nil), raw...), 0)), false),
		vec("signature_with_non_canonical_s", "R and S + L: the same signature with the scalar written a second way. Accepted by a verifier that does not require S < L, which would make every signature malleable and let a relay mint a second valid-looking copy.", base, base64.StdEncoding.EncodeToString(sPlusL), false),

		tampered("tampered_type", "type is the first signed field. A command re-labelled as a response (or the reverse) changes what the receiver does with it.", func(m *vecMessage) { m.Type = "r" }),
		tampered("tampered_id", "THE DEDUP KEY IS SIGNED. The receiver suppresses duplicates by id; if id were not covered, a captured command could be re-labelled and sail past the replay guard as new. This is why id is in the signed bytes.", func(m *vecMessage) { m.ID = "20271115080000abc124" }),
		tampered("tampered_cmd_id", "cmd_id correlates a response with its command and is covered like the rest.", func(m *vecMessage) { m.CmdID = "20271115075959zzz999" }),
		tampered("tampered_source", "source says who the instruction claims to be from.", func(m *vecMessage) { m.Source = "12D3KooWAnotherSourcexxxxxxxxxxxxxxxxxxxxxxxxx" }),
		tampered("tampered_target", "target says who it is for. An instruction for one peer must not verify when re-addressed to another.", func(m *vecMessage) { m.Target = "12D3KooWAnotherTargetxxxxxxxxxxxxxxxxxxxxxxxxx" }),
		tampered("tampered_payload", "the command itself.", func(m *vecMessage) { m.Payload = "id" }),
		tampered("tampered_timestamp", "the timestamp is signed, so a captured command cannot be re-dated to look fresh.", func(m *vecMessage) { m.Timestamp++ }),
	}
	for _, v := range sigs {
		runSignatureVector(t, v)
	}

	const now = guardEpoch
	fresh := func(name, why string, ts, nowUnix, nowNanos int64, expired bool) freshnessVector {
		return freshnessVector{Name: name, Why: why, Timestamp: ts, NowUnix: nowUnix, NowNanos: nowNanos, WantExpired: expired}
	}
	maxAge := int64(maxMessageAge / time.Second)
	fresh_ := []freshnessVector{
		fresh("now", "age zero.", now, now, 0, false),
		fresh("exactly_the_window_old", "age == maxMessageAge is NOT expired: the test is a strict `>`.", now-maxAge, now, 0, false),
		fresh("one_nanosecond_past_the_window", "the clock has sub-second precision and the timestamp does not, so the boundary is crossed by a fraction of a second, not a whole one. A port that truncates the clock to seconds accepts this.", now-maxAge, now, 1, true),
		fresh("a_second_past_the_window", "plainly old.", now-maxAge-1, now, 0, true),
		fresh("exactly_the_window_in_the_future", "age == -maxMessageAge is NOT expired either: the window is closed on both sides.", now+maxAge, now, 0, false),
		fresh("a_second_beyond_the_window_in_the_future", "THE WINDOW IS SYMMETRIC. A timestamp too far ahead is refused as well as one too far behind, otherwise a signed message could be pre-dated and held until it is useful.", now+maxAge+1, now, 0, true),
		fresh("half_a_second_inside_the_future_edge", "the clock's fraction pulls the future edge in: now = N + 0.5 s and ts = N + 300 s is 299.5 s ahead.", now+maxAge, now, 500_000_000, false),
		fresh("half_a_second_beyond_the_past_edge", "now = N + 0.5 s and ts = N - 300 s is 300.5 s old.", now-maxAge, now, 500_000_000, true),
		fresh("timestamp_zero", "the epoch is decades old.", 0, now, 0, true),
		fresh("timestamp_negative", "before 1970.", -1, now, 0, true),
		fresh("timestamp_max_int64", "must not wrap into the window. Go's time arithmetic saturates for these, and the answer is the unambiguous one: expired.", math.MaxInt64, now, 0, true),
		fresh("timestamp_min_int64", "likewise at the other end.", math.MinInt64, now, 0, true),
		fresh("timestamp_max_int64_minus_epoch_offset", "9223371974719179007 is where Go's internal 0001-based seconds counter wraps; the answer must still be expired.", math.MaxInt64-62135596800, now, 0, true),
	}
	for _, v := range fresh_ {
		runFreshnessVector(t, v)
	}

	T := guardEpoch
	ids := func(s ...string) []string { return s }
	guards := []guardVector{
		{"first_sighting_then_duplicate", "the basic contract: a new id is not seen, the same id again is.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false, WantLen: intp(1)},
			{AtUnix: T + 1, IDs: ids("a"), WantSeen: true, WantLen: intp(1)},
		}},
		{"different_ids_do_not_collide", "the key is the id and only the id.", []guardStep{
			{AtUnix: T, IDs: ids("a", "b", "c"), WantSeen: false, WantLen: intp(3)},
			{AtUnix: T, IDs: ids("a", "b", "c"), WantSeen: true, WantLen: intp(3)},
			{AtUnix: T, IDs: ids("d"), WantSeen: false, WantLen: intp(4)},
		}},
		{"still_a_duplicate_one_second_before_the_ttl", "ttl is 300 s; at 299 s the id is still held.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 299, IDs: ids("a"), WantSeen: true},
		}},
		{"not_a_duplicate_exactly_at_the_ttl", "the entry expires AT insert+ttl (`exp > now` is strict), so the id is accepted again at exactly 300 s.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 300, IDs: ids("a"), WantSeen: false},
		}},
		{"ttl_counts_whole_seconds_from_the_floored_clock", "inserted at N + 0.5 s the expiry is N + 300 (the sub-second part is discarded), so at N + 300.0 s - only 299.5 s later - the id is already free. A port that keeps the fraction holds it half a second longer.", []guardStep{
			{AtUnix: T, AtNanos: 500_000_000, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 299, AtNanos: 999_999_999, IDs: ids("a"), WantSeen: true},
			{AtUnix: T + 300, AtNanos: 0, IDs: ids("a"), WantSeen: false},
		}},
		{"a_duplicate_does_not_extend_the_expiry", "seeing an id again does not refresh it: a at T, again at T+200, and at T+301 it is free. If a sighting extended the entry, a replayer could keep a dead id alive by repeating it.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 200, IDs: ids("a"), WantSeen: true},
			{AtUnix: T + 301, IDs: ids("a"), WantSeen: false},
		}},
		{"re_accepting_an_expired_id_starts_a_new_ttl", "once free, the id is recorded afresh and is a duplicate again for a full ttl.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 400, IDs: ids("a"), WantSeen: false},
			{AtUnix: T + 401, IDs: ids("a"), WantSeen: true},
			{AtUnix: T + 699, IDs: ids("a"), WantSeen: true},
			{AtUnix: T + 700, IDs: ids("a"), WantSeen: false},
		}},
		{"expired_entries_linger_just_inside_the_purge_interval", "purging is lazy: at most every 30 s. a is inserted at T (it expires T+300) and b at T+280, which purges; at T+309.999999999 only 29.999999999 s have passed since the purge at T+280, so nothing is swept and a is still counted although it is dead.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false, WantLen: intp(1)},
			{AtUnix: T + 280, IDs: ids("b"), WantSeen: false, WantLen: intp(2)},
			{AtUnix: T + 309, AtNanos: 999_999_999, IDs: ids("c"), WantSeen: false, WantLen: intp(3)},
		}},
		{"expired_entries_are_swept_at_exactly_the_purge_interval", "the same sequence one nanosecond later: 30 s since the purge at T+280 (`>=`), so a is swept before c is recorded.", []guardStep{
			{AtUnix: T, IDs: ids("a"), WantSeen: false, WantLen: intp(1)},
			{AtUnix: T + 280, IDs: ids("b"), WantSeen: false, WantLen: intp(2)},
			{AtUnix: T + 310, IDs: ids("c"), WantSeen: false, WantLen: intp(2)},
		}},
		{"at_exactly_the_cap_the_size_trigger_does_not_fire", "the size trigger is `len > maxSize`, strict. 2000 ids at T and 2096 at T+280 hold exactly 4096; at T+301 (21 s after the last purge, so the time trigger is off) the guard is AT the cap, nothing is swept, and the 2000 expired ids are still counted: 4097 after the insert, not 2097. A guard that sweeps at len >= maxSize reads differently.", []guardStep{
			{AtUnix: T, Gen: &genSpec{"old-", 2000}, WantSeen: false, WantLen: intp(2000)},
			{AtUnix: T + 280, Gen: &genSpec{"new-", 2096}, WantSeen: false, WantLen: intp(dedupCacheSize)},
			{AtUnix: T + 301, IDs: ids("last"), WantSeen: false, WantLen: intp(dedupCacheSize + 1)},
		}},
		{"filling_to_the_cap_drops_nothing", "4097 fresh ids are held: the cap is checked BEFORE an insert (`len > maxSize`), so the map reaches maxSize+1 before the first drop.", []guardStep{
			{AtUnix: T, Gen: &genSpec{"flood-", dedupCacheSize + 1}, WantSeen: false, WantLen: intp(dedupCacheSize + 1)},
			{AtUnix: T, Gen: &genSpec{"flood-", dedupCacheSize + 1}, WantSeen: true, WantLen: intp(dedupCacheSize + 1)},
		}},
		{"one_past_the_cap_drops_exactly_one_and_keeps_the_newest", "the 4098th fresh id triggers a purge that finds the map at 4097 > 4096 and drops ONE entry, then records the newcomer: the size stays 4097. WHICH entry goes is unspecified (Go drops in map-iteration order, i.e. at random), so this vector pins the size and that the newcomer is held, never the victim.", []guardStep{
			{AtUnix: T, Gen: &genSpec{"flood-", dedupCacheSize + 2}, WantSeen: false, WantLen: intp(dedupCacheSize + 1)},
			{AtUnix: T, IDs: ids(fmt.Sprintf("flood-%d", dedupCacheSize+1)), WantSeen: true, WantLen: intp(dedupCacheSize + 1)},
		}},
		{"a_sustained_flood_holds_the_size_and_the_newest", "6000 distinct fresh ids: the size settles at maxSize+1 and the latest id is still a duplicate. Each id past the cap displaces an arbitrary older one, which is the documented residual replay risk under a flood.", []guardStep{
			{AtUnix: T, Gen: &genSpec{"flood-", 6000}, WantSeen: false, WantLen: intp(dedupCacheSize + 1)},
			{AtUnix: T, IDs: ids("flood-5999"), WantSeen: true, WantLen: intp(dedupCacheSize + 1)},
		}},
		{"the_flood_sweeps_the_expired_before_it_drops_the_fresh", "2000 ids at T, then 2097 at T+280 make 4097 held. At T+301 (21 s after the last purge, so the time trigger is NOT what fires) the size trigger fires, sweeps the 2000 that expired at T+300, finds 2097 <= the cap and drops NOTHING fresh. A guard that dropped first, or that did not sweep on the size trigger, would lose fresh ids it can keep.", []guardStep{
			{AtUnix: T, Gen: &genSpec{"old-", 2000}, WantSeen: false, WantLen: intp(2000)},
			{AtUnix: T + 280, Gen: &genSpec{"new-", 2097}, WantSeen: false, WantLen: intp(dedupCacheSize + 1)},
			{AtUnix: T + 301, IDs: ids("last"), WantSeen: false, WantLen: intp(2098)},
			{AtUnix: T + 301, Gen: &genSpec{"new-", 2097}, WantSeen: true, WantLen: intp(2098)},
		}},
	}
	for _, v := range guards {
		runGuardVector(t, v)
	}

	return signedVectorFile{
		Note: "Conformance vectors for command authenticity, freshness and duplicate suppression " +
			"(pkg/protocol: Message.SignableContent / VerifySignature, isExpiredAt, replayGuard). " +
			"NORMATIVE: an implementation is correct when it reproduces every vector here, not when it " +
			"resembles the Go source. The signed bytes are type|id|cmd_id|source|target|payload|timestamp " +
			"joined with '|', the timestamp as a base-10 int64; visited and signature are excluded. " +
			"signable_hex is those bytes; payload_hex, when present, replaces payload (JSON cannot carry " +
			"non-UTF-8). A signature string is Go's base64.StdEncoding text exactly as it travels. " +
			"FRESHNESS: now is now_unix seconds plus now_nanos; a timestamp is expired when " +
			"now - timestamp > max_message_age or < -max_message_age, computed without overflow. " +
			"GUARD: each step sets the clock to at_unix + at_nanos and presents ids (or gen: prefix + 0..count-1) " +
			"to seenBefore, expecting want_seen for each; want_len, when present, is the number of ids held " +
			"afterwards (not observable by presenting ids, since an absent id is recorded). When the guard " +
			"overflows, WHICH id is dropped is not specified and no vector depends on it. " +
			"THIS FILE DEFINES THE CHECKS INDIVIDUALLY AND NOT THEIR COMPOSITION. Go records an id before it " +
			"verifies the signature, which lets an unauthenticated sender burn a genuine id or flush the guard; " +
			"a verifier built from this file must verify first and record only what verified. " +
			"The guard vectors define the RECEIPT-TTL PRIMITIVE: an id is held for dedup_ttl_seconds counted from " +
			"receipt. A composition that uses only that primitive has a replay window: a message stays fresh " +
			"for max_message_age_seconds either side of its TIMESTAMP, so under clock skew (or at exactly " +
			"timestamp + max_message_age_seconds) the id is released while the message still passes freshness. " +
			"A composition MUST hold an id at least until timestamp + max_message_age_seconds + 1, as well as " +
			"for the receipt ttl. " +
			"THE SEPARATOR IS NOT ESCAPED: vectors with collides_with name two messages whose fields differ and " +
			"whose signable_hex is identical; one signature verifies both, and a conforming verifier accepts both. " +
			"An implementation that escapes or refuses '|' diverges from Go and must record that divergence here. " +
			"The keys are published test keys: no real build may trust them. " +
			"Regenerate (Go only) with: " + regenerateSigned,
		Constants: map[string]any{
			"separator":               "|",
			"signed_fields":           []string{"type", "id", "cmd_id", "source", "target", "payload", "timestamp"},
			"unsigned_fields":         []string{"visited", "signature"},
			"max_message_age_seconds": int64(maxMessageAge / time.Second),
			"dedup_ttl_seconds":       int64(newReplayGuard(maxMessageAge, dedupCacheSize).ttl / time.Second),
			"dedup_max_size":          dedupCacheSize,
			"purge_every_seconds":     int64(newReplayGuard(maxMessageAge, dedupCacheSize).purgeEvery / time.Second),
			"guard_key":               "message id",
		},
		OperatorPublicKeyB64: opPub,
		Signatures:           sigs,
		Freshness:            fresh_,
		Guard:                guards,
	}
}

func renderSignedVectors(t *testing.T) []byte {
	t.Helper()
	enc, err := json.MarshalIndent(buildSignedVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the vectors: %v", err)
	}
	return append(enc, '\n')
}

func TestSignedVectorsFileIsCurrent(t *testing.T) {
	want := renderSignedVectors(t)

	if *updateSignedVectors {
		if err := os.MkdirAll(filepath.Dir(signedVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(signedVectorsPath, want, 0o644); err != nil {
			t.Fatalf("writing the vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now copy it for the crate: cp pkg/protocol/testdata/signed-vectors.json core-rs/testdata/signed-vectors.json", signedVectorsPath, len(want))
		return
	}

	have, err := os.ReadFile(signedVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with: %s", signedVectorsPath, err, regenerateSigned)
	}
	if !bytes.Equal(have, want) {
		t.Errorf("%s is stale: it no longer matches what this implementation emits, so a second-language "+
			"verifier would be built against a signing format or a replay rule this one no longer speaks. "+
			"Regenerate with: %s", signedVectorsPath, regenerateSigned)
	}
}

// TestSignedVectorsAreSatisfiedByThisImplementation replays the COMMITTED file
// against the real Message, isExpiredAt and replayGuard, so a bug in the emitter
// above is not pinned as the contract.
func TestSignedVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(signedVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", signedVectorsPath, err)
	}
	var vf signedVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", signedVectorsPath, err)
	}
	// The file names the key it was signed with; trust THAT one rather than
	// regenerating it, so a change to how the emitter derives it shows here.
	if err := signing.AddOperatorKey(vf.OperatorPublicKeyB64); err != nil {
		t.Fatalf("the file's operator key is unusable: %v", err)
	}

	var valid, invalid int
	for _, v := range vf.Signatures {
		runSignatureVector(t, v)
		if v.WantValid {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 10 || invalid < 15 {
		t.Fatalf("the file holds %d valid and %d invalid signature vectors; with this few, a verifier that "+
			"accepts everything or refuses everything is not told apart from a correct one", valid, invalid)
	}
	var expired, notExpired int
	for _, v := range vf.Freshness {
		runFreshnessVector(t, v)
		if v.WantExpired {
			expired++
		} else {
			notExpired++
		}
	}
	if expired < 5 || notExpired < 4 {
		t.Fatalf("the file holds %d expired and %d fresh freshness vectors; both verdicts are needed or a "+
			"constant answer passes", expired, notExpired)
	}
	if len(vf.Guard) != 14 {
		t.Fatalf("the file holds %d guard vectors and the emitter makes 14; the replay would "+
			"cover less of the contract than it claims", len(vf.Guard))
	}
	for _, v := range vf.Guard {
		runGuardVector(t, v)
	}

	// The constants are the ones the code actually uses, not a copy that can drift.
	if got := vf.Constants["max_message_age_seconds"]; got != float64(maxMessageAge/time.Second) {
		t.Errorf("max_message_age_seconds = %v, the code's maxMessageAge is %v", got, maxMessageAge)
	}
	if got := vf.Constants["dedup_max_size"]; got != float64(dedupCacheSize) {
		t.Errorf("dedup_max_size = %v, the code's dedupCacheSize is %d", got, dedupCacheSize)
	}
}

// The tamper vectors must cover every signed field, or "the id is signed" is a
// sentence in a comment rather than a vector.
func TestSignedVectorsTamperEverySignedField(t *testing.T) {
	raw, err := os.ReadFile(signedVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", signedVectorsPath, err)
	}
	var vf signedVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, v := range vf.Signatures {
		have[v.Name] = true
	}
	for _, f := range vf.Constants["signed_fields"].([]any) {
		name := "tampered_" + f.(string)
		if !have[name] {
			t.Errorf("no vector %q: a verifier that left %s out of the signed bytes would pass this file, "+
				"and that field could then be changed in transit", name, f)
		}
	}
}

// The separator ambiguity is a fact a second implementation must know, so the
// file must carry it: at least two pairs, each naming the other, with different
// messages, identical signable bytes and the same signature, both verifying.
func TestSignedVectorsPinTheSeparatorAmbiguity(t *testing.T) {
	raw, err := os.ReadFile(signedVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", signedVectorsPath, err)
	}
	var vf signedVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if err := signing.AddOperatorKey(vf.OperatorPublicKeyB64); err != nil {
		t.Fatal(err)
	}
	byName := map[string]signatureVector{}
	for _, v := range vf.Signatures {
		byName[v.Name] = v
	}
	pairs := 0
	for _, v := range vf.Signatures {
		if v.CollidesWith == "" {
			continue
		}
		pairs++
		o, ok := byName[v.CollidesWith]
		if !ok || o.CollidesWith != v.Name {
			t.Errorf("%s names %q, which does not name it back", v.Name, v.CollidesWith)
			continue
		}
		if v.SignableHex != o.SignableHex || v.Signature != o.Signature {
			t.Errorf("%s and %s must have identical signable bytes and one signature", v.Name, o.Name)
		}
		if v.Message.message().ID == o.Message.message().ID && v.Message.message().CmdID == o.Message.message().CmdID &&
			v.Message.message().Target == o.Message.message().Target && v.Message.message().Payload == o.Message.message().Payload {
			t.Errorf("%s and %s are the same message, so the pair shows nothing", v.Name, o.Name)
		}
		if !v.WantValid || !o.WantValid {
			t.Errorf("%s / %s: both halves of a collision must verify", v.Name, o.Name)
		}
	}
	if pairs < 4 {
		t.Errorf("the file holds %d collision vectors, want at least 4 (two pairs): without them an implementation "+
			"that escapes or refuses '|' passes every vector and diverges from Go unnoticed", pairs)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
